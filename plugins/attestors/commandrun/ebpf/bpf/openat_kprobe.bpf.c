// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 The Rookery Contributors
//
// eBPF kprobes for cilock's tracing path (#167). Captures the syscalls
// that the ptrace path observes in tracing_linux.go so the two modes
// produce equivalent command-run/v0.1 attestations.
//
// All events share one ring buffer. The first field of every event is
// an event_type discriminator the userspace consumer dispatches on.
// Per-event struct layout is fixed — alignment + padding must match
// the Go-side decoders in openat_consumer.go.
//
// V1: openat-family only (TOCTOU-detecting file capture)
// V1.1 (this file): + execve, unlinkat, renameat2, fchmodat,
//                   + security-relevant syscalls (memfd, mount, ptrace,
//                     mprotect, prctl, setsid, setns, init_module,
//                     dup2/3, clone/clone3) for syscallEvents.
//
// Each kprobe pre-flight-filters via the watched_pids set + the
// root_parent_tgid bootstrap signal (see emit_filter() below). Events
// for processes outside the tracee tree are dropped before any path
// copy or ring-buffer write — keeping in-kernel work bounded.

// Angle brackets on purpose: a quoted include searches this file's own
// directory first, so the committed arm64 vmlinux.h beside this file would
// win over the -I the x86 build passes and silently produce an x86 object
// against arm64 types. With <>, the build's include path alone picks the
// header (Makefile: -I. for arm64, -Ix86 for x86; the runtime rebuild and
// bpf-lint point -isystem/-I at a freshly dumped host header).
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

#define MAX_PATH 4096
#define TASK_COMM_LEN 16

// Event type discriminator. MUST match openat_consumer.go.
enum cilock_event_type {
    EVT_OPENAT      = 1,
    EVT_EXECVE      = 2,
    EVT_UNLINKAT    = 3,
    EVT_RENAMEAT    = 4,
    EVT_FCHMODAT    = 5,
    EVT_SECURITY    = 6, // catch-all for ptrace/mount/memfd_create/etc.
    EVT_WRITE       = 7, // write/pwrite — userspace resolves fd→path
    EVT_SOCKET      = 8, // socket() family/type/protocol
    EVT_CONNECT     = 9, // connect()
    EVT_BIND        = 10, // bind()
    EVT_READ_CHUNK  = 11, // chunk of bytes copy_to_user'd by vfs_read (V1.4 read-tap)
    EVT_CLOSE       = 12, // close/filp_close — finalize per-fd streaming hash
    EVT_CONNECT_RET = 13, // connect() return code via kretprobe — success/failure
    // 14 was EVT_DNS_QUERY, the DNS-only udp_sendmsg probe EVT_SENDMSG
    // replaced (#14821). Not reused, so an old object cannot be misread.
    EVT_WRITE_CHUNK = 15, // chunk of bytes copied from user buffer on write — symmetric to EVT_READ_CHUNK
    EVT_SENDMSG     = 16, // every datagram/raw/packet send, via security_socket_sendmsg
    EVT_LINKAT      = 17, // link/linkat: path = the new name, once security_path_link names it
    EVT_PROC_TARGET = 18, // a procfs pid inode an open reached: the task the kernel resolved (proc_target_event)
    EVT_PROC_RENAME = 19, // a task renamed after its exec: prctl PR_SET_NAME, /proc/<n>/comm (proc_rename_event)
};

// Common header at the start of every event. event_type is read first
// by userspace to dispatch to the right decoder.
//
// Layout (56 bytes; header_layout_test.go holds the Go decoder to it):
//   u32 event_type   (4 bytes, offset 0)
//   u32 flags        (4, 4)    -- HDR_LINEAGE or HDR_HEURISTIC, see fill_hdr
//   u64 timestamp_ns (8, 8)
//   u32 pid          (4, 16)
//   u32 tgid         (4, 20)
//   u32 ppid         (4, 24)
//   u32 ns_tgid      (4, 28)
//   u64 task_start   (8, 32)   -- start_time of the task pid names
//   u64 leader_start (8, 40)   -- start_time of the group leader tgid names
//   u64 parent_start (8, 48)   -- group leader start_time of the process ppid names
//
// A pid number names a task only while that task lives; the kernel reuses it
// once the task is reaped. (number, start_time) names one task for the boot
// (#16198, docs/design/planned/ebpf-task-lifetime-id.md), the same pairing
// watched_pids keys on (#15879). 0 means the field could not be read.
struct cilock_evt_hdr {
    __u32 event_type;
    __u32 flags;
    __u64 timestamp_ns;
    __u32 pid;
    __u32 tgid;
    __u32 ppid;
    __u32 ns_tgid; // tgid in cilock's pid namespace (listener_pidns); 0 unknown
    __u64 task_start;
    __u64 leader_start;
    __u64 parent_start;
};

// openat event. Header layout matches every other event for uniform
// userspace dispatch on event_type.
// Total: 56 (hdr) + 4 (dirfd) + 4 (fd) + 4 (path_len) + 4 (flags)
//      + 8 (size_at_open) + 8 (ino) + 4 (dev) + 4 (mode) + 4 (gen) + 4 (pad)
//      + 4 (ns_pid) + 4 (pad2) + 16 (comm) + 4096 (path) = 4224
//
// ino/dev/mode/gen are the opened file's identity at openat return. Userspace
// later reopens /proc/<pid>/fd/<fd> to hash it; by then the tracee may have
// closed that fd and opened another file on the same number, and only the
// identity tells the two apart. dev is the kernel's s_dev (MKDEV encoding).
// gen is i_generation: an inode number an unlink freed can be reused for the
// next file created, and the generation is what changes. All are 0 when the
// file could not be read here. pad keeps the size free of implicit padding;
// its bits 8-15 carry the born ledger's writer state (WST_*) and bit 16
// (BORN_KEY_NOGEN) says the ledger keyed this inode without its generation;
// bit 17 (OPEN_CREATED) says this open created the file (FMODE_CREATED);
// the rest are 0.
//
// ns_pid is the opening thread's id in cilock's pid namespace (the number
// fanotify reports under FAN_REPORT_TID), 0 when it could not be read. It
// pairs each open with the fanotify open event of the same thread, so a
// writer's read-back on another thread than its write can be placed in the
// queue (writerReadsAfterClose). pad2 (fan_seq) is the read sequence of the
// fanotify permission event this open was hashed for (fan_open_take), 0 when
// the open is bound to none.
//
// `flags` captures the openat() flags arg (O_RDONLY/O_WRONLY/O_CREAT/...).
// `fd` is the kernel-returned file descriptor (>=0 on success, -errno
// on failure). V1.3: emitted from a kretprobe so userspace can read
// via /proc/<pid>/fd/<fd> while the tracee's fd is still open — that
// gives the same open-file-description the tracee will read from,
// without race on the path.
#define OPEN_CREATED 0x20000 // openat_event.pad bit 17: see above
struct openat_event {
    struct cilock_evt_hdr hdr;
    __s32 dirfd;
    __s32 fd;
    __u32 path_len;
    __u32 flags;
    __u64 size_at_open;
    __u64 ino;
    __u32 dev;
    __u32 mode;
    __u32 gen;
    __u32 pad;
    __u32 ns_pid;
    __u32 pad2; // fan_seq: see above
    char  comm[TASK_COMM_LEN];
    char  path[MAX_PATH];
};

// Kprobe→kretprobe stash. Reuses the openat_event layout so the
// kretprobe just patches in the fd and submits — no large memcpy
// (which BPF rejects).
//
// Sized at 1024 — concurrent in-flight openat()s by any single trace
// tree are bounded by the number of runnable tasks, well under 1024
// even for hyper-forking CI workloads.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct openat_event);
} openat_stash_map SEC(".maps");

// Per-CPU scratch for assembling the openat_event before HASH-map
// update. The event struct is ~4KB which exceeds BPF's 512-byte stack
// limit; per-CPU array keeps it off-stack like the event scratch.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct openat_event);
} openat_stash_scratch SEC(".maps");

// execve event. argv[0] is what the syscall caller passed as the
// program path; userspace hashes that + /proc/<pid>/exe (current
// binary symlink). Both are best-effort — see enrichFromProc in Go.
// Total: 24 + 16 + 4096 = 4136 bytes
// Exec event. Emitted by tp_btf/sched_process_exec once per SUCCESSFUL exec,
// in the new image's context, with argv copied from the new mm (#12594):
// userspace used to read /proc/<pid>/cmdline after the fact, and a process
// that lived a millisecond was gone by then, so the receipt lost the line
// and said nothing. The syscall-entry kprobes remain as the fallback for a
// kernel without BTF tracepoints; they emit this layout with argv_len 0 and
// EXEC_ARGV_UNREAD | EXEC_FROM_ENTRY set, so the gap is counted.
// Fixed part: 56 (hdr) + 16 (comm) + 4 + 4 + 4096 + 8 + 4 + 4 + 24 + 256 = 4472 bytes, then argv_len
// bytes of argv. The record is emitted at its actual length, so a short
// command line costs the ring buffer what it is, not the 128 KiB maximum.
// 128 KiB is MAX_ARG_STRLEN, the kernel's limit on one argument; a longer
// argv is copied up to it and flagged.
#define EXEC_ARGV_MAX 131072
#define EXEC_ARGV_TRUNCATED 1  // argv longer than the buffer; what fits was copied
#define EXEC_ARGV_UNREAD    2  // argv not delivered by the kernel; argv_len is 0
#define EXEC_FROM_ENTRY     4  // emitted by the entry kprobe, not the tracepoint
#define EXEC_KPATH          8  // kpath holds the kernel's d_path of the image the exec opened
#define EXEC_IMAGE_ID      16  // img_ino / img_dev identify the image the exec opened
#define EXEC_IMAGE_STATE   32  // img_ctime_sec / img_ctime_nsec / img_size are the image inode's state at exec
#define EXEC_IMAGE_NAMED   64  // img_ino / img_dev are the named file's own (bprm->interp == bprm->filename), not an interpreter exec's check
#define EXEC_MNT_NS       128  // mnt_ns is the inode number of the new task's mount namespace at exec
// The image's own name and identity (exec-indirect, 2026-10-30). An execveat
// on a descriptor has no pathname: the kernel names it "/dev/fd/N" or
// "/dev/fd/N/rel", which in cilock's process names cilock's descriptor, not the
// tracee's. kpath is the d_path fentry/security_file_open took of the file the
// exec ran, and img_ino / img_dev its inode, when bprm->interp still equals
// bprm->filename. When a #! or binfmt_misc interpreter replaced it, there is
// no kpath, and img_ino / img_dev are the exec open just before the
// interpreter's (exec_open_ring): a check on the caller's name, never a name.
//
// img_ctime_sec / img_ctime_nsec / img_size are the same inode's change time
// and size, read in the same place as img_ino (EXEC_IMAGE_STATE). They exist
// only on the named path: an interpreter's exec leaves the flag clear, and so
// does a kernel whose struct inode has none of the three ctime spellings
// (inode_ctime_read). Userspace compares them with what it hashed to tell
// that the bytes it hashed are the bytes the loader mapped.
#define EXEC_KPATH_LEN 256
struct execve_event {
    struct cilock_evt_hdr hdr;
    char comm[TASK_COMM_LEN];
    __u32 argv_len;
    __u32 flags;
    char filename[MAX_PATH];
    __u64 img_ino;
    __u32 img_dev;
    __u32 kpath_len;
    __u64 img_ctime_sec;
    __u32 img_ctime_nsec;
    __u32 mnt_ns;        // EXEC_MNT_NS: task->nsproxy->mnt_ns->ns.inum at exec
    __u64 img_size;
    char kpath[EXEC_KPATH_LEN];
    char argv[EXEC_ARGV_MAX]; // NUL-separated, as /proc/<pid>/cmdline
};

// Kernel-side identity of a rename, unlink or chmod (#13423). The user
// strings a kprobe reads at syscall entry are what the tracee's memory held
// THEN; a sibling thread can rewrite them before the kernel reads them, so
// they are a claim, not a record. These fields come from the LSM hook the
// kernel calls once it has resolved the names itself (fentry/security_path_*):
// the parent directory's inode identity and the last component the kernel
// acted on, for each side, and the object's own inode. Userspace records a
// name only when its own resolution of the user string lands on the same
// parent (device, inode) and the same last component.
#define NAME_LEN 256
struct pathop_ident {
    __u64 obj_ino;       // the object renamed, unlinked or chmod'ed (0 if none)
    __u64 old_dir_ino;   // parent of the source / target
    __u64 new_dir_ino;   // rename: parent of the destination; others: 0
    __u32 obj_dev;
    __u32 old_dir_dev;
    __u32 new_dir_dev;
    __u32 kind;          // PATHOP_RENAME / PATHOP_UNLINK / PATHOP_CHMOD / PATHOP_LINK
    char  old_name[NAME_LEN]; // last component the kernel acted on
    char  new_name[NAME_LEN]; // rename only
};
enum { PATHOP_RENAME = 1, PATHOP_UNLINK = 2, PATHOP_CHMOD = 3, PATHOP_LINK = 4 };

// File mutation: unlink, rename, chmod, link (every spelling) share this layout.
// hdr.event_type discriminates. For fchmodat, mode = new mode bits;
// for renameat2, path2 = the new name; for linkat, path = the new name and mode
// = the st_mode of the file it links to (set by security_path_link: userspace
// records a link only where that is a regular file). Unused fields are zeroed.
// The entry kprobe stashes it per task; the kretprobe adds ret and, when the
// security_path_* hook fired for the same task, ident, then emits it.
// When that hook could walk the object's name itself (kname_walk), it
// overwrites path / path2 with the kernel's name and sets the KNAME_* bit
// (#13623); a field without its bit still holds the user string.
// Total: 56 + 16 + 16 + 4096 + 4096 + 8 + 552 = 8840 bytes
struct file_mutation_event {
    struct cilock_evt_hdr hdr;
    __u32 mode;       // fchmodat: new permission bits; others: 0
    __u32 flags;      // renameat2 flags; unlinkat AT_REMOVEDIR flag
    __u32 kname;      // KNAME_PATH | KNAME_PATH2: which path is the kernel's
    __u32 _pad;
    char  comm[TASK_COMM_LEN];
    char  path[MAX_PATH];
    char  path2[MAX_PATH]; // renameat2: newpath; others: empty
    __s32 ret;        // the syscall's return value (kretprobe)
    __u32 ident_ok;   // 1 when ident was filled by the security_path_* hook
    struct pathop_ident ident;
};

// Generic security-event payload. Userspace formats the human-readable
// detail string from (syscall_id, args[]). The args slot meaning is
// syscall-specific — userspace knows it.
// Total: 24 + 16 + 16 + 32 = 88 bytes (fixed, no path)
struct security_event {
    struct cilock_evt_hdr hdr;
    char  comm[TASK_COMM_LEN];
    __u32 syscall_nr;      // SYS_PTRACE, SYS_MOUNT, SYS_MPROTECT, etc.
    __u32 _pad;            // CILOCK_SEC_MMAP: the mapped file's kernel dev_t
    __u64 args[4];         // syscall args 0..3 (mmap: prot, flags, fd, ino)
};

// The file a descriptor held: inode number, the kernel's s_dev (userspace
// converts, as for openat) and the inode generation; all zero when the
// descriptor table could not be read.
struct xfer_ident {
    __u64 ino;
    __u32 dev;
    __u32 gen;
};

// A two-descriptor transfer (copy_file_range, splice, sendfile): the
// security_event fields, then the files its source and destination
// descriptors held at the syscall's entry, so userspace names each side by
// the file, not by the (pid, fd) pair's last open (#17125).
// Total: 112 + 16 + 16 = 144 bytes.
struct security_xfer_event {
    struct cilock_evt_hdr hdr;
    char  comm[TASK_COMM_LEN];
    __u32 syscall_nr;
    __u32 _pad;
    __u64 args[4];
    struct xfer_ident src;
    struct xfer_ident dst;
};

// Read-chunk event. Carries up to READ_CHUNK_BYTES of file bytes the
// kernel copied to the tracee on a single vfs_read return. Userspace
// feeds these into a per-(pid, fd) streaming SHA-256. The kernel side
// of the race is closed: we get the bytes the tracee actually saw.
//
// Reads larger than READ_CHUNK_BYTES are split into multiple events
// (sequence in `seq`). Single-threaded fd ordering preserves order.
//
// Total = 56 (hdr) + 16 (comm) + 4 (fd) + 4 (seq) + 4 (chunk) + 4 (pad)
//       + 16384 = 16472 bytes

#define CLOSE_PATH_LEN 256
_Static_assert(CLOSE_PATH_LEN == EXEC_KPATH_LEN, "kpath is copied whole from a d_path_stash value");

// Write event. dev/ino/gen/mode name the file the descriptor held at the
// syscall's entry (all zero when the descriptor table could not be read), so
// userspace names the write by the file, not by the (tid, fd) pair's last
// open: a number reused after a close, dup'd, or inherited by a thread or
// process that never opened it names another file (#17013).
// Total: hdr + 16 + 4 + 4 + 8 + 8 + 4 + 4 (no path; cheap; high-frequency)
struct write_event {
    struct cilock_evt_hdr hdr;
    char  comm[TASK_COMM_LEN];
    __s32 fd;
    __u32 dev;   // i_sb->s_dev, kernel encoding (userspace converts, as for openat)
    __u64 bytes;
    __u64 ino;
    __u32 gen;
    __u32 mode;  // i_mode; S_IFMT tells a regular file from a socket or pipe
};

// Socket/connect/bind event. Sockaddr captured as raw bytes (max
// commonly used: 28 bytes for sockaddr_in6). Userspace parses
// AF_INET / AF_INET6 / AF_UNIX based on family field.
// Total: 24 + 16 + 8 + 8 + 32 = 88 bytes
struct net_event {
    struct cilock_evt_hdr hdr;
    char  comm[TASK_COMM_LEN];
    __s32 fd;              // socket(): returned fd; connect/bind: fd
    __u32 family;          // AF_INET / AF_INET6 / AF_UNIX (socket only)
    __u32 type;            // SOCK_STREAM / SOCK_DGRAM (socket only)
    __s32 protocol;        // socket only (0 default, 6 TCP, 17 UDP)
    char  addr[32];        // sockaddr_in/in6/un (connect/bind)
};

// `events` ringbuf — classification-critical events (openat,
// execve, fileOps, security syscalls). 256 MB. This stream is
// small per-event and low-rate, so 256 MB is plenty even on
// parallel kernel builds; defconfig measured peak fill <30 MB.
//
// CRITICAL: this ringbuf must stay drainable at all times — drops
// here mean we lose openat/execve events, which means missing
// files in OpenedFiles. To guarantee that, the high-volume
// read-tap chunk events live in their OWN ringbuf below.
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024 * 1024);
} events SEC(".maps");


// Drop counters — every bpf_ringbuf_output that returns < 0 is
// counted here. Userspace can read this to surface drop rates.
// Index 0 = every drop on the classification `events` ring (openat,
// execve, file mutation, security, write, network, DNS — the bucket
// keeps its original "openat" name), Index 1 = read_chunk drops
// (large 16KB records). Separating them tells us whether to bump
// ringbuf size or split the producer/consumer. Every emission site
// on the events ring must count its failure; a Go ratchet
// (../ringbuf_output_accounting_test.go) reads this file and
// refuses a bpf_ringbuf_output whose return value is discarded.
//
// Indexes 2-11 say why each drop in index 0 happened (DROP_WHY_*), one cause
// per drop: the ring refused the record, by the kind of record it was, or the
// event was lost before it reached the ring (a full stash map, a fallocate
// whose outcome could not be decided, a missing scratch slot). Index 0 alone
// cannot tell a saturated ring from a full stash, and the remedy differs:
// a 2026-11 top1k re-trace had 41 builds with drops, from 1 to 30,324,392
// per build, and nothing to say which.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 12);
    __type(key, __u32);
    __type(value, __u64);
} ringbuf_drops SEC(".maps");

#define DROP_BUCKET_OPENAT 0
#define DROP_BUCKET_READTAP 1

#define DROP_WHY_RING_OPEN   2  // an open record the ring refused
#define DROP_WHY_RING_EXEC   3  // an exec record
#define DROP_WHY_RING_FILEOP 4  // a rename, unlink, chmod or link record
#define DROP_WHY_RING_MMAP   5  // a file mapping record
#define DROP_WHY_RING_WRITE  6  // a write, write-permission or changed-file record
#define DROP_WHY_RING_NET    7  // a socket, connect, bind or send record
#define DROP_WHY_RING_OTHER  8  // any other record (security events)
#define DROP_WHY_STASH       9  // an entry stash was full, so the exit had nothing to emit
#define DROP_WHY_FALLOC     10  // a fallocate whose change could not be decided
#define DROP_WHY_SCRATCH    11  // no per-CPU scratch slot to build the record in

// bump_drop counts one lost event in bucket and, for the events ring, its
// cause (why, a DROP_WHY_*; 0 for the read-tap ring, which has one cause).
static __always_inline void
bump_drop(__u32 bucket, __u32 why)
{
    __u64 *cnt = bpf_map_lookup_elem(&ringbuf_drops, &bucket);
    if (cnt) (*cnt)++;
    if (why) {
        cnt = bpf_map_lookup_elem(&ringbuf_drops, &why);
        if (cnt) (*cnt)++;
    }
}

// open_witness counts every open the kernel completed for the build (vfs_open
// or finish_open returned 0; witness_completed_open), by where it came from,
// so an open no probe recorded still moves a counter. The amd64
// object hooks only openat and openat2: open(2), creat(2) and the whole ia32
// compat table are not hooked, and nothing counted them. musl issues SYS_open
// on x86_64, so an Alpine-based build lost its opens with every loss counter
// at zero. fentry/security_file_open runs for every successful open whatever
// the syscall, so it is the witness: for a watched task (never cilock itself)
// it bumps exactly one bucket per hit.
//
//   IN_WINDOW  a hooked open syscall of this thread is in flight (the
//              kretprobe rank's stash entry, or the fexit ranks' open_inflight
//              window below), so the probes own the open.
//   EXEC       f_flags carries __FMODE_EXEC: the exec image or its ELF
//              interpreter (do_open_execat); recorded by the exec event.
//   IO_WORKER  the task is an io-wq worker (PF_IO_WORKER): an io_uring open
//              punted off the submitting task. Reported, not recorded.
//   OTHER      none of the above: an open the tracer did not record (open,
//              creat, compat, an io_uring open run inline by the submitter).
//   PIDFS      the file is a pidfd (pidfs, PID_FS_MAGIC): since v6.9 (commit
//              cb12fd8e0dab "pidfd: add pidfs") pidfs_alloc_file opens every
//              pidfd with dentry_open, so clone(CLONE_PIDFD) and pidfd_open
//              reach vfs_open outside any open syscall. Before 6.9 a pidfd was
//              an anon_inode file and never reached it. A pidfd names a
//              process, it has no bytes to read, so it is no input. Go's
//              os/exec takes one per child since Go 1.23: a go build on 6.18
//              put 1504 of them in OTHER, each a false opens-unrecorded gap.
//              Reported, not recorded.
//   INTERNAL   the file is on a kernel-internal mount (mnt_ns is
//              MNT_NS_INTERNAL) and the task has no io_uring context. A
//              stacked filesystem opens its layers through mounts it cloned
//              with clone_private_mount, which no namespace holds: overlayfs's
//              ovl_path_open (dentry_open) reads each layer of a merged
//              directory at getdents (ovl_dir_read_merged), checks a directory
//              is empty at rmdir and rename, and opens the lower file and the
//              upper temp file to copy a file up at chmod, chown, utimes,
//              setxattr, truncate, link and rename. All of it runs outside any
//              open syscall and none of it is the build reading a file: the
//              build's own open of an overlay file is recorded on the overlay
//              (its backing-file open never reaches vfs_open). Every container
//              build counted these: on AL2023 6.18 docker, 112-6,089 per PyPI
//              build and 6-284 per Maven build (spot top1kr). A file the build
//              named is never on such a mount, except through a /proc magic
//              link to one already open there (a memfd, a pipe), which only
//              io_uring can open outside the hooked syscalls: a task with an
//              io_uring context keeps OTHER. Reported, not recorded.
// fentry/security_file_open is not the witness: it runs before the LSM
// verdict, fanotify's permission answer and f_op->open, so it would count
// denied opens as lost ones.
//
// A stash insert that failed (full map) is already a drop; its hit lands in
// OTHER too, counted twice, never silently. A stash entry a missed kretprobe
// left behind makes a later unhooked open by that thread read as IN_WINDOW;
// the miss itself is counted in the probe miss counters.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 6);
    __type(key, __u32);
    __type(value, __u64);
} open_witness SEC(".maps");

#define WITNESS_IN_WINDOW 0
#define WITNESS_EXEC      1
#define WITNESS_IO_WORKER 2
#define WITNESS_OTHER     3
#define WITNESS_PIDFS     4
#define WITNESS_INTERNAL  5

// MNT_NS_INTERNAL (fs/mount.h, ERR_PTR(-EINVAL)): the mnt_ns of a mount no
// namespace holds, set by kern_mount and clone_private_mount.
#define CILOCK_MNT_NS_INTERNAL ((void *)-22L)

// PID_FS_MAGIC (include/uapi/linux/magic.h, v6.9+).
#define CILOCK_PID_FS_MAGIC 0x50494446UL

// __FMODE_EXEC (include/linux/fs.h: FMODE_EXEC, 0x20 at v6.6, 1 << 5 since):
// fs/exec.c do_open_execat opens the exec image and the ELF interpreter with
// open_exec_flags = O_LARGEFILE | O_RDONLY | __FMODE_EXEC, and that open_flag
// is the file's f_flags at security_file_open. Classified by f_flags, not by
// task->in_execve: bprm_execve sets in_execve only after the file is open.
#define CILOCK_FMODE_EXEC   0x20
// FMODE_NOACCOUNT (include/linux/fs.h, 1 << 29 from v5.x through v7.0): the
// file is the kernel's own and is not counted in nr_files. An overlayfs open
// sets it on the backing file it opens on the real layer (backing_file_open,
// with FMODE_BACKING beside it; open_with_fake_path before v6.5), and that
// open passes security_file_open with the caller's f_flags, __FMODE_EXEC
// included. Such a file is never the file a caller named.
#define CILOCK_FMODE_NOACCOUNT (1U << 29)
// PF_IO_WORKER (include/linux/sched.h): the task is an io-wq worker.
#define CILOCK_PF_IO_WORKER 0x10

// task->flags matched to the running kernel by name (CO-RE); the committed
// x86 header is reduced and its task_struct has no flags field.
struct task_struct___witness {
    unsigned int flags;
} __attribute__((preserve_access_index));

// inode->i_sb->s_magic, matched by name (CO-RE), for the PIDFS bucket.
struct super_block___witness { unsigned long s_magic; } __attribute__((preserve_access_index));
struct inode___witness { struct super_block___witness *i_sb; } __attribute__((preserve_access_index));
struct vfsmount___witness { void *mnt_root; } __attribute__((preserve_access_index));
struct path___witness { struct vfsmount___witness *mnt; } __attribute__((preserve_access_index));
struct file___witness {
    struct inode___witness *f_inode;
    struct path___witness f_path;
} __attribute__((preserve_access_index));
// struct mount embeds the vfsmount (real_mount is container_of); mnt_ns is
// read through it for the INTERNAL bucket.
struct mount___witness {
    struct vfsmount___witness mnt;
    void *mnt_ns;
} __attribute__((preserve_access_index));
// task->io_uring, the task's io_uring context (NULL until it uses a ring).
struct task_struct___witness_uring { void *io_uring; } __attribute__((preserve_access_index));

// witness_internal_mount reports whether file is on a mount no namespace
// holds and the current task has no io_uring context (WITNESS_INTERNAL).
static __always_inline int
witness_internal_mount(struct file___witness *wf)
{
    struct vfsmount___witness *vm = BPF_CORE_READ(wf, f_path.mnt);
    if (!vm) return 0;
    struct mount___witness *m = (void *)vm - bpf_core_field_offset(struct mount___witness, mnt);
    void *ns = BPF_CORE_READ(m, mnt_ns);
    if (ns != CILOCK_MNT_NS_INTERNAL) return 0;
    if (bpf_core_field_exists(struct task_struct___witness_uring, io_uring)) {
        struct task_struct___witness_uring *t = (void *)bpf_get_current_task();
        if (BPF_CORE_READ(t, io_uring)) return 0;
    }
    return 1;
}

// Window a task is inside an open-family syscall. Opened by the fentry (or
// sys_enter), read and closed by the fexit (or sys_exit). One per task: a
// syscall never nests.
#define INFLIGHT_OPEN    1  // window open
#define INFLIGHT_OPENAT2 2  // the call is openat2: flags come from security_file_open
#define INFLIGHT_KFLAGS  4  // kflags holds f_flags from security_file_open
struct open_inflight {
    __u64 entry_ts;
    __u32 kflags;
    __u32 marks;
    __u32 sfo_hits;   // security_file_open calls inside this window
    // born: the born ledger's bits for this open (WST_* in bits 8-15 and
    // BORN_KEY_NOGEN), which born_on_open leaves here when no kretprobe stash
    // entry exists and the exit copies into the record's pad.
    __u32 born;
};
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct open_inflight);
} open_inflight SEC(".maps");

// The file an interpreted exec named (exec-indirect, Codex rounds 3 and 4).
// A #! or binfmt_misc handler opens its interpreter while it handles the file
// the caller named, so that file is the __FMODE_EXEC open immediately before
// the interpreter's: fentry/security_file_open keeps a task's last
// EXEC_OPENS such opens in order, and tp_btf/sched_process_exec takes the one
// before bprm->file (the interpreter) and clears the ring. An open left by a
// failed exec is never immediately before this exec's interpreter, because
// this exec opened its own file in between. The ELF interpreter (ld.so) the
// kernel opens for the interpreter comes after it and is not taken. A ring
// that no longer holds bprm->file (more than EXEC_OPENS opens) gives no
// identity, and userspace records no digest (fail closed, counted).
#define EXEC_OPENS 4
struct exec_opens {
    __u64 file[EXEC_OPENS];
    __u64 ino[EXEC_OPENS];
    __u32 dev[EXEC_OPENS];
    __u32 n; // opens recorded since the last exec; slot n % EXEC_OPENS is next
};
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct exec_opens);
} exec_open_ring SEC(".maps");

static __always_inline void
bump_witness(__u32 bucket)
{
    __u64 *cnt = bpf_map_lookup_elem(&open_witness, &bucket);
    if (cnt) (*cnt)++;
}

// Admission counters, read by Consumer.AdmissionCapture. A lineage fork
// whose child got no task storage is a child the kernel will only admit by
// pid number; LINEAGE_FAIL says how many, so a receipt can show it.
// Slots 3.. are reserved.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} admission_stats SEC(".maps");

#define ADM_LINEAGE_FAIL    0
#define ADM_FORKS_MARKED    1
#define ADM_FORKS_HEURISTIC 2

static __always_inline void
bump_admission(__u32 slot)
{
    __u64 *cnt = bpf_map_lookup_elem(&admission_stats, &slot);
    if (cnt) (*cnt)++;
}

// map_op_failed reads the result of bpf_map_update_elem (and the other map
// ops the verifier rewrites into a direct call to the map's ops) as the int it
// is. Before 6.5 those ops returned int, so on x86 R0 holds the error
// zero-extended: a full stash's -E2BIG reads back as 0x00000000fffffff9, and
// a 64-bit "rc < 0" is never true. Measured on 5.15 and 6.1 (kernel matrix,
// 2026-10-25): every insert into a full stash failed and none was counted.
// The low 32 bits are the error on every kernel, so the 32-bit sign decides.
static __always_inline bool
map_op_failed(long rc)
{
    return (int)rc < 0;
}

// Per-CPU scratch storage for the largest event (file_mutation_event,
// ~8KB). MAX_PATH exceeds BPF's 512-byte stack limit; scratch keeps
// the event off-stack.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct file_mutation_event);
} scratch SEC(".maps");

// Entry-to-exit stash for file mutations, keyed by pid_tgid: the kprobe
// writes the user strings, the kretprobe reads ret and emits (#13423).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct file_mutation_event);
} fileop_stash SEC(".maps");

// Kernel-resolved identity of the in-flight mutation, written by the
// fentry/security_path_* hooks for the same task (#13423).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, struct pathop_ident);
} pathop_ident_stash SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct pathop_ident);
} pathop_ident_scratch SEC(".maps");

// Watched-PID map (see header doc-comment).
//
// V2 Phase 8 (canonical-pattern migration, stage 1): the kernel-side
// authoritative watched-bit moves to task_storage below. watched_pids is the
// channel for the hooks that cannot reach a task's storage (an ancestor read
// through real_parent, a kprobe argument).
//
// #15879: a pid number alone is not a task. Entries are never removed at exit,
// so once a watched task exits its number can be handed to an unrelated
// process, which a lookup by number took for the build (and, through
// task_is_watched and the fork hooks, marked watched for life with its whole
// subtree). Each entry therefore carries the start time of the task it names,
// and a lookup matches only the task with that pid AND that start time.
// start_time is set in copy_process before the task can run or be seen by any
// hook here, never changes afterwards (de_thread copies the old leader's into
// the thread that takes its pid), and is in nanoseconds, so a task that reuses
// the number has a different one. The key is the kernel-global pid; the entry
// for a tgid carries the group leader's start time.
struct watched_id {
    __u64 start_ns;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, __u32);
    __type(value, struct watched_id);
} watched_pids SEC(".maps");

static __always_inline __u64
task_start_ns(struct task_struct *t)
{
    return BPF_CORE_READ(t, start_time);
}

static __always_inline __u64
leader_start_ns(struct task_struct *t)
{
    return BPF_CORE_READ(t, group_leader, start_time);
}

// watched_is reports whether pid names a watched task that started at start_ns.
static __always_inline int
watched_is(__u32 pid, __u64 start_ns)
{
    struct watched_id *v = bpf_map_lookup_elem(&watched_pids, &pid);
    return v && v->start_ns == start_ns;
}

static __always_inline void
watched_add(__u32 pid, __u64 start_ns)
{
    struct watched_id v = {.start_ns = start_ns};
    bpf_map_update_elem(&watched_pids, &pid, &v, BPF_ANY);
}

// watched_has_task: t itself, or its thread group, is watched.
static __always_inline int
watched_has_task(struct task_struct *t)
{
    return watched_is(BPF_CORE_READ(t, pid), task_start_ns(t)) ||
           watched_is(BPF_CORE_READ(t, tgid), leader_start_ns(t));
}

// watched_has_process: t's thread group is watched (the ancestor checks).
static __always_inline int
watched_has_process(struct task_struct *t)
{
    return watched_is(BPF_CORE_READ(t, tgid), leader_start_ns(t));
}

// watched_add_task marks t and its thread group watched.
static __always_inline void
watched_add_task(struct task_struct *t)
{
    __u32 pid  = BPF_CORE_READ(t, pid);
    __u32 tgid = BPF_CORE_READ(t, tgid);
    watched_add(pid, task_start_ns(t));
    if (tgid != pid)
        watched_add(tgid, leader_start_ns(t));
}

// task_state — per-task storage carrying the canonical watched-bit.
// Auto-GC'd when the task exits (kernel releases the storage). This
// is the fast path for all hot syscalls (read/openat/close) — a
// task_storage_get is constant-time and doesn't touch the global
// watched_pids hash. Populated on fork (wake_up_new_task) and on
// emit_filter's first descent match.
struct task_state {
    __u8 watched;
    // lineage: forked, through fentry/wake_up_new_task, by a task that had
    // it, from cilock's own process (which gets it at the bootstrap
    // sentinel). Unlike watched it is never set from a pid number
    // (watched_pids keeps numbers past their task's exit, so a process
    // that reuses one is taken for the build's); it is the only thing the
    // close record (fentry/__fput) trusts.
    __u8 lineage;
    __u8 _pad[6];
};
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct task_state);
} task_storage SEC(".maps");

// task_is_watched returns 1 if the current task is in the watched set.
// Fast path: task_storage lookup is constant-time. Slow path
// (bootstrap before task_storage is populated for this task): fall
// back to watched_pids and cache the result.
static __always_inline int
task_is_watched(void)
{
    struct task_struct *t = bpf_get_current_task_btf();
    if (t) {
        struct task_state *ts = bpf_task_storage_get(&task_storage, t, NULL, 0);
        if (ts && ts->watched) return 1;
    }
    // Not yet in task_storage but may be in watched_pids (a kprobe fork
    // hook marked it), for this very task: the start time must match.
    struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
    if (cur && watched_has_task(cur)) goto cache;
    return 0;
cache:
    if (t) {
        struct task_state init = {.watched = 1};
        bpf_task_storage_get(&task_storage, t, &init,
            BPF_LOCAL_STORAGE_GET_F_CREATE);
    }
    return 1;
}

// task_set_watched marks the current task as watched in task_storage.
// Used on descent matches in emit_filter.
static __always_inline void
task_set_watched(void)
{
    struct task_struct *t = bpf_get_current_task_btf();
    if (!t) return;
    struct task_state init = {.watched = 1};
    bpf_task_storage_get(&task_storage, t, &init,
        BPF_LOCAL_STORAGE_GET_F_CREATE);
}


// V2 Phase 8 stage 4: d_path_stash carries the canonical absolute
// path from fentry/security_file_open to the matching openat
// kretprobe. Keyed by (task, file*). LRU-bounded to handle the
// rare case where security_file_open fires but the matching
// openat kretprobe never does (failed open, etc.).
struct dpath_key {
    __u64 task;
    __u64 file;
};
struct dpath_value {
    __u32 path_len;
    __u32 _pad;
    char  path[CLOSE_PATH_LEN];
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct dpath_key);
    __type(value, struct dpath_value);
} d_path_stash SEC(".maps");

// Per-CPU scratch for bpf_d_path output (~256 bytes — bigger than
// the BPF stack limit on most kernels).
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dpath_value);
} dpath_scratch SEC(".maps");


// Filter enabled toggle.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} filter_enabled SEC(".maps");

// root_parent_tgid bootstrap signal.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} root_parent_tgid SEC(".maps");

// sentinel_nonce authenticates the bootstrap sentinel. Userspace writes a
// per-run secret (crypto/rand, non-zero) here BEFORE firing the sentinel
// prctl; the kprobe records the caller's tgid as the root ONLY when the prctl
// arg equals this nonce. Without it the sentinel value was a public constant
// any co-resident same-UID process could spam during the attach/bootstrap
// window to poison root_parent_tgid and corrupt the signed trace.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} sentinel_nonce SEC(".maps");

// emit_filter returns 1 if this caller should be observed. Mirror of
// the openat filter logic — checked at every kprobe entry. Writes
// (cur_pid, cur_tgid, cur_ppid) into the out-params so the caller can
// reuse them without re-querying.
//
// Also adds the task and its thread group to watched_pids on the descent
// paths, for its descendants' ancestor walks.
static __always_inline int
emit_filter(__u32 *out_pid, __u32 *out_tgid, __u32 *out_ppid)
{
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 cur_pid  = (__u32)(pid_tgid & 0xffffffff);
    __u32 cur_tgid = (__u32)(pid_tgid >> 32);

    // cilock itself is the observer, never the build. root_parent_tgid holds
    // cilock's kernel-global tgid (BootstrapRoot); the tracee and every
    // descendant has a tgid of its own. Without this the hasher's own opens
    // (reading the files it measures) were emitted and then discarded in
    // userspace: about ten thousand events per go build, all cilock's.
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (self_tgid && *self_tgid != 0 && cur_tgid == *self_tgid)
        return 0;

    __u32 cur_ppid = 0;
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    if (t) {
        struct task_struct *parent = BPF_CORE_READ(t, real_parent);
        if (parent)
            cur_ppid = BPF_CORE_READ(parent, tgid);
    }

    // Fast path: task_storage lookup. Populated on fork by
    // wake_up_new_task and by descent matches below; subsequent
    // syscalls from this task hit this branch and return immediately.
    if (task_is_watched()) {
        *out_pid  = cur_pid;
        *out_tgid = cur_tgid;
        *out_ppid = cur_ppid;
        return 1;
    }

    // Slow path: walk the ancestor chain via task_struct->real_parent,
    // checking each ancestor's TGID against watched_pids AND
    // root_parent_tgid. This closes the race where wake_up_new_task
    // didn't propagate the watched-bit for an INTERMEDIATE ancestor
    // (e.g. cargo's worker thread that then spawns rustc — if the
    // worker's task_storage wasn't set in time, the immediate-parent
    // descent check misses rustc, but the grandparent — cargo or
    // cargo's coordinator — is still in watched_pids).
    //
    // BPF verifier limitation: only bpf_get_current_task_btf() returns
    // a trusted pointer accepted by bpf_task_storage_get. Ancestor
    // pointers obtained via BPF_CORE_READ are "scalar" from the
    // verifier's view — we can READ from them (tgid) but can't pass
    // them to task_storage_get. So we check watched_pids[ancestor.tgid]
    // and the root_parent_tgid bootstrap match. wake_up_new_task
    // always writes BOTH task_storage AND watched_pids, so this is
    // sufficient — any propagation that set task_storage also set
    // watched_pids.
    //
    // Walk depth 6: covers commandrun.test → go.runtime → cargo →
    // cargo.coordinator → cargo.worker → rustc with one to spare.
    int matched_by_descent = 0;
    __u32 *root = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    struct task_struct *rparent = t ? BPF_CORE_READ(t, real_parent) : NULL;
    if (rparent && watched_has_process(rparent)) {
        matched_by_descent = 1;
    } else if (root && cur_ppid == *root && *root != 0) {
        matched_by_descent = 1;
    } else if (t) {
        struct task_struct *ancestor = BPF_CORE_READ(t, real_parent);
        #pragma unroll
        for (int i = 0; i < 6; i++) {
            if (!ancestor) break;
            __u32 atgid = BPF_CORE_READ(ancestor, tgid);
            if (atgid != 0) {
                if (watched_has_process(ancestor)) {
                    matched_by_descent = 1;
                    break;
                }
                if (root && atgid == *root && *root != 0) {
                    matched_by_descent = 1;
                    break;
                }
            }
            ancestor = BPF_CORE_READ(ancestor, real_parent);
        }
    }
    if (!matched_by_descent) {
        return 0;
    }
    // The thread and its thread group: the group's key is what a descendant's
    // ancestor walk looks up. This is every key userspace used to add back
    // (AddWatchedPID, removed in #15879) and the tgid besides.
    if (t)
        watched_add_task(t);
    task_set_watched();

    *out_pid  = cur_pid;
    *out_tgid = cur_tgid;
    *out_ppid = cur_ppid;
    return 1;
}

// ───── namespace-agnostic root bootstrap (sentinel) ─────────────────
// emit_filter matches descendants against root_parent_tgid, which MUST
// hold cilock's KERNEL-GLOBAL tgid (cur_ppid is read from the kernel
// task_struct, always global). Userspace cannot supply that from inside
// a nested PID namespace: os.Getpid() returns the namespace-LOCAL pid,
// and /proc/self/status NSpid never exposes the global pid upward. The
// pre-sentinel code wrote the local pid, so the global cur_ppid never
// matched it — zero events captured in Docker/colima/K8s (only the host
// PID namespace, e.g. a GitHub Actions runner, happened to work).
//
// Fix: cilock seeds a per-run secret nonce into sentinel_nonce, then fires
// prctl(PR_SET_DUMPABLE, <nonce>) just before fork. THIS kprobe runs in the
// caller's kernel context, where bpf_get_current_pid_tgid() returns the global
// (pid, tgid); when the prctl arg matches the seeded nonce we record that as
// the root. The nonce is an INVALID PR_SET_DUMPABLE argument (only 0/1/2 are
// valid), so the prctl itself is a harmless EINVAL no-op; authenticating it
// against the nonce closes the window where a co-resident process could spam a
// public constant to poison the root. Capture works identically in every PID
// namespace.
#define CILOCK_PR_SET_DUMPABLE 39

// listener_pidns names cilock's own pid namespace: its nsfs inode and its
// level (0 for the initial namespace). The bootstrap sentinel records it
// from cilock's own task, so nothing userspace says about namespaces is
// trusted. fanotify reports a closer's pid in this namespace, and the
// build's tasks are in it or below it, so each event also carries the
// task's tgid there (cilock_evt_hdr.ns_tgid).
struct listener_pidns_cfg {
    __u64 inum;
    __u32 level;
    __u32 set;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct listener_pidns_cfg);
} listener_pidns SEC(".maps");

// ns_nr returns a struct pid's number in the listener's pid namespace:
// numbers[level] is its number in the namespace at that level of its chain.
// 0 when unset, when the chain does not reach that level, or when the
// namespace there is not the listener's (a task outside it). ns_tgid reads it
// from the current task's group leader. bpf_get_ns_current_pid_tgid only answers
// for the task's own namespace, so a build that made a child pid namespace
// (unshare -p) would get nothing from it.
#define PIDNS_LEVEL_MAX 32
static __always_inline __u32
ns_nr(struct pid *pid)
{
    __u32 zero = 0;
    struct listener_pidns_cfg *cfg = bpf_map_lookup_elem(&listener_pidns, &zero);
    if (!cfg || !cfg->set || cfg->level >= PIDNS_LEVEL_MAX)
        return 0;
    __u32 level = cfg->level;
    if (!pid || BPF_CORE_READ(pid, level) < level)
        return 0;
    struct upid up = {};
    if (bpf_probe_read_kernel(&up, sizeof(up),
            (void *)pid + bpf_core_field_offset(struct pid, numbers) +
            (__u64)level * bpf_core_type_size(struct upid)))
        return 0;
    if (!up.ns || BPF_CORE_READ(up.ns, ns.inum) != cfg->inum)
        return 0;
    return (__u32)up.nr;
}

static __always_inline __u32
ns_tgid(void)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return ns_nr(BPF_CORE_READ(t, group_leader, thread_pid));
}

// ns_pid is ns_tgid for the current thread itself: its id in the listener's
// pid namespace, the number fanotify names it by under FAN_REPORT_TID.
static __always_inline __u32
ns_pid(void)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    return ns_nr(BPF_CORE_READ(t, thread_pid));
}


// cilock_sentinel_bootstrap returns 1 when this prctl is cilock's AUTHENTICATED
// bootstrap sentinel — which the caller MUST NOT record as a syscall event: it
// carries the per-run secret nonce, and emitting it would both leak the nonce
// and make otherwise-identical command-run attestations nondeterministic.
// Returns 0 for every other prctl (recorded normally as a security event).
static __always_inline int
cilock_sentinel_bootstrap(__u64 option, __u64 arg2)
{
    if (option != CILOCK_PR_SET_DUMPABLE)
        return 0;

    // Authenticate the sentinel against the per-run secret nonce userspace
    // seeded into sentinel_nonce. A zero/unset nonce never matches, so only the
    // process that knows the nonce (cilock, which wrote the map before firing
    // the prctl) can pin root_parent_tgid — closing the public-constant
    // spoofing window a co-resident attacker could otherwise race.
    __u32 zero = 0;
    __u64 *nonce = bpf_map_lookup_elem(&sentinel_nonce, &zero);
    if (!nonce || *nonce == 0 || arg2 != *nonce)
        return 0;

    // It IS our authenticated sentinel. Record the root ONCE (the first
    // sentinel is cilock's pre-fork call; ignore later ones so root_parent_tgid
    // stays pinned), then tell the caller to drop this event from the trace.
    __u32 *existing = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (!existing || *existing == 0) {
        __u64 pid_tgid    = bpf_get_current_pid_tgid(); /* KERNEL-GLOBAL */
        __u32 caller_tgid = (__u32)(pid_tgid >> 32);

        bpf_map_update_elem(&root_parent_tgid, &zero, &caller_tgid, BPF_ANY);

        // cilock's active pid namespace: the one its pids are read in.
        struct task_struct *self = (struct task_struct *)bpf_get_current_task();
        struct pid *sp = BPF_CORE_READ(self, thread_pid);
        __u32 lvl = sp ? BPF_CORE_READ(sp, level) : PIDNS_LEVEL_MAX;
        if (lvl < PIDNS_LEVEL_MAX) {
            struct upid up = {};
            if (!bpf_probe_read_kernel(&up, sizeof(up),
                    (void *)sp + bpf_core_field_offset(struct pid, numbers) +
                    (__u64)lvl * bpf_core_type_size(struct upid)) && up.ns) {
                struct listener_pidns_cfg cfg = {
                    .inum = BPF_CORE_READ(up.ns, ns.inum), .level = lvl, .set = 1,
                };
                bpf_map_update_elem(&listener_pidns, &zero, &cfg, BPF_ANY);
            }
        }

        // Mark cilock itself watched so its direct children match on the fast
        // path immediately (no ancestor-walk needed). self is cilock's task,
        // read above.
        if (self)
            watched_add_task(self);
        task_set_watched();
        struct task_struct *me = bpf_get_current_task_btf();
        if (me) {
            struct task_state *ts = bpf_task_storage_get(&task_storage, me, NULL, 0);
            if (ts)
                ts->lineage = 1;
        }
    }
    return 1;
}

// How the kernel admitted the emitting task. Userspace admits a lineage
// event at once; a heuristic one (watched_pids or the ancestor walk, both
// pid numbers, which a reused pid can satisfy) waits for its parent to be
// seen and is flagged if it never is.
#define HDR_LINEAGE   (1u << 0)
#define HDR_HEURISTIC (1u << 1)

// fill_hdr populates the cilock_evt_hdr with the cached pid/tgid, the
// parent, each task's start time and the current timestamp. Sets the
// event_type discriminator. ppid and parent_start come from one real_parent
// read, so the pair cannot name two different parents (a reparent between two
// reads would pair the old parent's number with the reaper's start).
static __always_inline void
fill_hdr(struct cilock_evt_hdr *h, __u32 evt, __u32 pid, __u32 tgid)
{
    struct task_state *ts = NULL;
    struct task_struct *parent = NULL;
    struct task_struct *cur = bpf_get_current_task_btf();
    h->task_start   = 0;
    h->leader_start = 0;
    h->ppid         = 0;
    h->parent_start = 0;
    if (cur) {
        ts = bpf_task_storage_get(&task_storage, cur, NULL, 0);
        h->task_start   = task_start_ns(cur);
        h->leader_start = leader_start_ns(cur);
        parent = BPF_CORE_READ(cur, real_parent);
    }
    if (parent) {
        h->ppid         = BPF_CORE_READ(parent, tgid);
        h->parent_start = leader_start_ns(parent);
    }
    h->event_type   = evt;
    h->flags        = (ts && ts->lineage) ? HDR_LINEAGE : HDR_HEURISTIC;
    h->timestamp_ns = bpf_ktime_get_ns();
    h->pid          = pid;
    h->tgid         = tgid;
    h->ns_tgid      = ns_tgid();
}

// ───── openat / openat2 (kprobe+kretprobe pair) ─────────────────────
// kprobe stashes (pathname, flags) at syscall entry; kretprobe reads
// the stash + the return-value fd and emits the event. This gives us
// the actual fd the tracee got, so userspace can read via
// /proc/<pid>/fd/<fd> — same open-file-description, race-narrowed.
//
// openat2 (#14190): its flags are in a user struct open_how, which the kernel
// copies after the kprobe, so another thread can rewrite it; the kprobe does
// not read it. fentry/security_file_open, which runs inside this same syscall
// on this same thread, writes the kernel's f_flags into the in-flight stash
// entry instead (OPENAT2_KFLAGS). That hook runs in do_dentry_open before the
// kernel clears O_CREAT, O_EXCL, O_NOCTTY and O_TRUNC (Linux v6.8
// fs/open.c:940 vs :969). Nothing here goes through the descriptor table,
// which another thread can rewrite with dup2 before the kretprobe runs.
//
// An openat2 the hook did not see is O_RDWR, a read AND a write, never a read
// only, with one exception: an O_PATH open never reaches security_file_open,
// so when the hook is known to run (sfo_alive) and did not fire, and the
// returned descriptor is O_PATH, the open is O_PATH. A non-O_PATH openat2
// always fires the hook, so a descriptor swapped in by another thread cannot
// turn a truncating open into an O_PATH one.

#define CILOCK_O_RDWR 00000002
#define CILOCK_O_PATH 010000000 // the generic and x86 values agree

// Stash-only marks in openat_event.pad's low byte; the kretprobe zeroes that
// byte before the event leaves the kernel. Bits 8-15 are the born ledger's
// writer state (WST_*, set by fentry/security_file_open), which is emitted.
#define OPENAT2_STASH  1 // the entry is an openat2
#define OPENAT2_KFLAGS 2 // flags holds the kernel's f_flags from security_file_open

// sfo_alive is set to 1 the first time fentry/security_file_open runs: proof
// that the hook is attached, so an openat2 it did not see was O_PATH.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u8);
} sfo_alive SEC(".maps");

static __always_inline void
stash_openat_args(int dirfd, const char *pathname, __u32 flags)
{
    if (!pathname) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    __u32 z = 0;
    struct openat_event *s = bpf_map_lookup_elem(&openat_stash_scratch, &z);
    if (!s) return;

    // Populate the event as much as we can at entry. The fd field is
    // filled in by the kretprobe; everything else is final.
    __builtin_memset(s, 0, offsetof(struct openat_event, comm));
    fill_hdr(&s->hdr, EVT_OPENAT, cur_pid, cur_tgid);
    s->dirfd        = dirfd;
    s->fd           = 0; // placeholder; kretprobe fills in
    s->flags        = flags;
    s->size_at_open = 0;
    s->ino          = 0;
    s->dev          = 0;
    s->mode         = 0;
    s->gen          = 0;
    s->pad          = 0;
    bpf_get_current_comm(s->comm, sizeof(s->comm));
    long n = bpf_probe_read_user_str(s->path, MAX_PATH, pathname);
    if (n > 0) s->path_len = (__u32)n;

    __u64 key = bpf_get_current_pid_tgid();
    // Same rule as stash_fileop: an open the full stash cannot hold is lost
    // at the kretprobe, so it is counted here.
    if (map_op_failed(bpf_map_update_elem(&openat_stash_map, &key, s, BPF_ANY)))
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_STASH);
}

// The fixed part of an openat record; path bytes follow, as many as the path
// has (with its NUL). Userspace accepts any record at least this long.
#define OPENAT_FIXED __builtin_offsetof(struct openat_event, path)

// current_fd_file is the struct file the current task's descriptor table holds
// at fd, or NULL when fd is out of range or the table could not be read.
static __always_inline struct file *
current_fd_file(struct task_struct *task, int fd)
{
    struct file *file = NULL;
    struct files_struct *files = task ? BPF_CORE_READ(task, files) : NULL;
    struct fdtable *fdt = files ? BPF_CORE_READ(files, fdt) : NULL;
    __u32 max_fds = fdt ? BPF_CORE_READ(fdt, max_fds) : 0;
    if (fdt && fd >= 0 && (__u32)fd < max_fds) {
        struct file **fd_array = BPF_CORE_READ(fdt, fd);
        if (fd_array) bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]);
    }
    return file;
}

// ───── fan_open_seq: the fanotify permission event an open was hashed for ──
// The fanotify handler hashes a file while the opening thread is blocked in
// its open (FAN_OPEN_PERM), and before it answers it stores here, under that
// thread's id in cilock's pid namespace, the event's read sequence and the
// file it hashed (fanotify.Handler.BindOpen). The open's exit takes the entry
// and stamps the record with the sequence, so the read is bound to the digest
// taken for it, not matched to one by path and inode identity (#18197). The
// entry counts only when written after this open began (ts, CLOCK_MONOTONIC,
// the clock bpf_ktime_get_ns reads) and names the file the open reached; any
// other is dropped, so an entry an exec's open left binds nothing later.
struct fan_open_val {
    __u64 seq;
    __u64 ino;
    __u64 ts;
    __u32 dev; // the kernel's s_dev (MKDEV encoding)
    __u32 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, struct fan_open_val);
} fan_open_seq SEC(".maps");

static __always_inline __u32
fan_open_take(__u32 nspid, __u64 ino, __u32 dev, __u64 entry_ts)
{
    if (!nspid)
        return 0;
    struct fan_open_val *v = bpf_map_lookup_elem(&fan_open_seq, &nspid);
    if (!v)
        return 0;
    __u32 seq = 0;
    if (entry_ts && v->ts >= entry_ts && v->ino == ino && v->dev == dev &&
        v->seq != 0 && v->seq <= 0xffffffffULL)
        seq = (__u32)v->seq;
    bpf_map_delete_elem(&fan_open_seq, &nspid);
    return seq;
}

// ───── fan_watch: the write watch over each file fanotify hashed (#24600) ──
// The fanotify handler arms an entry here, under the file's (ino, s_dev),
// before it hashes the file (ebpf.Consumer.ArmWriteWatch), and the harvest
// compares the count at the end of the trace with the one at the arm: a moved
// count is a write after the hash, which the bytes at harvest cannot show when
// the writer put them back. Counted, for an armed inode only, by any task on
// the host: an open completing while i_writecount is above 0 (fan_watch_open),
// a truncate's return (truncate_done) and a write-mode __fput (fput_hook).
// Userspace sets fan_watch_on before its first entry, so with no file armed a
// hook pays one array load. An entry is never deleted during the trace, and
// only userspace creates one, so a hook never fills the map.
struct fan_watch_key {
    __u64 ino;
    __u32 dev; // the kernel's s_dev (MKDEV encoding)
    __u32 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 262144);
    __type(key, struct fan_watch_key);
    __type(value, __u64);
} fan_watch SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} fan_watch_on SEC(".maps");

static __always_inline int
fan_watch_live(void)
{
    __u32 zero = 0;
    __u32 *on = bpf_map_lookup_elem(&fan_watch_on, &zero);
    return on && *on;
}

// fan_watch_count adds one to inode's count when it is armed.
static __always_inline void
fan_watch_count(struct inode *inode)
{
    if (!inode)
        return;
    struct fan_watch_key k = {
        .ino = BPF_CORE_READ(inode, i_ino),
        .dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev),
    };
    __u64 *n = bpf_map_lookup_elem(&fan_watch, &k);
    if (n)
        __sync_fetch_and_add(n, 1);
}

static __always_inline void
fan_watch_note(struct inode *inode)
{
    if (fan_watch_live())
        fan_watch_count(inode);
}

// ───── unread opens: a read-intent open nothing read through ─────
// lld's unlinkAsync opens the previous output at its -o path O_RDONLY,
// unlinks the name and closes the descriptor on another thread, never
// reading it. Userspace can say such an open gave its process no byte only if
// the kernel saw every way a byte can leave an open file description. Each
// passes a hook that is handed the struct file: rw_verify_area's
// security_file_permission(MAY_READ) for read, readv, pread, splice,
// sendfile, copy_file_range, io_uring reads and kernel_read;
// vm_mmap_pgoff for a mapping; vfs_clone_file_range for a FICLONE source
// (remap_verify_area stopped asking the LSM hook in 6.8); and
// security_file_ioctl for any ioctl. So a traced task's read-intent open is
// tracked by its struct file from security_file_open, which runs before the
// descriptor exists (no thread can read through it unseen), to __fput, where
// its last reference drops; any of those hooks marks it, whichever task
// calls; and __fput reports it only if unmarked (CILOCK_SEC_UNREAD). The
// open's exit binds the entry to the open's own record (its thread and time),
// only when the descriptor it returns holds the very file this thread's
// security_file_open tracked last, so a dup2 racing the exit binds nothing.
// Every failure (a full map, a missed hook, a dropped event) loses a report
// and never makes one.
//
// The same tracking times the reads (CILOCK_SEC_READ_ORDER), for the one
// question a bound digest cannot answer: did every byte the open read come
// before anything wrote the file? __fput runs only after the last reference
// drops, and a read holds one for its whole duration, so the release's time
// (the event header's) is an upper bound on every read the open ever made. A
// read-order record is emitted at release for an open with write intent, and
// for a read-only open of an inode some traced task has opened with write
// intent earlier in the run (inode_wopen), so a build's read of a link
// output before the same build rewrites it in place is timed too. An open
// of an inode nobody write-opened before is not: no earlier writer, nothing
// to rewrite. A missing record means "not shown", never "shown".
#define CILOCK_SEC_UNREAD     119
#define CILOCK_SEC_READ_ORDER 120
#define CILOCK_FMODE_READ     0x1
#ifndef CILOCK_FMODE_WRITE
#define CILOCK_FMODE_WRITE    0x2
#endif
// unread_val.flags and the flags a read-order record carries (args[0] >> 32).
#define UV_READ    0x1 // a read passed security_file_permission(MAY_READ)
#define UV_OTHER   0x2 // mapped, cloned from or ioctl'd: bytes left with no time
#define UV_WINTENT 0x4 // the open had write intent (f_mode & FMODE_WRITE)
#define CILOCK_MAY_READ       0x4
#define CILOCK_FMODE_NOACCT   (1U << 29) // FMODE_NOACCOUNT: a stacked fs's backing file
struct unread_val {
    __u64 task;    // the opening task, until the open's exit binds the entry
    __u64 ts;      // the open record's hdr.timestamp_ns; 0 until bound
    __u64 ino;
    __u32 dev;     // the kernel's s_dev (MKDEV encoding)
    __u32 gen;
    __u32 tid;     // the open record's hdr.pid
    __u32 touched; // read, mapped, cloned from or ioctl'd through
    __u32 flags;   // UV_WINTENT, set when tracking starts and never changed
    // Set once, each its own byte: two tasks marking one open at the same
    // time lose neither (a shared word's |= is not atomic here, and the
    // atomic forms need -mcpu=v3, which the x86 object does not use).
    __u8  read_seen;  // a read passed security_file_permission(MAY_READ)
    __u8  other_seen; // mapped, cloned from or ioctl'd
    __u16 _pad;       // explicit: the verifier rejects an uninitialised tail
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 65536);
    __type(key, __u64); // struct file *
    __type(value, struct unread_val);
} unread_files SEC(".maps");
// unread_pending: the file this task's security_file_open tracked last, for
// the open's exit to bind (keyed by struct task_struct *).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, __u64);
} unread_pending SEC(".maps");
// inode_wopen: the inodes a traced task opened with write intent during the
// run, by device, number and generation. A full map loses an entry, so a
// later read-only open of that inode goes untimed (a record missing, never
// one made).
struct inode_wkey {
    __u64 ino;
    __u32 dev;
    __u32 gen;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 65536);
    __type(key, struct inode_wkey);
    __type(value, __u8);
} inode_wopen SEC(".maps");

// unread_track starts tracking file, opened by the current task, when that
// task is the build's and the open can read a regular file. An open with
// write intent also enters its inode in inode_wopen, whether or not it can
// read.
static __always_inline void
unread_track(struct file *file)
{
    __u32 zero = 0;
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (self_tgid && *self_tgid != 0 && (__u32)(bpf_get_current_pid_tgid() >> 32) == *self_tgid)
        return;
    if (!task_is_watched()) return;
    __u32 mode = BPF_CORE_READ(file, f_mode);
    if (mode & CILOCK_FMODE_NOACCT) return;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode || (BPF_CORE_READ(inode, i_mode) & 0170000) != 0100000) return;
    struct inode_wkey ik = {
        .ino = BPF_CORE_READ(inode, i_ino),
        .dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev),
        .gen = (__u32)BPF_CORE_READ(inode, i_generation),
    };
    if (mode & CILOCK_FMODE_WRITE) {
        __u8 one = 1;
        bpf_map_update_elem(&inode_wopen, &ik, &one, BPF_ANY);
    }
    if (!(mode & CILOCK_FMODE_READ)) return;
    __u64 task = (__u64)bpf_get_current_task_btf();
    __u64 key = (__u64)file;
    struct unread_val v = {
        .task  = task,
        .ino   = ik.ino,
        .dev   = ik.dev,
        .gen   = ik.gen,
        .flags = (mode & CILOCK_FMODE_WRITE) ? UV_WINTENT : 0,
        ._pad  = 0,
    };
    if (!map_op_failed(bpf_map_update_elem(&unread_files, &key, &v, BPF_ANY)))
        bpf_map_update_elem(&unread_pending, &task, &key, BPF_ANY);
}

// unread_touch marks file mapped, cloned from or ioctl'd through, if it is
// tracked: bytes that left it with no time to order them by.
static __always_inline void
unread_touch(struct file *file)
{
    __u64 key = (__u64)file;
    struct unread_val *v = bpf_map_lookup_elem(&unread_files, &key);
    if (v) {
        v->touched = 1;
        v->other_seen = 1;
    }
}

// unread_read marks file read through security_file_permission(MAY_READ),
// if it is tracked.
static __always_inline void
unread_read(struct file *file)
{
    __u64 key = (__u64)file;
    struct unread_val *v = bpf_map_lookup_elem(&unread_files, &key);
    if (v) {
        v->touched = 1;
        v->read_seen = 1;
    }
}

// unread_bind ties the current task's tracked open to the record the open's
// exit emits, when the descriptor holds the file security_file_open tracked.
static __always_inline void
unread_bind(struct file *file, __u64 ts, __u32 tid)
{
    __u64 task = (__u64)bpf_get_current_task_btf();
    __u64 *pending = bpf_map_lookup_elem(&unread_pending, &task);
    if (!pending) return;
    __u64 key = *pending;
    bpf_map_delete_elem(&unread_pending, &task);
    if (key != (__u64)file) return;
    struct unread_val *v = bpf_map_lookup_elem(&unread_files, &key);
    if (v && v->task == task && v->ts == 0) {
        v->tid = tid;
        v->ts = ts;
    }
}

// unread_emit sends one security event naming the bound open c: the opening
// thread (args[0], flags above bit 32), the file, and the open record's time.
static __always_inline void
unread_emit(struct unread_val *c, __u32 nr, __u64 flags)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;
    struct security_event ev = {};
    fill_hdr(&ev.hdr, EVT_SECURITY, cur_pid, cur_tgid);
    ev.syscall_nr = nr;
    ev._pad = c->dev;
    ev.args[0] = (__u64)c->tid | (flags << 32);
    ev.args[1] = (__u64)c->gen << 32; // CILOCK_SEC_WRITE_PERM's identity layout
    ev.args[2] = c->ts;
    ev.args[3] = c->ino;
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_WRITE);
}

// unread_release ends file's tracking at its last reference. It reports a
// bound open nothing read through (CILOCK_SEC_UNREAD), and a bound open with
// write intent, or of an inode a traced task opened with write intent
// earlier, with how it was read (CILOCK_SEC_READ_ORDER); the event's time is
// the release.
static __always_inline void
unread_release(struct file *file)
{
    __u64 key = (__u64)file;
    struct unread_val *v = bpf_map_lookup_elem(&unread_files, &key);
    if (!v) return;
    struct unread_val c = *v;
    bpf_map_delete_elem(&unread_files, &key);
    if (c.ts == 0) return;
    if (!c.touched)
        unread_emit(&c, CILOCK_SEC_UNREAD, 0);
    int timed = (c.flags & UV_WINTENT) != 0;
    if (!timed) {
        struct inode_wkey ik = { .ino = c.ino, .dev = c.dev, .gen = c.gen };
        timed = bpf_map_lookup_elem(&inode_wopen, &ik) != NULL;
    }
    if (timed)
        unread_emit(&c, CILOCK_SEC_READ_ORDER,
                    (c.flags & UV_WINTENT) | (c.read_seen ? UV_READ : 0) | (c.other_seen ? UV_OTHER : 0));
}

// ───── procfs pid inodes: the task a /proc/<n>/ file resolved to ─────
// A path names /proc/<n>/comm by a number that means one task in one pid
// namespace and another in the next, so nothing in the path says whose file
// it is. The kernel decided at open: PROC_I(inode)->pid is the struct pid the
// file belongs to for the inode's whole life. proc_target_emit sends it, keyed
// by the inode (dev, ino), once per open: the host (init namespace) number of
// that pid, the host tgid of the task attached to it (0 when none is: the task
// has gone), the pid namespace the procfs mount shows and the reader's own.
// Writes and reads of one inode share the answer, so userspace joins on (dev,
// ino). Types are local CO-RE views: the reduced x86 header carries none.
#define PROC_SUPER_MAGIC 0x9fa0

struct hlist_node___pt {
    struct hlist_node___pt *next;
    struct hlist_node___pt **pprev;
} __attribute__((preserve_access_index));
struct hlist_head___pt {
    struct hlist_node___pt *first;
} __attribute__((preserve_access_index));
struct pid___pt {
    struct hlist_head___pt tasks[4];
} __attribute__((preserve_access_index));
// 4.19+ links a task into its pids through pid_links[]; before, pids[].node
// (a hlist_node first in a pid_link).
struct task_struct___pt {
    struct hlist_node___pt pid_links[4];
} __attribute__((preserve_access_index));
struct pid_link___pt {
    struct hlist_node___pt node;
    struct pid *pid;
} __attribute__((preserve_access_index));
struct task_struct___ptold {
    struct pid_link___pt pids[4];
} __attribute__((preserve_access_index));
struct super_block___pt {
    unsigned long s_magic;
    void *s_fs_info;
} __attribute__((preserve_access_index));
struct proc_inode___pt {
    struct pid *pid;
    struct inode vfs_inode;
} __attribute__((preserve_access_index));
// proc_fs_info holds the pid namespace in s_fs_info from the kernels that have
// it; before, s_fs_info is the pid_namespace itself.
struct proc_fs_info___pt {
    struct pid_namespace *pid_ns;
} __attribute__((preserve_access_index));

#define PS_TARGETS      0 // proc target records the ring took
#define PS_UNRESOLVED   1 // of those, with no task behind the pid (tgid 0)
#define PS_ATTEMPTS     2 // proc target records sent (taken plus refused)
#define PS_RENAMES      3 // rename records the ring took
#define PS_RENAME_TRIES 4 // rename records sent (taken plus refused)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 8);
    __type(key, __u32);
    __type(value, __u64);
} proc_stats SEC(".maps");

static __always_inline void
bump_proc(__u32 slot)
{
    __u64 *cnt = bpf_map_lookup_elem(&proc_stats, &slot);
    if (cnt) (*cnt)++;
}

// proc_target_event: 128 bytes, hdr(56) + ino(8) + dev(4) + gen(4) + tid(4)
// + tgid(4) + ns(4) + reader_ns(4) + start(8) + name(32). The header is the opening task's.
struct proc_target_event {
    struct cilock_evt_hdr hdr;
    __u64 ino;
    __u32 dev;
    __u32 gen;
    __u32 tid;       // numbers[0].nr of the pid: its number in the initial pid namespace
    __u32 tgid;      // the attached task's tgid in the initial namespace; 0 when unresolved
    __u32 ns;        // inode number of the pid namespace the procfs mount shows; 0 unread
    __u32 reader_ns; // inode number of the opening task's own pid namespace; 0 unread
    __u64 start;     // start_time of the task's thread group leader, ns since boot; 0 unresolved
    char name[32];   // the opened dentry's own name (d_name), NUL-terminated, cut at 31 bytes
};

// task_pidns_inum is the inode number of the pid namespace t runs in (the one
// its thread_pid's last level names), 0 when unreadable.
static __always_inline __u32
task_pidns_inum(struct task_struct *t)
{
    struct pid *p = BPF_CORE_READ(t, thread_pid);
    if (!p) return 0;
    __u32 lvl = BPF_CORE_READ(p, level);
    if (lvl >= PIDNS_LEVEL_MAX) return 0;
    struct upid up = {};
    if (bpf_probe_read_kernel(&up, sizeof(up),
            (void *)p + bpf_core_field_offset(struct pid, numbers) +
            (__u64)lvl * bpf_core_type_size(struct upid)))
        return 0;
    return up.ns ? BPF_CORE_READ(up.ns, ns.inum) : 0;
}

static __always_inline __u32
proc_sb_pidns(struct super_block___pt *sb)
{
    void *fsi = BPF_CORE_READ(sb, s_fs_info);
    if (!fsi) return 0;
    struct pid_namespace *pns;
    if (bpf_core_type_exists(struct proc_fs_info___pt))
        pns = BPF_CORE_READ((struct proc_fs_info___pt *)fsi, pid_ns);
    else
        pns = fsi;
    return pns ? BPF_CORE_READ(pns, ns.inum) : 0;
}

// proc_resolve reads the pid's initial-namespace number into *tid and, from
// the one task the kernel linked to it as PIDTYPE_PID (index 0 on every
// kernel), that task's tgid into *tgid. A number that disagrees with the
// task's own pid, or a pid with no task, leaves *tgid 0.
static __always_inline void
proc_resolve(struct pid *pid, __u32 *tid, __u32 *tgid, __u64 *start)
{
    struct upid up0 = {};
    *tid = 0;
    *tgid = 0;
    *start = 0;
    if (bpf_probe_read_kernel(&up0, sizeof(up0),
            (void *)pid + bpf_core_field_offset(struct pid, numbers)))
        return;
    *tid = (__u32)up0.nr;
    struct hlist_node___pt *first = NULL;
    if (bpf_probe_read_kernel(&first, sizeof(first),
            (void *)pid + bpf_core_field_offset(struct pid___pt, tasks)) || !first)
        return;
    struct task_struct___pt *nt = NULL;
    struct task_struct___ptold *ot = NULL;
    __u64 off;
    if (bpf_core_field_exists(nt->pid_links))
        off = bpf_core_field_offset(struct task_struct___pt, pid_links);
    else if (bpf_core_field_exists(ot->pids))
        off = bpf_core_field_offset(struct task_struct___ptold, pids);
    else
        return;
    struct task_struct *task = (struct task_struct *)((void *)first - off);
    if ((__u32)BPF_CORE_READ(task, pid) != *tid)
        return;
    *tgid = (__u32)BPF_CORE_READ(task, tgid);
    *start = leader_start_ns(task);
}

// proc_target_emit answers one completed open from the struct file the kernel
// opened: the open witness (vfs_open / finish_open returned 0, or their
// kprobe-session twins) calls it for every file a build task opened, whichever
// way it came (openat, openat2, open(2), the compat table, io_uring, an fd
// another thread replaced before the syscall returned). Nothing here reads the
// descriptor table, so the record names the file the kernel opened and no
// other. The record's (dev, ino, gen) are the open record's own identity
// (open_fill_emit) taken from the same inode.
static __attribute__((noinline)) void
proc_target_emit(struct file *file)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return;
    struct super_block___pt *sb = (struct super_block___pt *)BPF_CORE_READ(inode, i_sb);
    if (!sb || BPF_CORE_READ(sb, s_magic) != PROC_SUPER_MAGIC) return;
    struct proc_inode___pt *pi = (struct proc_inode___pt *)((void *)inode -
        bpf_core_field_offset(struct proc_inode___pt, vfs_inode));
    struct pid *pid = NULL;
    if (bpf_probe_read_kernel(&pid, sizeof(pid), (void *)pi + bpf_core_field_offset(struct proc_inode___pt, pid))) {
        // An answer that could not be read is a refused record: counted, so
        // the targets are not observed.
        bump_proc(PS_ATTEMPTS);
        return;
    }
    if (!pid) return; // a procfs file that belongs to no task (/proc/sys, /proc/meminfo)
    struct proc_target_event pe = {};
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    fill_hdr(&pe.hdr, EVT_PROC_TARGET, (__u32)pid_tgid, (__u32)(pid_tgid >> 32));
    pe.ino = (__u64)BPF_CORE_READ(inode, i_ino);
    pe.dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
    pe.gen = (__u32)BPF_CORE_READ(inode, i_generation);
    pe.ns = proc_sb_pidns(sb);
    pe.reader_ns = task_pidns_inum((struct task_struct *)bpf_get_current_task());
    proc_resolve(pid, &pe.tid, &pe.tgid, &pe.start);
    const unsigned char *dname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
    if (!dname || bpf_probe_read_kernel_str(pe.name, sizeof(pe.name), dname) < 0)
        pe.name[0] = 0;
    bump_proc(PS_ATTEMPTS);
    if (bpf_ringbuf_output(&events, &pe, sizeof(pe), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_OPEN);
    else {
        bump_proc(PS_TARGETS);
        if (!pe.tgid)
            bump_proc(PS_UNRESOLVED);
    }
}

// ───── the file an open syscall's descriptor holds is the file it opened ─────
// proc_target_emit answers for the struct file vfs_open completed. The open
// record the syscall's return probe writes names the inode its descriptor
// table holds at the returned number, and another thread can have replaced that
// descriptor in between (dup3, close and reopen). The two then name different
// files, and the target record of one would be joined to the open record of the
// other. So the witness leaves a mark on the task for a procfs pid file it saw
// complete (and clears it for any other file), and the return probe takes the
// mark: a procfs pid file in the descriptor table with no matching mark, or a
// mark left for a file the descriptor table no longer holds, gives the open
// record no identity at all (as an fd closed before the probe ran does), and a
// reader places nothing on it.
struct proc_open_mark {
    __u64 ino;
    __u32 dev;
    __u32 gen;
    __u32 valid;
    __u32 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, struct proc_open_mark);
} proc_open_mark SEC(".maps");

// proc_pid_inode says inode is a procfs file that belongs to a task, or that
// could not be read to say it does not (counted as one: fail closed).
static __always_inline int
proc_pid_inode(struct inode *inode)
{
    struct super_block___pt *sb = (struct super_block___pt *)BPF_CORE_READ(inode, i_sb);
    if (!sb || BPF_CORE_READ(sb, s_magic) != PROC_SUPER_MAGIC) return 0;
    struct proc_inode___pt *pi = (struct proc_inode___pt *)((void *)inode -
        bpf_core_field_offset(struct proc_inode___pt, vfs_inode));
    struct pid *pid = NULL;
    if (bpf_probe_read_kernel(&pid, sizeof(pid), (void *)pi + bpf_core_field_offset(struct proc_inode___pt, pid)))
        return 1;
    return pid != NULL;
}

// proc_open_note is the witness's half: record, on the opening task, the
// procfs pid file this completed open produced, or that it produced none.
static __always_inline void
proc_open_note(struct file *file)
{
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    int is_proc = inode && proc_pid_inode(inode);
    struct proc_open_mark *m = bpf_task_storage_get(&proc_open_mark, bpf_get_current_task_btf(), 0,
        is_proc ? BPF_LOCAL_STORAGE_GET_F_CREATE : 0);
    if (!m) return;
    m->valid = is_proc;
    if (is_proc) {
        m->ino = (__u64)BPF_CORE_READ(inode, i_ino);
        m->dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
        m->gen = (__u32)BPF_CORE_READ(inode, i_generation);
    }
}

// proc_open_unproven is the return probe's half: 1 when the file its descriptor
// table holds (inode, NULL when none) is not the procfs pid file the witness
// saw this open complete. It takes the mark either way.
static __always_inline int
proc_open_unproven(struct task_struct *task, struct inode *inode)
{
    struct proc_open_mark *m = bpf_task_storage_get(&proc_open_mark, task, 0, 0);
    int valid = m && m->valid;
    int bad;
    if (inode && proc_pid_inode(inode))
        bad = !(valid && m->ino == (__u64)BPF_CORE_READ(inode, i_ino) &&
                m->dev == (__u32)BPF_CORE_READ(inode, i_sb, s_dev) &&
                m->gen == (__u32)BPF_CORE_READ(inode, i_generation));
    else
        bad = valid;
    if (m) m->valid = 0;
    return bad;
}

// open_fill_emit finishes an openat_event whose header, dirfd, flags, comm and
// user path are already set, then emits it. The kretprobe (stash entry) and the
// fexit / sys_exit paths (scratch slot) both end here, so the inode identity,
// the kernel-path replacement and the openat2 O_PATH rule cannot drift between
// capture ranks. o_path_rule: the open is an openat2 whose flags
// security_file_open did not supply, inside a window that proves the hook had
// the chance to (see the note above stash_openat_args). Returns 1 when the ring
// took the record.
static __always_inline int
open_fill_emit(struct openat_event *ev, long ret, int o_path_rule, __u64 entry_ts)
{
    ev->fd = (int)ret;
    ev->pad &= 0x1ff00; // keep the born ledger's writer state (WST_*, bits 8-15) and BORN_KEY_NOGEN (bit 16)
    ev->ns_pid = ns_pid();
    ev->pad2   = 0;

    // The descriptor table is read once: size_at_open feeds the read-tap's
    // full-read detection, and ino/dev/mode/gen tell this file apart from
    // whatever the tracee opens on the same fd number later. bpf_d_path is
    // not allowed from kprobes on most kernels, so the absolute path comes
    // from the stash fentry/security_file_open filled for this (task, file).
    if ((int)ret >= 0) {
        struct task_struct *task = bpf_get_current_task_btf();
        struct file *file = current_fd_file(task, (int)ret);
        // The inode is read from the file once: the comparison below and every
        // identity field after it come from this one inode, so a struct file the
        // kernel recycled between two reads (SLAB_TYPESAFE_BY_RCU) cannot give the
        // comparison one file and the record another.
        struct inode *inode = file ? BPF_CORE_READ(file, f_inode) : NULL;
        // A descriptor another thread replaced after the open completed holds a
        // file this open did not open: it names no identity (proc_open_unproven).
        if (proc_open_unproven(task, inode)) {
            file = NULL;
            inode = NULL;
        }
        if (file) {
            if (inode) {
                ev->size_at_open = (__u64)BPF_CORE_READ(inode, i_size);
                ev->ino          = (__u64)BPF_CORE_READ(inode, i_ino);
                ev->mode         = (__u32)BPF_CORE_READ(inode, i_mode);
                ev->dev          = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
                ev->gen          = (__u32)BPF_CORE_READ(inode, i_generation);
                ev->pad2         = fan_open_take(ev->ns_pid, ev->ino, ev->dev, entry_ts);
                // FMODE_CREATED (include/linux/fs.h, as CILOCK_FMODE_CREATED below):
                // this open created the name, so it began on nothing the
                // process did not write.
                if (BPF_CORE_READ(file, f_mode) & 0x100000)
                    ev->pad |= OPEN_CREATED;
            }
            unread_bind(file, ev->hdr.timestamp_ns, ev->hdr.pid);
            struct dpath_key k = {
                .task = (__u64)task,
                .file = (__u64)file,
            };
            struct dpath_value *v = bpf_map_lookup_elem(&d_path_stash, &k);
            if (v && v->path_len > 0 && v->path_len <= CLOSE_PATH_LEN) {
                __builtin_memcpy(ev->path, v->path, CLOSE_PATH_LEN);
                ev->path_len = v->path_len;
                bpf_map_delete_elem(&d_path_stash, &k);
            }
            if (o_path_rule) {
                __u32 z = 0;
                __u8 *alive = bpf_map_lookup_elem(&sfo_alive, &z);
                __u32 live = BPF_CORE_READ(file, f_flags);
                if (alive && *alive && (live & CILOCK_O_PATH))
                    ev->flags = live;
            }
        }
    }

    // path_len counts the NUL, so a 4095-byte path reads back as MAX_PATH;
    // masking with MAX_PATH - 1 would wrap it to 0 and send no path at all.
    // The wider mask only bounds the value for the verifier; the clamp below
    // is what keeps the read inside the event.
    __u64 out = OPENAT_FIXED + (ev->path_len & (2 * MAX_PATH - 1));
    if (out > sizeof(struct openat_event))
        out = sizeof(struct openat_event);
    if (bpf_ringbuf_output(&events, ev, out, 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_OPEN);
    else
        return 1;
    return 0;
}

static __always_inline void
emit_openat_ret(long ret)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct openat_event *ev = bpf_map_lookup_elem(&openat_stash_map, &key);
    if (!ev) return;

    int openat2_unseen = (ev->pad & OPENAT2_STASH) && !(ev->pad & OPENAT2_KFLAGS);
    // The stash's header was filled at the syscall's entry (stash_openat_args).
    open_fill_emit(ev, ret, openat2_unseen, ev->hdr.timestamp_ns);
    bpf_map_delete_elem(&openat_stash_map, &key);
}

SEC("kprobe/__arm64_sys_openat")
int BPF_KPROBE(kprobe_openat_arm64, struct pt_regs *regs)
{
    int dirfd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    stash_openat_args(dirfd, pathname, flags);
    return 0;
}

SEC("kretprobe/__arm64_sys_openat")
int BPF_KRETPROBE(kretprobe_openat_arm64, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

SEC("kprobe/__x64_sys_openat")
int BPF_KPROBE(kprobe_openat_x64, struct pt_regs *regs)
{
    int dirfd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    stash_openat_args(dirfd, pathname, flags);
    return 0;
}

SEC("kretprobe/__x64_sys_openat")
int BPF_KRETPROBE(kretprobe_openat_x64, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

// openat2's flags (struct open_how *, PARM3) are not read here; see the note
// above stash_openat_args. The stash starts as O_RDWR.
static __always_inline void
stash_openat2_args(int dirfd, const char *pathname)
{
    stash_openat_args(dirfd, pathname, CILOCK_O_RDWR);
    __u64 key = bpf_get_current_pid_tgid();
    struct openat_event *s = bpf_map_lookup_elem(&openat_stash_map, &key);
    if (s) s->pad = OPENAT2_STASH;
}

SEC("kprobe/__arm64_sys_openat2")
int BPF_KPROBE(kprobe_openat2_arm64, struct pt_regs *regs)
{
    int dirfd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    stash_openat2_args(dirfd, pathname);
    return 0;
}

SEC("kretprobe/__arm64_sys_openat2")
int BPF_KRETPROBE(kretprobe_openat2_arm64, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

SEC("kprobe/__x64_sys_openat2")
int BPF_KPROBE(kprobe_openat2_x64, struct pt_regs *regs)
{
    int dirfd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    stash_openat2_args(dirfd, pathname);
    return 0;
}

SEC("kretprobe/__x64_sys_openat2")
int BPF_KRETPROBE(kretprobe_openat2_x64, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

// ───── open(2), creat(2) and the ia32 open family (amd64 only) ─────
// The amd64 object hooked only openat and openat2, so every other way into
// the kernel's open path went unrecorded (the open_witness counted it):
// musl issues SYS_open for open() and fopen() and SYS_creat for creat() on
// x86_64 (src/internal/syscall.h), glibc's creat() is creat(2) where the arch
// has one (sysdeps/unix/syscalls.list), and a 32-bit binary goes through the
// ia32 compat table, which reaches none of the __x64_ entries. These feed the
// same stash and the same EVT_OPENAT record as openat: open(2) is
// openat(AT_FDCWD, path, flags), creat(2) is open(path, O_CREAT|O_WRONLY|
// O_TRUNC) (fs/open.c), so a creat is recorded as the write it is.
//
// arm64 has no open or creat (its table starts at openat), and its 32-bit
// compat table is not hooked here: the witness counts those opens.

#define CILOCK_AT_FDCWD   (-100)
#define CILOCK_CREAT_FLAGS (00000100 | 00000001 | 00001000) // O_CREAT|O_WRONLY|O_TRUNC

SEC("kprobe/__x64_sys_open")
int BPF_KPROBE(kprobe_open_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM2_CORE_SYSCALL(regs);
    stash_openat_args(CILOCK_AT_FDCWD, pathname, flags);
    return 0;
}

SEC("kretprobe/__x64_sys_open")
int BPF_KRETPROBE(kretprobe_open_x64, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

SEC("kprobe/__x64_sys_creat")
int BPF_KPROBE(kprobe_creat_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    stash_openat_args(CILOCK_AT_FDCWD, pathname, CILOCK_CREAT_FLAGS);
    return 0;
}

SEC("kretprobe/__x64_sys_creat")
int BPF_KRETPROBE(kretprobe_creat_x64, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

#if defined(__TARGET_ARCH_x86)
// The ia32 stubs take the same single struct pt_regs * as the x64 ones, but
// read their arguments from bx, cx, dx, si, di, bp (SC_IA32_REGS_TO_ARGS in
// arch/x86/include/asm/syscall_wrapper.h), each truncated to 32 bits, not
// from di, si, dx. The committed x86 header is reduced and its pt_regs has no
// bx or cx, so they are matched to the running kernel by name (CO-RE). Only
// the x86 object has these programs: arm64's pt_regs has no bx at all.
//
// syscall_32.tbl routes ia32 open and openat to compat_sys_open and
// compat_sys_openat (they leave O_LARGEFILE to the caller), so those are
// hooked at __ia32_compat_sys_*; __ia32_sys_open and __ia32_sys_openat exist
// in kallsyms but no ia32 syscall reaches them. creat and openat2 have no
// compat entry. All four exist only with CONFIG_IA32_EMULATION; their attach
// is best-effort like any optional probe, and the witness counts what an
// unattached one would have recorded.
struct pt_regs___ia32 {
    unsigned long bx;
    unsigned long cx;
    unsigned long dx;
    unsigned long si;
    unsigned long di;
} __attribute__((preserve_access_index));

#define IA32_ARG(regs, r) ((__u32)BPF_CORE_READ((struct pt_regs___ia32 *)(regs), r))

SEC("kprobe/__ia32_compat_sys_open")
int BPF_KPROBE(kprobe_open_ia32, struct pt_regs *regs)
{
    const char *pathname = (const char *)(unsigned long)IA32_ARG(regs, bx);
    stash_openat_args(CILOCK_AT_FDCWD, pathname, IA32_ARG(regs, cx));
    return 0;
}

SEC("kretprobe/__ia32_compat_sys_open")
int BPF_KRETPROBE(kretprobe_open_ia32, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

SEC("kprobe/__ia32_sys_creat")
int BPF_KPROBE(kprobe_creat_ia32, struct pt_regs *regs)
{
    const char *pathname = (const char *)(unsigned long)IA32_ARG(regs, bx);
    stash_openat_args(CILOCK_AT_FDCWD, pathname, CILOCK_CREAT_FLAGS);
    return 0;
}

SEC("kretprobe/__ia32_sys_creat")
int BPF_KRETPROBE(kretprobe_creat_ia32, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

SEC("kprobe/__ia32_compat_sys_openat")
int BPF_KPROBE(kprobe_openat_ia32, struct pt_regs *regs)
{
    int dirfd = (int)IA32_ARG(regs, bx);
    const char *pathname = (const char *)(unsigned long)IA32_ARG(regs, cx);
    stash_openat_args(dirfd, pathname, IA32_ARG(regs, dx));
    return 0;
}

SEC("kretprobe/__ia32_compat_sys_openat")
int BPF_KRETPROBE(kretprobe_openat_ia32, long ret)
{
    emit_openat_ret(ret);
    return 0;
}

SEC("kprobe/__ia32_sys_openat2")
int BPF_KPROBE(kprobe_openat2_ia32, struct pt_regs *regs)
{
    int dirfd = (int)IA32_ARG(regs, bx);
    const char *pathname = (const char *)(unsigned long)IA32_ARG(regs, cx);
    stash_openat2_args(dirfd, pathname);
    return 0;
}

SEC("kretprobe/__ia32_sys_openat2")
int BPF_KRETPROBE(kretprobe_openat2_ia32, long ret)
{
    emit_openat_ret(ret);
    return 0;
}
#endif // __TARGET_ARCH_x86

// ───── open family without a return-probe pool (fentry/fexit, raw_tp) ─────
// The kretprobe above draws a return instance from a pool of maxactive that
// every in-flight openat on the HOST shares, traced or not. Opens held in the
// kernel (a fanotify permission answer, a FIFO with no reader) drain it, and
// each return that finds it empty is an open lost. fexit keeps the call's
// state on the trampoline's stack and the raw tracepoints have no per-call
// state at all, so neither has a pool to run out of. Userspace attaches one
// rank only: fentry/fexit, else the sys_enter/sys_exit tracepoints, else the
// kprobe pair above.
//
// The exit side re-reads the arguments from the syscall's pt_regs instead of
// carrying them from the entry: nothing in the open path writes di/si/dx (or
// arm64's orig_x0/x1/x2) before the wrapper returns, and an exit that has no
// entry (the entry program missed, or the filter turned on mid-call) can then
// still emit the open. The entry only opens a window that
// fentry/security_file_open writes the openat2 flags into. The window is
// open_inflight, defined with the open witness above, which reads it to tell
// an open these ranks recorded from one no probe saw.

// One openat_event per (CPU, program). The kernel's per-program recursion
// guard (prog->active) keeps one program from running twice at once on a CPU,
// but fexit programs run under migrate_disable, not preempt_disable, so on a
// preemptible kernel a task in one fexit program can be preempted by a task
// entering a DIFFERENT one on the same CPU. A slot per program is what keeps
// the second from overwriting the first's half-built event. The raw tracepoint
// is a single program, so one slot covers it.
#define OPEN_SLOT_OPENAT  0
#define OPEN_SLOT_OPENAT2 1
#define OPEN_SLOT_OPEN    2
#define OPEN_SLOT_CREAT   3
#define OPEN_SLOT_RAWTP   4
#define OPEN_SLOTS        5
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, OPEN_SLOTS);
    __type(key, __u32);
    __type(value, struct openat_event);
} open_exit_scratch SEC(".maps");

// Summed across CPUs by userspace (Consumer.OpenCaptureCounters).
#define OPENC_EXIT_NO_ENTRY 0 // exit ran, no window: emitted from regs anyway; openat2 flags forced O_RDWR
#define OPENC_INFLIGHT_FAIL 1 // bpf_task_storage_get(CREATE) returned NULL at entry; exit still emits
#define OPENC_EXIT_EMITTED  2 // events the fexit/sys_exit path handed to bpf_ringbuf_output successfully
#define OPENC_SCRATCH_FAIL  3 // scratch slot lookup NULL: the open is LOST, so also bump_drop
#define OPENC_X32_OPEN      4 // rank 2 saw an x32-tagged open syscall of a watched task (capture unverified)
#define OPENC_COUNT         5
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, OPENC_COUNT);
    __type(key, __u32);
    __type(value, __u64);
} open_capture_counters SEC(".maps");

static __always_inline void
open_count(__u32 idx)
{
    __u64 *cnt = bpf_map_lookup_elem(&open_capture_counters, &idx);
    if (cnt) (*cnt)++;
}

enum { OPEN_KIND_OPENAT, OPEN_KIND_OPENAT2, OPEN_KIND_OPEN, OPEN_KIND_CREAT };

// CILOCK_AT_FDCWD and CILOCK_CREAT_FLAGS (what creat(2) means) are defined with the kprobe open and creat pair above.

static __always_inline void
open_enter(__u32 marks)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct open_inflight *inf = bpf_task_storage_get(&open_inflight,
        bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!inf) {
        open_count(OPENC_INFLIGHT_FAIL);
        return;
    }
    inf->entry_ts = bpf_ktime_get_ns();
    inf->kflags   = 0;
    inf->sfo_hits = 0;
    inf->born     = 0;
    inf->marks    = INFLIGHT_OPEN | marks;
}

static __always_inline void
open_exit(struct pt_regs *regs, long ret, __u32 slot, int kind)
{
    struct task_struct *task = bpf_get_current_task_btf();
    struct open_inflight *inf = bpf_task_storage_get(&open_inflight, task, 0, 0);

    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) {
        // A window left open would hand its kflags to a later exit of this
        // task that had no entry of its own.
        if (inf) inf->marks = 0;
        return;
    }

    __u32 kflags = 0, marks = 0, born = 0;
    __u64 entry_ts = 0; // 0: no window, so no fanotify binding (fan_open_take)
    if (inf && (inf->marks & INFLIGHT_OPEN)) {
        kflags   = inf->kflags;
        marks    = inf->marks;
        born     = inf->born;
        entry_ts = inf->entry_ts;
        inf->marks = 0;
    } else {
        open_count(OPENC_EXIT_NO_ENTRY);
    }

    int dirfd;
    const char *pathname;
    __u32 flags;
    switch (kind) {
    case OPEN_KIND_OPEN:
        dirfd    = CILOCK_AT_FDCWD;
        pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
        flags    = (__u32)PT_REGS_PARM2_CORE_SYSCALL(regs);
        break;
    case OPEN_KIND_CREAT:
        dirfd    = CILOCK_AT_FDCWD;
        pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
        flags    = CILOCK_CREAT_FLAGS;
        break;
    default:
        dirfd    = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
        pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
        flags    = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
        break;
    }
    // Same as stash_openat_args: no pathname, no open, no record.
    if (!pathname) return;

    // openat2's PARM3 is a struct open_how * (see the note above
    // stash_openat_args). Without a window, security_file_open had nowhere to
    // leave the flags, so whether it fired is unknown and the O_PATH rule
    // cannot be applied.
    int o_path_rule = 0;
    if (kind == OPEN_KIND_OPENAT2) {
        if ((marks & INFLIGHT_OPENAT2) && (marks & INFLIGHT_KFLAGS)) {
            flags = kflags;
        } else {
            flags = CILOCK_O_RDWR;
            o_path_rule = (marks & INFLIGHT_OPENAT2) != 0;
        }
    }

    struct openat_event *ev = bpf_map_lookup_elem(&open_exit_scratch, &slot);
    if (!ev) {
        open_count(OPENC_SCRATCH_FAIL);
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_SCRATCH);
        return;
    }
    __builtin_memset(ev, 0, offsetof(struct openat_event, comm));
    fill_hdr(&ev->hdr, EVT_OPENAT, cur_pid, cur_tgid);
    ev->dirfd = dirfd;
    ev->flags = flags;
    ev->pad   = born; // the born ledger's state for this open; open_fill_emit keeps those bits
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    long n = bpf_probe_read_user_str(ev->path, MAX_PATH, pathname);
    if (n > 0) ev->path_len = (__u32)n;

    if (open_fill_emit(ev, ret, o_path_rule, entry_ts))
        open_count(OPENC_EXIT_EMITTED);
}

#if defined(__TARGET_ARCH_x86)
SEC("fentry/__x64_sys_openat")
int BPF_PROG(fentry_openat_x64, struct pt_regs *regs)
{
    open_enter(0);
    return 0;
}

SEC("fexit/__x64_sys_openat")
int BPF_PROG(fexit_openat_x64, struct pt_regs *regs, long ret)
{
    open_exit(regs, ret, OPEN_SLOT_OPENAT, OPEN_KIND_OPENAT);
    return 0;
}

SEC("fentry/__x64_sys_openat2")
int BPF_PROG(fentry_openat2_x64, struct pt_regs *regs)
{
    open_enter(INFLIGHT_OPENAT2);
    return 0;
}

SEC("fexit/__x64_sys_openat2")
int BPF_PROG(fexit_openat2_x64, struct pt_regs *regs, long ret)
{
    open_exit(regs, ret, OPEN_SLOT_OPENAT2, OPEN_KIND_OPENAT2);
    return 0;
}

SEC("fentry/__x64_sys_open")
int BPF_PROG(fentry_open_x64, struct pt_regs *regs)
{
    open_enter(0);
    return 0;
}

SEC("fexit/__x64_sys_open")
int BPF_PROG(fexit_open_x64, struct pt_regs *regs, long ret)
{
    open_exit(regs, ret, OPEN_SLOT_OPEN, OPEN_KIND_OPEN);
    return 0;
}

SEC("fentry/__x64_sys_creat")
int BPF_PROG(fentry_creat_x64, struct pt_regs *regs)
{
    open_enter(0);
    return 0;
}

SEC("fexit/__x64_sys_creat")
int BPF_PROG(fexit_creat_x64, struct pt_regs *regs, long ret)
{
    open_exit(regs, ret, OPEN_SLOT_CREAT, OPEN_KIND_CREAT);
    return 0;
}
#endif

#if defined(__TARGET_ARCH_arm64)
SEC("fentry/__arm64_sys_openat")
int BPF_PROG(fentry_openat_arm64, struct pt_regs *regs)
{
    open_enter(0);
    return 0;
}

SEC("fexit/__arm64_sys_openat")
int BPF_PROG(fexit_openat_arm64, struct pt_regs *regs, long ret)
{
    open_exit(regs, ret, OPEN_SLOT_OPENAT, OPEN_KIND_OPENAT);
    return 0;
}

SEC("fentry/__arm64_sys_openat2")
int BPF_PROG(fentry_openat2_arm64, struct pt_regs *regs)
{
    open_enter(INFLIGHT_OPENAT2);
    return 0;
}

SEC("fexit/__arm64_sys_openat2")
int BPF_PROG(fexit_openat2_arm64, struct pt_regs *regs, long ret)
{
    open_exit(regs, ret, OPEN_SLOT_OPENAT2, OPEN_KIND_OPENAT2);
    return 0;
}
#endif

// Rank 2: the generic syscall tracepoints, filtered by number. They fire for
// every syscall on the host, so the number is checked before anything else.
// arm64 has no open(2) or creat(2).
#if defined(__TARGET_ARCH_x86)
#define CILOCK_NR_OPEN    2
#define CILOCK_NR_CREAT   85
#define CILOCK_NR_OPENAT  257
#define CILOCK_NR_OPENAT2 437
#else
#define CILOCK_NR_OPENAT  56
#define CILOCK_NR_OPENAT2 437
#endif

static __always_inline int
open_kind_of_nr(long nr)
{
    switch (nr) {
    case CILOCK_NR_OPENAT:  return OPEN_KIND_OPENAT;
    case CILOCK_NR_OPENAT2: return OPEN_KIND_OPENAT2;
#if defined(CILOCK_NR_OPEN)
    case CILOCK_NR_OPEN:    return OPEN_KIND_OPEN;
    case CILOCK_NR_CREAT:   return OPEN_KIND_CREAT;
#endif
    }
    return -1;
}

// The reduced x86 header carries neither pt_regs.orig_ax nor thread_info.
struct pt_regs___cilock_x86 { long unsigned int orig_ax; } __attribute__((preserve_access_index));
struct thread_info___cilock_x86 { __u32 status; } __attribute__((preserve_access_index));
struct task_struct___cilock_x86 {
    struct thread_info___cilock_x86 thread_info;
} __attribute__((preserve_access_index));
#define CILOCK_TS_COMPAT 0x0002

// A 32-bit task's syscall numbers come from the ia32 table, where 2 is fork
// and 85 is readlink: the tracepoint's number means an open only for a native
// syscall. fexit does not need this, the ia32 entry points are other symbols.
static __always_inline int
raw_tp_native_syscall(void)
{
#if defined(__TARGET_ARCH_x86)
    struct task_struct___cilock_x86 *t = (void *)bpf_get_current_task();
    if (!bpf_core_field_exists(t->thread_info.status))
        return 1;
    return !(BPF_CORE_READ(t, thread_info.status) & CILOCK_TS_COMPAT);
#else
    return 1;
#endif
}

static __always_inline long
raw_tp_exit_nr(struct pt_regs *regs)
{
#if defined(__TARGET_ARCH_x86)
    return (long)BPF_CORE_READ((struct pt_regs___cilock_x86 *)regs, orig_ax);
#else
    return (long)BPF_CORE_READ(regs, syscallno);
#endif
}

// An x32 task (64-bit registers, 32-bit pointers) tags its syscall numbers
// with __X32_SYSCALL_BIT; the common open syscalls below the tag share the
// x64 wrappers, so the tag is dropped and the open is recorded like any other.
// ia32 tasks are the other table and are skipped by raw_tp_native_syscall.
#define CILOCK_X32_SYSCALL_BIT 0x40000000
static __always_inline long
raw_tp_open_nr(long nr)
{
#if defined(__TARGET_ARCH_x86)
    if (nr & CILOCK_X32_SYSCALL_BIT) nr &= ~(long)CILOCK_X32_SYSCALL_BIT;
#endif
    return nr;
}

SEC("raw_tracepoint/sys_enter")
int BPF_PROG(raw_tp_sys_enter_open, struct pt_regs *regs, long id)
{
    int kind = open_kind_of_nr(raw_tp_open_nr(id));
    if (kind < 0 || !raw_tp_native_syscall()) return 0;
#if defined(__TARGET_ARCH_x86)
    // No kernel in the test matrix has the x32 ABI, so an x32 open's
    // capture through this rank is unverified: it is counted, and userspace
    // records the count as a gap rather than claim the open was captured.
    if (id & CILOCK_X32_SYSCALL_BIT) {
        __u32 x_pid, x_tgid, x_ppid;
        if (emit_filter(&x_pid, &x_tgid, &x_ppid)) open_count(OPENC_X32_OPEN);
    }
#endif
    open_enter(kind == OPEN_KIND_OPENAT2 ? INFLIGHT_OPENAT2 : 0);
    return 0;
}

SEC("raw_tracepoint/sys_exit")
int BPF_PROG(raw_tp_sys_exit_open, struct pt_regs *regs, long ret)
{
    int kind = open_kind_of_nr(raw_tp_open_nr(raw_tp_exit_nr(regs)));
    if (kind < 0 || !raw_tp_native_syscall()) return 0;
    open_exit(regs, ret, OPEN_SLOT_RAWTP, kind);
    return 0;
}

// ───── execve ──────────────────────────────────────────────────────
// argv[0] is the filename the caller passed. The actual loaded binary
// is /proc/<pid>/exe which userspace reads on receipt of this event.

// Exec scratch, one slot per CPU, keyed by bpf_get_smp_processor_id(). A
// per-CPU array value is capped at 32 KiB, too small for argv, so this is a
// plain array whose max_entries userspace sets to the possible-CPU count
// before load (openat_consumer.go). An exec on a CPU past the array is
// counted as a drop, never silently lost.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct execve_event);
} exec_scratch SEC(".maps");

#define EXEC_FIXED_SIZE __builtin_offsetof(struct execve_event, argv)

static __always_inline struct execve_event *
exec_slot(void)
{
    __u32 cpu = bpf_get_smp_processor_id();
    struct execve_event *ev = bpf_map_lookup_elem(&exec_scratch, &cpu);
    if (!ev)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_SCRATCH);
    return ev;
}

// Fallback for a kernel without BTF tracepoints: the entry kprobe sees only
// the filename the caller passed. argv is not read here (at entry /proc and
// the mm still describe the OLD image), so the event says ARGV_UNREAD and
// userspace counts the gap.
static __always_inline void
emit_execve(const char *filename)
{
    if (!filename) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct execve_event *ev = exec_slot();
    if (!ev) return;

    __builtin_memset(ev, 0, __builtin_offsetof(struct execve_event, filename));
    ev->img_ino = 0;
    ev->img_dev = 0;
    ev->kpath_len = 0;
    ev->img_ctime_sec = 0;
    ev->img_ctime_nsec = 0;
    ev->mnt_ns = 0;
    ev->img_size = 0;
    ev->kpath[0] = 0;
    fill_hdr(&ev->hdr, EVT_EXECVE, cur_pid, cur_tgid);
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    ev->flags = EXEC_ARGV_UNREAD | EXEC_FROM_ENTRY;
    (void)bpf_probe_read_user_str(ev->filename, MAX_PATH, filename);

    if (bpf_ringbuf_output(&events, ev, EXEC_FIXED_SIZE, 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_EXEC);
}

// Fires after a SUCCESSFUL exec, in the new task's context: comm is the new
// image's, bprm->filename is what execve was asked to run, and the new mm's
// arg_start..arg_end is argv exactly as /proc/<pid>/cmdline would show it.
// A failed execve never gets here, and a second exec on the same pid is a
// second event. The ancestry filter is the same one every other event uses.
// The two binprm fields the image capture reads, matched to the running
// kernel by name (CO-RE); the reduced x86 header keeps only filename.
// The mount namespace a task runs in, matched to the running kernel by name
// (CO-RE); the reduced x86 header carries none of these types. Userspace
// compares it with the build root's, so code a build bind-mounts over a
// system path inside a namespace of its own is told from the host's.
struct ns_common___mnt {
    unsigned int inum;
} __attribute__((preserve_access_index));
struct mnt_namespace___mnt {
    struct ns_common___mnt ns;
} __attribute__((preserve_access_index));
struct nsproxy___mnt {
    struct mnt_namespace___mnt *mnt_ns;
} __attribute__((preserve_access_index));
struct task_struct___mnt {
    struct nsproxy___mnt *nsproxy;
} __attribute__((preserve_access_index));

// exec_mnt_ns reads the mount namespace's inode number of task p into *out;
// 0 (and nothing written) when the kernel has no such field or the read
// finds no namespace.
static __always_inline int
exec_mnt_ns(struct task_struct *p, __u32 *out)
{
    struct task_struct___mnt *t = (void *)p;
    if (!bpf_core_field_exists(t->nsproxy))
        return 0;
    struct nsproxy___mnt *np = BPF_CORE_READ(t, nsproxy);
    if (!np)
        return 0;
    struct mnt_namespace___mnt *mn = BPF_CORE_READ(np, mnt_ns);
    if (!mn || !bpf_core_field_exists(mn->ns.inum))
        return 0;
    __u32 inum = BPF_CORE_READ(mn, ns.inum);
    if (!inum)
        return 0;
    *out = inum;
    return 1;
}

struct linux_binprm___img {
    struct file *file;
    const char *interp;
} __attribute__((preserve_access_index));

// The inode's change time has had three spellings. Each flavour names the
// fields of one; bpf_core_field_exists asks the running kernel's BTF which
// exists, at load time, so the program never guesses from a version number.
// The reduced x86 header carries none of them. A kernel with none gets no
// state (the caller leaves EXEC_IMAGE_STATE clear) and userspace downgrades.
struct timespec64___ct {
    __s64 tv_sec;
    long tv_nsec;
} __attribute__((preserve_access_index));
struct inode___ct_ts { struct timespec64___ct i_ctime; } __attribute__((preserve_access_index));
struct inode___ct_ts2 { struct timespec64___ct __i_ctime; } __attribute__((preserve_access_index));
struct inode___ct_split {
    __s64 i_ctime_sec;
    __u32 i_ctime_nsec;
} __attribute__((preserve_access_index));

// inode_ctime_read fills sec and nsec with in's change time and returns 1,
// or returns 0 when no spelling resolves. The split form keeps a flag in the
// top bit of the nanoseconds word (the multigrain "queried" marker); a real
// nanosecond count is below 2^30, so the mask yields what stat(2) reports.
static __always_inline int
inode_ctime_read(struct inode *in, __u64 *sec, __u32 *nsec)
{
    if (bpf_core_field_exists(((struct inode___ct_split *)0)->i_ctime_sec) &&
        bpf_core_field_exists(((struct inode___ct_split *)0)->i_ctime_nsec)) {
        struct inode___ct_split *i = (void *)in;
        *sec = (__u64)BPF_CORE_READ(i, i_ctime_sec);
        *nsec = (__u32)BPF_CORE_READ(i, i_ctime_nsec) & 0x3fffffff;
        return 1;
    }
    // The existence checks name the same leaf accessors the reads use
    // (TestEmbeddedObjectRelocatesAgainstThisKernel pairs a read with a check
    // of the identical field path, so a nested read needs a leaf check).
    if (bpf_core_field_exists(((struct inode___ct_ts2 *)0)->__i_ctime.tv_sec) &&
        bpf_core_field_exists(((struct inode___ct_ts2 *)0)->__i_ctime.tv_nsec)) {
        struct inode___ct_ts2 *i = (void *)in;
        *sec = (__u64)BPF_CORE_READ(i, __i_ctime.tv_sec);
        *nsec = (__u32)BPF_CORE_READ(i, __i_ctime.tv_nsec);
        return 1;
    }
    if (bpf_core_field_exists(((struct inode___ct_ts *)0)->i_ctime.tv_sec) &&
        bpf_core_field_exists(((struct inode___ct_ts *)0)->i_ctime.tv_nsec)) {
        struct inode___ct_ts *i = (void *)in;
        *sec = (__u64)BPF_CORE_READ(i, i_ctime.tv_sec);
        *nsec = (__u32)BPF_CORE_READ(i, i_ctime.tv_nsec);
        return 1;
    }
    return 0;
}

// exec_emit records the exec bprm describes. It runs in the new image's
// context once the exec can no longer fail: from tp_btf/sched_process_exec,
// or from its kprobe twin on finalize_exec.
static __always_inline int
exec_emit(struct linux_binprm *bprm)
{
    struct task_struct *p = bpf_get_current_task_btf();
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return 0;

    struct execve_event *ev = exec_slot();
    if (!ev) return 0;

    __builtin_memset(ev, 0, __builtin_offsetof(struct execve_event, filename));
    fill_hdr(&ev->hdr, EVT_EXECVE, cur_pid, cur_tgid);
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    ev->filename[0] = 0;
    const char *fn = BPF_CORE_READ(bprm, filename);
    if (fn)
        (void)bpf_probe_read_kernel_str(ev->filename, MAX_PATH, fn);

    __u32 flags = 0, len = 0;
    ev->img_ino = 0;
    ev->img_dev = 0;
    ev->kpath_len = 0;
    ev->img_ctime_sec = 0;
    ev->img_ctime_nsec = 0;
    ev->mnt_ns = 0;
    ev->img_size = 0;
    ev->kpath[0] = 0;
    struct linux_binprm___img *b = (void *)bprm;
    struct file *img = BPF_CORE_READ(b, file);
    struct exec_opens *eo = bpf_task_storage_get(&exec_open_ring,
        bpf_get_current_task_btf(), 0, 0);
    int named = img && fn && (const char *)BPF_CORE_READ(b, interp) == fn;
    if (!named && img && eo) {
        // An interpreter replaced the image: the file the caller named is
        // the exec open just before the interpreter's (bprm->file), and only
        // when it is the FIRST exec open since the task's last exec. With
        // nested interpreters (A -> B -> /bin/sh) the open before /bin/sh is
        // B: taking it would let a caller who swaps A's pathname for a link
        // to B pass the userspace check with B's bytes (Codex round 6). An
        // earlier open in the ring (a nested chain, or a failed attempt's
        // file) means the caller's file cannot be told apart, so no identity
        // is given and userspace withholds the digest and counts it. The
        // identity is only ever a check on the name the caller gave, never a
        // name: no kpath is taken from it, and a descriptor exec, whose name
        // is no file, records no program (Codex round 5).
        __u32 n = eo->n;
#pragma unroll
        for (__u32 k = 1; k < EXEC_OPENS; k++) {
            if (k < n && eo->file[(n - k) % EXEC_OPENS] == (__u64)img) {
                __u32 j = (n - k - 1) % EXEC_OPENS;
                if (n - k == 1 && eo->ino[j]) {
                    ev->img_ino = eo->ino[j];
                    ev->img_dev = eo->dev[j];
                    flags |= EXEC_IMAGE_ID;
                }
                break;
            }
        }
        img = NULL;
    }
    if (eo)
        eo->n = 0;
    if (img && fn && named) {
        struct inode *in = BPF_CORE_READ(img, f_inode);
        if (in) {
            ev->img_ino = BPF_CORE_READ(in, i_ino);
            ev->img_dev = (__u32)BPF_CORE_READ(in, i_sb, s_dev);
            flags |= EXEC_IMAGE_ID | EXEC_IMAGE_NAMED;
            if (inode_ctime_read(in, &ev->img_ctime_sec, &ev->img_ctime_nsec)) {
                ev->img_size = (__u64)BPF_CORE_READ(in, i_size);
                flags |= EXEC_IMAGE_STATE;
            }
        }
        struct dpath_key k = {
            .task = (__u64)bpf_get_current_task_btf(),
            .file = (__u64)img,
        };
        struct dpath_value *v = bpf_map_lookup_elem(&d_path_stash, &k);
        if (v && v->path_len > 0 && v->path_len <= EXEC_KPATH_LEN) {
            __builtin_memcpy(ev->kpath, v->path, EXEC_KPATH_LEN);
            ev->kpath_len = v->path_len;
            flags |= EXEC_KPATH;
        }
        if (v)
            bpf_map_delete_elem(&d_path_stash, &k);
    }
    if (exec_mnt_ns(p, &ev->mnt_ns))
        flags |= EXEC_MNT_NS;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u64 start = 0, end = 0;
    if (mm) {
        start = BPF_CORE_READ(mm, arg_start);
        end   = BPF_CORE_READ(mm, arg_end);
    }
    if (!mm || end <= start) {
        flags |= EXEC_ARGV_UNREAD;
    } else {
        __u64 n = end - start;
        if (n > EXEC_ARGV_MAX - 1) {
            n = EXEC_ARGV_MAX - 1;
            flags |= EXEC_ARGV_TRUNCATED;
        }
        len = (__u32)n & (EXEC_ARGV_MAX - 1);
        if (bpf_probe_read_user(ev->argv, len, (const void *)start) < 0) {
            flags |= EXEC_ARGV_UNREAD;
            len = 0;
        }
    }
    ev->argv_len = len;
    ev->flags = flags;

    __u64 out = EXEC_FIXED_SIZE + (len & (EXEC_ARGV_MAX - 1));
    if (out > sizeof(struct execve_event))
        out = sizeof(struct execve_event);
    if (bpf_ringbuf_output(&events, ev, out, 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_EXEC);
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(tp_btf_sched_process_exec, struct task_struct *p, pid_t old_pid,
             struct linux_binprm *bprm)
{
    return exec_emit(bprm);
}

// The exec tracepoint's twin where the kernel can preempt a tracing program
// (tracingTwins, #16703): a task preempted inside the tracepoint program
// keeps its per-CPU recursion count raised, and every other exec on that CPU
// meanwhile is skipped. A kprobe runs with preemption off. finalize_exec
// (fs/exec.c, exported) is the last call a binary loader (binfmt_elf,
// elf_fdpic, flat) makes before it returns success, after begin_new_exec
// passed the point of no return. It is handed the binprm the tracepoint is:
// the final image in bprm->file (exec_binprm swapped any #! interpreter in
// before this loader ran), filename and interp, the new mm with argv set up
// (create_elf_tables), the new comm and, after de_thread, the leader's pid.
// Nothing between it and the tracepoint opens a file, so exec_open_ring and
// d_path_stash hold what the tracepoint would read.
SEC("kprobe/finalize_exec")
int BPF_KPROBE(kprobe_finalize_exec, struct linux_binprm *bprm)
{
    return exec_emit(bprm);
}

SEC("kprobe/__arm64_sys_execve")
int BPF_KPROBE(kprobe_execve_arm64, struct pt_regs *regs)
{
    const char *filename = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    emit_execve(filename);
    return 0;
}

SEC("kprobe/__x64_sys_execve")
int BPF_KPROBE(kprobe_execve_x64, struct pt_regs *regs)
{
    const char *filename = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    emit_execve(filename);
    return 0;
}

// ───── unlinkat ────────────────────────────────────────────────────

// stash_fileop keeps the entry-time event for the kretprobe and clears any
// identity a previous mutation of this task left behind (#13423).
static __always_inline void
stash_fileop(struct file_mutation_event *ev)
{
    ev->ret = 0;
    ev->ident_ok = 0;
    __builtin_memset(&ev->ident, 0, sizeof(ev->ident));
    __u64 key = bpf_get_current_pid_tgid();
    bpf_map_delete_elem(&pathop_ident_stash, &key);
    // A full stash (1,024 mutations in flight at once) leaves this one with
    // nothing for the kretprobe to emit: count it as a lost event, so the
    // trace's coverage says a mutation is missing instead of omitting it.
    if (map_op_failed(bpf_map_update_elem(&fileop_stash, &key, ev, BPF_ANY)))
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_STASH);
}

// emit_fileop_ret: at the syscall's return, join the entry-time strings with
// the kernel's verdict and the identity the security_path_* hook recorded,
// and emit. No stash means the entry was not a watched task's.
static __always_inline void
emit_fileop_ret(long ret)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct file_mutation_event *ev = bpf_map_lookup_elem(&fileop_stash, &key);
    if (!ev) {
        // Nothing stashed (a full stash, or not a watched task's call): no
        // identity may outlive the call either.
        bpf_map_delete_elem(&pathop_ident_stash, &key);
        return;
    }
    ev->ret = (__s32)ret;
    struct pathop_ident *id = bpf_map_lookup_elem(&pathop_ident_stash, &key);
    if (id) {
        __builtin_memcpy(&ev->ident, id, sizeof(*id));
        ev->ident_ok = 1;
        bpf_map_delete_elem(&pathop_ident_stash, &key);
    }
    if (bpf_ringbuf_output(&events, ev, sizeof(struct file_mutation_event), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_FILEOP);
    bpf_map_delete_elem(&fileop_stash, &key);
}

static __always_inline void
emit_unlinkat(const char *pathname, __u32 flags)
{
    if (!pathname) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    __u32 z = 0;
    struct file_mutation_event *ev = bpf_map_lookup_elem(&scratch, &z);
    if (!ev) return;

    __builtin_memset(ev, 0, sizeof(struct file_mutation_event) - 2*MAX_PATH);
    fill_hdr(&ev->hdr, EVT_UNLINKAT, cur_pid, cur_tgid);
    ev->mode = 0;
    ev->flags = flags;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    (void)bpf_probe_read_user_str(ev->path,  MAX_PATH, pathname);
    ev->path2[0] = '\0';
    stash_fileop(ev);
}

SEC("kprobe/__arm64_sys_unlinkat")
int BPF_KPROBE(kprobe_unlinkat_arm64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_unlinkat(pathname, flags);
    return 0;
}

SEC("kprobe/__x64_sys_unlinkat")
int BPF_KPROBE(kprobe_unlinkat_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_unlinkat(pathname, flags);
    return 0;
}

// ───── renameat2 ───────────────────────────────────────────────────

static __always_inline void
emit_renameat2(const char *oldpath, const char *newpath, __u32 flags)
{
    if (!oldpath || !newpath) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    __u32 z = 0;
    struct file_mutation_event *ev = bpf_map_lookup_elem(&scratch, &z);
    if (!ev) return;

    __builtin_memset(ev, 0, sizeof(struct file_mutation_event) - 2*MAX_PATH);
    fill_hdr(&ev->hdr, EVT_RENAMEAT, cur_pid, cur_tgid);
    ev->mode = 0;
    ev->flags = flags;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    (void)bpf_probe_read_user_str(ev->path,  MAX_PATH, oldpath);
    (void)bpf_probe_read_user_str(ev->path2, MAX_PATH, newpath);
    stash_fileop(ev);
}

SEC("kprobe/__arm64_sys_renameat2")
int BPF_KPROBE(kprobe_renameat2_arm64, struct pt_regs *regs)
{
    const char *oldpath = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    const char *newpath = (const char *)PT_REGS_PARM4_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM5_CORE_SYSCALL(regs);
    emit_renameat2(oldpath, newpath, flags);
    return 0;
}

SEC("kprobe/__x64_sys_renameat2")
int BPF_KPROBE(kprobe_renameat2_x64, struct pt_regs *regs)
{
    const char *oldpath = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    const char *newpath = (const char *)PT_REGS_PARM4_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM5_CORE_SYSCALL(regs);
    emit_renameat2(oldpath, newpath, flags);
    return 0;
}

// renameat (the older 4-arg syscall). Go's runtime uses SYS_RENAMEAT
// directly via syscall.Renameat — not the libc wrapper that routes
// through renameat2. Without this hook, every Go-built binary went
// silent because `go build` writes to /tmp/go-build*/b001/exe/a.out
// then renameat()-moves it to the final output path; the rename was
// invisible and the binary never landed in products.
SEC("kprobe/__arm64_sys_renameat")
int BPF_KPROBE(kprobe_renameat_arm64, struct pt_regs *regs)
{
    const char *oldpath = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    const char *newpath = (const char *)PT_REGS_PARM4_CORE_SYSCALL(regs);
    emit_renameat2(oldpath, newpath, 0);
    return 0;
}

SEC("kprobe/__x64_sys_renameat")
int BPF_KPROBE(kprobe_renameat_x64, struct pt_regs *regs)
{
    const char *oldpath = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    const char *newpath = (const char *)PT_REGS_PARM4_CORE_SYSCALL(regs);
    emit_renameat2(oldpath, newpath, 0);
    return 0;
}

// ───── linkat ──────────────────────────────────────────────────────
// A hard link gives existing content a new name. Only the new name is read
// here: it is the name the build produced, and security_path_link replaces it
// with the kernel's own (the old name is not needed; the kernel hands the hook
// the dentry it links to). A link outside the workspace is invisible to every
// other recorder: nothing opens it and the temporary it was linked from is
// unlinked (#15640).

static __always_inline void
emit_linkat(const char *newpath, __u32 flags)
{
    if (!newpath) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    __u32 z = 0;
    struct file_mutation_event *ev = bpf_map_lookup_elem(&scratch, &z);
    if (!ev) return;

    __builtin_memset(ev, 0, sizeof(struct file_mutation_event) - 2*MAX_PATH);
    fill_hdr(&ev->hdr, EVT_LINKAT, cur_pid, cur_tgid);
    ev->mode = 0;
    ev->flags = flags;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    (void)bpf_probe_read_user_str(ev->path, MAX_PATH, newpath);
    ev->path2[0] = '\0';
    stash_fileop(ev);
}

// linkat(olddirfd, oldpath, newdirfd, newpath, flags)
SEC("kprobe/__arm64_sys_linkat")
int BPF_KPROBE(kprobe_linkat_arm64, struct pt_regs *regs)
{
    const char *newpath = (const char *)PT_REGS_PARM4_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM5_CORE_SYSCALL(regs);
    emit_linkat(newpath, flags);
    return 0;
}

SEC("kprobe/__x64_sys_linkat")
int BPF_KPROBE(kprobe_linkat_x64, struct pt_regs *regs)
{
    const char *newpath = (const char *)PT_REGS_PARM4_CORE_SYSCALL(regs);
    __u32 flags = (__u32)PT_REGS_PARM5_CORE_SYSCALL(regs);
    emit_linkat(newpath, flags);
    return 0;
}

// link(oldpath, newpath): the legacy spelling glibc still calls on x86_64.
// arm64 has none.
SEC("kprobe/__x64_sys_link")
int BPF_KPROBE(kprobe_link_x64, struct pt_regs *regs)
{
    const char *newpath = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    emit_linkat(newpath, 0);
    return 0;
}

// ───── fchmodat ────────────────────────────────────────────────────

static __always_inline void
emit_fchmodat(const char *pathname, __u32 mode)
{
    if (!pathname) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    __u32 z = 0;
    struct file_mutation_event *ev = bpf_map_lookup_elem(&scratch, &z);
    if (!ev) return;

    __builtin_memset(ev, 0, sizeof(struct file_mutation_event) - 2*MAX_PATH);
    fill_hdr(&ev->hdr, EVT_FCHMODAT, cur_pid, cur_tgid);
    ev->mode = mode;
    ev->flags = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    (void)bpf_probe_read_user_str(ev->path,  MAX_PATH, pathname);
    ev->path2[0] = '\0';
    stash_fileop(ev);
}

SEC("kprobe/__arm64_sys_fchmodat")
int BPF_KPROBE(kprobe_fchmodat_arm64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 mode = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_fchmodat(pathname, mode);
    return 0;
}

SEC("kprobe/__x64_sys_fchmodat")
int BPF_KPROBE(kprobe_fchmodat_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 mode = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_fchmodat(pathname, mode);
    return 0;
}

// fchmodat2(dirfd, pathname, mode, flags): what glibc's fchmodat issues on
// 6.6+ kernels. Same event as fchmodat.
SEC("kprobe/__arm64_sys_fchmodat2")
int BPF_KPROBE(kprobe_fchmodat2_arm64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 mode = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_fchmodat(pathname, mode);
    return 0;
}

SEC("kprobe/__x64_sys_fchmodat2")
int BPF_KPROBE(kprobe_fchmodat2_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u32 mode = (__u32)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_fchmodat(pathname, mode);
    return 0;
}

// The legacy spellings glibc still calls on x86_64: rename(2) (sed -i, mv on
// one filesystem), unlink(2) and rmdir(2) (rm), chmod(2). arm64 has none of
// them. Each records the same event as its *at form.
SEC("kprobe/__x64_sys_rename")
int BPF_KPROBE(kprobe_rename_x64, struct pt_regs *regs)
{
    const char *oldpath = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const char *newpath = (const char *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    emit_renameat2(oldpath, newpath, 0);
    return 0;
}

SEC("kprobe/__x64_sys_unlink")
int BPF_KPROBE(kprobe_unlink_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    emit_unlinkat(pathname, 0);
    return 0;
}

SEC("kprobe/__x64_sys_rmdir")
int BPF_KPROBE(kprobe_rmdir_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    emit_unlinkat(pathname, 0x200 /* AT_REMOVEDIR */);
    return 0;
}

SEC("kprobe/__x64_sys_chmod")
int BPF_KPROBE(kprobe_chmod_x64, struct pt_regs *regs)
{
    const char *pathname = (const char *)PT_REGS_PARM1_CORE_SYSCALL(regs);
    __u32 mode = (__u32)PT_REGS_PARM2_CORE_SYSCALL(regs);
    emit_fchmodat(pathname, mode);
    return 0;
}

// ───── file mutation returns (#13423) ──────────────────────────────
// One kretprobe per mutation syscall: the entry stash plus the kernel's
// verdict and identity become the event.
#define FILEOP_RET(sym, name)                                                  \
    SEC("kretprobe/" sym)                                                      \
    int BPF_KRETPROBE(name, long ret) { emit_fileop_ret(ret); return 0; }

FILEOP_RET("__x64_sys_unlinkat",    kretprobe_unlinkat_x64)
FILEOP_RET("__x64_sys_unlink",      kretprobe_unlink_x64)
FILEOP_RET("__x64_sys_rmdir",       kretprobe_rmdir_x64)
FILEOP_RET("__x64_sys_renameat2",   kretprobe_renameat2_x64)
FILEOP_RET("__x64_sys_renameat",    kretprobe_renameat_x64)
FILEOP_RET("__x64_sys_rename",      kretprobe_rename_x64)
FILEOP_RET("__x64_sys_fchmodat",    kretprobe_fchmodat_x64)
FILEOP_RET("__x64_sys_fchmodat2",   kretprobe_fchmodat2_x64)
FILEOP_RET("__x64_sys_chmod",       kretprobe_chmod_x64)
FILEOP_RET("__x64_sys_linkat",      kretprobe_linkat_x64)
FILEOP_RET("__x64_sys_link",        kretprobe_link_x64)
FILEOP_RET("__arm64_sys_unlinkat",  kretprobe_unlinkat_arm64)
FILEOP_RET("__arm64_sys_renameat2", kretprobe_renameat2_arm64)
FILEOP_RET("__arm64_sys_renameat",  kretprobe_renameat_arm64)
FILEOP_RET("__arm64_sys_fchmodat",  kretprobe_fchmodat_arm64)
FILEOP_RET("__arm64_sys_fchmodat2", kretprobe_fchmodat2_arm64)
FILEOP_RET("__arm64_sys_linkat",    kretprobe_linkat_arm64)

#if defined(__TARGET_ARCH_x86)
// The ia32 table's file mutations (CONFIG_IA32_EMULATION). A 32-bit build's
// unlink, rename, link and chmod reach these entries, never the x64 ones, so
// without them its mutations went unrecorded while the trace claimed the files
// dimension complete (tracecheck exec-indirect, ia32). None has a compat
// entry: their arguments are pointers and ints, read from bx, cx, dx, si, di
// as the ia32 open probes read theirs (IA32_ARG). Best-effort like those.
#define IA32_PTR(regs, r) ((const char *)(unsigned long)IA32_ARG(regs, r))

SEC("kprobe/__ia32_sys_unlink")
int BPF_KPROBE(kprobe_unlink_ia32, struct pt_regs *regs)
{
    emit_unlinkat(IA32_PTR(regs, bx), 0);
    return 0;
}

SEC("kprobe/__ia32_sys_unlinkat")
int BPF_KPROBE(kprobe_unlinkat_ia32, struct pt_regs *regs)
{
    emit_unlinkat(IA32_PTR(regs, cx), IA32_ARG(regs, dx));
    return 0;
}

SEC("kprobe/__ia32_sys_rmdir")
int BPF_KPROBE(kprobe_rmdir_ia32, struct pt_regs *regs)
{
    emit_unlinkat(IA32_PTR(regs, bx), 0x200 /* AT_REMOVEDIR */);
    return 0;
}

SEC("kprobe/__ia32_sys_rename")
int BPF_KPROBE(kprobe_rename_ia32, struct pt_regs *regs)
{
    emit_renameat2(IA32_PTR(regs, bx), IA32_PTR(regs, cx), 0);
    return 0;
}

SEC("kprobe/__ia32_sys_renameat")
int BPF_KPROBE(kprobe_renameat_ia32, struct pt_regs *regs)
{
    emit_renameat2(IA32_PTR(regs, cx), IA32_PTR(regs, si), 0);
    return 0;
}

SEC("kprobe/__ia32_sys_renameat2")
int BPF_KPROBE(kprobe_renameat2_ia32, struct pt_regs *regs)
{
    emit_renameat2(IA32_PTR(regs, cx), IA32_PTR(regs, si), IA32_ARG(regs, di));
    return 0;
}

SEC("kprobe/__ia32_sys_link")
int BPF_KPROBE(kprobe_link_ia32, struct pt_regs *regs)
{
    emit_linkat(IA32_PTR(regs, cx), 0);
    return 0;
}

SEC("kprobe/__ia32_sys_linkat")
int BPF_KPROBE(kprobe_linkat_ia32, struct pt_regs *regs)
{
    emit_linkat(IA32_PTR(regs, si), IA32_ARG(regs, di));
    return 0;
}

SEC("kprobe/__ia32_sys_chmod")
int BPF_KPROBE(kprobe_chmod_ia32, struct pt_regs *regs)
{
    emit_fchmodat(IA32_PTR(regs, bx), IA32_ARG(regs, cx));
    return 0;
}

SEC("kprobe/__ia32_sys_fchmodat")
int BPF_KPROBE(kprobe_fchmodat_ia32, struct pt_regs *regs)
{
    emit_fchmodat(IA32_PTR(regs, cx), IA32_ARG(regs, dx));
    return 0;
}

SEC("kprobe/__ia32_sys_fchmodat2")
int BPF_KPROBE(kprobe_fchmodat2_ia32, struct pt_regs *regs)
{
    emit_fchmodat(IA32_PTR(regs, cx), IA32_ARG(regs, dx));
    return 0;
}

FILEOP_RET("__ia32_sys_unlink",     kretprobe_unlink_ia32)
FILEOP_RET("__ia32_sys_unlinkat",   kretprobe_unlinkat_ia32)
FILEOP_RET("__ia32_sys_rmdir",      kretprobe_rmdir_ia32)
FILEOP_RET("__ia32_sys_rename",     kretprobe_rename_ia32)
FILEOP_RET("__ia32_sys_renameat",   kretprobe_renameat_ia32)
FILEOP_RET("__ia32_sys_renameat2",  kretprobe_renameat2_ia32)
FILEOP_RET("__ia32_sys_link",       kretprobe_link_ia32)
FILEOP_RET("__ia32_sys_linkat",     kretprobe_linkat_ia32)
FILEOP_RET("__ia32_sys_chmod",      kretprobe_chmod_ia32)
FILEOP_RET("__ia32_sys_fchmodat",   kretprobe_fchmodat_ia32)
FILEOP_RET("__ia32_sys_fchmodat2",  kretprobe_fchmodat2_ia32)
#endif // __TARGET_ARCH_x86

// ───── kernel-resolved names: fentry/security_path_* (#13423) ──────
// The kernel calls these LSM hooks once it has walked the user's path
// itself. The dentries name what it will act on; the parent directory's
// inode identity plus the last component is what userspace checks its own
// resolution of the user string against. bpf_d_path is not allowlisted on
// these functions, so the full path is not available here; the identity is.

static __always_inline void
ident_dir(const struct path *dir, __u64 *ino, __u32 *dev)
{
    struct dentry *d = BPF_CORE_READ(dir, dentry);
    if (!d) return;
    struct inode *in = BPF_CORE_READ(d, d_inode);
    if (!in) return;
    *ino = BPF_CORE_READ(in, i_ino);
    *dev = (__u32)BPF_CORE_READ(in, i_sb, s_dev);
}

static __always_inline void
ident_dentry(struct dentry *d, __u64 *ino, __u32 *dev, char *name)
{
    if (!d) return;
    struct inode *in = BPF_CORE_READ(d, d_inode);
    if (in) {
        *ino = BPF_CORE_READ(in, i_ino);
        *dev = (__u32)BPF_CORE_READ(in, i_sb, s_dev);
    }
    const unsigned char *n = BPF_CORE_READ(d, d_name.name);
    if (n) (void)bpf_probe_read_kernel_str(name, NAME_LEN, n);
}

static __always_inline struct pathop_ident *
pathop_ident_begin(__u32 kind)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return NULL;
    // Only a mutation one of our kprobes stashed is ever joined with an
    // identity. security_path_chmod also runs for fchmod(2), and the other
    // hooks for kernel paths no kprobe here pairs; an identity stored for
    // them would never be consumed, and 1,024 such tasks would fill the
    // stash and leave every later mutation unverified (review of #13510).
    __u64 key = bpf_get_current_pid_tgid();
    if (!bpf_map_lookup_elem(&fileop_stash, &key)) return NULL;
    __u32 z = 0;
    struct pathop_ident *id = bpf_map_lookup_elem(&pathop_ident_scratch, &z);
    if (!id) return NULL;
    __builtin_memset(id, 0, sizeof(*id));
    id->kind = kind;
    return id;
}

static __always_inline void
pathop_ident_commit(struct pathop_ident *id)
{
    __u64 key = bpf_get_current_pid_tgid();
    bpf_map_update_elem(&pathop_ident_stash, &key, id, BPF_ANY);
}

// ───── the kernel's own name of a mutation's object (#13623) ───────
// The identity above was checked in userspace by a stat made after the
// event was consumed, and a tracee that swapped directories in between got
// a wrong name through. kname_walk names the object here, inside the hook,
// the way d_path does: up d_parent to the mount's root, across to the
// mount point, until the calling task's root. bpf_d_path is not allowed on
// security_path_*, so the walk is written out. Its result replaces the user
// string in the stashed event and sets a KNAME_* bit; a walk that cannot be
// completed or shown consistent leaves the bit clear, and userspace does not
// record that name (it never falls back to a stat).
//
// Consistency: d_path holds rename_lock; a BPF program cannot. Every
// sequence below is read the way a kernel seqcount reader reads it, with a
// load barrier (kname_fence) after the first read and before the re-read;
// without one arm64 may reorder the loads and equal values prove nothing.
// Each named
// dentry's d_seq is read before its parent and name and read again once,
// after the mutation's last walk (kname_holds). __d_move bumps d_seq on
// every dentry it renames or moves,
// so an even, unchanged value on every one says no name or parent in the
// chain changed between its first read and the end: the names were all true
// at the moment the last one was read. A walk that crosses a mount reads the
// kernel's mount_lock sequence before and after, as d_path does: every
// change to a mount's parent or mount point is made with it held for write,
// so an even, unchanged value says the topology was not changing while it was
// read. Its address comes from /proc/kallsyms (kname_cfg_map); without it no
// walk that crosses a mount is proven. The task's root (dentry and mount,
// two words a sibling sharing the fs_struct can change with chroot) is read
// under fs->seq, which set_fs_root holds for write, and must be unchanged at
// the end, so the walk never stops at a root pair that never existed. Too
// deep (KNAME_DEPTH steps), a name
// longer than NAME_MAX, an unhashed (unlinked) or disconnected dentry, or a
// chain that reaches the namespace's root without passing the task's root
// (an object outside a chroot) fails: d_path would name the first
// "(deleted)" and the last unreachable. The open stash alone takes d_path's
// name for an unlinked leaf (leaf_ok), " (deleted)" included.

#define KNAME_PATH  1 // path holds the kernel's name of the source / target (link: the new name)
#define KNAME_PATH2 2 // path2 holds the kernel's name of the rename destination
#define KNAME_DEPTH 64
// Step records kept for one mutation: both walks of a rename, so that every
// dentry and mount either walk read is checked once, after the last walk.
#define KNAME_STEPS (2 * KNAME_DEPTH)

// Only the fields the walk reads, matched to the running kernel's types by
// name (CO-RE); the committed headers are reduced to the fields the rest of
// the program uses.
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
struct seqcount___kname { unsigned int sequence; };
struct seqcount_spinlock___kname { struct seqcount___kname seqcount; };
struct qstr___kname {
    union {
        struct { __u32 hash; __u32 len; };
        __u64 hash_len;
    };
    const unsigned char *name;
};
struct hlist_bl_node___kname { void *next; void **pprev; };
struct dentry_operations___kname { void *d_dname; };
struct dentry___kname {
    struct seqcount_spinlock___kname d_seq;
    struct hlist_bl_node___kname d_hash;
    struct dentry___kname *d_parent;
    struct qstr___kname d_name;
    const struct dentry_operations___kname *d_op;
};
struct vfsmount___kname { struct dentry___kname *mnt_root; };
struct mount___kname {
    struct mount___kname *mnt_parent;
    struct dentry___kname *mnt_mountpoint;
    struct vfsmount___kname mnt;
};
struct path___kname { struct vfsmount___kname *mnt; struct dentry___kname *dentry; };
struct fs_struct___kname { struct seqcount_spinlock___kname seq; struct path___kname root; };
// fs->seq has two layouts: a seqcount_spinlock_t beside a separate lock, and,
// on later kernels (7.0 on the buildbox), a seqlock_t that wraps the
// seqcount_spinlock_t. Each read of its sequence is guarded by an existence
// check of that layout's access, so the one the running kernel lacks is a
// dead branch the verifier drops instead of a poisoned load that rejects the
// whole object. A kernel with neither layout proves no name (kname_snap).
struct seqlock___kname { struct seqcount_spinlock___kname seqcount; };
struct fs_struct___kname_sl { struct seqlock___kname seq; };
struct task_struct___kname { struct fs_struct___kname *fs; };
#pragma clang attribute pop

// The walk's state lives here, not in registers, and is read back through
// volatile loads: the verifier then knows nothing of its values, so the two
// kinds of step (a name, a mount crossing) reach the next iteration in the
// same state and are explored once, not 2^KNAME_DEPTH times.
struct kname_scratch {
    char  buf[2 * MAX_PATH]; // built back to front, ending at buf[MAX_PATH-1]
    __u64 ptr[KNAME_STEPS];  // a named dentry, or a crossed mount | 1
    __u64 val[KNAME_STEPS];  // its d_seq, or the mount's mount point
    __u64 par[KNAME_STEPS];  // a crossed mount's parent mount
    __u64 d, vmnt, m;        // the step's dentry, its vfsmount and mount
    __u32 off, n, done;      // buf start, steps of this mutation, walk reached the root
    // One snapshot per mutation, shared by all its walks (kname_snap): the
    // caller's root and fs->seq, and mount_lock's sequence.
    __u64 fs, root_d, root_m;
    __u32 fseq, mseq, mseq_ok;
    __u32 crossed;           // some walk of this mutation crossed a mount
    // leaf_ok: the next step may name an unhashed (unlinked) dentry; only the
    // open stash sets it, for its walk's first step, and only for a leaf it
    // has already found unlinked.
    __u32 leaf_ok;
    __u64 fence, fenced;     // kname_fence's atomic target and its fetched value
};
#define KV(x) (*(volatile typeof(x) *)&(x))

// kname_fence is the smp_rmb a seqcount reader puts between a sequence load
// and the loads it protects, and between those loads and the re-read
// (#14230). Every load it orders is inside a bpf_probe_read_kernel call, and
// the compiler keeps calls in order. x86's TSO keeps the loads in order too,
// so there it is empty and the x86 object's instructions are unchanged.
// arm64 reorders loads, and BPF has no plain load barrier, so there it is an
// atomic fetch-add on the scratch map. The arm64 JIT emits a fetching BPF_ADD
// as LDADDAL (with LSE) or as an LDXR/STLXR loop ended by DMB ISH, the same
// two sequences as the kernel's fully ordered atomic64_fetch_add. A
// non-fetching add would be STADD, which orders nothing, so the fetched value
// is stored (volatile) to keep the BPF_FETCH. It needs -mcpu=v3 (Makefile,
// arm64 object only) and Linux 5.12; arm64 fentry already needs 6.0.
static __always_inline void
kname_fence(struct kname_scratch *s)
{
#if defined(__TARGET_ARCH_arm64)
    KV(s->fenced) = __sync_fetch_and_add(&s->fence, 1);
#else
    (void)s;
#endif
}

// One scratch per walking program (KNAME_SLOT_*). A trampoline program runs
// with migration disabled but preemption on: a task preempted halfway through
// a walk keeps its scratch, and a different program walking on the same CPU
// in the meantime would overwrite it, and the first walk would then check
// and record the second's dentries as its own name. A program never runs
// twice at once on one CPU (its recursion guard skips the second), so a slot
// of its own is never shared.
#define KNAME_SLOT_RENAME 0
#define KNAME_SLOT_UNLINK 1
#define KNAME_SLOT_RMDIR  2
#define KNAME_SLOT_CHMOD  3
#define KNAME_SLOT_LINK   4
#define KNAME_SLOT_OPEN   5
#define KNAME_SLOTS       6
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, KNAME_SLOTS);
    __type(key, __u32);
    __type(value, struct kname_scratch);
} kname_buf SEC(".maps");

// The kernel's mount_lock (a seqlock_t, whose first word is its sequence),
// written by the consumer from /proc/kallsyms after load. Zero when the
// symbol could not be read (no CAP_SYSLOG, kptr_restrict): then no walk that
// crosses a mount is proven.
struct kname_cfg {
    __u64 mount_lock;
    __u64 simple_dname; // the function d_path calls for alloc_file_pseudo files
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct kname_cfg);
} kname_cfg_map SEC(".maps");

// kname_mount_seq reads mount_lock's sequence into seq; 0 when it cannot.
static __always_inline int
kname_mount_seq(__u32 *seq)
{
    __u32 z = 0;
    struct kname_cfg *c = bpf_map_lookup_elem(&kname_cfg_map, &z);
    if (!c || !c->mount_lock) return 0;
    return bpf_probe_read_kernel(seq, sizeof(*seq), (const void *)c->mount_lock) == 0;
}

static __always_inline struct vfsmount___kname *
kname_vfsmount(struct mount___kname *m)
{
    return (void *)m + bpf_core_field_offset(struct mount___kname, mnt);
}

// kname_snap takes, once per mutation, the caller's root under fs->seq and
// mount_lock's sequence; every walk of that mutation stops at that one root,
// and kname_holds checks after the last walk that neither sequence moved. A
// rename's two names therefore describe one root, never one each.
static __always_inline struct kname_scratch *
kname_snap(__u32 slot)
{
    if (!bpf_core_field_exists(struct dentry___kname, d_seq)) return NULL;
    struct kname_scratch *s = bpf_map_lookup_elem(&kname_buf, &slot);
    if (!s) return NULL;
    struct task_struct___kname *task = (void *)bpf_get_current_task();
    struct fs_struct___kname *fs = BPF_CORE_READ(task, fs);
    if (!fs) return NULL;
    __u32 fseq;
    if (bpf_core_field_exists(struct fs_struct___kname, seq.seqcount.sequence))
        fseq = BPF_CORE_READ(fs, seq.seqcount.sequence);
    else if (bpf_core_field_exists(struct fs_struct___kname_sl, seq.seqcount.seqcount.sequence))
        fseq = BPF_CORE_READ((struct fs_struct___kname_sl *)fs, seq.seqcount.seqcount.sequence);
    else
        return NULL; // an fs_struct layout this walk does not know: counted unverified
    if (fseq & 1) return NULL; // the root is being changed right now
    kname_fence(s); // fs->seq before the root it guards
    struct dentry___kname *root_d = BPF_CORE_READ(fs, root.dentry);
    struct vfsmount___kname *root_m = BPF_CORE_READ(fs, root.mnt);
    if (!root_d || !root_m) return NULL;
    __u32 mseq = 0;
    int mseq_ok = kname_mount_seq(&mseq) && !(mseq & 1);
    kname_fence(s); // mount_lock before every mount the walks read
    KV(s->fs) = (__u64)fs;
    KV(s->fseq) = fseq;
    KV(s->root_d) = (__u64)root_d;
    KV(s->root_m) = (__u64)root_m;
    KV(s->mseq) = mseq;
    KV(s->mseq_ok) = mseq_ok;
    KV(s->crossed) = 0;
    KV(s->leaf_ok) = 0;
    KV(s->n) = 0;
    return s;
}

// kname_holds reports whether the whole snapshot was still current after the
// last walk: every dentry either walk named still has the d_seq it was read
// under, every crossed mount still has its parent and mount point, no chroot
// (fs->seq) and, if any walk crossed a mount, no topology change
// (mount_lock). It is the only place a walk's reads are validated, so the
// names of a rename are true at one moment together, not each at its own.
static __always_inline int
kname_holds(struct kname_scratch *s)
{
    kname_fence(s); // every walk's reads before any sequence is re-read
    __u32 steps = KV(s->n);
    for (int i = 0; i < KNAME_STEPS; i++) {
        if (i >= steps) break;
        __u64 p = s->ptr[i], v = s->val[i];
        if (p & 1) {
            struct mount___kname *mp = (void *)(p & ~1ULL);
            if ((__u64)BPF_CORE_READ(mp, mnt_mountpoint) != v) return 0;
            if ((__u64)BPF_CORE_READ(mp, mnt_parent) != s->par[i]) return 0;
        } else {
            struct dentry___kname *dp = (void *)p;
            if (BPF_CORE_READ(dp, d_seq.seqcount.sequence) != (__u32)v) return 0;
        }
    }
    if (KV(s->crossed)) {
        __u32 mseq2 = 0;
        if (!kname_mount_seq(&mseq2) || mseq2 != KV(s->mseq)) return 0;
    }
    struct fs_struct___kname *fs = (void *)KV(s->fs);
    if (bpf_core_field_exists(struct fs_struct___kname, seq.seqcount.sequence))
        return BPF_CORE_READ(fs, seq.seqcount.sequence) == KV(s->fseq);
    if (bpf_core_field_exists(struct fs_struct___kname_sl, seq.seqcount.seqcount.sequence))
        return BPF_CORE_READ((struct fs_struct___kname_sl *)fs, seq.seqcount.seqcount.sequence) == KV(s->fseq);
    return 0;
}

// kname_walk_step is one step of a walk (a name or a mount crossing). It
// returns 1 when the walk is over (reached the root, or cannot go on) and 0
// to take another step. All its state lives in the scratch map, so it is the
// same function whether the 64 steps are an unrolled loop or the callback of
// bpf_loop: the verifier then walks this body once instead of once per step
// and path (the four security_path hooks cost 86,000 to 224,000 verified
// instructions with the loop in line, about 150 ms of every traced step's
// startup on 7.0).
static __always_inline int
kname_walk_step(struct kname_scratch *s)
{
    struct dentry___kname *root_d = (void *)KV(s->root_d);
    struct vfsmount___kname *root_m = (void *)KV(s->root_m);
    int mseq_ok = KV(s->mseq_ok);
    struct dentry___kname *cd = (void *)KV(s->d);
    struct vfsmount___kname *cv = (void *)KV(s->vmnt);
    struct mount___kname *cm = (void *)KV(s->m);
    __u32 off = KV(s->off);
    if (KV(s->n) >= KNAME_STEPS) return 1; // no room to record this step for kname_holds
    // A second load, masked: the compiler cannot drop the mask as implied
    // by the comparison above, and the verifier needs it as the bound.
    __u32 n = KV(s->n) & (KNAME_STEPS - 1);
    __u32 leaf_ok = KV(s->leaf_ok);
    KV(s->leaf_ok) = 0; // the first step only
    if (cd == root_d && cv == root_m) {
        KV(s->done) = 1;
        return 1;
    }
    if (cd == BPF_CORE_READ(cv, mnt_root)) {
        struct mount___kname *parent = BPF_CORE_READ(cm, mnt_parent);
        if (!parent || parent == cm) return 1; // the namespace's root, not the task's
        if (!mseq_ok) return 1; // the topology cannot be shown stable
        KV(s->crossed) = 1;
        struct dentry___kname *mp = BPF_CORE_READ(cm, mnt_mountpoint);
        s->ptr[n] = (__u64)cm | 1;
        s->val[n] = (__u64)mp;
        s->par[n] = (__u64)parent;
        KV(s->n) = n + 1;
        KV(s->d) = (__u64)mp;
        KV(s->m) = (__u64)parent;
        KV(s->vmnt) = (__u64)kname_vfsmount(parent);
        return 0;
    }
    __u32 seq = BPF_CORE_READ(cd, d_seq.seqcount.sequence);
    if (seq & 1) return 1; // being renamed right now
    kname_fence(s); // d_seq before the name and parent it guards
    if (!BPF_CORE_READ(cd, d_hash.pprev)) {
        // Unlinked: no name reaches it. d_path names the object the way it
        // was last linked, with " (deleted)" after it; the open stash wants
        // that name for its leaf (an O_TMPFILE's "#ino", an unlinked file).
        if (!leaf_ok) return 1;
    }
    struct dentry___kname *parent = BPF_CORE_READ(cd, d_parent);
    if (!parent || parent == cd) return 1; // disconnected
    __u32 len = BPF_CORE_READ(cd, d_name.len);
    const unsigned char *name = BPF_CORE_READ(cd, d_name.name);
    if (len == 0 || len > 255 || off < len + 1) return 1;
    off -= len;
    if (bpf_probe_read_kernel(&s->buf[off & (MAX_PATH - 1)], len & 255, name) < 0) return 1;
    off -= 1;
    s->buf[off & (MAX_PATH - 1)] = '/';
    s->ptr[n] = (__u64)cd;
    s->val[n] = seq;
    KV(s->n) = n + 1;
    KV(s->off) = off;
    KV(s->d) = (__u64)parent;
    return 0;
}

// The bpf_loop callback of kname_walk_step. A real function (its address is
// taken), so the verifier checks the body once per program. bpf_loop's context
// must point at the stack, which the scratch (a map value) does not, so the
// context is the caller's slot number and the callback finds the scratch
// itself: the same per-CPU entry the walk's caller holds, because a BPF
// program does not migrate between CPUs while it runs.
static __attribute__((noinline)) long
kname_walk_cb(__u32 idx, void *ctx)
{
    (void)idx;
    __u32 slot = *(__u32 *)ctx;
    struct kname_scratch *s = bpf_map_lookup_elem(&kname_buf, &slot);
    if (!s) return 1;
    return kname_walk_step(s);
}

// kname_walk writes the name of dentry d on mount vmnt, as the calling task
// sees it from the snapshot's root, into dst, and appends every dentry and
// mount it read to the snapshot's step records. It returns 1 for a complete
// walk; nothing it read is trusted until kname_holds, after the last walk.
// With via_loop the steps run under bpf_loop (Linux 5.17+, chosen at load
// time: the hooks come in two copies and userspace keeps the one the kernel
// can load), otherwise as an unrolled loop of the same step.
static __always_inline int
kname_walk(struct kname_scratch *s, struct dentry___kname *d, struct vfsmount___kname *vmnt, char *dst,
           __u32 dst_size, int via_loop, __u32 slot)
{
    if (!d || !vmnt) return 0;
    KV(s->d) = (__u64)d;
    KV(s->vmnt) = (__u64)vmnt;
    KV(s->m) = (__u64)vmnt - bpf_core_field_offset(struct mount___kname, mnt);
    KV(s->off) = MAX_PATH - 1;
    KV(s->done) = 0;
    s->buf[MAX_PATH - 1] = '\0';
    if (via_loop) {
        __u32 sl = slot;
        bpf_loop(KNAME_DEPTH, kname_walk_cb, &sl, 0);
    } else {
        for (int i = 0; i < KNAME_DEPTH; i++) {
            if (kname_walk_step(s)) break;
        }
    }
    if (!KV(s->done)) return 0;
    __u32 off = KV(s->off) & (MAX_PATH - 1);
    if (off == MAX_PATH - 1) { // the task's root itself
        off -= 1;
        s->buf[off] = '/';
    }
    // A name longer than dst holds is no name: never a truncated one.
    if (MAX_PATH - off > dst_size) return 0;
    long n = bpf_probe_read_kernel_str(dst, dst_size, &s->buf[off & (MAX_PATH - 1)]);
    return n > 0 ? (int)n : 0;
}

// kname_record names the stashed mutation with the kernel's walks, under one
// snapshot: path (KNAME_PATH) from dentry d on the mount of dir and, for a
// rename, path2 (KNAME_PATH2) from d2 on the mount of dir2. Both bits are
// cleared first, so a retried lookup (ESTALE) never keeps a name an earlier
// attempt walked, and neither is set unless the snapshot held to the end.
static __always_inline void
kname_record(struct dentry *d, const struct path *dir, struct dentry *d2, const struct path *dir2, int via_loop,
             __u32 slot)
{
    __u64 key = bpf_get_current_pid_tgid();
    struct file_mutation_event *ev = bpf_map_lookup_elem(&fileop_stash, &key);
    if (!ev) return;
    ev->kname &= ~(KNAME_PATH | KNAME_PATH2);
    struct kname_scratch *s = kname_snap(slot);
    if (!s) return;
    __u32 bits = 0;
    struct vfsmount___kname *vmnt = BPF_CORE_READ((struct path___kname *)dir, mnt);
    if (kname_walk(s, (struct dentry___kname *)d, vmnt, ev->path, MAX_PATH, via_loop, slot))
        bits |= KNAME_PATH;
    if (d2) {
        struct vfsmount___kname *vmnt2 = BPF_CORE_READ((struct path___kname *)dir2, mnt);
        if (kname_walk(s, (struct dentry___kname *)d2, vmnt2, ev->path2, MAX_PATH, via_loop, slot))
            bits |= KNAME_PATH2;
    }
    if (bits && kname_holds(s))
        ev->kname |= bits;
}

// The five hooks come in two copies of the same body: the _bl copy walks
// under bpf_loop and loads on Linux 5.17+, the other keeps the loop in line
// for older kernels. Userspace keeps one (ebpf.selectKnameVariant), so a
// kernel loads exactly the hooks it can, never fewer.
static __always_inline int
path_rename_hook(const struct path *old_dir, struct dentry *old_dentry,
                 const struct path *new_dir, struct dentry *new_dentry, int via_loop)
{
    struct pathop_ident *id = pathop_ident_begin(PATHOP_RENAME);
    if (!id) return 0;
    ident_dir(old_dir, &id->old_dir_ino, &id->old_dir_dev);
    ident_dir(new_dir, &id->new_dir_ino, &id->new_dir_dev);
    ident_dentry(old_dentry, &id->obj_ino, &id->obj_dev, id->old_name);
    __u64 unused_ino = 0; __u32 unused_dev = 0;
    ident_dentry(new_dentry, &unused_ino, &unused_dev, id->new_name);
    pathop_ident_commit(id);
    kname_record(old_dentry, old_dir, new_dentry, new_dir, via_loop, KNAME_SLOT_RENAME);
    return 0;
}

static __always_inline int
path_unlink_hook(const struct path *dir, struct dentry *dentry, int via_loop, __u32 slot)
{
    struct pathop_ident *id = pathop_ident_begin(PATHOP_UNLINK);
    if (!id) return 0;
    ident_dir(dir, &id->old_dir_ino, &id->old_dir_dev);
    ident_dentry(dentry, &id->obj_ino, &id->obj_dev, id->old_name);
    pathop_ident_commit(id);
    kname_record(dentry, dir, NULL, NULL, via_loop, slot);
    return 0;
}

// security_path_link(old_dentry, new_dir, new_dentry): the kernel has walked
// both names and is about to make the link. Only the new name is walked and
// reported (as path, KNAME_PATH): the old dentry is the file being linked, so
// what is recorded about it is its type, which userspace needs because link(2)
// does not follow a symlink source and the new name can then be a symlink,
// which is a name, not content the build produced. The source and the new
// name are on one mount (the kernel refuses a link across mounts), so the new
// name's walk uses new_dir's mount.
static __always_inline int
path_link_hook(struct dentry *old_dentry, const struct path *new_dir,
               struct dentry *new_dentry, int via_loop)
{
    struct pathop_ident *id = pathop_ident_begin(PATHOP_LINK);
    if (!id) return 0;
    ident_dir(new_dir, &id->new_dir_ino, &id->new_dir_dev);
    ident_dentry(old_dentry, &id->obj_ino, &id->obj_dev, id->old_name);
    __u64 unused_ino = 0; __u32 unused_dev = 0;
    ident_dentry(new_dentry, &unused_ino, &unused_dev, id->new_name);
    pathop_ident_commit(id);
    __u64 key = bpf_get_current_pid_tgid();
    struct file_mutation_event *ev = bpf_map_lookup_elem(&fileop_stash, &key);
    if (ev) {
        struct inode *in = BPF_CORE_READ(old_dentry, d_inode);
        if (in) ev->mode = (__u32)BPF_CORE_READ(in, i_mode);
    }
    kname_record(new_dentry, new_dir, NULL, NULL, via_loop, KNAME_SLOT_LINK);
    return 0;
}

static __always_inline int
path_chmod_hook(const struct path *path, int via_loop)
{
    struct pathop_ident *id = pathop_ident_begin(PATHOP_CHMOD);
    if (!id) return 0;
    struct dentry *d = BPF_CORE_READ(path, dentry);
    if (d) {
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        struct inode *pin = BPF_CORE_READ(parent, d_inode);
        if (pin) {
            id->old_dir_ino = BPF_CORE_READ(pin, i_ino);
            id->old_dir_dev = (__u32)BPF_CORE_READ(pin, i_sb, s_dev);
        }
        ident_dentry(d, &id->obj_ino, &id->obj_dev, id->old_name);
    }
    pathop_ident_commit(id);
    kname_record(d, path, NULL, NULL, via_loop, KNAME_SLOT_CHMOD);
    return 0;
}

SEC("fentry/security_path_rename")
int BPF_PROG(fentry_security_path_rename, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    return path_rename_hook(old_dir, old_dentry, new_dir, new_dentry, 0);
}

SEC("fentry/security_path_rename")
int BPF_PROG(fentry_security_path_rename_bl, const struct path *old_dir, struct dentry *old_dentry,
             const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
    return path_rename_hook(old_dir, old_dentry, new_dir, new_dentry, 1);
}

SEC("fentry/security_path_unlink")
int BPF_PROG(fentry_security_path_unlink, const struct path *dir, struct dentry *dentry)
{
    return path_unlink_hook(dir, dentry, 0, KNAME_SLOT_UNLINK);
}

SEC("fentry/security_path_unlink")
int BPF_PROG(fentry_security_path_unlink_bl, const struct path *dir, struct dentry *dentry)
{
    return path_unlink_hook(dir, dentry, 1, KNAME_SLOT_UNLINK);
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(fentry_security_path_rmdir, const struct path *dir, struct dentry *dentry)
{
    return path_unlink_hook(dir, dentry, 0, KNAME_SLOT_RMDIR);
}

SEC("fentry/security_path_rmdir")
int BPF_PROG(fentry_security_path_rmdir_bl, const struct path *dir, struct dentry *dentry)
{
    return path_unlink_hook(dir, dentry, 1, KNAME_SLOT_RMDIR);
}

SEC("fentry/security_path_chmod")
int BPF_PROG(fentry_security_path_chmod, const struct path *path, umode_t mode)
{
    return path_chmod_hook(path, 0);
}

SEC("fentry/security_path_chmod")
int BPF_PROG(fentry_security_path_chmod_bl, const struct path *path, umode_t mode)
{
    return path_chmod_hook(path, 1);
}

SEC("fentry/security_path_link")
int BPF_PROG(fentry_security_path_link, struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry)
{
    return path_link_hook(old_dentry, new_dir, new_dentry, 0);
}

SEC("fentry/security_path_link")
int BPF_PROG(fentry_security_path_link_bl, struct dentry *old_dentry, const struct path *new_dir,
             struct dentry *new_dentry)
{
    return path_link_hook(old_dentry, new_dir, new_dentry, 1);
}

// ───── security events (memfd_create, ptrace, mount, mprotect, etc.) ─

static __always_inline void
emit_security(__u32 syscall_nr,
              __u64 arg0, __u64 arg1, __u64 arg2, __u64 arg3)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct security_event ev = {};
    fill_hdr(&ev.hdr, EVT_SECURITY, cur_pid, cur_tgid);
    ev.syscall_nr = syscall_nr;
    ev.args[0] = arg0;
    ev.args[1] = arg1;
    ev.args[2] = arg2;
    ev.args[3] = arg3;
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_OTHER);
}

// Cilock-internal event tags. Userspace dispatches on these (not on
// raw kernel syscall numbers, which differ across architectures and
// would alias on a uint32 switch). Each value below is a stable
// internal contract between this file and openat_consumer.go.
#define CILOCK_SEC_PTRACE        100
#define CILOCK_SEC_MEMFD_CREATE  101
#define CILOCK_SEC_MOUNT         102
#define CILOCK_SEC_MPROTECT      103
#define CILOCK_SEC_PRCTL         104
#define CILOCK_SEC_SETSID        105
#define CILOCK_SEC_SETNS         106
#define CILOCK_SEC_INIT_MODULE   107
#define CILOCK_SEC_FINIT_MODULE  108
#define CILOCK_SEC_CLONE         109
#define CILOCK_SEC_CLONE3        110
#define CILOCK_SEC_DUP2          111
#define CILOCK_SEC_DUP3          112
// Zero-copy / mmap content-bypass syscalls. These transfer file
// bytes without firing our read kprobe (which means read-tap can't
// see the bytes). Flag them via SECURITY events so the verifier
// knows the attestation may have content gaps for files touched
// via these paths. Full content capture requires hooks at the
// vfs_copy_file_range / do_splice / filemap_map_pages level —
// tracked separately. These syscall-entry hooks are the minimum
// adversarial coverage so the gap is at least VISIBLE.
#define CILOCK_SEC_COPY_FILE_RANGE 113
#define CILOCK_SEC_SPLICE          114
#define CILOCK_SEC_SENDFILE        115
#define CILOCK_SEC_MMAP            116
#define CILOCK_SEC_WRITE_PERM      117
#define CILOCK_SEC_WROTE           118

// xfer_ident_of reads the file the current task's descriptor fd holds.
static __always_inline void
xfer_ident_of(struct xfer_ident *id, __s64 fd)
{
    if (fd < 0 || fd > 0x7fffffff) return;
    struct file *file = current_fd_file(bpf_get_current_task_btf(), (int)fd);
    if (!file) return;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return;
    id->ino = (__u64)BPF_CORE_READ(inode, i_ino);
    id->dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
    id->gen = (__u32)BPF_CORE_READ(inode, i_generation);
}

// emit_security_xfer emits a transfer's security_xfer_event.
//
// Known residual race (accepted, same bound as emit_write, #17092): both
// descriptors are sampled here, at syscall entry, before the kernel's own
// fdget takes its file references. A concurrent dup2 from another thread in
// that window can replace a descriptor, and the transfer is then attributed
// to the file sampled here instead of the one the kernel used. This is
// strictly narrower than naming each side by the (pid, fd) pair's last open,
// which any earlier close, dup2 or inheritance misnames. Capturing the
// identities from the kernel's own references (security_file_permission plus
// a stash emitted at return) is the follow-up.
static __always_inline void
emit_security_xfer(__u32 syscall_nr, __u64 arg0, __u64 arg1, __u64 arg2,
                   __u64 arg3, __s64 fd_in, __s64 fd_out)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct security_xfer_event ev = {};
    fill_hdr(&ev.hdr, EVT_SECURITY, cur_pid, cur_tgid);
    ev.syscall_nr = syscall_nr;
    ev.args[0] = arg0;
    ev.args[1] = arg1;
    ev.args[2] = arg2;
    ev.args[3] = arg3;
    xfer_ident_of(&ev.src, fd_in);
    xfer_ident_of(&ev.dst, fd_out);
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_OTHER);
}

// Note: PT_REGS_PARMn_CORE_SYSCALL reads syscall args 1-based; the
// emit_security helper takes arg0..arg3 in 0-based order.
#define DEFINE_SECURITY_KPROBE(name, sym, syscall_nr)                          \
    SEC("kprobe/" sym)                                                         \
    int BPF_KPROBE(kprobe_##name, struct pt_regs *regs)                        \
    {                                                                          \
        __u64 a0 = (__u64)PT_REGS_PARM1_CORE_SYSCALL(regs);                    \
        __u64 a1 = (__u64)PT_REGS_PARM2_CORE_SYSCALL(regs);                    \
        __u64 a2 = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);                    \
        __u64 a3 = (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs);                    \
        emit_security(syscall_nr, a0, a1, a2, a3);                             \
        return 0;                                                              \
    }

// A transfer names its source and destination descriptors among a0..a3:
// copy_file_range and splice are (fd_in, off_in, fd_out, off_out), sendfile
// is (out_fd, in_fd, offset, count).
#define DEFINE_XFER_KPROBE(name, sym, syscall_nr, fd_in, fd_out)               \
    SEC("kprobe/" sym)                                                         \
    int BPF_KPROBE(kprobe_##name, struct pt_regs *regs)                        \
    {                                                                          \
        __u64 a0 = (__u64)PT_REGS_PARM1_CORE_SYSCALL(regs);                    \
        __u64 a1 = (__u64)PT_REGS_PARM2_CORE_SYSCALL(regs);                    \
        __u64 a2 = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);                    \
        __u64 a3 = (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs);                    \
        emit_security_xfer(syscall_nr, a0, a1, a2, a3,                        \
                           (__s64)(int)(fd_in), (__s64)(int)(fd_out));         \
        return 0;                                                              \
    }

// arm64 set
DEFINE_SECURITY_KPROBE(ptrace_arm64,       "__arm64_sys_ptrace",       CILOCK_SEC_PTRACE)
DEFINE_SECURITY_KPROBE(memfd_create_arm64, "__arm64_sys_memfd_create", CILOCK_SEC_MEMFD_CREATE)
DEFINE_SECURITY_KPROBE(mount_arm64,        "__arm64_sys_mount",        CILOCK_SEC_MOUNT)
DEFINE_SECURITY_KPROBE(mprotect_arm64,     "__arm64_sys_mprotect",     CILOCK_SEC_MPROTECT)
// prctl uses a CUSTOM handler (not DEFINE_SECURITY_KPROBE) so it can run the
// namespace-agnostic root bootstrap BEFORE the watched-filter, in addition to
// the normal security observation. Same program name (kprobe_prctl_arm64), so
// the userspace attach list (archKprobeNames) is unchanged.
SEC("kprobe/__arm64_sys_prctl")
int BPF_KPROBE(kprobe_prctl_arm64, struct pt_regs *regs)
{
    __u64 a0 = (__u64)PT_REGS_PARM1_CORE_SYSCALL(regs);
    __u64 a1 = (__u64)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u64 a2 = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);
    __u64 a3 = (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs);
    // The authenticated bootstrap sentinel carries the secret nonce; drop it
    // from the trace so it never enters signed (and must stay deterministic)
    // evidence. Every other prctl is recorded normally.
    if (cilock_sentinel_bootstrap(a0, a1))
        return 0;
    emit_security(CILOCK_SEC_PRCTL, a0, a1, a2, a3);
    return 0;
}
DEFINE_SECURITY_KPROBE(setsid_arm64,       "__arm64_sys_setsid",       CILOCK_SEC_SETSID)
DEFINE_SECURITY_KPROBE(setns_arm64,        "__arm64_sys_setns",        CILOCK_SEC_SETNS)
DEFINE_SECURITY_KPROBE(init_module_arm64,  "__arm64_sys_init_module",  CILOCK_SEC_INIT_MODULE)
DEFINE_SECURITY_KPROBE(finit_module_arm64, "__arm64_sys_finit_module", CILOCK_SEC_FINIT_MODULE)
DEFINE_SECURITY_KPROBE(clone_arm64,        "__arm64_sys_clone",        CILOCK_SEC_CLONE)
DEFINE_SECURITY_KPROBE(clone3_arm64,       "__arm64_sys_clone3",       CILOCK_SEC_CLONE3)
DEFINE_SECURITY_KPROBE(dup3_arm64,         "__arm64_sys_dup3",         CILOCK_SEC_DUP3)
DEFINE_XFER_KPROBE(copy_file_range_arm64, "__arm64_sys_copy_file_range", CILOCK_SEC_COPY_FILE_RANGE, a0, a2)
DEFINE_XFER_KPROBE(splice_arm64, "__arm64_sys_splice", CILOCK_SEC_SPLICE, a0, a2)
DEFINE_XFER_KPROBE(sendfile_arm64, "__arm64_sys_sendfile", CILOCK_SEC_SENDFILE, a1, a0)
DEFINE_XFER_KPROBE(sendfile64_arm64, "__arm64_sys_sendfile64", CILOCK_SEC_SENDFILE, a1, a0)

// mmap(addr, length, prot, flags, fd, offset) — 6 args, the macro
// only reads 4 PARM slots so we hand-roll. Only flag file-backed
// read mappings (fd >= 0, !MAP_ANONYMOUS) — anonymous mmaps don't
// touch file content and are irrelevant for the read-tap gap.
//
// On a file-backed mmap with PROT_READ the tracee can read bytes
// via page faults WITHOUT firing our read kprobe. The openat-time
// path-hash is the authoritative digest, but with a TOCTOU window:
// the file may change on disk between openat and the mmap fault.
// Surface so verifiers know to treat the digest as TOCTOU-suspect.
#define MAP_ANONYMOUS_FLAG 0x20
#define PROT_READ_FLAG     0x1
#define PROT_WRITE_FLAG    0x2
#define MAP_SHARED_FLAG    0x1  // MAP_SHARED_VALIDATE (0x3) carries this bit too

// Per-(pid, file) dedup so JVM-class workloads (which mmap each JAR
// multiple times for code/data/rodata sections) don't flood the
// events ringbuf with duplicate "this file is mmapped" flags. One
// SyscallEvent per (pid, file) is enough diagnostic signal for the
// verifier.
//
// The file is the struct file mmap maps and its inode (dev, ino,
// generation), not the fd number: a (pid, fd) key was never released, so
// once ld.so had mapped a library through fd 3 every later file a process
// mapped through fd 3 was dropped, the build's own inputs included
// (#15576). The struct file pointer separates two opens of one inode
// lifetime from another lifetime that reused the inode number; the
// generation separates them where a filesystem reuses both.
//
// `shared` separates a MAP_SHARED mapping from a private one of the same
// file: userspace reads a shared mapping of a write-opened path as write
// evidence, and a private mapping first (ld.so, a reader) must not suppress
// the shared event that follows on the same struct file (#16245).
struct mmap_dedup_key {
    __u32 pid;
    __u32 dev;
    __u64 ino;
    __u64 file;
    __u32 gen;
    __u32 shared;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct mmap_dedup_key);
    __type(value, __u8);
} mmap_seen SEC(".maps");

// mmap_via_vm[1] is set by userspace when kprobe_vm_mmap_pgoff attached:
// the sys_mmap entry probe then only marks the call for it.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u32);
} mmap_via_vm SEC(".maps");

// mmap_syscall marks a thread inside the mmap syscall, with the fd, prot
// and flags it named, from the sys_mmap entry probe until vm_mmap_pgoff
// runs (which then needs only its first argument, the file). The
// kernel also maps files itself (the ELF loader maps the executable and
// its interpreter during execve); those are not the tracee's mmap reads
// and carry no fd, so vm_mmap_pgoff reports only a call the syscall made.
struct mmap_call {
    __s64 fd;
    __u64 prot;
    __u64 flags;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32); // thread id
    __type(value, struct mmap_call);
} mmap_syscall SEC(".maps");

// MMAP_IDENT_UNVERIFIED (args[0] bit 63): the file was read from the fd
// table before mmap took its reference (the sys_mmap fallback), so a
// concurrent dup2 may have swapped it; userspace must not name the event
// by that identity.
#define MMAP_IDENT_UNVERIFIED (1ULL << 63)

// emit_mmap_file_once emits a CILOCK_SEC_MMAP security event once per
// (pid, file): args = prot (bit 63: MMAP_IDENT_UNVERIFIED), flags (high 32
// bits: the inode generation), fd, inode number; the event's spare word
// carries the kernel dev_t, so userspace names the file by the inode
// lifetime the kernel mapped, not by whatever it last saw opened at that
// fd number.
static __always_inline void
emit_mmap_file_once(struct file *file, __u64 prot, __u64 flags, __s64 fd, int verified)
{
    if (!file) return;
    if ((flags & MAP_ANONYMOUS_FLAG) != 0) return;
    // A mapping the tracee can read or write, or a shared one whatever its
    // prot: PROT_WRITE alone is legal (x86 grants read implicitly), and a
    // PROT_NONE shared mapping can be upgraded to writable by mprotect, which
    // is only reported for PROT_EXEC. The kernel lets either happen only on a
    // file opened for writing, so userspace treats the event as write evidence
    // for that path. A private mapping with neither bit can touch nothing.
    if ((prot & (PROT_READ_FLAG | PROT_WRITE_FLAG)) == 0 &&
        (flags & MAP_SHARED_FLAG) == 0) return;
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return;
    struct mmap_dedup_key k = {
        .pid  = (__u32)(bpf_get_current_pid_tgid() & 0xffffffff),
        .dev  = (__u32)BPF_CORE_READ(inode, i_sb, s_dev),
        .ino  = (__u64)BPF_CORE_READ(inode, i_ino),
        .file = (__u64)file,
        .gen  = (__u32)BPF_CORE_READ(inode, i_generation),
        .shared = (flags & MAP_SHARED_FLAG) != 0,
    };
    if (bpf_map_lookup_elem(&mmap_seen, &k)) return;
    __u8 one = 1;
    bpf_map_update_elem(&mmap_seen, &k, &one, BPF_ANY);

    struct security_event ev = {};
    fill_hdr(&ev.hdr, EVT_SECURITY, cur_pid, cur_tgid);
    ev.syscall_nr = CILOCK_SEC_MMAP;
    ev._pad = k.dev;
    ev.args[0] = (prot & 0xffffffff) | (verified ? 0 : MMAP_IDENT_UNVERIFIED);
    ev.args[1] = (flags & 0xffffffff) | ((__u64)k.gen << 32);
    ev.args[2] = (__u64)fd;
    ev.args[3] = k.ino;
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_MMAP);
}

// ───── write permission: evidence a tracked task may write a file ─────
//
// write(2) is the only write the byte-counting kprobes see. copy_file_range,
// sendfile, splice, writev and a store through a shared mapping write a file
// with no byte-counted event, and the file's mtime can lag the trace start by
// one coarse clock tick, which drops it as pre-existing (#15639, #15678).
// Every one of the read/write paths but the mapping asks the kernel for write
// permission on the destination file first (rw_verify_area, then
// security_file_permission with MAY_WRITE), so one event per (task, file) is
// the evidence that the command attempted a write there. "Attempted": the
// hook runs before the write, so a write that then fails still emits.
//
// The filter is ordered by cost so a write by a task we do not trace is a
// few instructions: the mask test rejects every read, the task-storage lookup
// rejects an untraced writer, the mode test rejects pipes, sockets and
// devices, and only then the dedup map and the full filter (which also keeps
// cilock's own writes out) run, once per (task, file).
#define MAY_WRITE_MASK  0x2
#define MAY_APPEND_MASK 0x8
#define S_IFMT_MASK     0170000
#define S_IFREG_MODE    0100000

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct mmap_dedup_key);
    __type(value, __u8);
} wperm_seen SEC(".maps");

// The born ledger's taint kinds and its write hook (defined with the ledger,
// below; the permission hook here runs it for every task).
#define BORN_TAINT_OPEN  0
#define BORN_TAINT_RECV  1
#define BORN_TAINT_TRUNC 2
#define BORN_TAINT_PERM  3
#define BORN_TAINT_IOCTL 4

static __always_inline void born_on_write(struct file *file, int how);

static __always_inline int
file_permission_hook(struct file *file, int mask)
{
    if (mask & CILOCK_MAY_READ) unread_read(file);
    if ((mask & (MAY_WRITE_MASK | MAY_APPEND_MASK)) == 0) return 0;
    // Every task: the born ledger's taint for a write by a task outside the
    // build, through any descriptor (born_on_write, below).
    born_on_write(file, BORN_TAINT_PERM);
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!task_is_watched()) return 0;
    if (!file) return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return 0;

    struct mmap_dedup_key k = {
        .pid  = (__u32)(pid_tgid & 0xffffffff),
        .dev  = (__u32)BPF_CORE_READ(inode, i_sb, s_dev),
        .ino  = (__u64)BPF_CORE_READ(inode, i_ino),
        .file = (__u64)file,
        .gen  = (__u32)BPF_CORE_READ(inode, i_generation),
    };
    if (bpf_map_lookup_elem(&wperm_seen, &k)) return 0;
    __u8 one = 1;
    bpf_map_update_elem(&wperm_seen, &k, &one, BPF_ANY);

    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return 0;
    struct security_event ev = {};
    fill_hdr(&ev.hdr, EVT_SECURITY, cur_pid, cur_tgid);
    ev.syscall_nr = CILOCK_SEC_WRITE_PERM;
    ev._pad = k.dev;
    // Same layout as CILOCK_SEC_MMAP: the inode lifetime the kernel named, so
    // userspace names the file by an open of that lifetime and by nothing else.
    ev.args[1] = (__u64)k.gen << 32;
    ev.args[2] = (__u64)-1;
    ev.args[3] = k.ino;
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_WRITE);
    return 0;
}

SEC("fentry/security_file_permission")
int BPF_PROG(fentry_security_file_permission, struct file *file, int mask)
{
    return file_permission_hook(file, mask);
}

// The same hook as a kprobe, for a kernel that can preempt a trampoline
// program (userspace attaches one or the other, never both). A fentry program
// runs under migrate_disable only, and its per-CPU recursion count
// (prog->active) stays raised while a task is preempted inside it, so every
// other task on that CPU that reaches the hook meanwhile is skipped
// (__bpf_prog_enter_recur, kernel/bpf/trampoline.c). A kprobe program runs
// with preemption off (trace_call_bpf: cant_sleep), so nothing can be
// scheduled inside it.
SEC("kprobe/security_file_permission")
int BPF_KPROBE(kprobe_security_file_permission, struct file *file, int mask)
{
    return file_permission_hook(file, mask);
}

// ───── bytes written: the file a write path changed ─────
//
// The permission hook above fires before a write, so it cannot tell a write
// that moved bytes from one that moved none (a zero-length write, a failed
// one). Each fexit below runs on a write path's return: the count the kernel
// transferred, and the struct file the kernel resolved for that same call, so
// a dup2 over the fd cannot make it name another file. One event per
// (task, file lifetime) whose call returned > 0; anything else emits nothing
// and the file stays unproven. Userspace drops any program whose target the
// kernel's BTF lacks, or whose argument count differs from the one assumed
// here, before load, and reports the path as a coverage gap.
//
//   vfs_write            write(2), pwrite64(2)
//   vfs_writev           writev(2), pwritev(2), pwritev2(2)
//   vfs_copy_file_range  copy_file_range(2): file_out
//   do_splice_direct     sendfile(2), and copy_file_range's splice fallback: out
//   do_splice            splice(2) from a pipe into a file: out
//
// Three more paths change a file's bytes without moving any through a write.
// fallocate and a truncation return 0 on success, so each reports what it
// changed instead (fallocate's length, 1 for a truncation, which may leave 0
// bytes and still changed the file); a clone returns its byte count.
//
//   vfs_fallocate         fallocate(2): a punch, zero, collapse or insert,
//                         or an allocation that grew the file, as decided
//                         by the size inside the filesystem's lock
//                         (falloc_outcome, WROTE_FALLOCATE)
//   do_truncate           O_TRUNC opens, truncate(2) and ftruncate(2): all
//                         three reach it, so one hook sees every truncation;
//                         only one that moved the size reports, as decided
//                         under the inode lock in notify_change
//   vfs_clone_file_range  FICLONE, FICLONERANGE, and copy_file_range's clone
//                         path: file_out
//
// A stacked filesystem writes its real file through one of two calls, and
// the struct file each gets is the real one (upper layer, backing file), so
// its record names the inode on the filesystem under the stack. The outer
// vfs_write record names the stacked inode (overlayfs: the overlay's dev,
// generation 0); both land, as two identities of one write, and userspace
// binds a product on the stack through the real one.
//
//   vfs_iter_write          overlayfs 5.10-6.6 (ovl_write_iter), and inside
//                           backing_file_write_iter from 6.8; also nfsd,
//                           loop, splice-to-file before 6.5: file
//   backing_file_write_iter overlayfs 6.8+, fuse passthrough 6.9+: file
#define WROTE_WRITE        1
#define WROTE_WRITEV       2
#define WROTE_COPY_RANGE   3
#define WROTE_SPLICE_DIR   4
#define WROTE_SPLICE       5
// Id 6 stays unused: it was kept for fallocate, which landed as 11.
#define WROTE_TRUNCATE     7
#define WROTE_CLONE        8
#define WROTE_ITER_WRITE   9
#define WROTE_BACKING      10
#define WROTE_FALLOCATE    11

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, struct mmap_dedup_key);
    __type(value, __u8);
} wrote_seen SEC(".maps");

// emit_changed reports a file the call changed, count (nonzero) being what
// it reports for it. The inode is dentry's when one is given (do_truncate,
// whose filp may be 0), else file's; file, 0 or not, keys the dedupe.
// Nothing is read from either until the task is known to be watched: the
// write paths run for every task on the host.
static __always_inline void
emit_changed(struct file *file, struct dentry *dentry, long count, __u32 op)
{
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    if (!task_is_watched()) return;
    struct inode *inode = 0;
    if (dentry)
        inode = BPF_CORE_READ(dentry, d_inode);
    else if (file)
        inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return;

    struct mmap_dedup_key k = {
        .pid  = (__u32)(pid_tgid & 0xffffffff),
        .dev  = (__u32)BPF_CORE_READ(inode, i_sb, s_dev),
        .ino  = (__u64)BPF_CORE_READ(inode, i_ino),
        .file = (__u64)file,
        .gen  = (__u32)BPF_CORE_READ(inode, i_generation),
    };
    if (bpf_map_lookup_elem(&wrote_seen, &k)) return;

    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;
    struct security_event ev = {};
    fill_hdr(&ev.hdr, EVT_SECURITY, cur_pid, cur_tgid);
    ev.syscall_nr = CILOCK_SEC_WROTE;
    ev._pad = k.dev;
    ev.args[0] = (__u64)count;
    ev.args[1] = (__u64)k.gen << 32 | op;
    ev.args[2] = (__u64)-1;
    ev.args[3] = k.ino;
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    // Remember the file only once its event is in the ring: a dropped event
    // must not suppress the next write's.
    __u8 one = 1;
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_WRITE);
    else
        bpf_map_update_elem(&wrote_seen, &k, &one, BPF_ANY);
}

// emit_wrote reports the file of a call that returned a byte count > 0.
static __always_inline void
emit_wrote(struct file *file, long ret, __u32 op)
{
    if (ret > 0)
        emit_changed(file, 0, ret, op);
}

SEC("fexit/vfs_write")
int BPF_PROG(fexit_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, long ret)
{
    emit_wrote(file, ret, WROTE_WRITE);
    return 0;
}

SEC("fexit/vfs_writev")
int BPF_PROG(fexit_vfs_writev, struct file *file, const void *vec, unsigned long vlen, loff_t *pos, int flags, long ret)
{
    emit_wrote(file, ret, WROTE_WRITEV);
    return 0;
}

SEC("fexit/vfs_copy_file_range")
int BPF_PROG(fexit_vfs_copy_file_range, struct file *file_in, loff_t pos_in, struct file *file_out, loff_t pos_out, size_t len, unsigned int flags, long ret)
{
    emit_wrote(file_out, ret, WROTE_COPY_RANGE);
    return 0;
}

SEC("fexit/do_splice_direct")
int BPF_PROG(fexit_do_splice_direct, struct file *in, loff_t *ppos, struct file *out, loff_t *opos, size_t len, unsigned int flags, long ret)
{
    emit_wrote(out, ret, WROTE_SPLICE_DIR);
    return 0;
}

SEC("fexit/do_splice")
int BPF_PROG(fexit_do_splice, struct file *in, loff_t *off_in, struct file *out, loff_t *off_out, size_t len, unsigned int flags, long ret)
{
    emit_wrote(out, ret, WROTE_SPLICE);
    return 0;
}

// vfs_fallocate(file, mode, offset, len) returns 0 on success, so the event
// carries len as its count. A hole punched, a range zeroed, collapsed or
// inserted, or a size grown changes what the file reads. Allocation and
// unsharing keep the bytes: FALLOC_FL_KEEP_SIZE with nothing but
// FALLOC_FL_UNSHARE_RANGE never changes them, and without KEEP_SIZE only a
// range that reaches past the end of the file does (the size grows). A mode
// bit this file does not know is taken as a change.
#define CILOCK_FALLOC_FL_KEEP_SIZE     0x01
#define CILOCK_FALLOC_FL_UNSHARE_RANGE 0x40

// falloc_alloc_only: mode only allocates or unshares; the bytes then change
// only where the size grows.
static __always_inline int falloc_alloc_only(int mode)
{
    return (mode & ~(CILOCK_FALLOC_FL_KEEP_SIZE | CILOCK_FALLOC_FL_UNSHARE_RANGE)) == 0;
}

#define CILOCK_FALLOC_FL_PUNCH_HOLE 0x02
#define CILOCK_FALLOC_FL_ZERO_RANGE 0x10

// The calls decided against the size inside the lock (falloc_kind): an
// allocation without KEEP_SIZE changes the file only where its range passes
// the end (it grows it), and a punch, or a zero range with KEEP_SIZE, only
// where its range starts before the end (a range wholly past it changes no
// byte and no length). Every other mode is decided by its result alone.
#define FALLOC_KIND_GROWS 1
#define FALLOC_KIND_OVERLAPS 2

static __always_inline int falloc_kind(int mode)
{
    if (falloc_alloc_only(mode))
        return (mode & CILOCK_FALLOC_FL_KEEP_SIZE) ? 0 : FALLOC_KIND_GROWS;
    if (mode == (CILOCK_FALLOC_FL_PUNCH_HOLE | CILOCK_FALLOC_FL_KEEP_SIZE) ||
        mode == (CILOCK_FALLOC_FL_ZERO_RANGE | CILOCK_FALLOC_FL_KEEP_SIZE))
        return FALLOC_KIND_OVERLAPS;
    return 0;
}


// An allocation without FALLOC_FL_KEEP_SIZE changes the file only if it grows
// it: if offset + len passes the size the file has while the filesystem holds
// its inode lock for the call. The size at the call's entry or return is no
// answer, since another task can truncate or write the file before the lock
// is taken or after it is dropped, and an allocation inside the new size then
// looks like one that grew the file, or the reverse. So the size is read
// inside the lock: ext4, xfs and btrfs call file_modified, and tmpfs and btrfs
// inode_newsize_ok, after taking it and before they allocate (fentry
// falloc_lock_*). A call whose filesystem reached neither, or whose read was
// missed, is not decided: it emits nothing and counts as a lost event
// (bump_drop), so the run carries the gap instead of a write that may not have
// happened or a silence that may hide one.
//
// A punch or a KEEP_SIZE zero range is decided the same way, against the
// range's start (falloc_kind): one wholly past the end changes nothing.
//
// One slot per task: overlayfs's call on its real file runs inside the call
// on the overlay's, with the same range, so the inner call's read decides
// both. depth counts the calls open on the task; start and end are the
// range, kind how it is decided, mixed set when a nested call's differ (then
// neither is decided).
struct falloc_slot {
    __s64 size;
    __s64 start;
    __s64 end;
    __u32 depth;
    __u8 snapped;
    __u8 mixed;
    __u8 kind;
    __u8 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct falloc_slot);
} falloc_calls SEC(".maps");

static __always_inline __u32 falloc_tid(void)
{
    return (__u32)(bpf_get_current_pid_tgid() & 0xffffffff);
}

// falloc_note_entry opens the task's slot for a call decided against the
// size inside the lock (falloc_kind).
static __always_inline void falloc_note_entry(int mode, __s64 offset, __s64 len)
{
    int kind = falloc_kind(mode);
    if (!kind)
        return;
    __u32 tid = falloc_tid();
    __s64 end = offset + len;
    struct falloc_slot *s = bpf_map_lookup_elem(&falloc_calls, &tid);
    if (s) {
        s->depth++;
        if (s->start != offset || s->end != end || s->kind != kind)
            s->mixed = 1;
        return;
    }
    struct falloc_slot fresh = {.start = offset, .end = end, .depth = 1, .kind = (__u8)kind};
    bpf_map_update_elem(&falloc_calls, &tid, &fresh, BPF_ANY);
}

// falloc_lock_size reads the size inside the filesystem's lock, once per
// slot: the first read is the one taken before anything was allocated.
static __always_inline void falloc_lock_size(struct inode *inode)
{
    __u32 tid = falloc_tid();
    struct falloc_slot *s = bpf_map_lookup_elem(&falloc_calls, &tid);
    if (!s || s->snapped || !inode)
        return;
    s->size = BPF_CORE_READ(inode, i_size);
    s->snapped = 1;
}

SEC("fentry/file_modified")
int BPF_PROG(fentry_falloc_lock_modified, struct file *file)
{
    falloc_lock_size(BPF_CORE_READ(file, f_inode));
    return 0;
}

SEC("fentry/inode_newsize_ok")
int BPF_PROG(fentry_falloc_lock_newsize, struct inode *inode, loff_t offset)
{
    falloc_lock_size(inode);
    return 0;
}

// The same reads as kprobes, for the twin path (a kernel that can preempt a
// trampoline program).
SEC("kprobe/file_modified")
int kprobe_falloc_lock_modified(struct pt_regs *ctx)
{
    struct file *file = (struct file *)PT_REGS_PARM1(ctx);
    falloc_lock_size(BPF_CORE_READ(file, f_inode));
    return 0;
}

SEC("kprobe/inode_newsize_ok")
int kprobe_falloc_lock_newsize(struct pt_regs *ctx)
{
    falloc_lock_size((struct inode *)PT_REGS_PARM1(ctx));
    return 0;
}

#define FALLOC_GREW 0
#define FALLOC_KEPT 1
#define FALLOC_UNKNOWN 2

// Errors vfs_fallocate and the filesystems return before they take the lock
// or touch the file: the call changed nothing.
#define CILOCK_EPERM 1
#define CILOCK_EBADF 9
#define CILOCK_ENODEV 19
#define CILOCK_EISDIR 21
#define CILOCK_EINVAL 22
#define CILOCK_ETXTBSY 26
#define CILOCK_EFBIG 27
#define CILOCK_ESPIPE 29
#define CILOCK_EOPNOTSUPP 95

static __always_inline int falloc_refused_early(int ret)
{
    switch (-ret) {
    case CILOCK_EPERM: case CILOCK_EBADF: case CILOCK_ENODEV: case CILOCK_EISDIR:
    case CILOCK_EINVAL: case CILOCK_ETXTBSY: case CILOCK_EFBIG: case CILOCK_ESPIPE:
    case CILOCK_EOPNOTSUPP:
        return 1;
    }
    return 0;
}

// falloc_outcome closes the task's slot and decides the call. Success: a
// change if the range reached the bytes or the length the size read inside
// the lock bounds (falloc_kind), kept if not, undecided without that read.
// Failure: an early refusal kept the file; after the read, a range that did
// not reach the file kept it and one that did may have changed it part way
// (ext4 grows the size as it allocates); any other failure is undecided.
static __always_inline int falloc_outcome(int ret)
{
    __u32 tid = falloc_tid();
    struct falloc_slot *s = bpf_map_lookup_elem(&falloc_calls, &tid);
    if (!s)
        return ret != 0 && falloc_refused_early(ret) ? FALLOC_KEPT : FALLOC_UNKNOWN;
    int snapped = s->snapped && !s->mixed;
    int grew = s->kind == FALLOC_KIND_OVERLAPS ? s->start < s->size : s->end > s->size;
    if (s->depth > 1)
        s->depth--;
    else
        bpf_map_delete_elem(&falloc_calls, &tid);
    if (ret == 0)
        return !snapped ? FALLOC_UNKNOWN : grew ? FALLOC_GREW : FALLOC_KEPT;
    if (snapped)
        return grew ? FALLOC_UNKNOWN : FALLOC_KEPT;
    return falloc_refused_early(ret) ? FALLOC_KEPT : FALLOC_UNKNOWN;
}

// falloc_emit_sized emits the write of a call the size inside the lock shows
// changed the file, and counts one it cannot decide as a lost event.
static __always_inline void falloc_emit_sized(struct file *file, long count, int ret)
{
    int o = falloc_outcome(ret);
    if (o == FALLOC_UNKNOWN) {
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_FALLOC);
        return;
    }
    if (o == FALLOC_GREW)
        emit_wrote(file, count, WROTE_FALLOCATE);
}

// falloc_emit_changed decides a call whose mode changes what the file reads
// (punch, zero, collapse, insert, or a bit this file does not know): a write
// when it succeeded, nothing when it was refused before the filesystem
// touched the file, and a lost event for any other failure, since the
// filesystem may have changed bytes or the length before it failed (xfs
// punches a zeroed range before it allocates it).
static __always_inline void falloc_emit_changed(struct file *file, long count, int ret)
{
    if (ret == 0) {
        emit_wrote(file, count, WROTE_FALLOCATE);
        return;
    }
    if (!falloc_refused_early(ret))
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_FALLOC);
}

SEC("fentry/vfs_fallocate")
int BPF_PROG(fentry_vfs_fallocate, struct file *file, int mode, loff_t offset, loff_t len)
{
    falloc_note_entry(mode, offset, len);
    return 0;
}

SEC("fexit/vfs_fallocate")
int BPF_PROG(fexit_vfs_fallocate, struct file *file, int mode, loff_t offset, loff_t len, int ret)
{
    long count = len > 0 ? (long)len : 1;
    if (falloc_kind(mode)) {
        falloc_emit_sized(file, count, ret);
        return 0;
    }
    if (falloc_alloc_only(mode))
        return 0; // KEEP_SIZE: the bytes and the length stay
    falloc_emit_changed(file, count, ret);
    return 0;
}

// size_key names one truncation's file: the thread and the inode. A stacked
// filesystem calls notify_change again on its real dentry from inside the
// outer call (overlayfs: the upper dentry), and the inner call's verdict
// must not overwrite or consume the outer one's. The two inodes differ, so
// the keys do.
struct size_key {
    __u64 pid_tgid;
    __u64 inode;
};

// truncate_changes_size: by size_key, whether the last notify_change with
// ATTR_SIZE this thread made on the inode moved its size (1) or not (0),
// decided under the inode lock (see notify_change_note).
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, struct size_key);
    __type(value, __u8);
} truncate_changes_size SEC(".maps");

// watched_size_key fills k for inode and the calling thread, for a watched
// task only: these paths run for every task on the host.
static __always_inline int
watched_size_key(struct size_key *k, struct inode *inode)
{
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0 || !inode) return 0;
    if (!task_is_watched()) return 0;
    k->pid_tgid = bpf_get_current_pid_tgid();
    k->inode = (__u64)inode;
    return 1;
}

// iattr___cilock is struct iattr's two fields read here, relocated by name
// against the running kernel (the x86 vmlinux.h does not carry iattr).
struct iattr___cilock {
    unsigned int ia_valid;
    loff_t ia_size;
} __attribute__((preserve_access_index));

#define CILOCK_ATTR_SIZE (1 << 3) // ATTR_SIZE, include/linux/fs.h

// notify_change(idmap, dentry, attr, delegated) is what do_truncate calls,
// between inode_lock and inode_unlock on the dentry's inode. Every path that
// moves i_size holds that lock too (the write paths, fallocate in the
// filesystems, another truncation), so the size read here is the one this
// truncation replaces, with no other change able to land in between. The
// verdict is stored for every ATTR_SIZE call by a watched thread,
// overwriting any left by an earlier call on the same inode (a stacked
// filesystem's inner notify_change, which no do_truncate consumes).
static __always_inline void
notify_change_note(struct dentry *dentry, struct iattr___cilock *attr)
{
    struct size_key k = {};
    if (!attr || !dentry) return;
    if (!(BPF_CORE_READ(attr, ia_valid) & CILOCK_ATTR_SIZE)) return;
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    if (!watched_size_key(&k, inode)) return;
    __u8 changes = BPF_CORE_READ(attr, ia_size) != BPF_CORE_READ(inode, i_size);
    bpf_map_update_elem(&truncate_changes_size, &k, &changes, BPF_ANY);
}

SEC("fentry/notify_change")
int BPF_PROG(fentry_notify_change, void *idmap, struct dentry *dentry, struct iattr___cilock *attr, void *delegated)
{
    notify_change_note(dentry, attr);
    return 0;
}

// A truncation changed the file only when it moved the size:
// ftruncate(fd, its size), truncate(2) to the current size and O_TRUNC on an
// empty file succeed and leave the bytes as they were. notify_change_note
// decided that under the inode lock; with no verdict (that hook missing, its
// entry evicted) nothing is reported, the file then not proven written by
// this call. The file changed is the dentry's inode: truncate(2) has no
// struct file, and filp, when an O_TRUNC open or ftruncate(2) passes one,
// names the same inode (it only keys the dedupe).
static __always_inline void
truncate_done(struct dentry *dentry, struct file *filp, int ret)
{
    struct size_key k = {};
    if (!dentry) return;
    struct inode *inode = BPF_CORE_READ(dentry, d_inode);
    // Any task's truncate, its outcome aside, counts for the write watch
    // (#24600): it may have changed the file after the hash.
    fan_watch_note(inode);
    if (!watched_size_key(&k, inode)) return;
    __u8 *changes = bpf_map_lookup_elem(&truncate_changes_size, &k);
    if (!changes) return;
    __u8 moved = *changes;
    bpf_map_delete_elem(&truncate_changes_size, &k);
    if (ret == 0 && moved)
        emit_changed(filp, dentry, 1, WROTE_TRUNCATE);
}

// do_truncate's first parameter changed type (user_namespace, then mnt_idmap
// at 6.3) but not position, so the program reads it as an opaque pointer and
// never touches it.
SEC("fexit/do_truncate")
int BPF_PROG(fexit_do_truncate, void *idmap, struct dentry *dentry, loff_t length, unsigned int time_attrs, struct file *filp, int ret)
{
    truncate_done(dentry, filp, ret);
    return 0;
}

// vfs_clone_file_range returns the bytes it cloned (or remapped) into
// file_out, and 0 for an empty range.
SEC("fexit/vfs_clone_file_range")
int BPF_PROG(fexit_vfs_clone_file_range, struct file *file_in, loff_t pos_in, struct file *file_out, loff_t pos_out, loff_t len, unsigned int remap_flags, loff_t ret)
{
    unread_touch(file_in);
    emit_wrote(file_out, ret, WROTE_CLONE);
    return 0;
}

// vfs_iter_write(file, iter, ppos, flags): exported at every supported tag.
SEC("fexit/vfs_iter_write")
int BPF_PROG(fexit_vfs_iter_write, struct file *file, void *iter, loff_t *ppos, int flags, long ret)
{
    emit_wrote(file, ret, WROTE_ITER_WRITE);
    return 0;
}

// backing_file_write_iter(file, iter, iocb, ..., ctx): five arguments at
// every tag that has it, and only the first (the backing file) and the return are read. Absent before 6.8, where
// userspace prunes it.
SEC("fexit/backing_file_write_iter")
int BPF_PROG(fexit_backing_file_write_iter, struct file *file, void *iter, void *iocb, void *arg3, void *bctx, long ret)
{
    emit_wrote(file, ret, WROTE_BACKING);
    return 0;
}

// The write hooks as kprobe sessions, for a kernel that can preempt a
// trampoline program (userspace attaches one set or the other). A fexit runs
// under migrate_disable only, and a task preempted inside it keeps the
// program's per-CPU recursion count raised, so every other task's write on
// that CPU skips it. A session program runs at the function's entry and at
// its return through fprobe, whose handlers run with preemption off
// (fprobe_return: preempt_disable_notrace), and the entry's cookie lives on
// the task's own function-graph stack, so there is no pool to drain. The
// entry keeps the struct file the call was given; the return emits with the
// call's result. Both kfuncs take the context from 7.0 on; a kernel whose
// kfuncs differ fails the twins' load, and userspace keeps the fexits.
extern bool bpf_session_is_return(void *ctx) __ksym __weak;
extern __u64 *bpf_session_cookie(void *ctx) __ksym __weak;

#define CILOCK_WROTE_SESSION(name, fn, argn, op)                            \
    SEC("kprobe.session/" #fn)                                             \
    int name(struct pt_regs *ctx)                                          \
    {                                                                      \
        __u64 *cookie = bpf_session_cookie(ctx);                           \
        if (!cookie) return 1;                                             \
        if (!bpf_session_is_return(ctx)) {                                 \
            *cookie = (__u64)PT_REGS_PARM##argn(ctx);                      \
            return 0;                                                      \
        }                                                                  \
        emit_wrote((struct file *)*cookie, (long)PT_REGS_RC(ctx), op);     \
        return 0;                                                          \
    }

CILOCK_WROTE_SESSION(ksession_vfs_write, vfs_write, 1, WROTE_WRITE)
CILOCK_WROTE_SESSION(ksession_vfs_writev, vfs_writev, 1, WROTE_WRITEV)
CILOCK_WROTE_SESSION(ksession_vfs_copy_file_range, vfs_copy_file_range, 3, WROTE_COPY_RANGE)
CILOCK_WROTE_SESSION(ksession_do_splice_direct, do_splice_direct, 3, WROTE_SPLICE_DIR)
CILOCK_WROTE_SESSION(ksession_do_splice, do_splice, 3, WROTE_SPLICE)
CILOCK_WROTE_SESSION(ksession_vfs_iter_write, vfs_iter_write, 1, WROTE_ITER_WRITE)
CILOCK_WROTE_SESSION(ksession_backing_file_write_iter, backing_file_write_iter, 1, WROTE_BACKING)

// The clone twin also marks the source read (unread_touch) at its entry.
SEC("kprobe.session/vfs_clone_file_range")
int ksession_vfs_clone_file_range(struct pt_regs *ctx)
{
    __u64 *cookie = bpf_session_cookie(ctx);
    if (!cookie) return 1;
    if (!bpf_session_is_return(ctx)) {
        unread_touch((struct file *)PT_REGS_PARM1(ctx));
        *cookie = (__u64)PT_REGS_PARM3(ctx);
        return 0;
    }
    emit_wrote((struct file *)*cookie, (long)PT_REGS_RC(ctx), WROTE_CLONE);
    return 0;
}

// truncation's twins: notify_change's verdict as a kprobe at its entry, and
// do_truncate as a session whose entry keeps the dentry. The return has no
// filp (one cookie per call), so the dedupe keys on the inode alone, as it
// does for truncate(2).
SEC("kprobe/notify_change")
int kprobe_notify_change(struct pt_regs *ctx)
{
    notify_change_note((struct dentry *)PT_REGS_PARM2(ctx), (struct iattr___cilock *)PT_REGS_PARM3(ctx));
    return 0;
}

SEC("kprobe.session/do_truncate")
int ksession_do_truncate(struct pt_regs *ctx)
{
    __u64 *cookie = bpf_session_cookie(ctx);
    if (!cookie) return 1;
    if (!bpf_session_is_return(ctx)) {
        *cookie = (__u64)PT_REGS_PARM2(ctx);
        return 0;
    }
    truncate_done((struct dentry *)*cookie, 0, (int)PT_REGS_RC(ctx));
    return 0;
}

// fallocate's twin: the entry keeps the file only for a mode that can change
// what the file reads, and opens the task's slot for an allocation without
// FALLOC_FL_KEEP_SIZE (falloc_note_entry); the return emits on success, and
// for that allocation only as falloc_outcome decides. Its length is not kept
// (one cookie per call), so the count is 1.
SEC("kprobe.session/vfs_fallocate")
int ksession_vfs_fallocate(struct pt_regs *ctx)
{
    __u64 *cookie = bpf_session_cookie(ctx);
    if (!cookie) return 1;
    if (!bpf_session_is_return(ctx)) {
        struct file *file = (struct file *)PT_REGS_PARM1(ctx);
        int mode = (int)PT_REGS_PARM2(ctx);
        int keeps = falloc_alloc_only(mode) && (mode & CILOCK_FALLOC_FL_KEEP_SIZE);
        // The cookie's low bit says the call is decided against the size
        // inside the lock (falloc_kind; struct file pointers are aligned).
        __u64 sized = falloc_kind(mode) ? 1 : 0;
        *cookie = keeps ? 0 : ((__u64)file | sized);
        if (sized)
            falloc_note_entry(mode, (__s64)PT_REGS_PARM3(ctx), (__s64)PT_REGS_PARM4(ctx));
        return 0;
    }
    if (!*cookie)
        return 0;
    struct file *file = (struct file *)(*cookie & ~1ULL);
    int ret = (int)PT_REGS_RC(ctx);
    if (*cookie & 1)
        falloc_emit_sized(file, 1, ret);
    else
        falloc_emit_changed(file, 1, ret);
    return 0;
}

// vm_mmap_pgoff(file, addr, len, prot, flag, pgoff) is where the mmap
// syscall hands the kernel the struct file it took a reference on, so the
// file named here is the one mapped even if another thread dup2s over the
// fd during the call. Userspace attaches it in place of the sys_mmap
// fallbacks below when the symbol exists.
SEC("kprobe/vm_mmap_pgoff")
int BPF_KPROBE(kprobe_vm_mmap_pgoff, struct file *file)
{
    if (file) unread_touch(file);
    __u32 tid = (__u32)(bpf_get_current_pid_tgid() & 0xffffffff);
    struct mmap_call *call = bpf_map_lookup_elem(&mmap_syscall, &tid);
    if (!call) return 0; // the kernel's own mapping (execve), not a tracee mmap
    struct mmap_call c = *call;
    bpf_map_delete_elem(&mmap_syscall, &tid);
    emit_mmap_file_once(file, c.prot, c.flags, c.fd, 1);
    return 0;
}

// The mmap syscall's return clears its marker, so a call that failed before
// reaching vm_mmap_pgoff (a bad fd) leaves nothing for the next kernel
// mapping on this thread (the ELF loader's, in a later execve) to take.
static __always_inline void
mmap_syscall_return(void)
{
    __u32 tid = (__u32)(bpf_get_current_pid_tgid() & 0xffffffff);
    bpf_map_delete_elem(&mmap_syscall, &tid);
}

SEC("kretprobe/__arm64_sys_mmap")
int BPF_KRETPROBE(kretprobe_mmap_arm64, long ret)
{
    mmap_syscall_return();
    return 0;
}

SEC("kretprobe/__x64_sys_mmap")
int BPF_KRETPROBE(kretprobe_mmap_x64, long ret)
{
    mmap_syscall_return();
    return 0;
}

// The same return as a kprobe session, on a kernel that has them (7.0): a
// kretprobe draws its return instance from a pool every in-flight mmap on
// the host shares, and mmaps parked on mmap_lock drain it (39 skipped
// returns in the ubuntu2604 cell's nested pid namespace test). A skipped
// return leaves the marker for the next kernel mapping on the thread. The
// session keeps nothing per call but the task's own function-graph frame.
SEC("kprobe.session/__arm64_sys_mmap")
int ksession_mmap_arm64(struct pt_regs *ctx)
{
    if (bpf_session_is_return(ctx))
        mmap_syscall_return();
    return 0;
}

SEC("kprobe.session/__x64_sys_mmap")
int ksession_mmap_x64(struct pt_regs *ctx)
{
    if (bpf_session_is_return(ctx))
        mmap_syscall_return();
    return 0;
}

// mmap_fd_file reads the struct file fd names in the calling task, for the
// sys_mmap fallback on a kernel without a vm_mmap_pgoff probe point. It
// reads the descriptor before mmap does, so a concurrent dup2 can make it
// name another file; vm_mmap_pgoff does not have that race.
static __always_inline struct file *
mmap_fd_file(__s64 fd)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task || fd < 0) return NULL;
    struct files_struct *files = BPF_CORE_READ(task, files);
    if (!files) return NULL;
    struct fdtable *fdt = BPF_CORE_READ(files, fdt);
    if (!fdt || (__u64)fd >= (__u64)BPF_CORE_READ(fdt, max_fds)) return NULL;
    struct file **fd_array = BPF_CORE_READ(fdt, fd);
    struct file *file = NULL;
    if (fd_array) bpf_probe_read_kernel(&file, sizeof(file), &fd_array[fd]);
    return file;
}

// mmap_syscall_entry records the fd for vm_mmap_pgoff (vm == 1) or, as the
// fallback, emits from the fd table itself (vm == 0).
static __always_inline void
mmap_syscall_entry(__u64 prot, __u64 flags, __s64 fd)
{
    __u32 one = 1;
    __u32 *vm = bpf_map_lookup_elem(&mmap_via_vm, &one);
    if (vm && *vm) {
        __u32 cur_pid, cur_tgid, cur_ppid;
        if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return; // not the build: mark nothing
        __u32 tid = (__u32)(bpf_get_current_pid_tgid() & 0xffffffff);
        struct mmap_call c = {.fd = fd, .prot = prot, .flags = flags};
        bpf_map_update_elem(&mmap_syscall, &tid, &c, BPF_ANY);
        return;
    }
    emit_mmap_file_once(mmap_fd_file(fd), prot, flags, fd, 0);
}

SEC("kprobe/__arm64_sys_mmap")
int BPF_KPROBE(kprobe_mmap_arm64, struct pt_regs *regs)
{
    mmap_syscall_entry((__u64)PT_REGS_PARM3_CORE_SYSCALL(regs),
                       (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs),
                       (__s64)PT_REGS_PARM5_CORE_SYSCALL(regs));
    return 0;
}

SEC("kprobe/__x64_sys_mmap")
int BPF_KPROBE(kprobe_mmap_x64, struct pt_regs *regs)
{
    mmap_syscall_entry((__u64)PT_REGS_PARM3_CORE_SYSCALL(regs),
                       (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs),
                       (__s64)PT_REGS_PARM5_CORE_SYSCALL(regs));
    return 0;
}

// x64 set
DEFINE_SECURITY_KPROBE(ptrace_x64,       "__x64_sys_ptrace",       CILOCK_SEC_PTRACE)
DEFINE_SECURITY_KPROBE(memfd_create_x64, "__x64_sys_memfd_create", CILOCK_SEC_MEMFD_CREATE)
DEFINE_SECURITY_KPROBE(mount_x64,        "__x64_sys_mount",        CILOCK_SEC_MOUNT)
DEFINE_SECURITY_KPROBE(mprotect_x64,     "__x64_sys_mprotect",     CILOCK_SEC_MPROTECT)
// prctl custom handler (x64) — see kprobe_prctl_arm64 above.
SEC("kprobe/__x64_sys_prctl")
int BPF_KPROBE(kprobe_prctl_x64, struct pt_regs *regs)
{
    __u64 a0 = (__u64)PT_REGS_PARM1_CORE_SYSCALL(regs);
    __u64 a1 = (__u64)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u64 a2 = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);
    __u64 a3 = (__u64)PT_REGS_PARM4_CORE_SYSCALL(regs);
    // Drop the authenticated bootstrap sentinel (secret nonce) from the trace;
    // record every other prctl. See kprobe_prctl_arm64 above.
    if (cilock_sentinel_bootstrap(a0, a1))
        return 0;
    emit_security(CILOCK_SEC_PRCTL, a0, a1, a2, a3);
    return 0;
}
DEFINE_SECURITY_KPROBE(setsid_x64,       "__x64_sys_setsid",       CILOCK_SEC_SETSID)
DEFINE_SECURITY_KPROBE(setns_x64,        "__x64_sys_setns",        CILOCK_SEC_SETNS)
DEFINE_SECURITY_KPROBE(init_module_x64,  "__x64_sys_init_module",  CILOCK_SEC_INIT_MODULE)
DEFINE_SECURITY_KPROBE(finit_module_x64, "__x64_sys_finit_module", CILOCK_SEC_FINIT_MODULE)
DEFINE_SECURITY_KPROBE(clone_x64,        "__x64_sys_clone",        CILOCK_SEC_CLONE)
DEFINE_SECURITY_KPROBE(clone3_x64,       "__x64_sys_clone3",       CILOCK_SEC_CLONE3)
DEFINE_SECURITY_KPROBE(dup2_x64,         "__x64_sys_dup2",         CILOCK_SEC_DUP2)
DEFINE_SECURITY_KPROBE(dup3_x64,         "__x64_sys_dup3",         CILOCK_SEC_DUP3)
DEFINE_XFER_KPROBE(copy_file_range_x64, "__x64_sys_copy_file_range", CILOCK_SEC_COPY_FILE_RANGE, a0, a2)
DEFINE_XFER_KPROBE(splice_x64, "__x64_sys_splice", CILOCK_SEC_SPLICE, a0, a2)
DEFINE_XFER_KPROBE(sendfile_x64, "__x64_sys_sendfile", CILOCK_SEC_SENDFILE, a1, a0)
DEFINE_XFER_KPROBE(sendfile64_x64, "__x64_sys_sendfile64", CILOCK_SEC_SENDFILE, a1, a0)

// ───── write / pwrite64 ────────────────────────────────────────────
// write(fd, buf, count) — emit (fd, bytes). High-volume; userspace
// resolves the path via /proc/<pid>/fd/<fd>.

static __always_inline void
emit_write(int fd, __u64 bytes)
{
    // Drop stdio writes (fd 0/1/2) — Go's compile/asm/link spam
    // these and ptrace also reports them, but the volume hurts more
    // here. Keep all other fds for parity.
    if (fd < 0 || fd > 1024 * 1024) return; // sanity

    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct write_event ev = {};
    fill_hdr(&ev.hdr, EVT_WRITE, cur_pid, cur_tgid);
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    ev.fd = fd;
    ev.bytes = bytes;
    // The file behind fd at entry. The kernel's own fdget runs after this
    // probe, so a dup2 from another thread in between can still swap the
    // file; the fexit write hooks (emit_wrote) name the file the kernel
    // wrote and stay the proof. This names the record.
    struct file *file = current_fd_file(bpf_get_current_task_btf(), fd);
    if (file) {
        struct inode *inode = BPF_CORE_READ(file, f_inode);
        if (inode) {
            ev.ino  = (__u64)BPF_CORE_READ(inode, i_ino);
            ev.dev  = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
            ev.gen  = (__u32)BPF_CORE_READ(inode, i_generation);
            ev.mode = (__u32)BPF_CORE_READ(inode, i_mode);
        }
    }
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_WRITE);
}

// write / pwrite64 kprobes emit the write-DETECTION event (emit_write,
// above). No content tap — products are captured by fanotify close-write
// + survivor-walk + exists-at-exit.

SEC("kprobe/__arm64_sys_write")
int BPF_KPROBE(kprobe_write_arm64, struct pt_regs *regs)
{
    emit_write((int)PT_REGS_PARM1_CORE_SYSCALL(regs), (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs));
    return 0;
}

SEC("kprobe/__x64_sys_write")
int BPF_KPROBE(kprobe_write_x64, struct pt_regs *regs)
{
    emit_write((int)PT_REGS_PARM1_CORE_SYSCALL(regs), (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs));
    return 0;
}

SEC("kprobe/__arm64_sys_pwrite64")
int BPF_KPROBE(kprobe_pwrite_arm64, struct pt_regs *regs)
{
    emit_write((int)PT_REGS_PARM1_CORE_SYSCALL(regs), (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs));
    return 0;
}

SEC("kprobe/__x64_sys_pwrite64")
int BPF_KPROBE(kprobe_pwrite_x64, struct pt_regs *regs)
{
    emit_write((int)PT_REGS_PARM1_CORE_SYSCALL(regs), (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs));
    return 0;
}

// ───── socket / connect / bind ─────────────────────────────────────

static __always_inline void
emit_socket(int family, int type, int protocol)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct net_event ev = {};
    fill_hdr(&ev.hdr, EVT_SOCKET, cur_pid, cur_tgid);
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    ev.fd = -1; // socket() return value is in kretprobe; not captured here
    ev.family = family;
    ev.type = type;
    ev.protocol = protocol;
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_NET);
}

static __always_inline void
emit_connect_or_bind(__u32 evt, int fd, const void *addr_user, __u64 addr_len)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct net_event ev = {};
    fill_hdr(&ev.hdr, evt, cur_pid, cur_tgid);
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    ev.fd = fd;
    if (addr_user && addr_len > 0) {
        __u64 n = addr_len > sizeof(ev.addr) ? sizeof(ev.addr) : addr_len;
        (void)bpf_probe_read_user(ev.addr, n, addr_user);
        // First 2 bytes of sockaddr are sa_family (sa_family_t = u16).
        ev.family = ((__u32)(__u8)ev.addr[0]) | (((__u32)(__u8)ev.addr[1]) << 8);
    }
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_NET);
}

SEC("kprobe/__arm64_sys_socket")
int BPF_KPROBE(kprobe_socket_arm64, struct pt_regs *regs)
{
    int family = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    int type = (int)PT_REGS_PARM2_CORE_SYSCALL(regs);
    int protocol = (int)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_socket(family, type, protocol);
    return 0;
}

SEC("kprobe/__x64_sys_socket")
int BPF_KPROBE(kprobe_socket_x64, struct pt_regs *regs)
{
    int family = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    int type = (int)PT_REGS_PARM2_CORE_SYSCALL(regs);
    int protocol = (int)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_socket(family, type, protocol);
    return 0;
}

SEC("kprobe/__arm64_sys_connect")
int BPF_KPROBE(kprobe_connect_arm64, struct pt_regs *regs)
{
    int fd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const void *addr = (const void *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u64 addr_len = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_connect_or_bind(EVT_CONNECT, fd, addr, addr_len);
    return 0;
}

SEC("kprobe/__x64_sys_connect")
int BPF_KPROBE(kprobe_connect_x64, struct pt_regs *regs)
{
    int fd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const void *addr = (const void *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u64 addr_len = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_connect_or_bind(EVT_CONNECT, fd, addr, addr_len);
    return 0;
}

SEC("kprobe/__arm64_sys_bind")
int BPF_KPROBE(kprobe_bind_arm64, struct pt_regs *regs)
{
    int fd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const void *addr = (const void *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u64 addr_len = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_connect_or_bind(EVT_BIND, fd, addr, addr_len);
    return 0;
}

SEC("kprobe/__x64_sys_bind")
int BPF_KPROBE(kprobe_bind_x64, struct pt_regs *regs)
{
    int fd = (int)PT_REGS_PARM1_CORE_SYSCALL(regs);
    const void *addr = (const void *)PT_REGS_PARM2_CORE_SYSCALL(regs);
    __u64 addr_len = (__u64)PT_REGS_PARM3_CORE_SYSCALL(regs);
    emit_connect_or_bind(EVT_BIND, fd, addr, addr_len);
    return 0;
}

// ───── connect kretprobes — capture connection success/failure ─────
//
// The kprobe records the destination address; the kretprobe records
// the return code. Userspace correlates by (pid, fd, recency) to
// produce a "did this build successfully connect to host X" signal
// for verifier policies.
//
// connect(2) return semantics:
//   0       — connection established (TCP) or address bound (UDP)
//   -EINPROGRESS (-115) — non-blocking, still pending
//   -ECONNREFUSED, -ETIMEDOUT, etc. — failed
//
// Reuses net_event struct; only hdr + comm + fd + family (repurposed
// to carry the return code) are populated. Userspace decoder
// dispatches on EVT_CONNECT_RET to interpret family as result.
static __always_inline void
emit_connect_ret(int fd, long ret)
{
    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct net_event ev = {};
    fill_hdr(&ev.hdr, EVT_CONNECT_RET, cur_pid, cur_tgid);
    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    ev.fd = fd;
    // Carry return code in `family` slot. Negative values are errno;
    // 0 is success; positive is non-standard but recorded literally.
    ev.family = (__u32)(__s32)ret;
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_NET);
}

SEC("kretprobe/__arm64_sys_connect")
int BPF_KRETPROBE(kretprobe_connect_arm64, long ret)
{
    // fd argument is preserved in the calling frame; the kretprobe
    // doesn't get the args directly. We rely on userspace correlating
    // this with the most recent kprobe_connect event for the same pid.
    // fd = -1 signals "look up the recent EVT_CONNECT for this pid".
    emit_connect_ret(-1, ret);
    return 0;
}

SEC("kretprobe/__x64_sys_connect")
int BPF_KRETPROBE(kretprobe_connect_x64, long ret)
{
    emit_connect_ret(-1, ret);
    return 0;
}

// ───── every datagram, raw and packet send: security_socket_sendmsg ──
//
// #14821. This used to be kprobe/udp_sendmsg, emitting only for an IPv4
// destination on port 53 or 5353: a build could send UDP to any other port,
// any IPv6 UDP, or any raw or packet frame, and none of it reached the
// attestation. security_socket_sendmsg is the LSM hook sock_sendmsg calls
// before handing the message to the protocol, so one probe sees every send on
// every family: sendto, sendmsg, sendmmsg (once per message), write() and
// send() on a connected socket, and the io_uring send ops, which do not enter
// the send syscalls at all. It is the same hook the node egress record hooks
// (docs/design/planned/cilockd-node-egress-record.md, section 3).
//
// What is emitted, and what is not:
//   - AF_UNIX and AF_NETLINK sends are skipped: local IPC and the kernel,
//     judged by connect() and bind() as before.
//   - A SOCK_STREAM send is skipped unless it names a destination
//     (sendto(MSG_FASTOPEN) opens a TCP connection without connect()). An
//     ordinary stream send rides a connection connect() already recorded.
//   - Everything else is emitted with the destination it names (msg_name),
//     or, for a connected socket, the peer the socket holds. A send with
//     neither, or whose msg_name could not be read, is emitted as such and
//     recorded as unobservable egress in userspace, never dropped.
//
// DNS (53, 5353) is a classification userspace makes from the destination,
// not a filter here.
//
// Per-event cost: every non-DNS emission is deduplicated per process
// (send_seen), so a UDP-heavy build emits once per (process, socket type,
// destination) instead of once per packet. The entry is written only after
// the ring accepted the event, so a dropped emission is counted and the next
// send retries it; an LRU eviction only re-emits. DNS sends are not
// deduplicated: each query stays a DNSLookup, as it was.
#define CILOCK_AF_UNIX    1
#define CILOCK_AF_INET    2
#define CILOCK_AF_INET6   10
#define CILOCK_AF_NETLINK 16
#define CILOCK_SOCK_STREAM 1

// dest_src: where send_event.addr came from. Values match ebpf.SendDest*.
#define SEND_DEST_MSG_NAME 1 // msg_name, namelen bytes of it (at most 32)
#define SEND_DEST_PEER     2 // the connected peer, as a sockaddr_in / sockaddr_in6
#define SEND_DEST_NONE     3 // no msg_name and no peer the socket names
#define SEND_DEST_UNREAD   4 // msg_name was set and could not be read

// Total: 56 (hdr) + 16 (comm) + 2 + 2 + 2 + 2 + 4 + 4 + 32 (addr) = 120
struct send_event {
    struct cilock_evt_hdr hdr;
    char  comm[TASK_COMM_LEN];
    __u16 sk_family;   // the socket's own family
    __u16 sk_type;     // SOCK_DGRAM / SOCK_RAW / SOCK_STREAM / ...
    __u16 dest_src;    // SEND_DEST_*
    __u16 _pad0;
    __u32 namelen;     // msg_namelen as the kernel holds it (MSG_NAME only)
    __u32 _pad1;
    char  addr[32];    // destination sockaddr; bytes past namelen are zero
};

struct send_seen_key {
    __u64 leader_start; // group leader's start_time: a tgid alone is reused
    __u32 tgid;
    __u16 sk_type;
    __u16 dest_src;
    char  addr[32];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16384);
    __type(key, struct send_seen_key);
    __type(value, __u8);
} send_seen SEC(".maps");

static __always_inline int
send_is_dns(const struct send_event *ev)
{
    if (ev->dest_src != SEND_DEST_MSG_NAME && ev->dest_src != SEND_DEST_PEER)
        return 0;
    if (ev->addr[0] != CILOCK_AF_INET && ev->addr[0] != CILOCK_AF_INET6)
        return 0;
    if (ev->addr[1] != 0)
        return 0;
    __u16 port = ((__u16)(__u8)ev->addr[2] << 8) | (__u8)ev->addr[3];
    return port == 53 || port == 5353;
}

static __always_inline void
emit_send(struct socket *sock, struct msghdr *msg)
{
    if (!sock) return;

    __u32 cur_pid, cur_tgid, cur_ppid;
    if (!emit_filter(&cur_pid, &cur_tgid, &cur_ppid)) return;

    struct sock *sk = BPF_CORE_READ(sock, sk);
    __u16 family = sk ? BPF_CORE_READ(sk, __sk_common.skc_family) : 0;
    if (family == CILOCK_AF_UNIX || family == CILOCK_AF_NETLINK) return;
    __u16 type = (__u16)BPF_CORE_READ(sock, type);
    void *name = msg ? BPF_CORE_READ(msg, msg_name) : NULL;
    if (type == CILOCK_SOCK_STREAM && !name) return;

    struct send_event ev = {};
    fill_hdr(&ev.hdr, EVT_SENDMSG, cur_pid, cur_tgid);
    ev.sk_family = family;
    ev.sk_type = type;

    if (name) {
        int namelen = BPF_CORE_READ(msg, msg_namelen);
        __u32 n = namelen > 0 ? (__u32)namelen : 0;
        ev.namelen = n;
        if (n > sizeof(ev.addr)) n = sizeof(ev.addr);
        if (bpf_probe_read_kernel(ev.addr, n, name) < 0) {
            __builtin_memset(ev.addr, 0, sizeof(ev.addr));
            ev.dest_src = SEND_DEST_UNREAD;
        } else {
            ev.dest_src = SEND_DEST_MSG_NAME;
        }
    } else if (sk && family == CILOCK_AF_INET) {
        __be32 daddr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __be16 dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
        if (daddr || dport) {
            ev.addr[0] = CILOCK_AF_INET;
            __builtin_memcpy(ev.addr + 2, &dport, 2);
            __builtin_memcpy(ev.addr + 4, &daddr, 4);
            ev.dest_src = SEND_DEST_PEER;
        } else {
            ev.dest_src = SEND_DEST_NONE;
        }
    } else if (sk && family == CILOCK_AF_INET6) {
        struct in6_addr d6 = BPF_CORE_READ(sk, __sk_common.skc_v6_daddr);
        __be16 dport = BPF_CORE_READ(sk, __sk_common.skc_dport);
        __u64 hi, lo;
        __builtin_memcpy(&hi, &d6, 8);
        __builtin_memcpy(&lo, (char *)&d6 + 8, 8);
        if (hi || lo || dport) {
            ev.addr[0] = CILOCK_AF_INET6;
            __builtin_memcpy(ev.addr + 2, &dport, 2);
            __builtin_memcpy(ev.addr + 8, &d6, 16);
            ev.dest_src = SEND_DEST_PEER;
        } else {
            ev.dest_src = SEND_DEST_NONE;
        }
    } else {
        ev.dest_src = SEND_DEST_NONE;
    }

    if (send_is_dns(&ev)) {
        bpf_get_current_comm(ev.comm, sizeof(ev.comm));
        if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
            bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_NET);
        return;
    }

    struct send_seen_key key = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    key.leader_start = BPF_CORE_READ(task, group_leader, start_time);
    key.tgid = cur_tgid;
    key.sk_type = type;
    key.dest_src = ev.dest_src;
    __builtin_memcpy(key.addr, ev.addr, sizeof(key.addr));
    if (bpf_map_lookup_elem(&send_seen, &key)) return;

    bpf_get_current_comm(ev.comm, sizeof(ev.comm));
    __u8 one = 1;
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_NET);
    else
        bpf_map_update_elem(&send_seen, &key, &one, BPF_ANY);
}

SEC("kprobe/security_socket_sendmsg")
int BPF_KPROBE(kprobe_security_socket_sendmsg, struct socket *sock, struct msghdr *msg)
{
    emit_send(sock, msg);
    return 0;
}

// ───── fentry/__fput — who closed a written file ────────────────
// fanotify raises FAN_CLOSE_WRITE from __fput (fsnotify_close) with the pid
// of current, the task that dropped the last reference. When that task has
// exited before cilock reads the event, the pid is only a number, and a
// number is reused. So the closer is recorded here, at the same __fput,
// while it is still current: for every file closed with FMODE_WRITE, by any
// task, the key (file, closer's tgid in cilock's pid namespace) records
// whether a closer of the build's fork lineage closed it (build; see
// task_state.lineage, never a pid lookup) and whether any other did
// (other). Userspace attributes an exited closer's event to
// the build only when its key has build set and other clear: a number two
// processes held, one of them not the build's, has both, however the number
// came round (a wrap, clone3 set_tid). Each field is only ever set to 1, so
// a plain store needs no atomic (32-bit atomic or is BPF v3, Linux 5.12). A
// key that could not be stored is counted in closer_overflow and turns that
// attribution off.
#define CILOCK_FMODE_WRITE 0x2
struct closer_seen {
    __u32 build;
    __u32 other;
};
struct closer_key {
    __u64 ino;
    __u32 dev;     // the kernel's s_dev (MKDEV encoding)
    __u32 ns_tgid; // the closer's tgid in cilock's pid namespace, or its thread id
                   // (fput_hook keys both); 0 outside it
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 262144);
    __type(key, struct closer_key);
    __type(value, struct closer_seen);
} closer_records SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} closer_overflow SEC(".maps");

// closer_note sets build or other on k's entry, creating it; a key that
// cannot be stored is counted in closer_overflow.
static __always_inline void
closer_note(struct closer_key *k, int build)
{
    struct closer_seen *v = bpf_map_lookup_elem(&closer_records, k);
    if (!v) {
        struct closer_seen init = {.build = build ? 1 : 0, .other = build ? 0 : 1};
        if (!map_op_failed(bpf_map_update_elem(&closer_records, k, &init, BPF_NOEXIST)))
            return;
        v = bpf_map_lookup_elem(&closer_records, k); // another CPU stored it first
        if (!v) {
            __u32 zero = 0;
            __u64 *n = bpf_map_lookup_elem(&closer_overflow, &zero);
            if (n)
                __sync_fetch_and_add(n, 1);
            return;
        }
    }
    if (build)
        v->build = 1;
    else
        v->other = 1;
}

// fput_hook records the close under the closer's tgid and, for a thread
// that is not its group's leader, under its own id too. fanotify's group is
// made with FAN_REPORT_TID, so an event names the closing thread, and once
// its process has exited the handler cannot map that thread to its group: it
// holds the close under the thread's number (fanotify.Handler.threadGroup).
// Keyed by tgid alone, such a close found no entry and was never the build's
// (#18055: the go command, node and uv open on one thread and close on
// another). A number is a number whichever kind of task holds it, so one key
// space serves both: any task that held the number, as its thread id or its
// group's, and closed the file sets its mark there, and a non-build holder
// still sets other.
static __always_inline int
fput_hook(struct file *file)
{
    if (file) unread_release(file);
    if (!file || !(BPF_CORE_READ(file, f_mode) & CILOCK_FMODE_WRITE))
        return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return 0;
    // A writer released after the write watch was armed (#24600): whatever it
    // wrote may have come after the hash.
    fan_watch_note(inode);
    struct closer_key k = {
        .ino     = BPF_CORE_READ(inode, i_ino),
        .dev     = (__u32)BPF_CORE_READ(inode, i_sb, s_dev),
        .ns_tgid = ns_tgid(),
    };
    // A closer outside cilock's pid namespace has no number fanotify can
    // report (pid 0), so no exited-closer event to decide.
    if (k.ns_tgid == 0)
        return 0;
    int build = 0;
    struct task_struct *cur = bpf_get_current_task_btf();
    if (cur) {
        struct task_state *ts = bpf_task_storage_get(&task_storage, cur, NULL, 0);
        build = ts && ts->lineage;
    }
    closer_note(&k, build);
    __u32 tid = ns_pid();
    if (tid != 0 && tid != k.ns_tgid) {
        k.ns_tgid = tid;
        closer_note(&k, build);
    }
    return 0;
}

SEC("fentry/__fput")
int BPF_PROG(fentry___fput, struct file *file)
{
    return fput_hook(file);
}

// The closer hook as a kprobe, for a kernel that can preempt a trampoline
// program (see the write hooks' kprobe sessions): it runs with preemption off.
SEC("kprobe/__fput")
int BPF_KPROBE(kprobe___fput, struct file *file)
{
    return fput_hook(file);
}

// ───── kprobe/wake_up_new_task — canonical fork hook ────────────
//
// Tetragon-pattern primary fork-watch (V2 Phase 8). Hooked at the
// kernel function that wakes a freshly-cloned task for the first
// time. By the time wake_up_new_task runs:
//   - The child task_struct is fully initialized (pid, tgid, mm, fs)
//   - The child has NOT yet executed its first instruction
//   - We're in the parent's kernel context (bpf_get_current_*
//     returns the parent)
//
// This is the canonical fork hook used by Tetragon (cilium/tetragon
// `bpf_fork.c`). It's strictly better than raw_tp/sched_process_fork
// for our use because:
//   1. Fires LATER in the fork sequence, when the child's data is
//      stable (vs raw_tp which fires earlier with partial init)
//   2. No kretprobe slot pressure
//   3. Single hook covers fork, vfork, clone, clone3 — they all
//      route through wake_up_new_task
//
// We KEEP raw_tp/sched_process_fork (below) as a fallback on
// kernels where wake_up_new_task isn't kprobeable. The kprobe is
// the primary; raw_tp is the safety net.

// ───── born ledger: was every writer of a build-made file the build's ─────
// For a file the build read without its bytes being hashed, the question is
// whether every writer of the inode, since the inode was born, was a task of
// the build's fork lineage (task_state.lineage). If so the bytes are the
// build's own derived data. born[{ino, dev, gen}] holds every inode a lineage
// task created during the trace (gen is 0 on ext2/3/4, see born_key_of); taint is set when any other task opens it
// for writing (fentry/security_file_open), receives a writable descriptor of
// it (fentry/security_file_receive) or truncates it by path
// (fentry/security_path_truncate). Those are every way to write a regular
// file's bytes without already holding a writable struct file of it, so an
// outside writer that is still around after the trace had to pass one of them
// during it (or before the birth, which the birth test refuses). All three
// run for every task on the host; a missing entry or a set taint is never a
// credit, and userspace voids every verdict when a hook missed (its
// recursion_misses) or an insert failed (born_stats.overflow).
//
// An entry lives as long as its inode. On ext2/3/4 the key is (dev, ino),
// and the allocator hands a freed inode number to the next file created,
// whoever creates it and however: an empty O_CREAT|O_RDONLY open or a mknod
// writes nothing a taint hook sees. So the moment an inode can die its entry
// is marked dead: when its link count reaches 0 (on exit from drop_nlink,
// clear_nlink, set_nlink: unlink, rename over it, under the inode's lock),
// and at birth for an O_TMPFILE inode, which has no name to lose. A dead
// entry answers no lineage open (WST_ABSENT); only a lineage birth on the
// number brings it back, keeping its taint, and a death racing that birth
// still leaves it dead (born_on_open's fenced link-count read).
//
// Only brand-new inodes are born: FMODE_CREATED (this open created the name)
// or __O_TMPFILE. An O_TRUNC open of an existing file is not adopted: the
// truncate runs after security_file_open, in handle_truncate, and can fail,
// and the open then fails with a CLEAN entry over the pre-trace bytes.
//
// The open event carries the ledger's view of this open in openat_event.pad
// bits 8-15 (WST_*, WriterState* in born_ledger_linux.go); the low byte stays
// the stash-only OPENAT2_* marks, which emit_openat_ret clears.
#define WST_SHIFT 8
#define WST_MASK  0xff00
#define WST_NONE            0 // no security_file_open ran (O_PATH, hook not attached)
#define WST_ABSENT          1 // no ledger entry: writer unknown
#define WST_CREATED_NOW     2 // this open created the inode and inserted it CLEAN
#define WST_CLEAN_AT_OPEN   3 // born by the build, untainted at this open
#define WST_TAINTED_AT_OPEN 4 // born by the build and tainted, a reused key, or a raced birth
#define WST_UNSUPPORTED_FS  5 // filesystem outside the s_magic allowlist (overlayfs in v1)
#define WST_MULTI           6 // a second security_file_open inside the same open
#define WST_NONREGULAR      7 // not a regular file
#define WST_LEDGER_FULL     8 // the insert failed (born_stats.overflow)
// pad bit 16, beside the writer state: the ledger keyed this open's inode with
// gen 0 (born_key_of), so userspace looks its entry up under gen 0.
#define BORN_KEY_NOGEN      0x10000

// FMODE_CREATED is 0x100000 in include/linux/fs.h at v5.10 and v6.6 and
// (__force fmode_t)(1 << 20) at v7.3: the same bit. It is a #define, not an
// enum, so it is in no kernel's BTF and no CO-RE relocation can check it; an
// integration test that creates a file and expects WST_CREATED_NOW is the
// ratchet. lookup_open clears it and sets it only on the path that created
// the dentry; a stacked filesystem's backing-file open never carries it.
#define CILOCK_FMODE_CREATED 0x100000
// __O_TMPFILE: the generic and x86 values agree (arm64 uses the generic).
#define CILOCK_O_TMPFILE 020000000
// O_TRUNC: 01000 on x86 and the generic table alike (arm64 uses the generic).
#define CILOCK_O_TRUNC 01000

// s_magic allowlist: filesystems whose bytes change only through a local
// struct file or truncate, and whose (s_dev, i_ino, i_generation) names one
// inode. NFS, FUSE, 9p and virtiofs can change with no local writer;
// overlayfs opens its backing file through a second security_file_open and
// is v1.1; btrfs is out until the key carries the subvolume: every subvolume
// of one btrfs shares i_sb->s_dev (stat's st_dev is the subvolume's anon_dev,
// which the inode does not carry), inode numbers repeat across subvolumes,
// and i_generation is the creating transaction, which two files in two
// subvolumes can share.
#define CILOCK_EXT4_MAGIC  0xEF53     // ext2/3/4 share it
#define CILOCK_XFS_MAGIC   0x58465342
#define CILOCK_TMPFS_MAGIC 0x01021994

// Fields the reduced x86 header leaves out, matched to the running kernel's
// types by name (CO-RE). i_writecount is an atomic_t on every kernel since
// 2.6; s_magic an unsigned long.
#pragma clang attribute push (__attribute__((preserve_access_index)), apply_to = record)
struct atomic___born { int counter; };
struct inode___born { struct atomic___born i_writecount; unsigned int i_nlink; };
struct super_block___born { unsigned long s_magic; };
struct task_struct___born { unsigned int flags; };
#pragma clang attribute pop

struct born_key {
    __u64 ino;
    __u32 dev; // the kernel's s_dev (MKDEV encoding), as closer_key
    __u32 gen; // i_generation, or 0 where an outsider can set it (born_key_of)
};
// taint only ever goes 0 -> 1, so a plain store needs no atomic (32-bit
// atomic or is BPF v3, Linux 5.12). dead: the inode that made the entry may
// be gone (born_on_death), so the entry names no live inode until a lineage
// birth on the same key. pending: a birth inserted or revived the entry and
// has not finished its birth test; until it has, the entry vouches for
// nothing, since an outsider who wrote before the insert and truncated back to
// 0 before the test would leave it clean. Only the birth that set it clears
// it, and only when its test passed. Userspace's final read (BornClean) is the
// taint word alone: a death after a clean read does not change what was read,
// and an open that saw dead or pending was never a credit.
struct born_val {
    __u32 taint;
    __u16 dead;
    __u16 pending;
    // Who held write access when this key's birth raced (the birth test found
    // another write descriptor or a non-empty file). Each is a byte only ever
    // stored 0 -> 1, so a plain store needs no atomic and two racers cannot
    // lose each other's bit. A toucher is noted BEFORE it takes write access
    // (born_on_touch, from do_dentry_open and vfs_truncate), so every holder
    // counted in i_writecount has a note. pre_*: touched BEFORE the birth
    // inserted its entry, noted in pre_open; post_*: after, noted here. *_lin: a
    // task of the build's fork lineage; *_out: any other. other: the taint has a
    // cause that is not a race (a reused generation-keyed key). raced: the birth
    // test failed (a count: how many births of this key raced, saturating at
    // 255, which userspace reads as unaccounted). Userspace says "build" only for raced, a lineage toucher and
    // none of *_out, died, other, a lost note or an unobserved hook (raceVerdictOf in
    // born_ledger_linux.go).
    __u8 raced, pre_lin, pre_out, post_lin, post_out, other;
    // died: the inode number this key names has died during the trace (the last
    // name went, or the birth was nameless, or a birth found the key already
    // taken), so what these bytes say may be an earlier inode's. Only ever
    // stored 0 -> 1 and never cleared: a revived entry keeps it. Every race on
    // a died key is unknown, an outside note included (raceVerdictOf).
    __u8 died;
    __u8 pad;
};

// pre_open: for an inode with NO ledger entry, who is about to hold write access
// to it. A raced birth is a write open that ran between the new name becoming
// visible and the creator's security_file_open inserting the entry, and
// do_dentry_open takes the write count (get_write_access) BEFORE that hook, so
// a holder preempted in between is already counted in i_writecount while no
// security_file_open note names it. The note is made earlier: born_on_touch
// runs at do_dentry_open's entry (and vfs_truncate's, the other path to
// get_write_access), before the count is taken, and notes the toucher here
// when no entry exists yet. The note is stored, fenced, and the entry looked up
// AGAIN (born_note_racer); the birth inserts its entry, fences, reads the
// count, then reads this map. Either the birth's read sees the note or the
// toucher's second lookup sees the entry, and a holder the count shows was
// noted before it counted. A refused insert is counted
// (born_stats.pre_overflow) and makes every verdict unknown.
//
// dead: the inode died (born_on_death) or was found dead by a toucher
// (born_note_racer), so the bits may be an earlier inode's and the next birth on
// the key is unknown whatever they say. A note is never deleted by a death:
// the mark goes on it, the birth spends it and carries the mark to its entry.
struct pre_val {
    __u8 lin, out, dead;
    __u8 pad;
};
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 131072);
    __type(key, struct born_key);
    __type(value, struct pre_val);
} pre_open SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 524288);
    __type(key, struct born_key);
    __type(value, struct born_val);
} born SEC(".maps");

// Counters, read by userspace; only ever incremented with a non-fetching add
// (BPF_XADD, any kernel). fence/fenced are born_fence's atomic target and
// its fetched value, not counters.
struct born_stats {
    __u64 overflow;     // inserts the map refused; any voids the ledger
    __u64 births;       // births tested: inserted CLEAN, or on an existing (dev, ino) key
    __u64 eexist;       // birth opens whose generation-keyed key already existed: tainted
    __u64 taint_open;   // taints by a non-lineage write open
    __u64 taint_recv;   // taints by a non-lineage receive of a writable file
    __u64 taint_trunc;  // taints by a non-lineage truncate(2)
    __u64 race_taint;   // births tainted by the post-insert re-read
    __u64 lineage_miss; // a watched task with no task storage where lineage decided
    __u64 taint_perm;   // taints by a non-lineage write permission check (any write path)
    __u64 taint_ioctl;  // taints by a FS_IOC_SETVERSION attempt (any task): the key would change
    __u64 deaths;       // entries marked dead: the inode's last name went, or it was born nameless
    __u64 fence, fenced;
    __u64 lineage_recv; // regular files a build task received (SCM_RIGHTS, pidfd_getfd, seccomp addfd)
    __u64 vm_cross;     // process_vm_readv/writev by a build task on a task outside the build
    __u64 pre_overflow; // pre_open inserts the map refused; any voids the race verdicts
    __u64 stacked_touch; // write opens of an overlayfs file on a kernel whose backing-file open the touch hook cannot name (born_cfg.stacked_abi); any voids the race verdicts
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct born_stats);
} born_stats SEC(".maps");

#define BORN_COUNT(st, f) do { if (st) __sync_fetch_and_add(&(st)->f, 1); } while (0)

// born_cfg: PF_IO_WORKER's bit for the running kernel, set by the loader from
// uname (0x00000010 from 5.12, 0x20000000 before; a #define, not in BTF). An
// io_uring SQPOLL thread or io-wq worker is created by the ring's owner and
// inherits the lineage mark at fork, but it issues whatever a holder of the
// ring submits, the ring being passable to any task: so it counts as outside
// the lineage, which can only withhold a credit. 0 (unset) treats no task as
// a worker.
//
// stacked_abi: do_dentry_open takes the inode as an argument (before 6.8) or
// the loader could not tell. A stacked filesystem's backing-file open then
// reaches it with the overlay's dentry and the real filesystem's inode, which
// the touch hook, reading the dentry's, does not note. A write open of an
// overlayfs file on such a kernel is counted instead (born_stats.stacked_touch)
// and userspace calls every race unknown.
struct born_cfg {
    __u32 pf_io_worker;
    __u32 stacked_abi;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct born_cfg);
} born_cfg_map SEC(".maps");

// CILOCK_BORN_TEST_HOLD builds the test-only object (Makefile: the _hold
// objects, which nothing embeds; TestBornLedger_PendingBirthVouchesForNothing
// loads one through CILOCK_DEV_BPF_OBJECT_PATH). It widens a birth's window,
// between the entry's insert and the end of its birth test, from a few
// instructions to a spin a lineage reader on another CPU can land inside, and
// records the window's bounds (bpf_ktime_get_ns): t0 after the insert, t1
// when the birth test has read what it checks and before the entry may vouch,
// for the test to check its opens against. The production objects are built without it.
#ifdef CILOCK_BORN_TEST_HOLD
#define CILOCK_BORN_TEST_SPINS 8192 // the verifier walks the spin once per path into it: 16384 no longer fits its 1M-instruction budget
struct born_test_window {
    __u64 t0, t1, holds;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct born_test_window);
} born_test_window_map SEC(".maps");

static __always_inline void
born_test_hold(void)
{
    __u32 zero = 0;
    struct born_test_window *w = bpf_map_lookup_elem(&born_test_window_map, &zero);
    if (!w)
        return;
    w->t0 = bpf_ktime_get_ns();
    w->t1 = 0;
#pragma clang loop unroll(disable)
    for (int i = 0; i < CILOCK_BORN_TEST_SPINS; i++)
        KV(w->holds) = bpf_ktime_get_ns();
}

static __always_inline void
born_test_release(void)
{
    __u32 zero = 0;
    struct born_test_window *w = bpf_map_lookup_elem(&born_test_window_map, &zero);
    if (w)
        w->t1 = bpf_ktime_get_ns();
}

// born_test_stall_map: the test-only stand-in for a task preempted between
// get_write_access and security_file_open, which a test cannot stop there on
// one CPU (a hook runs with preemption off or the task is not stopped at all).
// tgid names the task; mode bit 1 makes born_on_open return at once for it, as
// if its security_file_open had not run yet (it never does), bit 2 makes
// born_on_touch return for it, which is the ledger before the touch hooks:
// the control that shows the stall hides the task when nothing notes it
// earlier.
#define BORN_STALL_OPEN  1
#define BORN_STALL_TOUCH 2
struct born_test_stall {
    __u32 tgid, mode;
};
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct born_test_stall);
} born_test_stall_map SEC(".maps");

static __always_inline int
born_test_stalled(__u32 bit)
{
    __u32 zero = 0;
    struct born_test_stall *s = bpf_map_lookup_elem(&born_test_stall_map, &zero);
    return s && s->tgid && s->tgid == (__u32)(bpf_get_current_pid_tgid() >> 32) && (s->mode & bit);
}
#else
static __always_inline void born_test_hold(void) {}
static __always_inline void born_test_release(void) {}
#define BORN_STALL_OPEN  1
#define BORN_STALL_TOUCH 2
static __always_inline int born_test_stalled(__u32 bit) { (void)bit; return 0; }
#endif

// born_fence orders the birth insert's stores before the re-read of
// i_writecount and i_size: the store-buffer pattern, where each side stores
// and then loads what the other stored, needs a full barrier on both sides.
// The outsider's is already there: its get_write_access is
// atomic_inc_unless_negative, a fully ordered RMW when it succeeds, and it
// comes before its security_file_open looks the key up. The toucher notes
// (born_on_touch) are ordered before that increment by born_note_racer's own
// born_fence. The creator's insert
// is published under the bucket lock, and a lock release orders nothing
// against a later load, so this adds one. x86: the JIT emits BPF_XADD (a
// non-fetching add, any kernel) with a LOCK prefix, a full barrier. arm64: a
// non-fetching add is STADD, which orders nothing, so this is the
// kname_fence idiom, a fetching add the JIT emits as LDADDAL (or an
// LDXR/STLXR loop ended by DMB ISH), fully ordered, kept by storing the
// fetched value (volatile); -mcpu=v3 is on the arm64 object only, and arm64
// fentry needs 6.0 anyway. A second BPF_NOEXIST update would take the same
// bucket lock, but not always (the lock can be refused: -EBUSY, and
// -EDEADLK or -ETIMEDOUT from the resilient spinlock), and only its errno
// would tell, which no map op result here is read as (map_op_failed). Returns
// 0 when there was nothing to fence on: the caller then counts the birth as
// raced.
static __always_inline int
born_fence(struct born_stats *st)
{
    if (!st)
        return 0;
#if defined(__TARGET_ARCH_arm64)
    KV(st->fenced) = __sync_fetch_and_add(&st->fence, 1);
#else
    __sync_fetch_and_add(&st->fence, 1);
#endif
    return 1;
}

// born_load_fence orders the read of i_writecount before the read of i_size
// (the kname_fence idiom: x86 keeps loads in order, arm64 does not).
static __always_inline void
born_load_fence(struct born_stats *st)
{
#if defined(__TARGET_ARCH_arm64)
    if (st)
        KV(st->fenced) = __sync_fetch_and_add(&st->fence, 1);
#else
    (void)st;
#endif
}

static __always_inline void
born_snap(__u32 *pad, __u32 wst)
{
    if (pad)
        *pad = (*pad & ~(__u32)WST_MASK) | (wst << WST_SHIFT);
}

// born_lineage reports whether current is of the build's fork lineage. A
// task with no task storage is not (that is every task outside the trace).
// When such a task is still a watched pid, a build task may have lost its
// mark (the storage allocation at fork failed), so it is counted when
// counting matters (count set: a would-be birth or a taint). Either way it is
// treated as outside the lineage: it cannot birth, only taint, so the error
// only ever withholds a credit.
static __always_inline int
born_lineage(struct born_stats *st, int count)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    if (!cur)
        return 0;
    __u32 zero = 0;
    struct born_cfg *cfg = bpf_map_lookup_elem(&born_cfg_map, &zero);
    struct task_struct___born *curb = (void *)cur;
    if (cfg && cfg->pf_io_worker && (BPF_CORE_READ(curb, flags) & cfg->pf_io_worker))
        return 0;
    struct task_state *ts = bpf_task_storage_get(&task_storage, cur, NULL, 0);
    if (ts)
        return ts->lineage ? 1 : 0;
    // A watched pid counts only for this very task (#15879): the number
    // alone may be a reused one.
    if (count && watched_has_task((struct task_struct *)bpf_get_current_task()))
        BORN_COUNT(st, lineage_miss);
    return 0;
}

// born_fs_watched: the ledger watches the inode's filesystem (the s_magic
// allowlist). A racer note on any other filesystem would only fill pre_open.
static __always_inline int
born_fs_watched(struct inode *inode)
{
    struct super_block___born *sb = (void *)BPF_CORE_READ(inode, i_sb);
    unsigned long magic = sb ? BPF_CORE_READ(sb, s_magic) : 0;
    return magic == CILOCK_EXT4_MAGIC || magic == CILOCK_XFS_MAGIC || magic == CILOCK_TMPFS_MAGIC;
}

// born_key_reusable: the key names the inode by (dev, ino) alone (ext2/3/4,
// born_key_of), so the number a death frees comes back as another inode on the
// same key. xfs and tmpfs keys carry the generation, which tells the next inode
// on the number apart.
static __always_inline int
born_key_reusable(struct inode *inode)
{
    struct super_block___born *sb = (void *)BPF_CORE_READ(inode, i_sb);
    return sb && BPF_CORE_READ(sb, s_magic) == CILOCK_EXT4_MAGIC;
}

// born_note_racer records that a task (outside: not of the build's lineage)
// holds or held write access to the inode k names, so that a birth of k that
// raced can say who raced it. With an entry present the bit goes on the entry
// (post_*), whether or not the key has died: a died entry says unknown by
// itself and an entry is never deleted, so a toucher that finds one never
// touches pre_open. With none it goes in pre_open, then the entry is looked up
// AGAIN behind a full barrier: a birth that inserted its entry after the first
// lookup either sees this note when it reads pre_open (it fences first) or
// this second lookup sees its entry. born_fence is the same barrier the birth
// test uses. A refused insert is counted, never ignored.
//
// The inode may be dead already (born_on_death ran, and found no entry and no
// note to mark, or this note would have been marked by it): an open file
// description outlives the last name, so a write by a task holding one reaches
// here after the death. After the same barrier the link count is read; a dead
// inode marks the note dead (the next birth on the number is unknown) and the
// entry, if one has appeared, died. The death stores the count and fences
// before it looks for a note, this stores the note and fences before it reads
// the count: one of them sees the other.
static __always_inline void
born_note_racer(struct inode *inode, struct born_key *k, struct born_stats *st, int outside)
{
    struct born_val *v = bpf_map_lookup_elem(&born, k);
    if (v) {
        if (outside) v->post_out = 1; else v->post_lin = 1;
        return;
    }
    struct pre_val *p = bpf_map_lookup_elem(&pre_open, k);
    if (!p) {
        struct pre_val p0 = {};
        bpf_map_update_elem(&pre_open, k, &p0, BPF_NOEXIST);
        p = bpf_map_lookup_elem(&pre_open, k);
        if (!p) {
            // Gone again: a birth spent the note between the insert and this
            // lookup, so its entry exists now and takes the bit. Only a note
            // that is neither stored nor answered by an entry is lost.
            born_fence(st);
            v = bpf_map_lookup_elem(&born, k);
            if (v) {
                if (outside) v->post_out = 1; else v->post_lin = 1;
            } else {
                BORN_COUNT(st, pre_overflow);
            }
            return;
        }
    }
    if (outside) p->out = 1; else p->lin = 1;
    born_fence(st);
    v = bpf_map_lookup_elem(&born, k);
    if (v) {
        if (outside) v->post_out = 1; else v->post_lin = 1;
    }
    // Only a key without a generation can come back as another inode; a
    // generation-keyed key is never borne twice, so a note on it is never
    // inherited.
    if (!born_key_reusable(inode))
        return;
    struct inode___born *ib = (void *)inode;
    if (BPF_CORE_READ(ib, i_nlink) != 0)
        return;
    // Dead: mark the note, fence, and the entry if it is there by now (a birth
    // that spent the note before this store reads the mark's absence, but then
    // its entry is there for the lookup below).
    p->dead = 1;
    born_fence(st);
    v = bpf_map_lookup_elem(&born, k);
    if (v)
        v->died = 1;
}

static __always_inline void
born_taint(struct inode *inode, struct born_key *k, struct born_stats *st, int how)
{
    struct born_val *v = bpf_map_lookup_elem(&born, k);
    if (!v) {
        // No entry yet. A write open is noted by born_on_touch before it counts.
        // A task outside the build that holds write access without opening the
        // file (the open file description is shared, the count is the opener's:
        // a descriptor RECEIVED, a write through an io_uring ring a build task
        // registered the file with, a truncate or a generation change) is the
        // same hazard, and a lineage opener's own note must not make the race the
        // build's: note the task. A write is checked on every call, so it notes
        // once per inode: a note that already says out is left alone.
        if (how != BORN_TAINT_OPEN && born_fs_watched(inode)) {
            struct pre_val *p = how == BORN_TAINT_PERM ? bpf_map_lookup_elem(&pre_open, k) : 0;
            if (!p || !p->out)
                born_note_racer(inode, k, st, 1);
        }
        return;
    }
    v->taint = 1;
    v->post_out = 1;
    switch (how) {
    case BORN_TAINT_RECV:  BORN_COUNT(st, taint_recv); break;
    case BORN_TAINT_TRUNC: BORN_COUNT(st, taint_trunc); break;
    case BORN_TAINT_PERM:  BORN_COUNT(st, taint_perm); break;
    case BORN_TAINT_IOCTL: BORN_COUNT(st, taint_ioctl); break;
    default:               BORN_COUNT(st, taint_open); break;
    }
}

// born_key_of names the inode in the ledger and returns 1 when the key leaves
// the generation out. The key must name one inode by facts an outsider cannot
// set. On ext2/3/4 i_generation is not one of them: FS_IOC_SETVERSION sets it
// through any descriptor the owner holds, a read-only one included (ext2, and
// ext4 without metadata_csum), so an outsider could reuse a deleted born
// file's inode number, write, and set the generation back to the deleted
// file's, and every taint it caused would land on a key the clean entry does
// not have. There the key is (dev, ino) alone: the bitmap allocator never
// gives one inode number to two live inodes of one filesystem, so every write
// to any inode that ever bears the number, the reuser's included, reaches the
// same entry. xfs and tmpfs keep the generation (neither implements
// SETVERSION, and a tmpfs mounted inode32 can hand out an inode number twice
// after wrapping, which its random generation tells apart).
static __always_inline int
born_key_of(struct born_key *k, struct inode *inode)
{
    k->ino = BPF_CORE_READ(inode, i_ino);
    k->dev = (__u32)BPF_CORE_READ(inode, i_sb, s_dev);
    struct super_block___born *sb = (void *)BPF_CORE_READ(inode, i_sb);
    if (sb && BPF_CORE_READ(sb, s_magic) == CILOCK_EXT4_MAGIC) {
        k->gen = 0;
        return 1;
    }
    k->gen = BPF_CORE_READ(inode, i_generation);
    return 0;
}

// born_on_write taints the inode behind a non-lineage write that the
// permission or truncate hook sees. security_file_permission(MAY_WRITE) runs
// on every write path that moves bytes through a struct file, whoever opened
// it: write(2) and its vectored and positional forms, io_uring's write ops on
// a registered (fixed) file of a ring another task set up and passed on,
// splice and copy_file_range into the file, fallocate. security_file_truncate
// (6.2 on; before it ftruncate(2) runs security_path_truncate) is the
// truncate by descriptor, io_uring's included. The open and receive hooks
// stay: a store through a shared mapping runs neither of these.
//
// Documented limit (vhclimb ruling 2026-11-22 20:20Z): a ring the build shares
// with an outside process. An outsider queues a write on a ring a build thread
// submits (or on a file the build registered), so the permission check runs as
// a build task and is not an outside touch. That is a build task acting on
// outsider-chosen input (as with a pipe or a shared buffer), the same property
// every ledger credit has, raced or not; it needs the build to share its ring
// outward and is not a question of who the writer is. A ring-sharing detector
// that downgrades every race in the trace to unknown is queued for the GA cut.
// An SQPOLL thread and an io-wq worker are PF_IO_WORKER tasks, which
// born_lineage counts as outside, so what they submit is noted as an outside
// touch; only a build task that submits an SQE itself is a build touch.
static __always_inline void
born_on_write(struct file *file, int how)
{
    if (!file) return;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    if (born_lineage(st, 1)) return;
    struct born_key k = {};
    born_key_of(&k, inode);
    born_taint(inode, &k, st, how);
}


// born_on_touch notes who is about to take write access to a regular file,
// BEFORE the write count goes up. A raced birth is a creator whose test found
// i_writecount above its own open's, or a size above 0, and the question is
// whose that was. do_dentry_open takes get_write_access first and calls
// security_file_open second, and a task can be preempted between the two (the
// kernels the build runs on are CONFIG_PREEMPT), holding the count and having
// run no hook that names it. A note made in security_file_open would miss it,
// and a verdict read meanwhile would call the race the build's. This runs at
// the entry of do_dentry_open (fentry, or its kprobe twin on a kernel that can
// preempt a trampoline program) and of vfs_truncate, the other caller of
// get_write_access that opens no file, so every task counted in i_writecount
// noted itself before it was counted: born_note_racer stores the note and then
// fences, and the count increment is a fully ordered RMW, so a creator that
// reads the count high and then reads pre_open (after its own fence) finds
// the note, or the entry it looks up again has the bit.
//
// A lineage task creating the file (FMODE_CREATED or O_TMPFILE) is the birth
// itself: its open is the one the birth test expects, and it is not noted. A
// lineage task that opens an existing file is a toucher like any other, and
// "build" needs one. Over-reporting is safe: a note for an open that then
// fails, or one left in pre_open (it dies with the inode, born_on_death),
// can only turn a later verdict from build toward outside. Notes are made for
// every task, on every watched filesystem, so the map can fill: that is
// counted, and every verdict is unknown then.
static __always_inline void
born_on_touch(struct inode *inode, int creating)
{
    if (!inode) return;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return;
    if (!born_fs_watched(inode)) return;
    if (born_test_stalled(BORN_STALL_TOUCH)) return;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    int lineage = born_lineage(st, 1);
    if (lineage && creating) return;
    struct born_key k = {};
    born_key_of(&k, inode);
    born_note_racer(inode, &k, st, !lineage);
}

// born_on_stacked_touch counts a write open (or O_TRUNC open) of an overlayfs
// file on a kernel whose stacked open the touch hook cannot see through
// (born_cfg.stacked_abi). Only the user-facing open reaches here with the
// overlay's inode; whether it has a backing file on a watched filesystem is
// not known, so each is counted and the race verdicts go to unknown.
#define CILOCK_OVERLAYFS_MAGIC 0x794c7630
static __always_inline void
born_on_stacked_touch(struct inode *inode)
{
    if (!inode) return;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;
    struct born_cfg *cfg = bpf_map_lookup_elem(&born_cfg_map, &zero);
    if (!cfg || !cfg->stacked_abi) return;
    struct super_block___born *sb = (void *)BPF_CORE_READ(inode, i_sb);
    if (!sb || BPF_CORE_READ(sb, s_magic) != CILOCK_OVERLAYFS_MAGIC) return;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    BORN_COUNT(st, stacked_touch);
}

// born_on_dentry_open: do_dentry_open's entry, whose file is not yet open:
// f_inode is not set (the function sets it), so the inode is the dentry's.
// Limit: a stacked filesystem's backing-file open (open_with_fake_path, before
// 6.8) carries the real inode as the function's second argument and a fake path
// whose dentry is the upper filesystem's, which is not a watched filesystem; the
// note for that open is not made. The ledger does not support overlayfs in v1
// (WST_MULTI, WST_UNSUPPORTED_FS), and this program reads only the first
// argument so that one body serves the 2-argument and 3-argument ABIs.
// A write open takes the count here; an open with O_TRUNC and no write mode
// (Linux allows O_RDONLY|O_TRUNC) takes it after the open, in do_open's
// handle_truncate, which cannot be hooked (static, inlined) and runs later
// than this entry, so the note is made now.
static __always_inline void
born_on_dentry_open(struct file *file)
{
    if (!file) return;
    fmode_t fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    if (!(fmode & CILOCK_FMODE_WRITE) && !(fflags & CILOCK_O_TRUNC)) return;
    int creating = (fmode & CILOCK_FMODE_CREATED) || (fflags & CILOCK_O_TMPFILE);
    struct inode *inode = BPF_CORE_READ(file, f_path.dentry, d_inode);
    born_on_stacked_touch(inode);
    born_on_touch(inode, creating);
}

// born_on_vfs_truncate: truncate(2) by path counts as a writer for the length
// of the truncate (vfs_truncate: get_write_access, security_path_truncate,
// do_truncate), on no struct file.
static __always_inline void
born_on_vfs_truncate(const struct path *path)
{
    if (!path) return;
    born_on_touch(BPF_CORE_READ(path, dentry, d_inode), 0);
}

SEC("fentry/do_dentry_open")
int BPF_PROG(fentry_do_dentry_open, struct file *file)
{
    born_on_dentry_open(file);
    return 0;
}

SEC("fentry/vfs_truncate")
int BPF_PROG(fentry_vfs_truncate, const struct path *path)
{
    born_on_vfs_truncate(path);
    return 0;
}

SEC("kprobe/do_dentry_open")
int BPF_KPROBE(kprobe_do_dentry_open, struct file *file)
{
    born_on_dentry_open(file);
    return 0;
}

SEC("kprobe/vfs_truncate")
int BPF_KPROBE(kprobe_vfs_truncate, const struct path *path)
{
    born_on_vfs_truncate(path);
    return 0;
}

// born_spend_note is the end of a birth's race accounting, a subprogram of its
// own because inlined into born_on_open it takes the test object's verifier
// walk over its instruction limit. Who raced the birth: every toucher noted in
// pre_open before this entry existed. Each noted itself before it took the
// write count it left in i_writecount (born_on_touch), and this read comes
// after the count's read, which comes after born_fence: a holder the count
// showed is noted here, or its second lookup found this entry and took post_*
// (born_note_racer). No clock is involved: a holder that has not run any later
// hook is still in the note. The note is spent either way.
//
// The key died when the inode is nameless (nothing sees it die) or a death or
// a dead toucher marked the note, and a (dev, ino) number comes back as another
// inode: the entry takes the mark with the bits, so the number's next birth
// cannot inherit them as its own. Every store to a race byte is a plain store
// of 1, never a read-modify-write: a death storing died between the read and
// the write would be written over (the ratchet in born_ledger_ratchet_test.go).
static __attribute__((noinline)) void
born_spend_note(struct born_val *v, struct born_key *k, int raced, int nameless, int nogen)
{
    if (v && nameless && nogen)
        v->died = 1;
    struct pre_val *pv = bpf_map_lookup_elem(&pre_open, k);
    if (pv) {
        if (v && pv->dead && nogen)
            v->died = 1;
        if (raced && v) {
            if (pv->lin) v->pre_lin = 1;
            if (pv->out) v->pre_out = 1;
        }
        bpf_map_delete_elem(&pre_open, k);
    }
}

// born_on_open runs from fentry/security_file_open for every task, after the
// filter_enabled check: births need lineage, which exists only after the
// bootstrap sentinel, and a write after the build's tree is dead cannot
// change what it read. s is where this open's born state goes: the pad of
// this thread's in-flight openat stash (the kretprobe rank), the born word of
// its open_inflight window (the fexit and sys_exit ranks), or NULL when no
// capture program admitted the open.
static __always_inline void
born_on_open(struct file *file, __u32 *s)
{
    // Test object only: a task stalled before this hook ran (born_test_stall_map).
    if (born_test_stalled(BORN_STALL_OPEN))
        return;
    // A second security_file_open inside one open is a stacked filesystem
    // opening its backing file (overlayfs). v1 does not pair the two, so the
    // open is WST_MULTI and the lineage side stops; the outside-writer side
    // below still runs, since a taint must never be skipped.
    int multi = s && ((*s & WST_MASK) != 0);
    if (multi)
        born_snap(s, WST_MULTI);

    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) {
        if (!multi)
            born_snap(s, WST_NONREGULAR);
        return;
    }

    __u32 zero = 0;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    fmode_t fmode = BPF_CORE_READ(file, f_mode);
    __u32 fflags = BPF_CORE_READ(file, f_flags);
    int birth = (fmode & CILOCK_FMODE_CREATED) || (fflags & CILOCK_O_TMPFILE);
    int lineage = born_lineage(st, birth || (fmode & CILOCK_FMODE_WRITE));

    struct born_key k = {};
    int nogen = born_key_of(&k, inode);
    if (s && nogen)
        *s |= BORN_KEY_NOGEN;

    if (!lineage) {
        // No allowlist here: a key that is absent just misses.
        if (fmode & CILOCK_FMODE_WRITE)
            born_taint(inode, &k, st, BORN_TAINT_OPEN);
        return;
    }
    if (multi)
        return;

    struct super_block___born *sb = (void *)BPF_CORE_READ(inode, i_sb);
    unsigned long magic = sb ? BPF_CORE_READ(sb, s_magic) : 0;
    if (magic != CILOCK_EXT4_MAGIC && magic != CILOCK_XFS_MAGIC &&
        magic != CILOCK_TMPFS_MAGIC) {
        born_snap(s, WST_UNSUPPORTED_FS);
        return;
    }

    // do_dentry_open takes get_write_access for a write open before it calls
    // security_file_open, so i_writecount already counts this open. The new
    // name is visible before this hook runs (lookup_open unlocks the
    // directory before do_open), so an outsider may already hold a write
    // descriptor (the count is higher) or have written and closed (the size
    // is not 0). A negative count is an executable's deny_write_access.
    //
    // The entry is inserted FIRST and the birth test runs after it, behind a
    // full barrier, and in this order: the write count, a load barrier, the
    // size. An outsider's write open is get_write_access (a fully ordered
    // RMW) and then its security_file_open's lookup of the key. Either its
    // lookup saw the entry (it tainted it) or its increment is ordered before
    // the insert, and then before this read of the count: the count is
    // high, unless it has closed since. A close is __fput, which runs
    // fsnotify_close (an SRCU read lock, a full barrier) between the write's
    // store of i_size and put_write_access's decrement, so a decrement this
    // read observes has the written size ordered before it, and the size
    // read after the load barrier sees it. Checking the size first, as the
    // first version did, let an outsider open, write and close between the
    // two reads and pass both. A birth that fails the test stays in the
    // ledger tainted (never credited), as a reused generation-keyed key does.
    // On a (dev, ino) key that already exists the same argument holds with
    // the old entry in place of the insert: it was there before the
    // outsider's open, so that open's lookup found it.
    //
    // The link count is read after the same barrier, for the same reason. A
    // death (born_on_death) stores the count, fences, then looks the key up
    // and stores dead; a birth publishes the entry live (the insert, or the
    // revive below), fences, then reads the count. Either the death's lookup
    // found the published entry, or its count store is ordered before this
    // read and the count is 0; and a death store of dead that lands before
    // the revive's store of live has its count store ordered before this
    // read too (both sides fenced). Either way the entry ends dead. An
    // O_TMPFILE inode reads 0 here (d_tmpfile dropped its count before the
    // open): it has no name to lose and dies at its last close, which no hook
    // sees, so it is dead from birth, and a linkat(2) naming it later does
    // not revive it (that only withholds a credit).
    struct inode___born *ib = (void *)inode;
    int expected_wc = (fmode & CILOCK_FMODE_WRITE) ? 1 : 0;
    struct born_val *v;
    if (birth) {
        struct born_val v0 = { .pending = 1 };
        int inserted = !map_op_failed(bpf_map_update_elem(&born, &k, &v0, BPF_NOEXIST));
        if (!inserted) {
            // The key is present (-EEXIST: the existence check comes before
            // the allocation that could fail), or the bucket lock was
            // refused, or the map is full.
            v = bpf_map_lookup_elem(&born, &k);
            if (!v) {
                BORN_COUNT(st, overflow);
                born_snap(s, WST_LEDGER_FULL);
                return;
            }
            if (!nogen) {
                // A generation-keyed entry is another inode's: unproven.
                v->taint = 1;
                BORN_COUNT(st, eexist);
                v->other = 1;
                v->died = 1; // two inodes on one entry: unknown, an outside bit included
                born_snap(s, WST_TAINTED_AT_OPEN);
                return;
            }
            // A (dev, ino) entry is this inode number's whole history during
            // the trace: every outside write to any inode that bore it
            // tainted it, and stays. This birth only checks its own start
            // below and adds to that history; it never clears it. It does
            // bring a dead entry back, before the barrier: the number names
            // this inode now, unless the count read after it says otherwise.
            // The number was taken before, so an earlier inode bore it: the
            // key is died, and whatever race history it carries cannot be
            // told from this inode's. Set before anything else is read.
            v->died = 1;
            v->pending = 1;
            v->dead = 0;
        }
        BORN_COUNT(st, births);
        born_test_hold();
        int raced = !born_fence(st);
        int nameless = 1;
        if (!raced) {
            nameless = BPF_CORE_READ(ib, i_nlink) == 0;
            int wc = BPF_CORE_READ(ib, i_writecount.counter);
            born_load_fence(st);
            raced = wc != expected_wc || BPF_CORE_READ(inode, i_size) != 0;
        }
        born_test_release();
        v = bpf_map_lookup_elem(&born, &k);
        if (v && nameless) {
            v->dead = 1;
            BORN_COUNT(st, deaths);
        }
        born_spend_note(v, &k, raced, nameless, nogen);
        // One count per raced birth: a (dev, ino) key can be born more than
        // once (the number comes back), and userspace accounts for each birth
        // the ledger counted. Births on one key never overlap (an inode is
        // freed only after the creating open returns), so a plain add is safe.
        if (raced && v && v->raced < 255)
            v->raced++;
        // The test passed: the entry vouches from here on. A failed or
        // raced birth leaves it pending (and tainted): never a credit.
        if (v && !raced)
            v->pending = 0;
        if (raced) {
            if (v)
                v->taint = 1;
            BORN_COUNT(st, race_taint);
            born_snap(s, WST_TAINTED_AT_OPEN);
        } else if (!v || v->taint) {
            born_snap(s, WST_TAINTED_AT_OPEN);
        } else {
            born_snap(s, WST_CREATED_NOW);
        }
        return;
    }

    // A lineage open of an existing inode, write or not, never taints: the
    // build writing its own file. A dead entry is not this inode's.
    v = bpf_map_lookup_elem(&born, &k);
    if (!v || v->dead || v->pending)
        born_snap(s, WST_ABSENT);
    else
        born_snap(s, v->taint ? WST_TAINTED_AT_OPEN : WST_CLEAN_AT_OPEN);
}

// born_on_death marks dead the entry of a regular inode whose link count has
// reached 0. It runs on exit from the kernel's link-count helpers, which every
// local filesystem the ledger allows calls to drop a link (unlink, rename over
// a name, d_tmpfile) with the inode locked, so the count is the one just
// stored: a pre-check in an LSM hook is not, since vfs_rename runs
// security_inode_rename before it locks the replaced inode and an unlink of a
// second name can drop the count concurrently. The fence orders that store
// before the lookups, against a birth that publishes its entry and then reads
// the count (born_on_open) and a toucher that stores its note and then reads
// the count (born_note_racer). Only an inode whose count reached 0 can be
// freed, and only a freed inode's number can be handed out again, and this runs
// before the helper returns, so every reuse of a born number follows it.
//
// A key without a generation (ext2/3/4) that has died during the trace answers
// every race with unknown, and
// the mark goes where a death cannot undo it: on the entry (died, sticky,
// entries are never deleted), or, when the inode has no entry yet, on the note
// (pre_open dead), which the number's next birth spends into its entry. This
// never deletes a note and never clears a bit: a toucher that is storing a
// bit in the note while this runs still lands it. An inode with neither an
// entry nor a note has nothing a later inode on the number could inherit; a
// toucher that arrives later, through a descriptor it kept, finds the count at
// 0 itself (born_note_racer) and marks the key.
static __always_inline void
born_on_death(struct inode *inode)
{
    if (!inode) return;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    born_fence(st);
    struct born_key k = {};
    int reusable = born_key_of(&k, inode);
    struct born_val *v = bpf_map_lookup_elem(&born, &k);
    if (v) {
        if (reusable)
            v->died = 1;
        v->dead = 1;
        BORN_COUNT(st, deaths);
        return;
    }
    struct pre_val *p = reusable ? bpf_map_lookup_elem(&pre_open, &k) : 0;
    if (p)
        p->dead = 1;
}

SEC("fexit/drop_nlink")
int BPF_PROG(fexit_drop_nlink, struct inode *inode)
{
    struct inode___born *ib = (void *)inode;
    if (inode && BPF_CORE_READ(ib, i_nlink) == 0)
        born_on_death(inode);
    return 0;
}

SEC("fexit/clear_nlink")
int BPF_PROG(fexit_clear_nlink, struct inode *inode)
{
    born_on_death(inode);
    return 0;
}

// set_nlink(inode, 0) calls clear_nlink, which the compiler may inline into
// it (one translation unit, fs/inode.c), so it is watched on its own.
SEC("fexit/set_nlink")
int BPF_PROG(fexit_set_nlink, struct inode *inode, unsigned int nlink)
{
    if (nlink == 0)
        born_on_death(inode);
    return 0;
}

// SCM_RIGHTS (scm_detach_fds), pidfd_getfd and seccomp addfd hand a task a
// struct file it never opened, so no security_file_open of its own runs.
//
// A build task that receives a regular file reads it with no open of its own,
// so nothing records that read: each such receipt is counted (lineage_recv)
// and the trace reports it as a files-received gap. A watched task whose
// lineage mark could not be read is counted too: it may be the build's.
static __always_inline int
born_on_receive(struct file *file)
{
    if (!file) return 0;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return 0;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return 0;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    int lineage = born_lineage(st, 1);
    if (lineage || watched_has_task((struct task_struct *)bpf_get_current_task()))
        BORN_COUNT(st, lineage_recv);
    if (lineage) return 0;
    if (!(BPF_CORE_READ(file, f_mode) & CILOCK_FMODE_WRITE)) return 0;
    struct born_key k = {};
    born_key_of(&k, inode);
    born_taint(inode, &k, st, BORN_TAINT_RECV);
    return 0;
}

SEC("fentry/security_file_receive")
int BPF_PROG(fentry_security_file_receive, struct file *file)
{
    return born_on_receive(file);
}

// process_vm_readv and process_vm_writev copy bytes between two address
// spaces, a file the other process has mapped included, with no open and no
// read of any file. Both take the other task's mm with mm_access(task,
// PTRACE_MODE_ATTACH_REALCREDS), the one caller that passes that mode
// (/proc/<pid>/mem opens with FSCREDS, pidfd_getfd checks ptrace_may_access
// with no mm). Each call by a build task (emit_filter) that was granted the
// mm of a task outside the build is counted (vm_cross), and the trace reports
// it as the memory-cross-process gap. The target is in the build when it is
// a watched task (pid and start time, so a reused number is not) and is not
// cilock itself, which is watched to seed the descent but is the observer.
#define CILOCK_PTRACE_MODE_ATTACH_REALCREDS 0x12 // PTRACE_MODE_ATTACH | PTRACE_MODE_REALCREDS
#define CILOCK_MAX_ERRNO 4095

SEC("fexit/mm_access")
int BPF_PROG(fexit_mm_access, struct task_struct *task, unsigned int mode, struct mm_struct *ret)
{
    if (mode != CILOCK_PTRACE_MODE_ATTACH_REALCREDS || !task) return 0;
    if (!ret || (unsigned long)ret >= (unsigned long)-CILOCK_MAX_ERRNO) return 0;
    __u32 pid, tgid, ppid;
    if (!emit_filter(&pid, &tgid, &ppid)) return 0;
    __u32 zero = 0;
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    int cilock = self_tgid && *self_tgid != 0 && BPF_CORE_READ(task, tgid) == *self_tgid;
    if (!cilock && watched_has_task(task)) return 0;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    BORN_COUNT(st, vm_cross);
    return 0;
}

// truncate(2) writes by path with no open: vfs_truncate takes
// get_write_access, then security_path_truncate, then do_truncate.
static __always_inline int
born_on_path_truncate(const struct path *path)
{
    if (!path) return 0;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;
    struct inode *inode = BPF_CORE_READ(path, dentry, d_inode);
    if (!inode) return 0;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return 0;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    if (born_lineage(st, 1)) return 0;
    struct born_key k = {};
    born_key_of(&k, inode);
    born_taint(inode, &k, st, BORN_TAINT_TRUNC);
    return 0;
}

SEC("fentry/security_path_truncate")
int BPF_PROG(fentry_security_path_truncate, const struct path *path)
{
    return born_on_path_truncate(path);
}

// ftruncate(2) and io_uring's IORING_OP_FTRUNCATE on a descriptor, 6.2 on
// (fs/open.c do_ftruncate); on an older kernel the same path runs
// security_path_truncate above. The loader requires this hook only where the
// kernel's BTF has the function.
SEC("fentry/security_file_truncate")
int BPF_PROG(fentry_security_file_truncate, struct file *file)
{
    born_on_write(file, BORN_TAINT_TRUNC);
    return 0;
}

// FS_IOC_SETVERSION changes i_generation through any descriptor the owner
// holds, a read-only one included (ext2, and ext4 without metadata_csum). The
// key does not depend on it where it can be set (born_key_of: ext2/3/4 key
// on (dev, ino)), so this is not what keeps the ledger sound; it is a second
// line, and a count of attempts. The attempt taints the inode, whoever makes
// it (the build changing its own file's generation only withholds a credit),
// before the filesystem answers (a tmpfs or a checksummed ext4 refuse it; the
// taint stands). The values are _IOW('v', 2, long), _IOW('v', 2, int) and ext4's
// own _IOW('f', 4, long) and _IOW('f', 4, int); the generic and x86 ioctl
// encodings agree (arm64 uses the generic). security_file_ioctl_compat is
// the 32-bit caller's path from 6.9; before it they share the hook.
#define CILOCK_FS_IOC_SETVERSION     0x40087602
#define CILOCK_FS_IOC32_SETVERSION   0x40047602
#define CILOCK_EXT4_IOC_SETVERSION   0x40086604
#define CILOCK_EXT4_IOC32_SETVERSION 0x40046604

static __always_inline void
born_on_ioctl(struct file *file, unsigned int cmd)
{
    unread_touch(file);
    if (cmd != CILOCK_FS_IOC_SETVERSION && cmd != CILOCK_FS_IOC32_SETVERSION &&
        cmd != CILOCK_EXT4_IOC_SETVERSION && cmd != CILOCK_EXT4_IOC32_SETVERSION)
        return;
    if (!file) return;
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode) return;
    if ((BPF_CORE_READ(inode, i_mode) & S_IFMT_MASK) != S_IFREG_MODE) return;
    struct born_stats *st = bpf_map_lookup_elem(&born_stats, &zero);
    struct born_key k = {};
    born_key_of(&k, inode);
    born_taint(inode, &k, st, BORN_TAINT_IOCTL);
}

SEC("fentry/security_file_ioctl")
int BPF_PROG(fentry_security_file_ioctl, struct file *file, unsigned int cmd, unsigned long arg)
{
    born_on_ioctl(file, cmd);
    return 0;
}

SEC("fentry/security_file_ioctl_compat")
int BPF_PROG(fentry_security_file_ioctl_compat, struct file *file, unsigned int cmd, unsigned long arg)
{
    born_on_ioctl(file, cmd);
    return 0;
}

// The taint hooks as kprobes, for a kernel that can preempt a trampoline
// program: userspace attaches these instead of the fentry programs above
// (kprobe_security_file_permission says why). Same bodies; every read of a
// kernel object goes through BPF_CORE_READ, which a kprobe needs and a fentry
// accepts.
SEC("kprobe/security_file_receive")
int BPF_KPROBE(kprobe_security_file_receive, struct file *file)
{
    return born_on_receive(file);
}

SEC("kprobe/security_path_truncate")
int BPF_KPROBE(kprobe_security_path_truncate, const struct path *path)
{
    return born_on_path_truncate(path);
}

SEC("kprobe/security_file_truncate")
int BPF_KPROBE(kprobe_security_file_truncate, struct file *file)
{
    born_on_write(file, BORN_TAINT_TRUNC);
    return 0;
}

SEC("kprobe/security_file_ioctl")
int BPF_KPROBE(kprobe_security_file_ioctl, struct file *file, unsigned int cmd)
{
    born_on_ioctl(file, cmd);
    return 0;
}

SEC("kprobe/security_file_ioctl_compat")
int BPF_KPROBE(kprobe_security_file_ioctl_compat, struct file *file, unsigned int cmd)
{
    born_on_ioctl(file, cmd);
    return 0;
}

// V2 Phase 8 stage 4: fentry/security_file_open + bpf_d_path. The
// security_file_open hook fires inside the kernel's open path with
// a fully-resolved struct file *. bpf_d_path on file->f_path returns
// the kernel-canonical absolute path — no userspace cwd resolution
// needed, no /proc readlinks, no fast-fork-and-exit cascade race.
//
// Behavior: when the fentry probe attaches, every emit_filter-passing
// open writes the absolute path into a per-task stash keyed by
// (task, file*). The openat kretprobe (which still owns fd discovery)
// looks up the stash and uses the bpf_d_path path INSTEAD of the
// raw bpf_probe_read_user_str path. If fentry doesn't attach (older
// kernel, missing BTF, bpf_d_path not allowlisted on this kernel's
// security_file_open), we fall back to the user-provided pathname
// + userspace cwd resolution as before.

// sfo_core is the part of the hook that needs no tracing-only helper: the
// openat2 flags, the open window's counts and the born ledger's open. It
// reports whether the filter is on, which sfo_dpath also needs.
static __always_inline int
sfo_core(struct file *file)
{
    __u32 zero = 0;

    // openat2 (#14190): hand the kernel's flags to this thread's in-flight
    // openat2, before any filter below can return. The stash entry exists only
    // if the openat2 kprobe admitted the caller. Flags are ORed if the open
    // reaches this hook more than once (a stacked filesystem opening its
    // backing file): more bits only ever mean more write intent.
    __u8 *alive = bpf_map_lookup_elem(&sfo_alive, &zero);
    if (alive && !*alive) *alive = 1;

    // The fexit / sys_exit capture ranks keep no stash; their window is the
    // task's open_inflight, opened by the entry program of this same syscall.
    struct open_inflight *inf = bpf_task_storage_get(&open_inflight,
        bpf_get_current_task_btf(), 0, 0);
    if (inf && (inf->marks & INFLIGHT_OPEN)) {
        inf->sfo_hits++;
        if (inf->marks & INFLIGHT_OPENAT2) {
            __u32 ff = BPF_CORE_READ(file, f_flags);
            inf->kflags = (inf->marks & INFLIGHT_KFLAGS) ? (inf->kflags | ff) : ff;
            inf->marks |= INFLIGHT_KFLAGS;
        }
    }

    __u64 stash_key = bpf_get_current_pid_tgid();
    struct openat_event *s = bpf_map_lookup_elem(&openat_stash_map, &stash_key);
    if (s && (s->pad & OPENAT2_STASH)) {
        __u32 ff = BPF_CORE_READ(file, f_flags);
        if (s->pad & OPENAT2_KFLAGS)
            s->flags |= ff;
        else
            s->flags = ff;
        s->pad |= OPENAT2_KFLAGS;
    }

    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;

    // Every task, watched or not: an outside writer is by definition unwatched.
    // The open's born state goes where its record will be built: the
    // kretprobe rank's stash entry, else the fexit / sys_exit ranks' window.
    __u32 *born_pad = s ? &s->pad : ((inf && (inf->marks & INFLIGHT_OPEN)) ? &inf->born : NULL);
    born_on_open(file, born_pad);
    unread_track(file);
    return 1;
}

// exec_open_record keeps a watched task's __FMODE_EXEC open in its exec open
// ring (exec_open_ring), for sched_process_exec's image identity. Both path
// stashes run it, so the ring is filled whichever program names the open.
// An overlayfs exec open passes here twice: the overlay file, then the
// backing file on the real layer (FMODE_NOACCOUNT). Ringing both put two
// opens of the script before the interpreter and two of the interpreter
// before ld.so, so exec_emit never found the script as the first exec open
// and every #! exec in a container went undigested (execs-undigested,
// #17398). Only the file the exec itself holds is recorded.
static __always_inline void
exec_open_record(struct file *file)
{
    if (!(BPF_CORE_READ(file, f_flags) & CILOCK_FMODE_EXEC) ||
        (BPF_CORE_READ(file, f_mode) & CILOCK_FMODE_NOACCOUNT))
        return;
    struct exec_opens *eo = bpf_task_storage_get(&exec_open_ring,
        bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    struct inode *ein = BPF_CORE_READ(file, f_inode);
    if (eo) {
        __u32 i = eo->n % EXEC_OPENS;
        eo->file[i] = (__u64)file;
        eo->ino[i] = ein ? BPF_CORE_READ(ein, i_ino) : 0;
        eo->dev[i] = ein ? (__u32)BPF_CORE_READ(ein, i_sb, s_dev) : 0;
        eo->n++;
    }
}

// sfo_dpath stashes the kernel's absolute path of a watched task's open.
// bpf_d_path is for tracing programs only, so this part stays a fentry on
// every kernel.
static __always_inline void
sfo_dpath(struct file *file)
{
    __u32 zero = 0;
    __u32 cur_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    // cilock is the observer, never the build (emit_filter): the sentinel
    // marks its task watched, and without this every hasher open and every
    // fanotify event fd (dentry_open in cilock's context) would land in
    // WITNESS_OTHER.
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (self_tgid && *self_tgid != 0 && cur_tgid == *self_tgid) return;
    if (!task_is_watched()) return;

    exec_open_record(file);

    struct dpath_value *v = bpf_map_lookup_elem(&dpath_scratch, &zero);
    if (!v) return;
    __builtin_memset(v, 0, sizeof(*v));

    // Newer kernels declare struct file's f_path const; libbpf's helper
    // prototype takes a non-const struct path *. The cast keeps the
    // -Werror build compiling against both (it failed on 7.0 x86 BTF).
    long n = bpf_d_path((struct path *)&file->f_path, v->path, CLOSE_PATH_LEN);
    if (n <= 0 || n > CLOSE_PATH_LEN) return;
    v->path_len = (__u32)n;

    struct dpath_key k = {
        .task = (__u64)bpf_get_current_task_btf(),
        .file = (__u64)file,
    };
    bpf_map_update_elem(&d_path_stash, &k, v, BPF_ANY);
}

SEC("fentry/security_file_open")
int BPF_PROG(fentry_security_file_open, struct file *file)
{
    if (file && sfo_core(file))
        sfo_dpath(file);
    return 0;
}

// sfo_append_deleted writes " (deleted)" over the terminating NUL of the n
// bytes (NUL included) in v->path, as d_path ends an unlinked object's name,
// and sets path_len. A name it would not fit is no name: -1.
static __always_inline int
sfo_append_deleted(struct dpath_value *v, __u32 n)
{
    const char sfx[] = " (deleted)";
    if (n == 0 || n + sizeof(sfx) - 1 > CLOSE_PATH_LEN) return -1;
    __u32 o = (n - 1) & (CLOSE_PATH_LEN - 1);
    if (o > CLOSE_PATH_LEN - sizeof(sfx)) return -1;
    __builtin_memcpy(&v->path[o], sfx, sizeof(sfx));
    v->path_len = o + sizeof(sfx);
    return 0;
}

// sfo_kname_stash is sfo_dpath for the kprobe: the same stash, the name
// walked in the kernel by kname_walk (the way d_path does, checked under the
// same sequences the path identities are) instead of by bpf_d_path, which a
// kprobe may not call. A name that cannot be walked or shown consistent, or
// is longer than the stash holds, leaves no stash: the open then carries the
// name the caller passed, as when the stash is missing on any kernel. Where
// d_path names a file without a walk (an unlinked leaf, a memfd), the stash
// is d_path's name too, so a 7.0 kprobe and a fentry name it the same.
static __always_inline void
sfo_kname_stash(struct file *file, int via_loop)
{
    __u32 zero = 0;
    __u32 cur_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (self_tgid && *self_tgid != 0 && cur_tgid == *self_tgid) return;
    if (!task_is_watched()) return;

    exec_open_record(file);

    struct dpath_value *v = bpf_map_lookup_elem(&dpath_scratch, &zero);
    if (!v) return;
    __builtin_memset(v, 0, sizeof(*v));
    struct kname_scratch *s = kname_snap(KNAME_SLOT_OPEN);
    if (!s) return;
    struct dentry___kname *d = (void *)BPF_CORE_READ(file, f_path.dentry);
    struct vfsmount___kname *vmnt = (void *)BPF_CORE_READ(file, f_path.mnt);
    if (!d || !vmnt) return;
    // d_path hands a dentry with a d_dname to it, unless the dentry is its
    // mount's root. alloc_file_pseudo's (memfd, shmem) is simple_dname:
    // "/<name> (deleted)", and those dentries are never renamed. Any other
    // d_dname names the file in a way this walk does not know: no stash.
    const struct dentry_operations___kname *op = BPF_CORE_READ(d, d_op);
    void *dname = op ? BPF_CORE_READ(op, d_dname) : 0;
    if (dname && !(BPF_CORE_READ(d, d_parent) == d && BPF_CORE_READ(vmnt, mnt_root) == d)) {
        struct kname_cfg *c = bpf_map_lookup_elem(&kname_cfg_map, &zero);
        if (!c || !c->simple_dname || (__u64)dname != c->simple_dname) return;
        __u32 len = BPF_CORE_READ(d, d_name.len);
        const unsigned char *name = BPF_CORE_READ(d, d_name.name);
        if (len == 0 || len > CLOSE_PATH_LEN - 12) return;
        v->path[0] = '/';
        if (bpf_probe_read_kernel(&v->path[1], len & (CLOSE_PATH_LEN - 1), name) < 0) return;
        if (sfo_append_deleted(v, len + 2) < 0) return;
    } else {
        // d_path's d_unlinked: unhashed and not its own parent. It is decided
        // here, on the leaf itself, and not by the walk: a leaf that is the
        // task's root (a chroot into a directory since removed) ends the walk
        // before any step reads it, and d_path still names it "/ (deleted)".
        // An unlinked dentry is never hashed again, so a leaf found unlinked
        // here is unlinked for the whole walk; one unlinked after this read
        // fails the walk's unhashed check, or kname_holds (__d_drop moves its
        // d_seq), and leaves no stash.
        int leaf_deleted = !BPF_CORE_READ(d, d_hash.pprev) && BPF_CORE_READ(d, d_parent) != d;
        KV(s->leaf_ok) = leaf_deleted;
        int n = kname_walk(s, d, vmnt, v->path, CLOSE_PATH_LEN, via_loop, KNAME_SLOT_OPEN);
        if (n <= 0 || !kname_holds(s)) return;
        if (leaf_deleted) {
            if (sfo_append_deleted(v, (__u32)n) < 0) return;
        } else {
            v->path_len = (__u32)n;
        }
    }

    struct dpath_key k = {
        .task = (__u64)bpf_get_current_task_btf(),
        .file = (__u64)file,
    };
    bpf_map_update_elem(&d_path_stash, &k, v, BPF_ANY);
}

// On a kernel that can preempt a trampoline program the whole hook is this
// kprobe: sfo_core, then the path stash by kname walk, with preemption off
// throughout. Two copies, like the path identities (selectKnameVariant): the
// _bl copy walks under bpf_loop.
SEC("kprobe/security_file_open")
int BPF_KPROBE(kprobe_security_file_open, struct file *file)
{
    if (file && sfo_core(file))
        sfo_kname_stash(file, 0);
    return 0;
}

SEC("kprobe/security_file_open")
int BPF_KPROBE(kprobe_security_file_open_bl, struct file *file)
{
    if (file && sfo_core(file))
        sfo_kname_stash(file, 1);
    return 0;
}

// The open witness (open_witness above) counts a completed open at the
// return of the two functions every open completes through, each the direct
// caller of do_dentry_open, which runs security_file_open, fanotify's
// FAN_OPEN_PERM (inside the hook before 6.8, after it since) and f_op->open
// and returns the first failure: a denied open, an LSM's or fanotify's, and a
// FIFO with no reader count nothing.
//
//   vfs_open     path_openat's do_open (open, openat, openat2, io_uring, the
//                compat table, exec, an O_PATH open security_file_open never
//                sees), dentry_open, dentry_create, vfs_tmpfile.
//   finish_open  a filesystem's atomic_open (NFS, FUSE, CIFS, 9p, ceph):
//                lookup_open creates and opens in one call and do_open then
//                skips vfs_open (FMODE_OPENED is set), so an O_CREAT open on
//                such a filesystem reaches only this one.
//
// The two never both run for one open, so one open is one hit; a stacked
// filesystem's backing-file open (backing_file_open calls do_dentry_open
// directly) reaches neither. Userspace treats the witness as attached only
// with BOTH programs attached (OpenWitness.Attached), else the trace carries
// opens-unwitnessed. A hit on a watched task (never cilock's own tgid) bumps
// exactly one bucket.
// fan_watch_open counts an open of an armed inode that completes while the
// inode has a writer (#24600): i_writecount above 0 is a writable file or a
// shared writable mapping, this open's own included. Every open of a watched
// file after the arm passes here, so a writer that was open at the arm and is
// still open at any later open of the file is counted, and so is every writer
// that opens after the arm. Any task: the writer need not be the build's.
static __always_inline void
fan_watch_open(struct file *file)
{
    if (!fan_watch_live())
        return;
    struct inode *inode = BPF_CORE_READ(file, f_inode);
    if (!inode)
        return;
    struct inode___born *ib = (void *)inode;
    if (BPF_CORE_READ(ib, i_writecount.counter) > 0)
        fan_watch_count(inode);
}

static __always_inline void
witness_completed_open(struct file *file)
{
    fan_watch_open(file);
    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 cur_tgid = (__u32)(pid_tgid >> 32);
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (self_tgid && *self_tgid != 0 && cur_tgid == *self_tgid) return;
    if (!task_is_watched()) return;

    // In a hooked open syscall: the kretprobe rank keeps a stash entry for
    // this thread (stash_openat_args); the fentry/fexit and sys_enter/sys_exit
    // ranks keep none and mark the task's open_inflight instead. Either is the
    // window, so the witness does not depend on which rank captured the open:
    // tied to the stash alone, every open the fexit rank recorded counted as
    // unrecorded (stacked with the open capture ranks, 2026-10-30).
    struct openat_event *s = bpf_map_lookup_elem(&openat_stash_map, &pid_tgid);
    struct open_inflight *inf = bpf_task_storage_get(&open_inflight,
        bpf_get_current_task_btf(), 0, 0);
    struct file___witness *wf = (void *)file;
    int in_window = s || (inf && (inf->marks & INFLIGHT_OPEN));
    // Every procfs pid file a build task opened is answered here, from the
    // struct file the kernel opened, in or out of an open window: an io_uring
    // open, open(2), an fd another thread replaced before the return probe all
    // reach vfs_open or finish_open. Nothing counts opens to infer completeness;
    // an open with no record here simply has no target, and a reader places nothing on it.
    proc_open_note(file);
    proc_target_emit(file);
    if (in_window) {
        bump_witness(WITNESS_IN_WINDOW);
    } else if (BPF_CORE_READ(wf, f_inode, i_sb, s_magic) == CILOCK_PID_FS_MAGIC) {
        bump_witness(WITNESS_PIDFS);
    } else if (BPF_CORE_READ(file, f_flags) & CILOCK_FMODE_EXEC) {
        bump_witness(WITNESS_EXEC);
    } else {
        struct task_struct___witness *wt = (void *)bpf_get_current_task();
        if (BPF_CORE_READ(wt, flags) & CILOCK_PF_IO_WORKER)
            bump_witness(WITNESS_IO_WORKER);
        else if (witness_internal_mount(wf))
            bump_witness(WITNESS_INTERNAL);
        else
            bump_witness(WITNESS_OTHER);
    }
}

SEC("fexit/vfs_open")
int BPF_PROG(fexit_vfs_open_witness, const struct path *path, struct file *file, int ret)
{
    if (file && ret == 0) witness_completed_open(file);
    return 0;
}

SEC("fexit/finish_open")
int BPF_PROG(fexit_finish_open_witness, struct file *file, struct dentry *dentry, void *open, int ret)
{
    if (file && ret == 0) witness_completed_open(file);
    return 0;
}

// The witness as kprobe sessions, for a kernel that can preempt a trampoline
// program (see the write hooks' kprobe sessions above).
#define CILOCK_WITNESS_SESSION(name, fn, argn)                              \
    SEC("kprobe.session/" #fn)                                             \
    int name(struct pt_regs *ctx)                                          \
    {                                                                      \
        __u64 *cookie = bpf_session_cookie(ctx);                           \
        if (!cookie) return 1;                                             \
        if (!bpf_session_is_return(ctx)) {                                 \
            *cookie = (__u64)PT_REGS_PARM##argn(ctx);                      \
            return 0;                                                      \
        }                                                                  \
        struct file *file = (struct file *)*cookie;                        \
        if (file && (int)PT_REGS_RC(ctx) == 0) witness_completed_open(file); \
        return 0;                                                          \
    }

CILOCK_WITNESS_SESSION(ksession_vfs_open_witness, vfs_open, 2)
CILOCK_WITNESS_SESSION(ksession_finish_open_witness, finish_open, 1)

// V2 Phase 8 stage 3: fentry/wake_up_new_task. Same semantics as the
// kprobe below, but fentry args are BTF-typed trusted pointers — so
// we can pass the child task_struct directly to bpf_task_storage_get
// and set the watched-bit on the child's per-task storage AT FORK
// TIME (eliminates the lazy-promotion-on-first-syscall hop).
//
// Userspace prefers this program over the kprobe (attaches fentry
// first; falls back to kprobe on kernels without CONFIG_FENTRY or
// when the BTF info for wake_up_new_task isn't available). Only one
// is attached at a time — both firing would double-write.
SEC("fentry/wake_up_new_task")
int BPF_PROG(fentry_wake_up_new_task, struct task_struct *p)
{
    if (!p) return 0;

    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 parent_tgid = (__u32)(pid_tgid >> 32);

    if (BPF_CORE_READ(p, pid) == 0) return 0;

    int parent_watched = 0;
    int parent_lineage = 0;
    {
        struct task_state *pts = bpf_task_storage_get(&task_storage,
            bpf_get_current_task_btf(), NULL, 0);
        if (pts && pts->watched) parent_watched = 1;
        if (pts && pts->lineage) parent_lineage = 1;
        // Any thread of cilock's own process (alive for the whole trace,
        // so its tgid has no other owner): the sentinel marked only the
        // thread that fired it, and Go may fork from another.
        __u32 *root = bpf_map_lookup_elem(&root_parent_tgid, &zero);
        if (root && *root != 0 && parent_tgid == *root) {
            parent_watched = 1;
            parent_lineage = 1;
        }
    }
    if (!parent_watched) {
        struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
        if (cur && watched_has_task(cur)) {
            parent_watched = 1;
        } else {
            __u32 *root = bpf_map_lookup_elem(&root_parent_tgid, &zero);
            if (root && parent_tgid == *root && *root != 0) {
                parent_watched = 1;
            }
        }
    }
    if (!parent_watched) return 0;

    // fentry advantage: p is a trusted BTF pointer (verified by the
    // kernel from the function's BTF), so bpf_task_storage_get
    // accepts it directly. Set the child's watched-bit kernel-side
    // — no lazy promotion needed; the child's first syscall hits
    // task_storage immediately.
    struct task_state init = {.watched = 1, .lineage = parent_lineage ? 1 : 0};
    bpf_task_storage_get(&task_storage, p, &init,
        BPF_LOCAL_STORAGE_GET_F_CREATE);

    // Also maintain watched_pids for the hooks that read an ancestor or a
    // task they cannot reach the storage of (emit_filter, sched_switch).
    watched_add_task(p);
    return 0;
}

SEC("kprobe/wake_up_new_task")
int BPF_KPROBE(kprobe_wake_up_new_task, struct task_struct *p)
{
    if (!p) return 0;

    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;

    // bpf_get_current_pid_tgid returns the PARENT's pid+tgid because
    // wake_up_new_task runs in the parent's kernel context.
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 parent_tgid = (__u32)(pid_tgid >> 32);

    if (BPF_CORE_READ(p, pid) == 0) return 0;

    // Match parent in watched set. Check parent's task_storage first
    // (canonical fast path — current=parent in this hook), fall back
    // to watched_pids (bootstrap channel until stage 2).
    int parent_watched = 0;
    {
        struct task_state *pts = bpf_task_storage_get(&task_storage,
            bpf_get_current_task_btf(), NULL, 0);
        if (pts && pts->watched) parent_watched = 1;
    }
    if (!parent_watched) {
        struct task_struct *cur = (struct task_struct *)bpf_get_current_task();
        if (cur && watched_has_task(cur)) {
            parent_watched = 1;
        } else {
            __u32 *root = bpf_map_lookup_elem(&root_parent_tgid, &zero);
            if (root && parent_tgid == *root && *root != 0) {
                parent_watched = 1;
            }
        }
    }
    if (!parent_watched) return 0;

    // Mark child via watched_pids only. The child's task_storage is
    // populated LAZILY by emit_filter's descent path on the child's
    // first syscall — `p` is a kprobe argument (untrusted pointer)
    // and bpf_task_storage_get rejects it; we'd need fentry for
    // direct child task_storage access. Lazy propagation costs one
    // extra map lookup on the child's first syscall, then constant
    // time after that.
    watched_add_task(p);
    return 0;
}

// ───── raw_tp/sched_process_fork — fallback (early child-pid registration) ──
//
// The watched_pids set is the gate: kprobes only emit events for
// pids in this set. Until now we relied on the "first openat from
// the child fires emit_filter, which sees its parent in watched
// and auto-adds the child" mechanism. That has a race: a child
// process that exec's a fast-exit tool (gcc → cc1 → as → ld) can
// open and close files in MICROSECONDS. If the kernel-side ringbuf
// drains slowly, by the time userspace processes those events the
// process has exited; worse, the FIRST openat may have been dropped
// because the child's pid wasn't yet in watched.
//
// V1 hooked the trace event via `tracepoint/sched/sched_process_fork`
// with a hand-rolled args struct. Field offsets in that struct went
// stale on some 5.x+ kernels (the `tgid` companion fields were
// added/reordered), so `child_pid` would silently read partial
// garbage and the propagation would no-op. The fix is to switch to
// the raw tracepoint: args are the kernel `task_struct *` pointers
// themselves, and we read `tgid`/`pid` via BPF_CORE_READ — relocated
// by libbpf against the host BTF.
//
// There is no clone/fork/vfork return probe. Its return value is the
// child's pid in the CALLER's pid namespace, and watched_pids is keyed by
// kernel-global pids: inside a container the small namespace numbers name
// unrelated host tasks, which then matched by number and entered the
// trace. Every hook that remains reads child->pid/tgid, which are global.

// ───── tp_btf/sched_switch — early-tag the next-to-run task ─────
//
// Closes the gap between wake_up_new_task (fires at fork time, in the
// parent's context) and the child's first syscall. wake_up_new_task
// has already written to watched_pids + child's task_storage IF the
// parent was watched. But for fast cargo→rustc fork+execve chains we
// were seeing rustc's first openat() race the propagation — somehow
// the openat-time emit_filter check missed the freshly-set
// task_storage / watched_pids entries on the child's CPU.
//
// sched_switch fires the LAST moment before `next` actually runs.
// At this point any prior map updates targeting `next` are visible
// (the kernel issued a context switch barrier). We re-verify the
// ancestor chain and re-tag if needed. The fast path returns
// immediately for tasks that already have task_storage.watched=1.
//
// Tetragon uses a similar pattern in bpf/process/bpf_fork.c. With
// BPF-LSM unavailable on most cloud kernels (Ubuntu GHA, etc.),
// sched_switch is the right substitute.
//
// Cost: sched_switch fires on every context switch. The fast path
// (task_storage_get → check watched → return) is constant time.
// Real cost is the FIRST time each new task is scheduled.
SEC("tp_btf/sched_switch")
int BPF_PROG(tp_btf_sched_switch, bool preempt,
             struct task_struct *prev, struct task_struct *next)
{
    if (!next) return 0;

    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;

    // Fast path: next is already tagged.
    struct task_state *ts = bpf_task_storage_get(&task_storage, next, NULL, 0);
    if (ts && ts->watched) return 0;

    if (BPF_CORE_READ(next, pid) == 0) return 0; // swapper/idle

    // Check next's own pid in watched_pids (wake_up_new_task may have
    // written it but the child's task_storage didn't get set for some
    // reason — e.g. earlier propagation went through kprobe variant
    // which doesn't set task_storage for the child).
    int matched = watched_has_task(next);

    // Ancestor walk via real_parent. trusted `next` lets us BPF_CORE_READ
    // up the chain — but bpf_task_storage_get on ancestors fails verifier
    // (only `next` itself is "trusted ptr from BTF"). Use watched_pids
    // for ancestor checks, identical to emit_filter's descent path.
    if (!matched) {
        struct task_struct *parent = BPF_CORE_READ(next, real_parent);
        __u32 *root = bpf_map_lookup_elem(&root_parent_tgid, &zero);
        #pragma unroll
        for (int i = 0; i < 6; i++) {
            if (!parent) break;
            __u32 ptgid = BPF_CORE_READ(parent, tgid);
            if (ptgid != 0) {
                if (watched_has_process(parent)) {
                    matched = 1;
                    break;
                }
                if (root && ptgid == *root && *root != 0) {
                    matched = 1;
                    break;
                }
            }
            parent = BPF_CORE_READ(parent, real_parent);
        }
    }
    if (!matched) return 0;

    // Tag next via task_storage (trusted-ptr-safe since next is from
    // tp_btf) AND watched_pids (so kprobe/uprobe-only consumers also
    // see it). This is the canonical "no missed event" propagation.
    struct task_state init = {.watched = 1};
    bpf_task_storage_get(&task_storage, next, &init,
        BPF_LOCAL_STORAGE_GET_F_CREATE);
    watched_add_task(next);
    return 0;
}

// ───── tp_btf/sched_process_fork — lineage at fork, before the child runs ──
//
// kernel_clone fires this tracepoint after copy_process and before
// wake_up_new_task, so the child is marked before it can be scheduled: it
// never runs, and never emits, unmarked. Its args are BTF pointers that
// bpf_task_storage_get accepts (as next is in tp_btf_sched_switch), and a
// tp_btf program needs no fentry trampoline, so arm64 5.11-5.19, where
// fentry cannot attach, still gets lineage. Lineage is the only header bit
// userspace admits on without a pid-number match, so this is the hook that
// makes a container build (cilock in a nested pid namespace, where no event
// pid matches cilock's own) admissible event by event.
//
// fentry/wake_up_new_task stays: create_io_thread does not go through
// kernel_clone, and its CREATE is a no-op where this one already made the
// entry. The watched_pids writes match it for the hooks that read numbers.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(tp_btf_sched_process_fork, struct task_struct *parent,
             struct task_struct *child)
{
    if (!child) return 0;

    __u32 zero = 0;
    __u8 *enabled = bpf_map_lookup_elem(&filter_enabled, &zero);
    if (!enabled || *enabled == 0) return 0;

    __u32 parent_tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (BPF_CORE_READ(child, pid) == 0) return 0;

    int parent_watched = 0;
    int parent_lineage = 0;
    struct task_state *pts = bpf_task_storage_get(&task_storage,
        bpf_get_current_task_btf(), NULL, 0);
    if (pts && pts->watched) parent_watched = 1;
    if (pts && pts->lineage) parent_lineage = 1;
    // Any thread of cilock's own process: the sentinel marked only the
    // thread that fired it, and Go may fork from another.
    __u32 *root = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    if (root && *root != 0 && parent_tgid == *root) {
        parent_watched = 1;
        parent_lineage = 1;
    }
    // watched_pids binds each number to its task's start time (#15879), so a
    // parent that reused a watched number does not match.
    if (!parent_watched &&
        watched_has_task((struct task_struct *)bpf_get_current_task()))
        parent_watched = 1;
    if (!parent_watched) return 0;

    struct task_state init = {.watched = 1, .lineage = parent_lineage ? 1 : 0};
    struct task_state *cts = bpf_task_storage_get(&task_storage, child, &init,
        BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (parent_lineage)
        bump_admission(cts ? ADM_FORKS_MARKED : ADM_LINEAGE_FAIL);
    else
        bump_admission(ADM_FORKS_HEURISTIC);

    watched_add_task(child);
    return 0;
}

SEC("raw_tracepoint/sched_process_fork")
int raw_tp_sched_process_fork(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *parent = (struct task_struct *)ctx->args[0];
    struct task_struct *child  = (struct task_struct *)ctx->args[1];
    if (!parent || !child) return 0;

    // Match by either pid (LWP, what emit_filter writes) or tgid
    // (process leader, what the sentinel registers), for this parent task.
    if (!watched_has_task(parent))
        return 0;

    watched_add_task(child);
    return 0;
}

// The clone-family kretprobes that used to follow here are gone (#15879). Their
// only signal was the syscall's return value: the child's pid in the caller's
// namespace, with no task behind it, so they could neither name the child's
// start time nor even its kernel-global pid. wake_up_new_task (fentry, or the
// kprobe fallback), raw_tp/sched_process_fork and sched_switch each see the
// child task itself.

// ───── syscall returns as fexit, where a kretprobe's skips go uncounted ─────
// Before 6.7 the kernel counts nowhere the runs of a kprobe or kretprobe
// program it skips: trace_call_bpf (kernel/trace/bpf_trace.c) returns early
// when bpf_prog_active is raised on the CPU (another kprobe, tracepoint or
// perf program running there, or a map syscall holding it) without touching
// any counter, and tracefs's kprobe_profile reports only the probe's own
// misses. A trampoline program's skipped runs are in its recursion_misses
// (5.12 on). So on such a kernel userspace attaches these in place of the
// kretprobes of the same names (return_fexit_linux.go): every return that is
// not recorded is counted. The wrapper's one argument is the user pt_regs, as
// the open capture's fexit programs have it; the entry kprobes stay.
#define RET_FEXIT(sym, name, call)                                            \
    SEC("fexit/" sym)                                                          \
    int BPF_PROG(name, struct pt_regs *regs, long ret) { call; return 0; }

#if defined(__TARGET_ARCH_x86)
RET_FEXIT("__x64_sys_unlinkat",       fexitret_unlinkat_x64,   emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_unlink",         fexitret_unlink_x64,     emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_rmdir",          fexitret_rmdir_x64,      emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_renameat2",      fexitret_renameat2_x64,  emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_renameat",       fexitret_renameat_x64,   emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_rename",         fexitret_rename_x64,     emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_fchmodat",       fexitret_fchmodat_x64,   emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_fchmodat2",      fexitret_fchmodat2_x64,  emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_chmod",          fexitret_chmod_x64,      emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_linkat",         fexitret_linkat_x64,     emit_fileop_ret(ret))
RET_FEXIT("__x64_sys_link",           fexitret_link_x64,       emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_unlink",        fexitret_unlink_ia32,    emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_unlinkat",      fexitret_unlinkat_ia32,  emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_rmdir",         fexitret_rmdir_ia32,     emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_rename",        fexitret_rename_ia32,    emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_renameat",      fexitret_renameat_ia32,  emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_renameat2",     fexitret_renameat2_ia32, emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_link",          fexitret_link_ia32,      emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_linkat",        fexitret_linkat_ia32,    emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_chmod",         fexitret_chmod_ia32,     emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_fchmodat",      fexitret_fchmodat_ia32,  emit_fileop_ret(ret))
RET_FEXIT("__ia32_sys_fchmodat2",     fexitret_fchmodat2_ia32, emit_fileop_ret(ret))
RET_FEXIT("__ia32_compat_sys_open",   fexitret_open_ia32,      emit_openat_ret(ret))
RET_FEXIT("__ia32_sys_creat",         fexitret_creat_ia32,     emit_openat_ret(ret))
RET_FEXIT("__ia32_compat_sys_openat", fexitret_openat_ia32,    emit_openat_ret(ret))
RET_FEXIT("__ia32_sys_openat2",       fexitret_openat2_ia32,   emit_openat_ret(ret))
RET_FEXIT("__x64_sys_mmap",           fexitret_mmap_x64,       mmap_syscall_return())
RET_FEXIT("__x64_sys_connect",        fexitret_connect_x64,    emit_connect_ret(-1, ret))
#endif

#if defined(__TARGET_ARCH_arm64)
RET_FEXIT("__arm64_sys_unlinkat",     fexitret_unlinkat_arm64,  emit_fileop_ret(ret))
RET_FEXIT("__arm64_sys_renameat2",    fexitret_renameat2_arm64, emit_fileop_ret(ret))
RET_FEXIT("__arm64_sys_renameat",     fexitret_renameat_arm64,  emit_fileop_ret(ret))
RET_FEXIT("__arm64_sys_fchmodat",     fexitret_fchmodat_arm64,  emit_fileop_ret(ret))
RET_FEXIT("__arm64_sys_fchmodat2",    fexitret_fchmodat2_arm64, emit_fileop_ret(ret))
RET_FEXIT("__arm64_sys_linkat",       fexitret_linkat_arm64,    emit_fileop_ret(ret))
RET_FEXIT("__arm64_sys_mmap",         fexitret_mmap_arm64,      mmap_syscall_return())
RET_FEXIT("__arm64_sys_connect",      fexitret_connect_arm64,   emit_connect_ret(-1, ret))
#endif

// ───── task renames ─────
// A task's name (comm, 15 bytes) is chosen by whoever calls prctl(PR_SET_NAME),
// pthread_setname_np, or writes /proc/<n>/comm, and read back through
// /proc/<n>/comm: bytes that cross with no file. All three end in
// __set_task_comm(tsk, buf, exec); exec is true only for the name an exec
// gives (the image's basename, already a recorded path), which is not sent.
// Sent when the caller is a build task or the renamed task is one (an
// outsider renaming a build task). cilock itself is neither.
// proc_rename_event: 88 bytes, hdr(56, the caller) + tid(4) + tgid(4) + flags(4)
// + pad(4) + comm(16, the new name).
#define PRN_CALLER_WATCHED 1
#define PRN_TARGET_WATCHED 2
struct proc_rename_event {
    struct cilock_evt_hdr hdr;
    __u32 tid;   // the renamed task's number in the initial pid namespace
    __u32 tgid;  // its tgid there
    __u32 flags;
    __u32 pad;
    char comm[TASK_COMM_LEN];
};

SEC("kprobe/__set_task_comm")
int kprobe_set_task_comm(struct pt_regs *ctx)
{
    struct task_struct *tsk = (struct task_struct *)PT_REGS_PARM1_CORE(ctx);
    const char *buf = (const char *)PT_REGS_PARM2_CORE(ctx);
    if (!tsk || (PT_REGS_PARM3_CORE(ctx) & 0xff)) return 0;
    __u32 zero = 0;
    __u32 *self_tgid = bpf_map_lookup_elem(&root_parent_tgid, &zero);
    __u32 tgid = (__u32)BPF_CORE_READ(tsk, tgid);
    if (self_tgid && *self_tgid != 0 && tgid == *self_tgid) return 0;
    __u32 pid = 0, ctgid = 0, ppid = 0; // every path reads them: an unset slot is a verifier error on older kernels
    __u32 flags = 0;
    if (emit_filter(&pid, &ctgid, &ppid)) flags |= PRN_CALLER_WATCHED;
    if (watched_has_task(tsk)) flags |= PRN_TARGET_WATCHED;
    if (!flags) return 0;
    struct proc_rename_event ev = {};
    if (!(flags & PRN_CALLER_WATCHED)) {
        pid = (__u32)(bpf_get_current_pid_tgid() & 0xffffffff);
        ctgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    }
    fill_hdr(&ev.hdr, EVT_PROC_RENAME, pid, ctgid);
    ev.tid = (__u32)BPF_CORE_READ(tsk, pid);
    ev.tgid = tgid;
    ev.flags = flags;
    if (bpf_probe_read_kernel_str(ev.comm, sizeof(ev.comm), buf) < 0)
        ev.comm[0] = 0;
    bump_proc(PS_RENAME_TRIES);
    if (bpf_ringbuf_output(&events, &ev, sizeof(ev), 0) < 0)
        bump_drop(DROP_BUCKET_OPENAT, DROP_WHY_RING_OTHER);
    else
        bump_proc(PS_RENAMES);
    return 0;
}


// Pointers nothing reads: they keep the two record types in the object's BTF,
// so the layout test (../proc_target_test.go) holds the Go decoder to them.
struct proc_target_event *proc_target_event_btf __attribute__((used));
struct proc_rename_event *proc_rename_event_btf __attribute__((used));
char LICENSE[] SEC("license") = "GPL";
