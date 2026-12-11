// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux

// Package ebpf is cilock's eBPF-based tracing capture path (#167).
//
// V1: kprobe on openat-family syscalls + ring buffer of (pid, path,
// stat_at_open) events. Userspace re-stats the path on consumption
// and classifies the hash as TOCTOU-stable or TOCTOU-suspect based
// on whether stat changed between BPF-capture and userspace-stat.
//
// Requires: CAP_BPF + CAP_PERFMON (Linux 5.8+). The selector in
// trace_mode_linux.go gates entry to this path on availability.

package ebpf

import (
	"bufio"
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation/pathenc"
	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/features"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"golang.org/x/sys/unix"
)

// verboseErr renders an error in its most diagnostic form. For
// cilium/ebpf VerifierError the default Error() truncates to the
// last few lines and appends "N line(s) omitted" — useless when
// diagnosing CO-RE relocation failures on an unfamiliar kernel
// (e.g., GHA Azure-flavored). %+v dumps the full verifier log.
func verboseErr(err error) string {
	if err == nil {
		return ""
	}
	var vErr *ebpf.VerifierError
	if errors.As(err, &vErr) {
		return fmt.Sprintf("%+v", vErr)
	}
	return err.Error()
}

// Event type discriminator — must match enum cilock_event_type in
// openat_kprobe.bpf.c. EVT_OPENAT==1 lets us tell legacy raw-openat
// events (which have no leading event_type and start with timestamp)
// from the new tagged events: an openat_event's first 4 bytes are
// the low bits of timestamp_ns, which can never equal 0 in practice
// for a running system, so it'll never collide with a small enum tag.
const (
	EVT_OPENAT      = 1
	EVT_EXECVE      = 2
	EVT_UNLINKAT    = 3
	EVT_RENAMEAT    = 4
	EVT_FCHMODAT    = 5
	EVT_SECURITY    = 6
	EVT_WRITE       = 7
	EVT_SOCKET      = 8
	EVT_CONNECT     = 9
	EVT_BIND        = 10
	EVT_READ_CHUNK  = 11 // V1.4 read-tap: chunk of bytes the kernel returned
	EVT_CLOSE       = 12 // V1.4 read-tap: finalize streaming hash for fd
	EVT_CONNECT_RET = 13 // connect() return code (success/failure) via kretprobe
	// 14 was EVT_DNS_QUERY, retired with the DNS-only udp_sendmsg probe
	// (#14821). DNS is now a classification of an EVT_SENDMSG destination.
	EVT_WRITE_CHUNK = 15 // chunk of bytes from sys_write — symmetric to EVT_READ_CHUNK
	EVT_SENDMSG     = 16 // every datagram/raw/packet send, via security_socket_sendmsg
	EVT_LINKAT      = 17 // link/linkat: Path is the new name, Mode the st_mode of the file linked
	EVT_PROC_TARGET = 18 // a procfs pid inode an open reached: the task the kernel resolved
	EVT_PROC_RENAME = 19 // a task renamed after its exec (prctl PR_SET_NAME, /proc/<n>/comm)
)

// SendDest* say where a SendEvent's Addr came from. They match the C
// SEND_DEST_* values in openat_kprobe.bpf.c.
const (
	// SendDestMsgName: the send named its destination (sendto, sendmsg,
	// sendmmsg); Addr holds the first min(NameLen, 32) bytes of it.
	SendDestMsgName = 1
	// SendDestPeer: the socket was connected; Addr is its peer, written by
	// the probe as a sockaddr_in or sockaddr_in6.
	SendDestPeer = 2
	// SendDestNone: no msg_name and no peer the probe can name (a bound
	// packet socket, a raw socket whose destination is in the frame).
	SendDestNone = 3
	// SendDestUnread: msg_name was set and the probe could not read it.
	SendDestUnread = 4
)

// Event sizes — must match the C structs in openat_kprobe.bpf.c. All
// events share the cilock_evt_hdr (cilockHdrSize, event_header.go); offsets
// follow.
const (
	// openat_event: hdr(56) + dirfd(4) + path_len(4) + flags(4) + pad(4)
	//             + size_at_open(8) + ino(8) + dev(4) + mode(4) + gen(4) + pad(4)
	//             + ns_pid(4) + pad2(4) + comm(16) + path(4096) = 4224
	openatEventSize = cilockHdrSize + 4 + 4 + 4 + 4 + 8 + 8 + 4 + 4 + 4 + 4 + 4 + 4 + taskCommLen + maxPath
	// openatPathOff is where the path starts: the kernel emits the record at
	// this many bytes plus the path's length, not the full 4224.
	openatPathOff = openatEventSize - maxPath

	// execve_event: hdr(56) + comm(16) + argv_len(4) + flags(4) + filename(4096)
	// + img_ino(8) + img_dev(4) + kpath_len(4) + img_ctime_sec(8)
	// + img_ctime_nsec(4) + pad(4) + img_size(8) + kpath(256) = 4472 fixed
	// bytes, then argv_len bytes of argv. The kernel emits the record at its
	// actual length (#12594), so execveEventSize is the minimum, not the maximum.
	execveEventSize = cilockHdrSize + taskCommLen + 4 + 4 + maxPath + 8 + 4 + 4 + execImageStateLen + execKPathLen
	// execImageStateLen is img_ctime_sec(8) + img_ctime_nsec(4) + mnt_ns(4) + img_size(8).
	execImageStateLen = 24
	// execKPathLen is the kernel-side d_path buffer (CLOSE_PATH_LEN).
	execKPathLen = 256
	// execArgvMax is MAX_ARG_STRLEN, the kernel-side argv buffer.
	execArgvMax = 131072

	// execve_event.flags (#12594).
	execFlagArgvTruncated = 1   // argv longer than the buffer; what fits was copied
	execFlagArgvUnread    = 2   // argv not delivered by the kernel; Argv is empty
	execFlagFromEntry     = 4   // emitted by the syscall-entry kprobe fallback, not the tracepoint
	execFlagKPath         = 8   // kpath is the kernel's d_path of the image the exec opened
	execFlagImageID       = 16  // img_ino / img_dev identify the image the exec opened
	execFlagImageState    = 32  // img_ctime_* / img_size are that image inode's state at exec
	execFlagImageNamed    = 64  // img_ino / img_dev are the named file's own, not an interpreter exec's check
	execFlagMntNs         = 128 // mnt_ns is the task's mount namespace inode number at exec

	// execTracepointProgram records execs at tp_btf/sched_process_exec,
	// after the exec succeeded, with argv from the new mm. When it attaches,
	// the kprobe_execve_* entry probes are not attached.
	execTracepointProgram = "tp_btf_sched_process_exec"

	// file_mutation_event: hdr(56) + mode(4) + flags(4) + pad(8)
	//                    + comm(16) + path(4096) + path2(4096) = 8280
	// file_mutation_event: ... + path2 then ret(4) + ident_ok(4) + pathop_ident (552)
	fileMutationEventSize = cilockHdrSize + 4 + 4 + 8 + taskCommLen + maxPath + maxPath + 8 + pathopIdentSize
	// pathop_ident: 3 x u64 + 4 x u32 + 2 x NAME_LEN
	pathopIdentSize = 24 + 16 + 2*pathopNameLen
	pathopNameLen   = 256

	// security_event: hdr(56) + comm(16) + syscall_nr(4) + pad(4)
	//               + args[4*8] = 112
	securityEventSize = cilockHdrSize + taskCommLen + 4 + 4 + 32
	// security_xfer_event: security_event + src and dst xfer_ident
	// (ino(8) + dev(4) + gen(4) each) = 144
	securityXferEventSize = securityEventSize + 2*16

	// write_event: hdr(56) + comm(16) + fd(4) + pad(4) + bytes(8) = 88
	writeEventSize = cilockHdrSize + taskCommLen + 4 + 4 + 8 + 8 + 4 + 4

	// net_event: hdr(56) + comm(16) + fd(4) + family(4) + type(4)
	//          + protocol(4) + addr(32) = 120
	netEventSize = cilockHdrSize + taskCommLen + 4 + 4 + 4 + 4 + 32

	// send_event: hdr(56) + comm(16) + sk_family(2) + sk_type(2)
	//           + dest_src(2) + pad(2) + namelen(4) + pad(4) + addr(32) = 120
	sendEventSize = cilockHdrSize + taskCommLen + 2 + 2 + 2 + 2 + 4 + 4 + 32

	// read_chunk_event: hdr(56) + comm(16) + fd(4) + seq(4)
	//                 + chunk_len(4) + pad(4) + data(16384) = 16472
	readChunkBytes     = 16384
	readChunkEventSize = cilockHdrSize + taskCommLen + 4 + 4 + 4 + 4 + readChunkBytes

	// close_event: hdr(56) + comm(16) + fd(4) + path_len(4)
	//            + size_at_open(8) + path(256) = 344
	// V2 Phase 8 stage 2: carries the path INLINE so userspace
	// dispatcher doesn't need a parallel openPaths cache.
	closeEventSize = cilockHdrSize + taskCommLen + 4 + 4 + 8 + closePathLen
	closePathLen   = 256

	maxPath     = 4096
	taskCommLen = 16
)

// Event is the union type for all BPF events. Exactly one of the
// embedded pointers is non-nil; the userspace dispatcher walks them
// in order. Type discrimination is via the leading event_type field
// in the ring-buffer record.
type Event struct {
	Type       uint32           // EVT_OPENAT / EVT_EXECVE / ...
	Openat     *OpenatEvent     // EVT_OPENAT
	Execve     *ExecveEvent     // EVT_EXECVE
	FileOp     *FileOpEvent     // EVT_UNLINKAT / EVT_RENAMEAT / EVT_FCHMODAT
	Security   *SecurityEvent   // EVT_SECURITY
	Write      *WriteEvent      // EVT_WRITE
	Net        *NetEvent        // EVT_SOCKET / EVT_CONNECT / EVT_BIND
	Send       *SendEvent       // EVT_SENDMSG
	ReadChunk  *ReadChunkEvent  // EVT_READ_CHUNK
	Close      *CloseEvent      // EVT_CLOSE
	ProcTarget *ProcTargetEvent // EVT_PROC_TARGET
	ProcRename *ProcRenameEvent // EVT_PROC_RENAME
}

// ReadChunkEvent carries a slice of bytes the kernel returned to the
// tracee on one read syscall. Userspace feeds Data[:ChunkLen] into
// the streaming SHA-256 keyed by (PID, FD).
type ReadChunkEvent struct {
	EventHeader
	Comm     string
	FD       int32
	Seq      uint32
	ChunkLen uint32
	Data     []byte // ChunkLen valid bytes; len(Data) == int(ChunkLen)
}

// CloseEvent signals userspace to finalize the streaming hash for
// (PID, FD).
//
// V2 Phase 8 stage 2: the close event carries the resolved path +
// size_at_open INLINE, populated from the kernel-side fd_table.
// Path is empty when the close fires on an fd we never saw opened
// (inherited fd, LRU-evicted entry); the dispatcher then falls back
// to its in-flight state if any.
type CloseEvent struct {
	EventHeader
	Comm       string
	FD         int32
	Path       string // resolved absolute path from BPF; "" if no fd_table entry
	SizeAtOpen uint64
}

// WriteEvent carries (fd, bytes) from a write/pwrite kprobe.
// Userspace resolves fd → path via /proc/<pid>/fd/<fd>.
type WriteEvent struct {
	EventHeader
	Comm  string
	FD    int32
	Bytes uint64
	// Dev (stat(2) encoding), Ino, Gen and Mode identify the file the
	// descriptor held at the syscall's entry; all zero when the kernel
	// could not read the descriptor table. The write is named by this file,
	// never by the (tid, fd) pair's last open alone (#17013).
	Dev  uint64
	Ino  uint64
	Gen  uint32
	Mode uint32
}

// IsRegularFile reports whether the descriptor held a regular file: a write
// to a socket, pipe or device is no file write. An unread mode (0) is not
// known to be anything else, so it passes.
func (w *WriteEvent) IsRegularFile() bool {
	return w.Mode == 0 || w.Mode&unix.S_IFMT == unix.S_IFREG
}

// NetEvent covers socket/connect/bind. Family/type/protocol fields
// are populated for EVT_SOCKET; Addr is populated for connect/bind
// (32 bytes raw — userspace parses sockaddr_in/in6/un by Family).
type NetEvent struct {
	EventHeader
	Op       uint32 // EVT_SOCKET | EVT_CONNECT | EVT_BIND
	Comm     string
	FD       int32
	Family   uint32
	Type     uint32
	Protocol int32
	Addr     [32]byte
}

// SendEvent is one datagram, raw or packet send, from the
// security_socket_sendmsg probe. The probe emits a non-DNS destination once
// per (process, socket type, destination), so this is a destination the
// process sent to, not a packet count.
type SendEvent struct {
	EventHeader
	Comm     string
	SkFamily uint16   // the socket's own family
	SkType   uint16   // SOCK_DGRAM, SOCK_RAW, ...
	DestSrc  uint16   // SendDest*
	NameLen  uint32   // msg_namelen as the kernel held it (SendDestMsgName)
	Addr     [32]byte // destination sockaddr; zero past NameLen
}

// OpenatEvent is the Go-side decoding of the BPF openat event.
type OpenatEvent struct {
	TimestampNs uint64
	PID         uint32
	TGID        uint32
	PPID        uint32
	NsTGID      uint32      // see EventHeader.NsTGID
	Admission   HeaderFlags // see EventHeader.Admission
	TaskLifetime
	// NsPID is the opening thread's id in cilock's pid namespace, the number
	// fanotify reports for it under FAN_REPORT_TID; 0 when the kernel side
	// could not read it. PID is the kernel-global thread id.
	NsPID      uint32
	Dirfd      int32
	FD         int32 // kernel-returned fd (>=0 ok, <0 errno) — V1.3
	PathLen    uint32
	Flags      uint32 // openat() flags: O_RDONLY/O_WRONLY/O_CREAT/...
	SizeAtOpen uint64
	// Ino, Dev (stat(2)'s st_dev encoding, converted from the kernel's
	// MKDEV at decode; see userDev), Mode and Gen (the inode's
	// i_generation, which changes when an inode number is reused) identify
	// the opened file at openat return; all zero when the kernel could not
	// read it. See CapturedIsOpened.
	Ino  uint64
	Dev  uint64
	Mode uint32
	Gen  uint32
	// WriterState is the born ledger's view of the open at
	// security_file_open (WriterState* in born_ledger_linux.go).
	WriterState uint8
	// BornGen is the generation the born ledger keyed this open's inode
	// under, the gen BornClean takes for it: Gen, or 0 where the ledger
	// leaves the generation out of the key (ext2/3/4, whose generation an
	// outsider can set; openat_event.pad bit 16, BORN_KEY_NOGEN).
	BornGen uint32
	// FanSeq is the read sequence (low 32 bits) of the fanotify permission
	// event this open was hashed for, 0 when it is bound to none: the handler
	// stored it under the opening thread before answering, and the open's exit
	// took it (fan_open_take, BindFanotifyOpen).
	FanSeq uint32
	// Created: this open created the file (FMODE_CREATED; openat_event.pad
	// bit 17, OPEN_CREATED).
	Created bool
	Comm    string
	Path    string
}

// O_* flag constants matching <fcntl.h>. Mode bits in the openat flags
// argument; userspace uses these to decide whether to hash the file.
const (
	O_RDONLY  = 0o0
	O_WRONLY  = 0o1
	O_RDWR    = 0o2
	O_ACCMODE = 0o3
	O_CREAT   = 0o100
	O_TRUNC   = 0o1000
	O_APPEND  = 0o2000
	O_PATH    = 0o10000000 // 010000000 — symlink-only / metadata-only open
)

// IsWriteOnly returns true if the openat was opened with O_WRONLY (no
// read intent). These are the tracee's own writes; hashing them races
// with the tracee's writes and produces meaningless TOCTOU-suspect
// noise. Skip them.
func (ev *OpenatEvent) IsWriteOnly() bool {
	return (ev.Flags & O_ACCMODE) == O_WRONLY
}

// IsPathOnly returns true if the open was O_PATH (no content read at all).
// O_PATH opens don't actually read the file content — they're just for
// symlink resolution / fd-as-handle. Skip hashing.
func (ev *OpenatEvent) IsPathOnly() bool {
	return (ev.Flags & O_PATH) != 0
}

// ExecveEvent corresponds to one observed SYS_EXECVE entry. Filename
// is argv[0] (the file the caller named); userspace pairs this with
// /proc/<pid>/exe to capture both the named path and the actually-
// loaded binary.
type ExecveEvent struct {
	EventHeader
	Comm     string
	Filename string
	// Argv is the new image's argv as the kernel holds it, NUL-separated
	// like /proc/<pid>/cmdline, read at sched_process_exec (#12594).
	Argv []byte
	// ArgvTruncated: argv was longer than the kernel-side buffer; Argv is
	// the prefix that fit. ArgvUnread: the kernel delivered no argv (an
	// entry-kprobe fallback event, or the read failed); Argv is empty and
	// the consumer counts the gap. FromEntry: the event came from the
	// syscall-entry kprobe, so it may describe an exec that then failed.
	ArgvTruncated bool
	ArgvUnread    bool
	FromEntry     bool
	// KPath is the kernel's d_path of the file the exec opened, taken at
	// fentry/security_file_open, and ImageIno / ImageDev (ImageIDValid) its
	// inode. Both are set only when that file is the one the exec ran (no #!
	// or binfmt_misc interpreter replaced it). An execveat on a descriptor
	// has Filename "/dev/fd/N[/rel]", a name that in cilock's process is
	// cilock's descriptor; KPath is then the only name the image has.
	KPath        string
	ImageIno     uint64
	ImageDev     uint64 // stat(2) encoding (userDev)
	ImageIDValid bool
	// ImageCtimeSec / ImageCtimeNsec / ImageSize are the image inode's change
	// time and size as the kernel held them at exec, read where ImageIno is
	// (ImageStateValid). Set only on the named path (no interpreter) and only
	// when the running kernel's struct inode has a ctime spelling the program
	// resolved; otherwise ImageStateValid is false and the fields are zero.
	// ImageNamed: the identity is of the file the caller named, the image the
	// loader mapped. False with ImageIDValid set means a #! or binfmt_misc
	// interpreter replaced the image and the identity is only a check on the
	// caller's name (no state is captured for it).
	ImageNamed      bool
	ImageCtimeSec   int64
	ImageCtimeNsec  uint32
	ImageSize       uint64
	ImageStateValid bool
	// MntNs is the inode number of the mount namespace the task ran in at
	// the exec (MntNsValid), from the exec tracepoint's task; 0 on the
	// syscall-entry fallback or a kernel without the field.
	MntNs      uint32
	MntNsValid bool
}

// FileOpEvent covers SYS_UNLINKAT, SYS_RENAMEAT2, SYS_FCHMODAT, SYS_LINKAT.
// The Op field carries the discriminator (EVT_UNLINKAT / RENAMEAT /
// FCHMODAT / LINKAT); other fields are populated per-op.
//
//	unlinkat:   Path = pathname, Flags = AT_REMOVEDIR
//	renameat2:  Path = oldpath,  Path2 = newpath, Flags = renameat2 flags
//	fchmodat:   Path = pathname, Mode = new mode bits
//	linkat:     Path = the new name, Mode = st_mode of the file it links to
type FileOpEvent struct {
	EventHeader
	Op    uint32 // EVT_UNLINKAT | EVT_RENAMEAT | EVT_FCHMODAT | EVT_LINKAT
	Mode  uint32
	Flags uint32
	Comm  string
	Path  string
	Path2 string
	// KName says which of Path and Path2 the kernel named itself, inside
	// fentry/security_path_*, from the dentry it acted on (KNamePath,
	// KNamePath2; #13623). A field without its bit holds the user string read
	// at syscall entry, which the kernel may not have used.
	KName uint32
	// Ret is the syscall's return value: the event is emitted at the
	// kretprobe, so a refused operation arrives with its errno (#13423).
	Ret int32
	// IdentOK says the kernel-resolved identity below was recorded by the
	// fentry/security_path_* hook for this operation. False when the hook is
	// not attached on this kernel, or the kernel never reached it (a path
	// that failed to resolve).
	IdentOK bool
	Ident   PathIdent
}

// PathIdent is what the kernel acted on, read inside its own path walk
// (fentry/security_path_rename, _unlink, _rmdir, _chmod, _link): the parent
// directory's inode identity and the last component, per side, and the
// object's inode. Userspace records a user-string name only when its own
// resolution of that string lands on the same parent and component (#13423).
type PathIdent struct {
	Kind                         uint32 // PathOpRename / PathOpUnlink / PathOpChmod / PathOpLink
	ObjIno, OldDirIno, NewDirIno uint64
	ObjDev, OldDirDev, NewDirDev uint64 // st_dev encoding (userDev)
	OldName, NewName             string
}

// FileOpEvent.KName bits (KNAME_* in openat_kprobe.bpf.c).
const (
	KNamePath  uint32 = 1
	KNamePath2 uint32 = 2
)

// PathIdent.Kind values (enum in openat_kprobe.bpf.c).
const (
	PathOpRename uint32 = 1
	PathOpUnlink uint32 = 2
	PathOpChmod  uint32 = 3
	PathOpLink   uint32 = 4
)

// SecurityEvent covers the long-tail security-relevant syscalls that
// the ptrace path records under syscallEvents[]: ptrace, mount,
// memfd_create, mprotect, prctl, setsid, setns, init_module,
// clone/clone3, dup2/3. Userspace formats the Detail string from
// SyscallNr+Args.
type SecurityEvent struct {
	EventHeader
	Comm      string
	SyscallNr uint32
	// Dev is the mapped file's device in st_dev encoding (userDev) on an
	// mmap event, whose Args[3] is its inode number and Gen its inode
	// generation; zero on every other event. IdentityUnverified marks an
	// mmap whose file was read from the fd table before mmap took its
	// reference (no vm_mmap_pgoff probe), so a concurrent dup2 may have
	// swapped it: it must not be named by that identity.
	Dev                uint64
	Gen                uint32
	IdentityUnverified bool
	Args               [4]uint64
	// Src and Dst are the files a copy_file_range, splice or sendfile
	// event's source and destination descriptors held at the syscall's
	// entry (SecCopyFileRange, SecSplice, SecSendfile); zero on every other
	// event, and for a descriptor whose file the BPF side could not read.
	Src, Dst FileIdentity
}

// FileIdentity is a file's inode lifetime as an eBPF event read it: st_dev
// (converted at decode), inode number and inode generation. A zero Ino means
// the kernel side could not read the file.
type FileIdentity struct {
	Dev uint64
	Ino uint64
	Gen uint32
}

// The two-descriptor transfer tags (CILOCK_SEC_* in openat_kprobe.bpf.c). Their
// records are security_xfer_event: a security_event followed by the source and
// destination files.
const (
	SecCopyFileRange = 113
	SecSplice        = 114
	SecSendfile      = 115
)

// bpfObjBytes is the committed object for this GOARCH: bpf_object_amd64.go
// embeds bpf/openat_kprobe_x86.bpf.o, bpf_object_other.go the arm64 one.

// Embed the BPF source too so we can rebuild on the target kernel if
// the pre-built object for this arch fails CO-RE (a kernel whose BTF the
// committed header cannot relocate against). Since 2026-10-12 amd64 has
// its own committed object, so an x86 host no longer depends on this
// path. The rebuild needs clang + bpftool + libbpf-dev on PATH;
// cilock-action's shim installs them on first run.
//
//go:embed bpf/openat_kprobe.bpf.c
var bpfSrcBytes []byte

// Consumer owns a loaded BPF program + attached kprobe + ringbuf readers.
//
// Two ringbufs:
//   - reader (the `events` ringbuf): classification-critical events.
//     openat / execve / fileOps / security / write / network / close.
//     Caller drains via Read(); single-consumer guarantee.
//   - readTapReader (the `read_tap_events` ringbuf): V1.4 read-tap
//     chunk records. High-volume; isolated so it can't evict
//     classification events under load.
//
// Caller drains both in parallel goroutines (each ringbuf has its
// own Read method) and multiplexes Events into a single dispatcher.
type Consumer struct {
	// pathIdentHooks counts the fentry/security_path_* programs that
	// attached (4 when every rename, unlink, rmdir and chmod is identified).
	pathIdentHooks int
	// sendHook is true when the security_socket_sendmsg probe attached.
	// Without it no datagram, raw or packet send is seen (#14821).
	sendHook bool
	// procRenameHook is true when the __set_task_comm probe attached;
	// procStats is the proc_stats map (nil in an object without the proc records).
	procRenameHook bool
	procRenameLink link.Link
	procStats      *ebpf.Map
	// wroteHooks are the write-path fexit programs that attached
	// (WriteHookPrograms); each reports the file its call wrote bytes to.
	wroteHooks []string
	// mmapViaVM: kprobe/vm_mmap_pgoff attached, the probe every mapping of
	// a file passes, whose struct file the unread marks read (UnreadObserved).
	mmapViaVM bool
	// unreadFiles is the loaded object's unread_files map: nil on an object
	// that tracks no unread opens, which then reports none (UnreadObserved).
	unreadFiles *ebpf.Map
	// openHooks are the open-family entry symbols whose entry probe attached
	// (OpenHooksAttached).
	openHooks []string
	// wroteHooksNotInKernel are the write-path programs whose kernel
	// function this kernel lacks and whose writes go through another hook
	// (pruneWriteHooks): not applicable, so not missing.
	wroteHooksNotInKernel []string
	coll                  *ebpf.Collection
	links                 []link.Link
	reader                *ringbuf.Reader
	readRec               ringbuf.Record // reused across Read() calls (single consumer)
	watchedPids           *ebpf.Map      // BPF_MAP_TYPE_HASH: pid -> start time of the task it names
	filterFlag            *ebpf.Map      // BPF_MAP_TYPE_ARRAY[1]: byte
	rootParentTgid        *ebpf.Map      // BPF_MAP_TYPE_ARRAY[1]: u32
	// closeLink is fentry/__fput, attached, until TakeCloseWatch hands it
	// over (release closes it otherwise).
	closeLink link.Link
	// lineageForks: a hook that passes the fork lineage from parent to child
	// is attached (tp_btf/sched_process_fork or fentry/wake_up_new_task).
	// The close record trusts that lineage, and so does event admission.
	lineageForks  bool
	sentinelNonce *ebpf.Map // BPF_MAP_TYPE_ARRAY[1]: u64 per-run sentinel secret
	ringbufDrops  *ebpf.Map // BPF_MAP_TYPE_PERCPU_ARRAY[2]: u64 drop counters
	openWitness   *ebpf.Map // BPF_MAP_TYPE_PERCPU_ARRAY[4]: u64 open witness buckets
	// witnessAttached: every WitnessPrograms program (the open witness, which
	// fills openWitness) is attached. Without it no open outside the
	// hooked syscalls is counted (OpenWitness reports Attached false).
	witnessAttached bool
	// forkHooks are the lineage fork hooks that attached and
	// forkHooksFailed the ones that were tried and did not (AdmissionCapture).
	forkHooks, forkHooksFailed []string
	admissionStats             *ebpf.Map // BPF_MAP_TYPE_PERCPU_ARRAY: u64, admission_stats
	// The kprobe and kretprobe links (also in links), by where their missed
	// count can be read (ProbesMissed): entryProbes and pmuReturns through
	// link info only, tracefsReturns also from tracefs's kprobe_profile,
	// where their events' group starts with tracefsGroup.
	entryProbes, pmuReturns, tracefsReturns []link.Link
	tracefsGroup                            string
	// The born ledger (born_ledger_linux.go): its maps (nil in an object
	// without it), its attached hooks by BornHook* name, and why each hook
	// that is not attached is not.
	born, bornStats *ebpf.Map
	bornProgs       map[string]*ebpf.Program
	bornWhy         map[string]string
	// bornSatisfied: hooks the kernel lacks that another required hook covers.
	bornSatisfied map[string]bool
	// bornKprobes: the hooks attached as kprobes (bornKprobeTwins), by
	// BornHook* name, with their links, whose missed counts add to the
	// program's.
	bornKprobes map[string]link.Link
	// counted: the attached programs whose skipped runs ProbesMissed reads
	// beside the open capture's and the kprobe links' (tracing_misses_linux.go).
	counted []countedProg
	// The write watch (write_watch_linux.go, #24600). watchHooks: the
	// program carrying each watch role; watchCapable: every role attached
	// with readable misses, so files are armed; watchOn: fan_watch_on is
	// set; watchDone: the trace ended and watchSnap holds the counts, which
	// watchSound says may be trusted (watchWhy if not). watchMu guards all
	// but watchHooks, watchCapable and watchUnmeasurable, set during Open.
	watchHooks                      map[string]countedProg
	watchCapable, watchUnmeasurable bool
	watchMu                         sync.RWMutex
	watchOn                         atomic.Bool
	watchDone, watchSound           bool
	watchWhy                        string
	watchSnap                       map[watchKey]uint64
	// preempt: whether this kernel can preempt a task inside a trampoline
	// program (tracing_preempt.go), which moves the open capture to rank 2
	// and the born ledger's hooks to kprobes.
	preempt TracingPreemption
	// kernelPreempt: the running kernel's own preemption model, never a
	// forced one (KernelPreemption, ProbeMisses.KprobeSkipsUncounted).
	kernelPreempt TracingPreemption
	// bornCfgErr: why born_cfg_map could not be set; non-empty turns the
	// ledger off (a zero PF_IO_WORKER bit would admit io_uring workers).
	bornCfgErr string
	// openCapture is the mechanism that records opens (attachOpenCapture);
	// openLinks are its fentry/fexit or raw tracepoint programs, whose
	// recursion_misses ProbesMissed reads. kver is the running kernel's
	// version code (0 when uname failed), which decides what can be read.
	openCapture OpenCapture
	openLinks   []openCaptureLink
	kver        uint32
	// closing is set by the first Close or CloseAsync.
	closing atomic.Bool
	// pre holds the first phase's trampoline attaches until Open's decision
	// code takes them (parallel_attach_linux.go). preattached is how many it
	// attached, preattachUnused how many Open did not take, tracingInline
	// how many trampoline programs Open attached in line, and attachWall the
	// wall time of Open's attach section.
	pre                                         map[*ebpf.Program]tracingResult
	preattached, preattachUnused, tracingInline int
	attachWall                                  time.Duration
}

// Open loads the embedded BPF object, attaches kprobes for the
// current architecture's openat-family syscalls, and prepares a
// ringbuf reader. Caller must call Close() when done.
func Open() (*Consumer, error) {
	// Without this the BPF program loader fails with "Operation not
	// permitted" even when CAP_BPF is granted — the memlock rlimit
	// defaults to a tiny value on most distros.
	if err := removeMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock: %w", err)
	}
	// /proc/kallsyms and the heavy programs' kernel BTF are read beside the load, not in line.
	prefetch := startLoadPrefetch()
	loadParallel := func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) { return newCollectionParallel(s, prefetch) }

	// CILOCK_DEV_BPF_OBJECT_PATH overrides the embedded .bpf.o. This is
	// the GHA-on-hosted-runner escape hatch: the checked-in BPF object
	// in our release was built against whichever vmlinux.h the maintainer
	// had locally, so it can fail CO-RE relocation on a kernel with
	// different struct/field layouts (notably the Azure-flavored
	// hosted-runner kernels). Dev-only — not part of the supported
	// operator surface.
	bpfBytes := bpfObjBytes
	if p := os.Getenv("CILOCK_DEV_BPF_OBJECT_PATH"); p != "" {
		b, rerr := os.ReadFile(p) //nolint:gosec // dev-only knob: path is supplied by the operator running cilock locally
		if rerr != nil {
			return nil, fmt.Errorf("read CILOCK_DEV_BPF_OBJECT_PATH=%s: %w", p, rerr)
		}
		fmt.Fprintf(os.Stderr, "cilock-ebpf: using BPF object from %s (%d bytes)\n", p, len(b))
		bpfBytes = b
	}

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfBytes))
	if err != nil {
		return nil, fmt.Errorf("load BPF spec: %w", err)
	}
	if err := sizeExecScratch(spec); err != nil {
		return nil, err
	}
	knameInline := selectKnameVariant(spec, kernelRunsBPFLoop())
	funcArgs := kernelFuncArgs()
	notInKernel, bornPruned := pruneForKernel(spec, funcArgs)
	preempt := capturePreemption(kernelTracingPreemption(), probeMissedFromLinkInfo())
	if !preempt.Preemptible {
		dropBornKprobeTwins(spec)
	}
	kver, kverErr := unameKernelVersionCode()
	if kverErr != nil {
		kver = 0
	}
	pruneOpenCapture(spec, runtime.GOARCH, kver, funcArgs, os.Getenv(openCaptureEnv))

	// The read-tap is permanently off (its content path is removed), so
	// nothing is ever emitted to read_tap_events. The compiled-in 1 GiB
	// size is pure wasted allocation — shrink it to one page at load. (The
	// map itself stays until the BPF object is recompiled without it.)
	if m, ok := spec.Maps["read_tap_events"]; ok {
		m.MaxEntries = 4096
	}
	// Allow tuning the classification-event ringbuf for memory-constrained
	// hosts; no-op unless the env var is set.
	resizeRingbufFromEnv(spec, "events", "CILOCK_EBPF_EVENTS_RINGBUF_BYTES")

	// Rebuild-on-CO-RE-failure: try the embedded .bpf.o first; if it
	// poisons (kernel BTF mismatch), rebuild from the embedded source
	// against /sys/kernel/btf/vmlinux. Auto-on unless switched off with
	// CILOCK_BPF_COMPILE=off (EnvVarBPFCompile). Requires clang + bpftool + libbpf
	// headers on the runner — cilock-action's shim installs them.
	// Never under file capabilities (RebuildAllowed): it runs clang from the
	// caller's PATH and loads what comes out.
	compileOff, _ := CompileSwitchedOff()
	tryRebuild := RebuildAllowed() && !compileOff && os.Getenv("CILOCK_DEV_BPF_OBJECT_PATH") == ""

	// Programs that depend on kernel features which may not exist /
	// not be allowlisted on every kernel. We attempt-attach them
	// best-effort after load; but if they FAIL CO-RE relocation at
	// load time (e.g., on GHA Azure kernels where bpf_d_path isn't
	// allowlisted for fentry/security_file_open), the whole
	// collection load aborts. Allow operators to skip them via env
	// so the collection can still load. The userspace fallback paths
	// already handle the missing-program case at attach time.
	if optional := os.Getenv("CILOCK_DEV_BPF_SKIP_PROGRAMS"); optional != "" {
		for _, name := range strings.Split(optional, ",") {
			name = strings.TrimSpace(name)
			if _, ok := spec.Programs[name]; ok {
				delete(spec.Programs, name)
				fmt.Fprintf(os.Stderr,
					"cilock-ebpf: skipping program %q per CILOCK_DEV_BPF_SKIP_PROGRAMS\n",
					name)
			}
		}
	}

	// Diagnostic mode: try loading each program individually so we
	// can identify which specific program(s) fail CO-RE relocation
	// on the current kernel. cilium/ebpf's NewCollection error
	// doesn't name the failing program; this does. Gated on the
	// single CILOCK_DIAGNOSE knob (set by `cilock run --diagnose`).
	if os.Getenv("CILOCK_DIAGNOSE") != "" {
		fmt.Fprintln(os.Stderr, "cilock-ebpf: BPF_DIAGNOSE — testing each program individually")
		names := make([]string, 0, len(spec.Programs))
		for n := range spec.Programs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			mini := spec.Copy()
			for n := range mini.Programs {
				if n != name {
					delete(mini.Programs, n)
				}
			}
			_, perr := ebpf.NewCollection(mini)
			if perr != nil {
				fmt.Fprintf(os.Stderr, "cilock-ebpf: DIAGNOSE FAIL %s: %s\n", name, verboseErr(perr))
			} else {
				fmt.Fprintf(os.Stderr, "cilock-ebpf: DIAGNOSE OK   %s\n", name)
			}
		}
	}

	// Pre-set KernelVersion on every kprobe program so cilium/ebpf
	// skips its built-in detection path, which reads /proc/self/mem.
	// /proc/self/mem requires CAP_SYS_PTRACE on hardened kernels
	// (notably GitHub-hosted Actions runners), so without this hop
	// users with only CAP_BPF + CAP_PERFMON fail at NewCollection
	// with "detecting kernel version: opening mem: ...permission
	// denied". uname(2) is unprivileged on every Linux that runs BPF.
	if kverErr == nil {
		for _, ps := range spec.Programs {
			if ps.Type == ebpf.Kprobe {
				ps.KernelVersion = kver
			}
		}
	}

	coll, err := loadWithOpenCaptureFallback(spec, func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) {
		return loadWithBornKprobeFallback(s, func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) {
			return loadWithReturnFexitFallback(s, func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) {
				return loadWithKnameFallback(s, knameInline, loadParallel)
			})
		})
	})
	if err != nil && tryRebuild && looksLikeCOREFailure(err) {
		// First attempt failed with the CO-RE poison pattern (typically:
		// shipped .bpf.o was built for a different arch / against a
		// different kernel BTF than the runner has). Try rebuilding from
		// the embedded source against /sys/kernel/btf/vmlinux.
		fmt.Fprintf(os.Stderr,
			"cilock-ebpf: embedded BPF object failed CO-RE — attempting to rebuild from embedded source\n")
		rebuilt, rerr := rebuildBPFAgainstHostKernel()
		if rerr != nil {
			return nil, fmt.Errorf("instantiate BPF: %s\nalso failed to rebuild from source: %v",
				verboseErr(err), rerr)
		}
		spec2, srerr := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(rebuilt))
		if srerr != nil {
			return nil, fmt.Errorf("rebuilt BPF object failed to load: %w", srerr)
		}
		if err := sizeExecScratch(spec2); err != nil {
			return nil, err
		}
		knameInline2 := selectKnameVariant(spec2, kernelRunsBPFLoop())
		notInKernel, bornPruned = pruneForKernel(spec2, funcArgs)
		if !preempt.Preemptible {
			dropBornKprobeTwins(spec2)
		}
		pruneOpenCapture(spec2, runtime.GOARCH, kver, funcArgs, os.Getenv(openCaptureEnv))
		if kverErr == nil {
			for _, ps := range spec2.Programs {
				if ps.Type == ebpf.Kprobe {
					ps.KernelVersion = kver
				}
			}
		}
		coll, err = loadWithOpenCaptureFallback(spec2, func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) {
			return loadWithBornKprobeFallback(s, func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) {
				return loadWithReturnFexitFallback(s, func(s *ebpf.CollectionSpec) (*ebpf.Collection, error) {
					return loadWithKnameFallback(s, knameInline2, loadParallel)
				})
			})
		})
		if err == nil {
			fmt.Fprintln(os.Stderr, "cilock-ebpf: rebuilt BPF object loaded successfully")
		}
	}
	if err != nil {
		// The load error alone can be a bare EINVAL (a map type the kernel
		// does not have); name the missing feature when the probe can.
		if missing, _ := kernelLacks(spec, features.HaveMapType, features.HaveProgramType); len(missing) > 0 {
			return nil, fmt.Errorf("instantiate BPF: this kernel lacks %s: %s", strings.Join(missing, ", "), verboseErr(err))
		}
		return nil, fmt.Errorf("instantiate BPF: %s", verboseErr(err))
	}

	c := &Consumer{coll: coll, preempt: preempt, kernelPreempt: kernelPreemptionFact()}
	startMapCommands(c.kernelPreempt.Preemptible)
	if kverErr == nil {
		c.kver = kver
	}

	// First every trampoline program the code below tries first is attached
	// at once (#17131); the code takes those results via attachTracingProg.
	attachStart := time.Now()
	{
		progNames, kprobeSyms := archKprobeNames()
		have := func(n string) bool { _, ok := coll.Programs[n]; return ok }
		plan := tracingAttachPlan(tracingPlanInput{
			have: have, preempt: c.preempt.Preemptible, goarch: runtime.GOARCH,
			bornPruned: bornPruned, notInKernel: notInKernel,
			openCapture: predictOpenCapture(os.Getenv(openCaptureEnv), runtime.GOARCH, c.kver, funcArgs, c.preempt, have),
			kprobeProgs: progNames, kprobeSyms: kprobeSyms,
		})
		progs := make([]*ebpf.Program, len(plan))
		for i, n := range plan {
			progs[i] = coll.Programs[n]
		}
		c.pre = preattachTracing(progs)
		c.preattached = len(progs)
	}

	// Pick the right kprobe symbols for this arch. Attach is
	// best-effort: kernel modules / CONFIG_*=n disables / older
	// kernels may lack some syscalls (e.g., clone3 < 5.3). We require
	// AT LEAST one openat-family kprobe — without that the tracer is
	// useless. Everything else is optional.
	// V2 Phase 8 stage 4: try fentry/security_file_open. When this
	// attaches, every emit_filter-passing open gets the canonical
	// absolute path stashed in d_path_stash; the openat kretprobe
	// picks it up and replaces the raw user-passed pathname. This
	// eliminates userspace cwd resolution entirely for openats. If
	// fentry isn't supported (older kernel, no BTF, bpf_d_path not
	// allowlisted on this kernel's security_file_open), the openat
	// path falls back to bpf_probe_read_user_str + 4-tier cwd
	// resolution as before — no functional regression.
	//
	// On a kernel that can preempt a trampoline program the hook is a
	// kprobe (attachBornKprobe), which names the open by a kname walk in
	// place of bpf_d_path, a helper only a tracing program may call.
	var sfoAttached *ebpf.Program
	var sfoErr error
	if prog := c.attachBornKprobe(coll, BornHookOpen); prog != nil {
		sfoAttached = prog
		// Its stash and window are the trace's, not only the ledger's.
		c.countProg("tracing:kprobe/security_file_open", prog, c.bornKprobes[BornHookOpen])
	} else if sfoProg, ok := coll.Programs["fentry_security_file_open"]; ok {
		l, err := c.attachTracingProg(sfoProg)
		if err == nil {
			c.links = append(c.links, l)
			c.countProg("tracing:fentry/security_file_open", sfoProg, nil)
			sfoAttached = sfoProg
		} else {
			sfoErr = err
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: fentry/security_file_open attach failed (%s) — falling back to userspace cwd resolution\n",
				verboseErr(err))
		}
	}
	// Write permission on a regular file by a traced task (#15678): the
	// evidence for writes no byte-counting kprobe sees (copy_file_range,
	// sendfile, splice, writev). Best-effort: without it those files are
	// judged against the strict trace start, as before.
	var permAttached *ebpf.Program
	var permErr error
	if prog := c.attachBornKprobe(coll, BornHookPerm); prog != nil {
		permAttached = prog
		// Its write-permission events are the trace's, not only the ledger's.
		c.countProg("tracing:kprobe/security_file_permission", prog, c.bornKprobes[BornHookPerm])
	} else if prog, ok := coll.Programs["fentry_security_file_permission"]; ok {
		l, err := c.attachTracingProg(prog)
		if err != nil {
			permErr = err
			fmt.Fprintf(os.Stderr, "cilock-ebpf: fentry/security_file_permission attach failed (%s); writes without a byte-counted event get no write-permission evidence\n", verboseErr(err))
		} else {
			c.links = append(c.links, l)
			c.countProg("tracing:fentry/security_file_permission", prog, nil)
			permAttached = prog
		}
	}

	// The born ledger's taint hooks (security_file_receive,
	// security_path_truncate). Best-effort: without any of them the ledger
	// is off and WritersCapture says why.
	c.attachBornLedger(coll, sfoAttached, permAttached, sfoErr, permErr, bornPruned)
	// The born ledger's PF_IO_WORKER bit (born_cfg_map): io_uring workers and
	// SQPOLL threads count as outside the lineage, whichever task made them.
	switch cfg, ok := coll.Maps["born_cfg_map"]; {
	case !ok:
		c.bornCfgErr = "map absent from the loaded object"
	case kverErr != nil:
		c.bornCfgErr = "kernel version unknown: " + kverErr.Error()
	default:
		n, known := funcArgs("do_dentry_open")
		var perr error
		c.mapCmd(func() {
			perr = cfg.Put(uint32(0), struct{ PFIOWorker, StackedABI uint32 }{bornPFIOWorker(kver), bornStackedABI(n, known)})
		})
		if perr != nil {
			c.bornCfgErr = perr.Error()
		}
	}

	// The open witness: fexit on vfs_open and on finish_open (a filesystem's
	// atomic_open completes there and never reaches vfs_open), counting the
	// opens the kernel completed for the build outside every hooked open
	// syscall (OpenWitness). It is attached only with both: with one missing
	// a class of opens is uncounted, and the coverage says so
	// (opens-unwitnessed).
	witnessLinks := 0
	for _, name := range WitnessPrograms() {
		if _, ok := coll.Programs[name]; !ok {
			continue
		}
		l, err := c.attachTracing(coll, name)
		if err != nil {
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: %s (open witness) attach failed (%s); opens outside the hooked syscalls are not counted\n",
				strings.Replace(name, "fexit_", "fexit/", 1), verboseErr(err))
			continue
		}
		c.links = append(c.links, l)
		c.noteWatchHook(name)
		witnessLinks++
	}
	c.witnessAttached = witnessLinks == len(WitnessPrograms())

	// #13423: the kernel-resolved identity of every rename, unlink, chmod and
	// link. Best-effort like security_file_open; without them every file
	// mutation is recorded unverified and the coverage says so.
	for _, name := range pathIdentityPrograms {
		prog, ok := coll.Programs[name]
		if !ok {
			continue
		}
		l, err := c.attachTracingProg(prog)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cilock-ebpf: %s attach failed (%s); that file mutation has no kernel identity and is counted, not recorded\n",
				strings.Replace(name, "fentry_", "fentry/", 1), verboseErr(err))
			continue
		}
		c.links = append(c.links, l)
		c.countProg("tracing:"+tracingSection(name), prog, nil)
		c.pathIdentHooks++
	}

	// Bytes reaching a regular file (#15678): one fexit per write path, each
	// naming the file its call changed. A path whose program was pruned
	// (pruneWriteHooks) or did not attach is missing from WroteHooksAttached;
	// the caller then treats the run as uncovered (a required path) or that
	// channel as unseen.
	required := RequiredWriteHookPrograms()
	c.wroteHooksNotInKernel = notInKernel
	for _, name := range WriteHookPrograms() {
		if slices.Contains(notInKernel, name) {
			continue // no such kernel function: its writes go through another hook
		}
		hook := strings.Replace(name, "_", "/", 1) // fexit_x -> fexit/x, fentry_x -> fentry/x
		effect := "files changed only this way are not bound to the file the kernel changed"
		if slices.Contains(required, name) {
			effect = "written files are judged by name only"
		}
		if _, ok := coll.Programs[name]; !ok {
			fmt.Fprintf(os.Stderr, "cilock-ebpf: this kernel has no matching %s; %s\n", hook, effect)
			continue
		}
		l, twinned, err := c.attachTracingTwin(coll, name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "cilock-ebpf: %s attach failed (%s); %s\n", hook, verboseErr(err), effect)
			continue
		}
		c.links = append(c.links, l)
		c.noteWatchHook(name)
		c.wroteHooks = append(c.wroteHooks, name)
		for _, e := range writeHookEntries[name] {
			if e.call && twinned {
				continue // the session twin opens the call itself
			}
			if _, ok := coll.Programs[e.prog]; !ok {
				fmt.Fprintf(os.Stderr, "cilock-ebpf: this kernel has no matching %s; every allocation that may grow a file counts as a lost event\n", tracingSection(e.prog))
				continue
			}
			el, err := c.attachTracing(coll, e.prog)
			if err != nil {
				fmt.Fprintf(os.Stderr, "cilock-ebpf: %s attach failed (%s); every allocation that may grow a file counts as a lost event\n",
					tracingSection(e.prog), verboseErr(err))
				continue
			}
			c.links = append(c.links, el)
		}
	}

	// V2 Phase 8 stage 3: try fentry/wake_up_new_task first. fentry
	// has BTF-typed trusted-pointer args, so the child task_struct
	// can be passed directly to bpf_task_storage_get and the
	// watched-bit is set at FORK TIME (no lazy promotion on the
	// child's first syscall). If fentry attach succeeds, we skip
	// the kprobe attach below to avoid double-firing. If fentry
	// fails (older kernel without fentry support, missing BTF),
	// we fall back to the kprobe.
	//
	// tp_btf/sched_process_fork goes first: it marks lineage before the
	// child can run and needs no trampoline, so it is the lineage hook on a
	// kernel where fentry cannot attach (arm64 before 6.0). fentry still
	// attaches beside it for io_uring workers, which never pass that
	// tracepoint.
	if prog, ok := coll.Programs["tp_btf_sched_process_fork"]; ok {
		l, err := c.attachTracingProg(prog)
		if err == nil {
			c.links = append(c.links, l)
			c.countProg("tracing:tp_btf/sched_process_fork", prog, nil)
			c.lineageForks = true
			c.forkHooks = append(c.forkHooks, "tp_btf/sched_process_fork")
		} else {
			c.forkHooksFailed = append(c.forkHooksFailed, "tp_btf/sched_process_fork")
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: tp_btf/sched_process_fork attach failed (%s); fork lineage rests on fentry/wake_up_new_task\n",
				verboseErr(err))
		}
	}
	fentryAttached := false
	if fentryProg, ok := coll.Programs["fentry_wake_up_new_task"]; ok {
		l, err := c.attachTracingProg(fentryProg)
		if err == nil {
			c.links = append(c.links, l)
			c.countProg("tracing:fentry/wake_up_new_task", fentryProg, nil)
			fentryAttached = true
			c.lineageForks = true
			c.forkHooks = append(c.forkHooks, "fentry/wake_up_new_task")
		} else {
			c.forkHooksFailed = append(c.forkHooksFailed, "fentry/wake_up_new_task")
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: fentry/wake_up_new_task attach failed (%s) — falling back to kprobe\n",
				verboseErr(err))
		}
	}

	// Execs: tp_btf/sched_process_exec fires after a successful exec with
	// argv from the new mm (#12594). The syscall-entry kprobes are attached
	// only when it cannot be, and their events say so, so the receipt
	// counts every command line the kernel did not deliver.
	execTracepointAttached := false
	if _, ok := coll.Programs[execTracepointProgram]; ok {
		l, err := c.attachTracing(coll, execTracepointProgram)
		if err == nil {
			c.links = append(c.links, l)
			execTracepointAttached = true
		} else {
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: tp_btf/sched_process_exec attach failed (%s); falling back to the execve entry kprobe, so command lines are read from /proc and counted as unread\n",
				verboseErr(err))
		}
	}

	// Who closed each written file (fentry/__fput), for fanotify's
	// exited-closer attribution. Best-effort: without it no exited closer
	// is attributed, and the caller records why.
	if _, ok := coll.Programs["fentry___fput"]; ok {
		if l, err := c.attachTracing(coll, "fentry___fput"); err == nil {
			c.closeLink = l
			c.noteWatchHook("fentry___fput")
		} else {
			fmt.Fprintf(os.Stderr, "cilock-ebpf: fentry/__fput attach failed (%s); a close-write read after its closer exited is not attributed\n", verboseErr(err))
		}
	}

	// The opens themselves: fentry+fexit on the syscall wrappers where the
	// kernel has trampolines, else the raw syscall tracepoints, else the
	// kprobe pair below (the tracepoints first on a kernel that can preempt
	// a fexit program, c.preempt). A kretprobe draws from a pool shared by every caller
	// of the syscall on the host, and under load the build's open returns
	// were skipped by the thousand (FOR-DESIGN.md: 559 to 1.25M per build);
	// the other two keep the call state on the caller's own stack.
	if err := c.attachOpenCapture(coll, funcArgs, c.kver); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("open capture: %w", err)
	}
	openCaptured := c.openCapture.Rank != openCaptureKretprobe

	progNames, kprobeSyms := archKprobeNames()
	linkInfoMissed := probeMissedFromLinkInfo()
	c.tracefsGroup = fmt.Sprintf("cilock_%d_%d", os.Getpid(), consumerSeq.Add(1))
	attachFailed := 0
	openatAttached := 0
	var present []string
	attachedProgs := map[string]bool{}
	symOf := map[string]string{}
	for i, progName := range progNames {
		// Skip kprobe_wake_up_new_task when the fentry version already
		// attached — both firing would double-set the watched-bit and
		// double-emit any propagation side effects.
		if fentryAttached && progName == "kprobe_wake_up_new_task" {
			continue
		}
		if execTracepointAttached && strings.HasPrefix(progName, "kprobe_execve_") {
			continue
		}
		// A kprobe pair on a syscall the fexit or tracepoint path already
		// records would record every open twice; one on a wrapper rank 1
		// could not hook (absent from BTF) stays, since a missing BTF entry
		// does not mean the syscall is gone.
		if c.openCapture.covers(kprobeSyms[i]) {
			// The rank records this syscall, so it is an open the trace
			// records (diagnostics.openHooks) though no kprobe attaches.
			if _, inBuild := coll.Programs[progName]; inBuild && !strings.HasPrefix(progName, "kretprobe_") &&
				!slices.Contains(c.openHooks, kprobeSyms[i]) {
				c.openHooks = append(c.openHooks, kprobeSyms[i])
			}
			continue
		}
		prog, ok := coll.Programs[progName]
		if !ok {
			continue // program not in this build
		}
		present = append(present, progName)
		symOf[progName] = kprobeSyms[i]
		// kretprobe_* programs attach as kretprobes; everything else
		// is a kprobe on entry.
		var l link.Link
		var err error
		if tp := coll.Programs[kretprobeTwins[progName]]; tp != nil {
			// A kprobe session in place of the kretprobe: no instance
			// pool to drain (tracing_misses_linux.go).
			sl, serr := link.KprobeMulti(tp, link.KprobeMultiOptions{Symbols: []string{kprobeSyms[i]}, Session: true})
			if serr == nil {
				c.links = append(c.links, sl)
				c.countProg("return:"+kprobeSyms[i], tp, sl)
				attachedProgs[progName] = true
				continue
			}
			fmt.Fprintf(os.Stderr, "cilock-ebpf: kprobe.session/%s attach failed (%s); the kretprobe stays\n", kprobeSyms[i], verboseErr(serr))
		}
		viaFexit := false
		if fx := coll.Programs[returnFexitName(progName)]; fx != nil && strings.HasPrefix(progName, "kretprobe_") {
			// Before 6.7 an fexit in place of the kretprobe, so a skipped
			// return is counted (return_fexit_linux.go).
			if fl, ferr := c.attachTracingProg(fx); ferr == nil {
				l, prog, viaFexit = fl, fx, true
			} else {
				fmt.Fprintf(os.Stderr, "cilock-ebpf: fexit/%s attach failed (%s); the kretprobe stays\n", kprobeSyms[i], verboseErr(ferr))
			}
		}
		switch {
		case viaFexit: // attached above
		case strings.HasPrefix(progName, "kretprobe_"):
			var viaTracefs bool
			l, viaTracefs, err = c.attachKretprobe(kprobeSyms[i], prog, linkInfoMissed)
			if err == nil && viaTracefs {
				c.tracefsReturns = append(c.tracefsReturns, l)
			} else if err == nil {
				c.pmuReturns = append(c.pmuReturns, l)
			}
		default:
			l, err = link.Kprobe(kprobeSyms[i], prog, nil)
			if err == nil {
				c.entryProbes = append(c.entryProbes, l)
			}
		}
		if err != nil {
			attachFailed++
			continue // non-essential syscall absent on this kernel
		}
		c.links = append(c.links, l)
		// The link's missed count is read with the kprobe links; the
		// program's own (another kprobe program running on the CPU, a
		// map syscall holding bpf_prog_active) only here.
		kind := "entry:"
		if strings.HasPrefix(progName, "kretprobe_") {
			kind = "return:"
		}
		c.countProg(kind+kprobeSyms[i], prog, nil)
		attachedProgs[progName] = true
		if isOpenFamilySymbol(kprobeSyms[i]) {
			openatAttached++
			if !strings.HasPrefix(progName, "kretprobe_") && !slices.Contains(c.openHooks, kprobeSyms[i]) {
				c.openHooks = append(c.openHooks, kprobeSyms[i])
			}
		}
		if strings.HasPrefix(progName, "kretprobe_") && !viaFexit && openFamilySyscalls[syscallOfSymbol(kprobeSyms[i])] {
			if openCaptured {
				c.openCapture.KretprobeSymbols = append(c.openCapture.KretprobeSymbols, kprobeSyms[i])
			} else {
				c.openCapture.Symbols = append(c.openCapture.Symbols, kprobeSyms[i])
			}
		}
		if kprobeSyms[i] == SendHookSymbol {
			c.sendHook = true
		}
		if progName == procRenameProgram {
			c.procRenameHook = true
			c.procRenameLink = l
		}
		if progName == "kprobe_vm_mmap_pgoff" {
			c.mmapViaVM = true
			// The sys_mmap entry probe now only marks the call; the
			// file is read where mmap holds it (#15576).
			if m, ok := coll.Maps["mmap_via_vm"]; ok {
				var perr error
				c.mapCmd(func() { perr = m.Put(uint32(1), uint32(1)) })
				if perr != nil {
					return nil, fmt.Errorf("enable vm_mmap_pgoff naming: %w", perr)
				}
			}
		}
	}
	// Attach the sched_process_fork raw tracepoint. This adds child
	// pids to watched_pids the moment they're forked from a watched
	// parent, closing the race where a fast-exiting child's first
	// openat fired before userspace could add its pid to the watched
	// set. V2 switched from `tracepoint/sched/sched_process_fork`
	// (hand-rolled args struct, offsets went stale on 5.x+ kernels)
	// to `raw_tracepoint/sched_process_fork` which reads tgid/pid
	// directly from the kernel task_struct via BPF_CORE_READ.
	if forkProg, ok := coll.Programs["raw_tp_sched_process_fork"]; ok {
		tpLink, tpErr := link.AttachRawTracepoint(link.RawTracepointOptions{
			Name:    "sched_process_fork",
			Program: forkProg,
		})
		if tpErr == nil {
			c.links = append(c.links, tpLink)
			c.countProg("tracing:raw_tp/sched_process_fork", forkProg, nil)
		} else {
			// Surface loud: without this the fork-chain watch
			// propagation falls back to the other fork hooks + the
			// ancestor-walk in emit_filter, which has measurable
			// flake on deep fork trees (~20% of ForkChain tests).
			// Operators should see this in logs.
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: WARNING: raw_tracepoint/sched_process_fork attach failed: %v\n"+
					"  fork-chain watched-ness propagation will degrade; deep build chains may miss events\n",
				tpErr)
		}
	}

	// tp_btf/sched_switch — Tetragon-style early-tag of the next-to-run
	// task. Closes the residual cargo→rustc race where a freshly-forked
	// child's first openat outpaces wake_up_new_task's watched-bit
	// propagation. Fires at the LAST moment before the next task
	// runs; any prior map updates targeting it are visible at that
	// point.
	//
	// BPF-LSM isn't available on most cloud kernels (Ubuntu GHA has
	// CONFIG_BPF_LSM=y but bpf isn't in the active LSM list); this
	// is the closest substitute we can deploy on GHA-class targets.
	if switchProg, ok := coll.Programs["tp_btf_sched_switch"]; ok {
		switchLink, sErr := c.attachTracingProg(switchProg)
		if sErr == nil {
			c.links = append(c.links, switchLink)
			c.countProg("tracing:tp_btf/sched_switch", switchProg, nil)
		} else {
			// Non-fatal: existing fork hooks still propagate; the
			// race window just isn't closed for the rare cases.
			fmt.Fprintf(os.Stderr,
				"cilock-ebpf: tp_btf/sched_switch attach failed (%v); deep-fork-race window remains open for some workloads\n",
				sErr)
		}
	}
	// End of the attach section: what the first phase attached and the code
	// above did not take is closed before the filter can be enabled.
	c.preattachUnused = c.closeUnusedPreattached()
	c.attachWall = time.Since(attachStart)

	// An entry probe whose return probe did not attach loses every call of
	// its syscall without a drop (#15543): refuse an open-family one (open,
	// openat, openat2, creat, native or ia32), the opens are the trace, and
	// name any other.
	for _, p := range unpairedEntries(present, func(n string) bool { return attachedProgs[n] }) {
		if isOpenFamilySymbol(symOf[p]) {
			_ = c.Close()
			return nil, fmt.Errorf("%s attached without its return probe: every %s call would be lost", p, strings.TrimPrefix(p, "kprobe_"))
		}
		fmt.Fprintf(os.Stderr, "cilock-ebpf: WARNING: %s attached without its return probe; that syscall's events are not recorded\n", p)
	}
	if openatAttached == 0 && !openCaptured {
		_ = c.Close()
		return nil, fmt.Errorf("no openat-family kprobes attached for arch=%s (attempted %d, failed %d)",
			runtime.GOARCH, len(progNames), attachFailed)
	}
	sort.Strings(c.openCapture.KretprobeSymbols)
	if !openCaptured {
		sort.Strings(c.openCapture.Symbols)
		c.openCapture.MissSource = "tracefs"
		if linkInfoMissed {
			c.openCapture.MissSource = "link-info"
		}
	}

	eventsMap, ok := coll.Maps["events"]
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("events map not found in BPF object")
	}
	r, err := ringbuf.NewReader(eventsMap)
	if err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("ringbuf reader: %w", err)
	}
	c.reader = r

	watched, ok := coll.Maps["watched_pids"]
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("watched_pids map not found in BPF object")
	}
	c.watchedPids = watched

	flag, ok := coll.Maps["filter_enabled"]
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("filter_enabled map not found in BPF object")
	}
	c.filterFlag = flag

	root, ok := coll.Maps["root_parent_tgid"]
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("root_parent_tgid map not found in BPF object")
	}
	c.rootParentTgid = root

	nonce, ok := coll.Maps["sentinel_nonce"]
	if !ok {
		_ = c.Close()
		return nil, fmt.Errorf("sentinel_nonce map not found in BPF object")
	}
	c.sentinelNonce = nonce

	if drops, ok := coll.Maps["ringbuf_drops"]; ok {
		c.ringbufDrops = drops
	}
	if w, ok := coll.Maps["open_witness"]; ok {
		c.openWitness = w
	}
	if ps, ok := coll.Maps[procStatsMap]; ok {
		c.procStats = ps
	}
	if stats, ok := coll.Maps[admissionStatsMap]; ok {
		c.admissionStats = stats
	}

	// The mutation hooks prove a name that crosses a mount only against
	// mount_lock's sequence (kname_walk, #13623). Without its address, which
	// /proc/kallsyms hides from a process without CAP_SYSLOG, the entry stays
	// zero and those names are counted unproven instead.
	// simple_dname's address lets the open hook's kprobe name a memfd or
	// other alloc_file_pseudo file the way d_path does; without it those
	// opens get no stashed name.
	if cfg, ok := coll.Maps["kname_cfg_map"]; ok {
		kc := knameCfg{MountLock: prefetch.MountLockAddr(), SimpleDname: prefetch.SimpleDnameAddr()}
		if kc != (knameCfg{}) {
			var perr error
			c.mapCmd(func() { perr = cfg.Put(uint32(0), kc) })
			if perr != nil {
				_ = c.Close()
				return nil, fmt.Errorf("kname_cfg_map: %w", perr)
			}
		}
	}

	return c, nil
}

// knameCfg is kname_cfg_map's value (struct kname_cfg).
type knameCfg struct {
	MountLock   uint64
	SimpleDname uint64
}

// KnameSimpleDnameSymbol is the kernel function d_path calls to name an
// alloc_file_pseudo file ("/memfd:x (deleted)").
const KnameSimpleDnameSymbol = "simple_dname"

// KnameMountLockSymbol is the kernel symbol whose sequence proves a mount
// crossing stable. Tests point it at a symbol that does not exist to see a
// tracer without it; production never changes it.
var KnameMountLockSymbol = "mount_lock"

// kallsymsAddr returns the address of the one core-kernel data symbol named
// sym in the kallsyms file at path, or 0 when it is absent, hidden (printed
// as zero), ambiguous, or the file cannot be read. A module symbol
// ("name [mod]") never matches. A symbol is data when kallsyms types it b, B,
// d or D, or when its address lies in the kernel's writable data
// [_sdata, _edata) or bss [__bss_start, __bss_stop): 7.0 types every .data
// symbol T or t (#15544), the same letters as a function's, so there only the
// address tells mount_lock from code whose bytes never change.
func kallsymsAddr(path, sym string) uint64 {
	f, err := os.Open(path) //nolint:gosec // G304: a fixed procfs path, or a test's file
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	type cand struct {
		addr uint64
		typ  string
	}
	var cands []cand
	marks := map[string]uint64{"_sdata": 0, "_edata": 0, "__bss_start": 0, "__bss_stop": 0}
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) != 3 {
			continue
		}
		_, mark := marks[fields[2]]
		if fields[2] != sym && !mark {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			if fields[2] == sym {
				return 0
			}
			continue
		}
		if mark {
			marks[fields[2]] = addr
		} else {
			cands = append(cands, cand{addr, fields[1]})
		}
	}
	if s.Err() != nil {
		return 0
	}
	in := func(a uint64, lo, hi string) bool {
		return marks[lo] != 0 && marks[hi] != 0 && marks[lo] <= a && a < marks[hi]
	}
	var found uint64
	for _, c := range cands {
		if !strings.ContainsAny(c.typ, "bBdD") && !in(c.addr, "_sdata", "_edata") && !in(c.addr, "__bss_start", "__bss_stop") {
			continue
		}
		if found != 0 {
			return 0
		}
		found = c.addr
	}
	return found
}

// kallsymsTextAddr returns the address of the one core-kernel function named
// sym in the kallsyms file at path, or 0 when it is absent, hidden, ambiguous,
// a module's, typed as data, or the file cannot be read. When the file has
// the text markers (_stext, _etext) the address must lie between them: 7.0
// types data T as well (#15544), so there the letter alone says nothing.
func kallsymsTextAddr(path, sym string) uint64 {
	f, err := os.Open(path) //nolint:gosec // G304: a fixed procfs path, or a test's file
	if err != nil {
		return 0
	}
	defer func() { _ = f.Close() }()
	var stext, etext, found uint64
	n := 0
	var cands []uint64
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) != 3 {
			continue
		}
		name := fields[2]
		if name != sym && name != "_stext" && name != "_etext" {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		switch {
		case name == "_stext" && err == nil:
			stext = addr
		case name == "_etext" && err == nil:
			etext = addr
		case name == sym:
			n++
			if err != nil || addr == 0 || (fields[1] != "t" && fields[1] != "T") {
				return 0
			}
			cands = append(cands, addr)
		}
	}
	if s.Err() != nil || n != 1 {
		return 0
	}
	found = cands[0]
	if stext != 0 && etext != 0 && (found < stext || found >= etext) {
		return 0
	}
	return found
}

// RingbufAvailableBytes returns the number of bytes waiting to be
// drained from the kernel ringbuf. The watchdog uses this for
// proactive backpressure — pause the tracee when usage climbs
// before drops actually happen.
func (c *Consumer) RingbufAvailableBytes() int {
	if c == nil || c.reader == nil {
		return 0
	}
	return c.reader.AvailableBytes()
}

// RingbufCapacityBytes returns the kernel-side ringbuf capacity.
// Used together with RingbufAvailableBytes to compute fill ratio.
func (c *Consumer) RingbufCapacityBytes() int {
	if c == nil || c.reader == nil {
		return 0
	}
	return c.reader.BufferSize()
}

// kretprobeMaxActive is how many calls of one probed syscall may be in
// flight at once, all tasks together, before the kernel stops running the
// return probe. Past it each return is skipped and counted only in the
// probe's own missed count (ProbesMissed). The default (2 x CPUs, 32 on a
// 16-CPU host) is far too few for a syscall that waits: under fanotify every
// open waits in the kernel for the permission answer, so a parallel build
// holds dozens of openat calls in flight, and the openat events of whole
// process starts (loader, locale and source opens) were lost without a drop
// on the ring. 4096 is the kernel's maximum (KRETPROBE_MAXACTIVE_MAX).
var kretprobeMaxActive = 4096 // a var so a test can make it tiny

// waitingReturns are the probed syscalls a caller can sit in for a long time:
// opens wait for fanotify's permission answer, connect for the peer, and mmap
// for its process's mmap lock, which every other mmap, munmap and mprotect of
// a threaded build takes for writing. On a 2-CPU guest the default room is 10
// calls, and on 7.0, which only builds preemptible kernels, a caller
// preempted inside mmap keeps its instance too: the mmap return probe missed
// 51 to 192 returns per trace on the ubuntu2604 cell (#16508). Setting
// a raised maxactive takes the tracefs kprobe interface, and each tracefs
// probe costs about 10 ms to remove at the end of a trace (measured on
// tracebench-1: all 16 return probes through tracefs added 0.2 s to every
// traced run). So where the kernel reports a probe's missed count through
// link info (6.7 on), only these go through tracefs, and a miss on another
// return probe is counted from its link. Before 6.7 a return probe with an
// fexit twin is that fexit (return_fexit_linux.go); the rest go through
// tracefs, whose kprobe_profile is the only place their missed count can be
// read, and which does not count a run trace_call_bpf skipped.
var waitingReturns = map[string]bool{
	"open": true, "openat": true, "openat2": true, "creat": true, "connect": true, "mmap": true,
}

// consumerSeq numbers the consumers of this process, so each one's tracefs
// group prefix is its own (two consumers never count each other's misses).
var consumerSeq atomic.Uint64

// attachKretprobe attaches prog to the return of sym. Through tracefs, with
// room for kretprobeMaxActive calls in flight, when sym is one of
// waitingReturns or linkInfoMissed is false; otherwise, or where tracefs is
// unavailable, through the perf PMU with the kernel default. viaTracefs says
// which, so ProbesMissed knows where to read the probe's missed count.
func (c *Consumer) attachKretprobe(sym string, prog *ebpf.Program, linkInfoMissed bool) (l link.Link, viaTracefs bool, err error) {
	if waitingReturns[syscallOfSymbol(sym)] || !linkInfoMissed {
		l, err := link.Kretprobe(sym, prog, &link.KprobeOptions{RetprobeMaxActive: kretprobeMaxActive, TraceFSPrefix: c.tracefsGroup})
		if err == nil {
			return l, true, nil
		}
	}
	l, err = link.Kretprobe(sym, prog, nil)
	return l, false, err
}

// OpenHooksAttached names, sorted, the open-family syscall entries whose
// probes attached: the open syscalls this trace records. An open through any
// other syscall is counted by the witness (OpenWitness), not recorded.
func (c *Consumer) OpenHooksAttached() []string {
	if c == nil {
		return nil
	}
	return slices.Sorted(slices.Values(c.openHooks))
}

// syscallOfSymbol is the syscall a kernel entry symbol names:
// "__x64_sys_openat" and "__arm64_sys_openat" are both "openat".
func syscallOfSymbol(sym string) string {
	if i := strings.Index(sym, "_sys_"); i >= 0 {
		return sym[i+len("_sys_"):]
	}
	return sym
}

// ProbeMisses is what ProbesMissed found. Missed is how many times, summed
// over the attached kprobes and kretprobes that could be read, the kernel hit
// a probe and did not run its program: a return past the kretprobe's
// maxactive, or a probe hit while another kprobe's handler ran on the same CPU
// (the kprobe's nmissed plus the kretprobe's, kernel/trace/trace_kprobe.c
// trace_kprobe_missed). Each one is an event that never reached the ring, so
// no ring drop counter sees it. ReturnsUnmeasured and EntriesUnmeasured count the return
// and entry probes whose missed count could not be read: nothing is known
// about what those skipped, and a zero Missed is not complete while either is
// non-zero. An entry probe misses only on BPF recursion (it has no maxactive),
// and before Linux 6.7 nothing reports its count.
type ProbeMisses struct {
	Missed, ReturnsUnmeasured, EntriesUnmeasured uint64
	// By is Missed split by probe: entry:<symbol> or return:<symbol> for the
	// kprobes read through link info (none from tracefs's kprobe_profile),
	// exit:<symbol> for an fexit or the sys_exit tracepoint.
	By map[string]uint64
	// EntryMissesByProgram counts the fentry and sys_enter programs' misses,
	// which are not in Missed: the exit still emits the open from the
	// registers, without the window the entry would have opened (an openat2
	// then carries O_RDWR for its flags). Listed so no skipped run is hidden.
	EntryMissesByProgram map[string]uint64
	// KprobeSkipsUncounted: before 6.7, on a kernel that preempts kernel
	// code, a kprobe or kretprobe program skipped while a preempted bpf()
	// syscall held bpf_prog_active is counted nowhere (kprobeSkipsUncounted),
	// so no kprobe-family probe is measured: kprobe_profile does not count
	// those skips either.
	KprobeSkipsUncounted bool
}

// KernelPreemption is the running kernel's preemption model, as the coverage
// records it.
func (c *Consumer) KernelPreemption() TracingPreemption {
	if c == nil {
		return TracingPreemption{}
	}
	return c.kernelPreempt
}

// ProbesMissed reads every probe's missed count: from link info where the
// kernel reports it (6.7 on), and for return probes created through tracefs
// from kprobe_profile on any kernel.
func (c *Consumer) ProbesMissed() ProbeMisses {
	var m ProbeMisses
	if c == nil {
		return m
	}
	linkInfo := probeMissedFromLinkInfo()
	m.KprobeSkipsUncounted = kprobeSkipsUncounted(c.kernelPreempt, linkInfo)
	read := func(links []link.Link, unmeasured *uint64, kind string) {
		for _, l := range links {
			if n, fn, ok := linkMissed(l, linkInfo); ok {
				m.Missed += n
				m.addBy(kind+":"+fn, n)
			} else {
				*unmeasured++
			}
		}
	}
	c.openCaptureMisses(&m)
	c.countedMisses(&m)
	read(c.entryProbes, &m.EntriesUnmeasured, "entry")
	read(c.pmuReturns, &m.ReturnsUnmeasured, "return")
	if len(c.tracefsReturns) > 0 {
		if linkInfo {
			read(c.tracefsReturns, &m.ReturnsUnmeasured, "return")
		} else {
			addTracefsReturnMisses(&m, len(c.tracefsReturns), func() (uint64, int, error) { return readTracefsMissed(c.tracefsGroup) })
		}
	}
	return m
}

// addTracefsReturnMisses adds the n tracefs return probes' kprobe_profile
// misses to m.Missed when every probe was read, and counts them unmeasured
// when not, or when kprobe skips go uncounted (kprobe_profile does not count
// those): the misses that were read stay counted either way.
func addTracefsReturnMisses(m *ProbeMisses, n int, read func() (missed uint64, found int, err error)) {
	missed, found, err := read()
	measured := err == nil && found == n
	if measured {
		m.Missed += missed
	}
	if !measured || m.KprobeSkipsUncounted {
		m.ReturnsUnmeasured += uint64(n)
	}
}

// linkMissed is a perf-event probe link's missed count, when the kernel
// reports one (linkInfo).
func linkMissed(l link.Link, linkInfo bool) (uint64, string, bool) {
	if !linkInfo {
		return 0, "", false
	}
	info, err := l.Info()
	if err != nil {
		return 0, "", false
	}
	pe := info.PerfEvent()
	if pe == nil {
		return 0, "", false
	}
	kp := pe.Kprobe()
	if kp == nil {
		return 0, "", false
	}
	return kp.Missed, kp.Function, true
}

// addBy adds n misses to probe (entry:<symbol> or return:<symbol>), so a
// trace says which probes missed, not only how many times.
func (m *ProbeMisses) addBy(probe string, n uint64) {
	if n == 0 {
		return
	}
	if m.By == nil {
		m.By = map[string]uint64{}
	}
	m.By[probe] += n
}

// tracefsDirs are where tracefs is mounted, newest location first.
var tracefsDirs = []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"}

// readTracefsMissed sums the missed count of every tracefs kprobe event in a
// group starting with groupPrefix+"_", and says how many it found.
// kprobe_profile names only the event, not its group, so it is read beside
// kprobe_events, which lists the same events in the same order with their
// groups; kprobe_events is read again afterwards, and a list that changed in
// between (another tracer adding or removing a probe) is an error rather than
// a guess.
func readTracefsMissed(groupPrefix string) (missed uint64, found int, err error) {
	for _, dir := range tracefsDirs {
		events, err := os.ReadFile(filepath.Join(dir, "kprobe_events"))
		if err != nil {
			continue
		}
		profile, err := os.ReadFile(filepath.Join(dir, "kprobe_profile"))
		if err != nil {
			return 0, 0, err
		}
		again, err := os.ReadFile(filepath.Join(dir, "kprobe_events"))
		if err != nil {
			return 0, 0, err
		}
		if !bytes.Equal(events, again) {
			return 0, 0, errors.New("kprobe_events changed while kprobe_profile was read")
		}
		return tracefsMissed(string(events), string(profile), groupPrefix)
	}
	return 0, 0, errors.New("tracefs is not mounted")
}

// tracefsMissed pairs kprobe_events lines ("r4096:group/event symbol") with
// kprobe_profile lines ("event nhit nmissed") in order, and sums nmissed over
// the events whose group starts with groupPrefix+"_".
func tracefsMissed(events, profile, groupPrefix string) (missed uint64, found int, err error) {
	ev := nonEmptyLines(events)
	pr := nonEmptyLines(profile)
	if len(ev) != len(pr) {
		return 0, 0, fmt.Errorf("kprobe_events has %d probes and kprobe_profile %d", len(ev), len(pr))
	}
	for i, line := range ev {
		f := strings.Fields(line)
		colon, slash := strings.IndexByte(f[0], ':'), strings.IndexByte(f[0], '/')
		if colon < 0 || slash < colon {
			return 0, 0, fmt.Errorf("kprobe_events line %q has no group/event", line)
		}
		group, event := f[0][colon+1:slash], f[0][slash+1:]
		p := strings.Fields(pr[i])
		if len(p) != 3 || p[0] != event {
			return 0, 0, fmt.Errorf("kprobe_profile line %q does not describe event %q", pr[i], event)
		}
		if !strings.HasPrefix(group, groupPrefix+"_") {
			continue
		}
		n, err := strconv.ParseUint(p[2], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("kprobe_profile line %q: %w", pr[i], err)
		}
		missed += n
		found++
	}
	return missed, found, nil
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// probeMissedFromLinkInfo says whether this kernel reports probe missed
// counts through link info. A variable so a test can take the pre-6.7 path.
var probeMissedFromLinkInfo = func() bool { return kernelReportsProbeMissed(unameKernelVersionCode()) }

// kernelReportsProbeMissed reports whether a kernel of this version fills in a
// perf-event kprobe link's missed count. Link info for perf-event probes came
// in Linux 6.6 and its missed field in 6.7, so a 6.6 kernel answers the
// query with a zero that measured nothing. An unreadable version is treated
// the same way.
func kernelReportsProbeMissed(code uint32, err error) bool {
	return err == nil && code >= 6<<16|7<<8
}

// RingbufDrops returns (openat_drops, read_tap_drops) summed across
// all CPUs since program load. Non-zero values mean the ring buffer
// filled and events were lost — userspace can use this to surface
// "your attestation is incomplete" warnings to the operator. The
// first counter keeps its original name but covers every emission on
// the classification ring (openat, execve, file mutation, security,
// write, network, DNS): each site counts its own failed output, so a
// zero here means no classification event was lost, not only no
// openat.
//
// A consumer with no counter map has no measurement to report, and
// says so: a zero here is the one answer that means "the trace is
// complete", so it is never returned for a ring that was not read.
func (c *Consumer) RingbufDrops() (openatDrops, readTapDrops uint64, err error) {
	if c == nil || c.ringbufDrops == nil {
		return 0, 0, errors.New("ringbuf_drops map unavailable: drops were not measured")
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return 0, 0, fmt.Errorf("possible cpu: %w", err)
	}
	per := make([]uint64, ncpu)
	var k uint32 = 0
	c.mapCmd(func() { err = c.ringbufDrops.Lookup(&k, &per) })
	if err != nil {
		return 0, 0, fmt.Errorf("lookup drops[openat]: %w", err)
	}
	for _, v := range per {
		openatDrops += v
	}
	k = 1
	c.mapCmd(func() { err = c.ringbufDrops.Lookup(&k, &per) })
	if err != nil {
		return 0, 0, fmt.Errorf("lookup drops[readtap]: %w", err)
	}
	for _, v := range per {
		readTapDrops += v
	}
	return openatDrops, readTapDrops, nil
}

// dropCauses names the ringbuf_drops indexes past the two totals
// (DROP_WHY_* in openat_kprobe.bpf.c), in index order from 2.
var dropCauses = []string{"ring-open", "ring-exec", "ring-fileop", "ring-mmap", "ring-write", "ring-net", "ring-other",
	"stash-full", "falloc-undecided", "scratch-missing"}

// RingbufDropCauses returns the events ring's drops by cause, the non-zero
// causes only. Their sum is the openat total RingbufDrops reports. An object
// without the cause indexes fails the lookup and returns an error: an absent
// split is never reported as no drops.
func (c *Consumer) RingbufDropCauses() (map[string]uint64, error) {
	if c == nil || c.ringbufDrops == nil {
		return nil, errors.New("ringbuf_drops map unavailable")
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return nil, fmt.Errorf("possible cpu: %w", err)
	}
	per := make([]uint64, ncpu)
	by := map[string]uint64{}
	for i, name := range dropCauses {
		k := uint32(2 + i)
		c.mapCmd(func() { err = c.ringbufDrops.Lookup(&k, &per) })
		if err != nil {
			return nil, fmt.Errorf("lookup drops[%s]: %w", name, err)
		}
		var n uint64
		for _, v := range per {
			n += v
		}
		if n > 0 {
			by[name] = n
		}
	}
	return by, nil
}

// OpenWitness is what fentry/security_file_open saw: every open the kernel
// completed for the build's tasks (never cilock's own), by where it came from.
// The amd64 object hooks only openat and openat2, so an open(2), a creat(2), a
// compat (ia32) open or an io_uring open run inline by its submitter reaches
// the kernel with no probe to record it; the witness counts it in Unrecorded.
//
// Attached false means the witness did not run whole (a witness program did
// not attach, or its counters could not be read), so the counts are zero for want of a
// measurement, not because nothing was missed.
type OpenWitness struct {
	Attached bool
	// InWindow: inside a hooked openat/openat2, so the probes own the open.
	InWindow uint64
	// Exec: the exec image or its ELF interpreter (__FMODE_EXEC), recorded by
	// the exec event.
	Exec uint64
	// IOWorker: on an io-wq worker (PF_IO_WORKER), an io_uring open punted off
	// the submitting task. Not recorded.
	IOWorker uint64
	// Unrecorded: none of the above, an open the tracer did not record.
	Unrecorded uint64
	// Pidfs: pidfds (pidfs, 6.9+), which pidfs_alloc_file opens through
	// vfs_open for clone(CLONE_PIDFD) and pidfd_open. A pidfd names a process
	// and has no bytes to read, so it is no input and not in Unrecorded.
	Pidfs uint64
	// Internal: files on a kernel-internal mount (MNT_NS_INTERNAL) opened by a
	// task with no io_uring context: a stacked filesystem's own opens of its
	// layers (overlayfs's merged-directory readdir and copy-up). The build's
	// open of the overlay file is the recorded one; these are not in
	// Unrecorded.
	Internal uint64
}

// WitnessPrograms are the fexit programs that together see every completed
// open (witness_completed_open in openat_kprobe.bpf.c): vfs_open, and
// finish_open for a filesystem's atomic_open. The witness counts only when
// all of them attached.
func WitnessPrograms() []string {
	return []string{"fexit_vfs_open_witness", "fexit_finish_open_witness"}
}

// Bucket indexes of the open_witness map (WITNESS_* in openat_kprobe.bpf.c).
const (
	witnessInWindow = iota
	witnessExec
	witnessIOWorker
	witnessOther
	witnessPidfs
	witnessInternal
	witnessBuckets
)

// OpenWitness returns the witness counters summed across all CPUs since load.
// Read it before Close. A missing map or a failed lookup reports Attached
// false: a zero read from nowhere is never a measurement.
func (c *Consumer) OpenWitness() OpenWitness {
	if c == nil || !c.witnessAttached || c.openWitness == nil {
		return OpenWitness{}
	}
	ncpu, err := ebpf.PossibleCPU()
	if err != nil {
		return OpenWitness{}
	}
	var sums [witnessBuckets]uint64
	per := make([]uint64, ncpu)
	for k := uint32(0); k < witnessBuckets; k++ {
		c.mapCmd(func() { err = c.openWitness.Lookup(&k, &per) })
		if err != nil {
			return OpenWitness{}
		}
		for _, v := range per {
			sums[k] += v
		}
	}
	return OpenWitness{
		Attached:   true,
		InWindow:   sums[witnessInWindow],
		Exec:       sums[witnessExec],
		IOWorker:   sums[witnessIOWorker],
		Unrecorded: sums[witnessOther],
		Pidfs:      sums[witnessPidfs],
		Internal:   sums[witnessInternal],
	}
}

// SetRootParentTgid tells the kprobe which parent tgid to expect.
// When a process whose ppid matches this value fires an openat, the
// kprobe emits the event AND adds the process's pid to the watched
// set. This is the bootstrap signal — call it BEFORE exec.Cmd.Start()
// with os.Getpid() (the cilock process's own tgid) so that the
// to-be-spawned tracee matches the moment its dynamic linker fires.
func (c *Consumer) SetRootParentTgid(tgid uint32) error {
	if c == nil || c.rootParentTgid == nil {
		return fmt.Errorf("consumer not initialized")
	}
	zero := uint32(0)
	var err error
	c.mapCmd(func() { err = c.rootParentTgid.Update(&zero, &tgid, ebpf.UpdateAny) })
	return err
}

// prSetDumpable mirrors CILOCK_PR_SET_DUMPABLE in openat_kprobe.bpf.c. cilock
// fires prctl(PR_SET_DUMPABLE, <per-run nonce>); the nonce is an INVALID
// dumpable argument (only 0/1/2 are valid) so the syscall is a harmless EINVAL
// no-op, while the kprobe (which authenticates the arg against the
// sentinel_nonce map) records cilock's global tgid as the watched root.
const prSetDumpable = 39

// BootstrapRoot seeds the BPF root-filter so the tracee's process subtree is
// watched — correctly in ANY PID namespace, including nested ones (Docker,
// colima, K8s). It fires the sentinel prctl, whose kprobe records cilock's
// KERNEL-GLOBAL tgid into root_parent_tgid; that global value is the only one
// the in-kernel filter (which sees global pids) can match a descendant's
// ppid against. os.Getpid() can't be used directly: in a nested PID namespace
// it returns the namespace-local pid, which never matches the kernel-global
// ppid the filter reads — the bug this replaces.
//
// If the sentinel didn't land (the prctl kprobe isn't attached on this
// kernel), it falls back to writing os.Getpid() directly, which is correct
// only in the host PID namespace (the pre-sentinel behaviour). Call AFTER
// Open() (kprobes attached) and BEFORE the tracee forks.
//
// The sentinel is authenticated: a per-run secret nonce is seeded into the
// sentinel_nonce BPF map and passed as the prctl argument. The kprobe records
// the root only when the argument equals that nonce, so a co-resident attacker
// cannot poison root_parent_tgid by racing the (formerly constant) sentinel.
func (c *Consumer) BootstrapRoot() error {
	if c == nil || c.rootParentTgid == nil || c.sentinelNonce == nil {
		return fmt.Errorf("consumer not initialized")
	}

	// Generate a per-run secret nonce, seed it into the BPF map, then fire the
	// sentinel with it. Only a caller that knows the nonce (us) can pin the
	// root. If any step fails we fall through to the host-ns fallback below.
	var nb [8]byte
	if _, err := rand.Read(nb[:]); err == nil {
		nonce := binary.LittleEndian.Uint64(nb[:])
		if nonce == 0 {
			nonce = 1 // never the map's "unset" value
		}
		zero := uint32(0)
		var perr error
		c.mapCmd(func() { perr = c.sentinelNonce.Update(&zero, &nonce, ebpf.UpdateAny) })
		if perr == nil {
			// The (expected) EINVAL is irrelevant — the kprobe fires on syscall
			// entry, before the kernel validates the argument.
			_, _ = unix.PrctlRetInt(prSetDumpable, uintptr(nonce), 0, 0, 0) //nolint:gosec // nonce->uintptr is 64-bit on supported targets
		}
	}

	// Confirm the kprobe recorded our global tgid as the root. If it did,
	// we're namespace-correct. If not, the prctl kprobe isn't attached on
	// this kernel — fall back to the namespace-local pid (host-ns only).
	if c.RootGlobalTgid() != 0 {
		return nil
	}
	return c.SetRootParentTgid(uint32(os.Getpid())) //nolint:gosec // pid fits u32 by Linux convention
}

// CloseWatch is the record fentry/__fput keeps of who closed each written
// file: for a file (device, inode) and a number in cilock's pid namespace,
// the closer's tgid or (for a thread that is not its group's leader) its
// thread id, whether a task in the traced tree closed it and whether a task
// outside it did. It is held apart from the Consumer so it can outlive the
// trace: every close-write fanotify reports was made by an __fput that ran
// while the watch was attached, so the caller closes it only once the
// fanotify group is closed.
type CloseWatch struct {
	l        link.Link
	records  *ebpf.Map
	overflow *ebpf.Map
	// preemptible: the kernel can preempt a map command (unpreempted).
	preemptible bool
}

// CloserSeen is what the watch recorded for one (file, closer tgid).
type CloserSeen struct {
	Build, Other bool
}

// TakeCloseWatch hands over fentry/__fput and its maps; nil when the
// program did not attach (no BTF, __fput not attachable) or no fork hook
// that carries the build's lineage attached (neither
// tp_btf/sched_process_fork nor fentry/wake_up_new_task): a record that marks no closer the build's would
// only look like one. The Consumer no longer closes them. Call it once,
// before Close.
func (c *Consumer) TakeCloseWatch() *CloseWatch {
	if c == nil || c.closeLink == nil || c.coll == nil || !c.lineageForks {
		return nil
	}
	rec, ok1 := c.coll.Maps["closer_records"]
	ovf, ok2 := c.coll.Maps["closer_overflow"]
	if !ok1 || !ok2 {
		return nil
	}
	r, err := rec.Clone()
	if err != nil {
		return nil
	}
	o, err := ovf.Clone()
	if err != nil {
		_ = r.Close()
		return nil
	}
	w := &CloseWatch{l: c.closeLink, records: r, overflow: o, preemptible: c.kernelPreempt.Preemptible}
	c.closeLink = nil
	return w
}

// Lookup returns what was recorded for the file (dev in stat(2)'s
// encoding, ino) closed by a task whose tgid or thread id is tgid: fanotify
// names a close by its thread, and the handler can name a thread's process
// only while it lives. ok is false when nothing was.
func (w *CloseWatch) Lookup(dev, ino uint64, tgid int) (seen CloserSeen, ok bool, err error) {
	if w == nil {
		return seen, false, fmt.Errorf("no close watch")
	}
	key := struct {
		Ino    uint64
		Dev    uint32
		NsTgid uint32
	}{ino, kernelDev(dev), uint32(tgid)} //nolint:gosec // a tgid fits u32
	var v struct{ Build, Other uint32 }
	unpreempted(w.preemptible, func() { err = w.records.Lookup(&key, &v) })
	if err != nil {
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			return seen, false, nil
		}
		return seen, false, err
	}
	return CloserSeen{Build: v.Build != 0, Other: v.Other != 0}, true, nil
}

// Overflowed reports how many closes the watch could not record (its map
// was full). Any means a close it holds no record of may share a key.
func (w *CloseWatch) Overflowed() (uint64, error) {
	if w == nil {
		return 0, fmt.Errorf("no close watch")
	}
	var n uint64
	zero := uint32(0)
	var err error
	unpreempted(w.preemptible, func() { err = w.overflow.Lookup(&zero, &n) })
	if err != nil {
		return 0, err
	}
	return n, nil
}

// Close detaches fentry/__fput and drops the maps. Nil-safe, idempotent.
func (w *CloseWatch) Close() {
	if w == nil {
		return
	}
	for _, c := range []io.Closer{w.l, w.records, w.overflow} {
		if c != nil {
			_ = c.Close()
		}
	}
	w.l, w.records, w.overflow = nil, nil, nil
}

// BindFanotifyOpen stores, for thread nsTid (its id in cilock's pid
// namespace) blocked in an open, the read sequence of the fanotify
// permission event the handler hashed that open for and the file it hashed
// (dev in stat(2)'s encoding, ino). The open's exit takes it into the
// record's FanSeq when the file matches and the entry was written after the
// open began (fan_open_take). Call it before answering the event. A sequence
// past 32 bits binds nothing.
func (c *Consumer) BindFanotifyOpen(nsTid int, seq, dev, ino uint64) error {
	if c == nil || c.coll == nil {
		return fmt.Errorf("no eBPF collection")
	}
	m, ok := c.coll.Maps["fan_open_seq"]
	if !ok {
		return fmt.Errorf("fan_open_seq not loaded")
	}
	if nsTid <= 0 || seq == 0 || seq > math.MaxUint32 {
		return fmt.Errorf("unbindable open (tid %d, seq %d)", nsTid, seq)
	}
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return err
	}
	v := struct {
		Seq, Ino, Ts uint64
		Dev, Pad     uint32
	}{seq, ino, uint64(ts.Nano()), kernelDev(dev), 0} //nolint:gosec // a monotonic time is positive
	// The fanotify handler binds while the build runs (unpreempted, #25548).
	var err error
	c.mapCmd(func() { err = m.Update(uint32(nsTid), &v, ebpf.UpdateAny) }) //nolint:gosec // a thread id fits u32
	return err
}

// kernelDev is userDev's inverse: stat(2)'s device number in the kernel's
// MKDEV encoding (20-bit minor), as s_dev holds it.
func kernelDev(dev uint64) uint32 {
	return unix.Major(dev)<<20 | unix.Minor(dev)
}

// RootGlobalTgid returns the kernel-global root tgid recorded by the sentinel
// (cilock's own global tgid), or 0 if unset. Userspace seeds its watched-set
// rootParent from this so it can correlate the global-pid BPF events against
// the right subtree even inside a nested PID namespace, where the tracer's
// namespace-local pid never equals the global pids the events carry.
func (c *Consumer) RootGlobalTgid() uint32 {
	if c == nil || c.rootParentTgid == nil {
		return 0
	}
	var zero, root uint32
	var err error
	c.mapCmd(func() { err = c.rootParentTgid.Lookup(&zero, &root) })
	if err != nil {
		return 0
	}
	return root
}

// RemoveWatchedPID drops a pid from the in-kernel watched set, e.g.
// when a child exits. Missing keys are not an error.
func (c *Consumer) RemoveWatchedPID(pid uint32) error {
	if c == nil || c.watchedPids == nil {
		return nil
	}
	c.mapCmd(func() { _ = c.watchedPids.Delete(&pid) })
	return nil
}

// EnableFilter flips the filter-enabled flag so the kprobe starts
// emitting events. Call AFTER seeding the watched set with the root
// tracee pid — between consumer load and this call, the program
// drops every event, eliminating any startup race.
func (c *Consumer) EnableFilter() error {
	if c == nil || c.filterFlag == nil {
		return fmt.Errorf("consumer not initialized")
	}
	zero := uint32(0)
	one := uint8(1)
	var err error
	c.mapCmd(func() { err = c.filterFlag.Update(&zero, &one, ebpf.UpdateAny) })
	return err
}

// DisableFilter flips the filter off (kprobe drops every event).
// Used during shutdown to stop new events from entering the ring
// buffer while we drain.
func (c *Consumer) DisableFilter() error {
	if c == nil || c.filterFlag == nil {
		return nil
	}
	zero := uint32(0)
	off := uint8(0)
	var err error
	c.mapCmd(func() { err = c.filterFlag.Update(&zero, &off, ebpf.UpdateAny) })
	return err
}

// unameKernelVersionCode returns the running kernel version encoded
// as KERNEL_VERSION(major, minor, patch) = (major<<16) | (minor<<8) | patch.
// Uses uname(2), which is unprivileged. Returns 0 (and an error) if
// the release string can't be parsed — the caller should leave
// KernelVersion unset and let cilium/ebpf fall back to its own
// detection in that case.
//
// The exact value only matters for kernels < 5.0 (which actually
// validate prog_load's kern_version field for kprobe-type programs).
// On modern kernels the value is ignored, so any non-zero non-magic
// value works. We still parse properly for correctness.
func unameKernelVersionCode() (uint32, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return 0, fmt.Errorf("uname: %w", err)
	}
	rel := unix.ByteSliceToString(u.Release[:])
	// Release looks like "6.8.0-100-generic" or "5.15.17-1-lts".
	// Strip the post-patch suffix at the first '-'.
	base := rel
	if i := strings.IndexByte(base, '-'); i >= 0 {
		base = base[:i]
	}
	parts := strings.SplitN(base, ".", 3)
	if len(parts) < 2 {
		return 0, fmt.Errorf("kernel release %q has no dotted version", rel)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, fmt.Errorf("parse major from %q: %w", rel, err)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, fmt.Errorf("parse minor from %q: %w", rel, err)
	}
	patch := 0
	if len(parts) == 3 {
		// patch may be "0" or "0+something"; take the leading digits.
		p := parts[2]
		end := 0
		for end < len(p) && p[end] >= '0' && p[end] <= '9' {
			end++
		}
		if end > 0 {
			patch, _ = strconv.Atoi(p[:end])
		}
	}
	// Clamp each field to 8 bits except major which gets 16. Standard
	// KERNEL_VERSION encoding.
	if major < 0 || major > 0xFFFF {
		major = 0
	}
	if minor < 0 || minor > 0xFF {
		minor = 0
	}
	if patch < 0 || patch > 0xFF {
		patch = 0
	}
	return uint32(major)<<16 | uint32(minor)<<8 | uint32(patch), nil
}

// archKprobeNames returns (BPF program names, kernel symbols) to
// attach on the current architecture. Program names match the SEC()
// labels in openat_kprobe.bpf.c.
//
// Returns the union of:
//   - openat-family (existing V1)
//   - execve (#82 V1.1 — populates exedigest + environ + cmdline)
//   - unlinkat, renameat2, fchmodat (fileOps mutations)
//   - security-relevant syscalls (ptrace, mount, mprotect, memfd_create,
//     prctl, setsid, setns, init_module/finit_module, clone/clone3,
//     dup2/3) → all routed to syscallEvents[]
//
// Each kprobe attach is best-effort: if a kernel symbol isn't present
// on this kernel (kernel modules, CONFIG_*=n disables, etc.), we skip
// that one and continue. We log at debug level.
// sizeExecScratch gives the exec_scratch array one slot per possible CPU.
// The exec programs key it by bpf_get_smp_processor_id(); the object ships
// with one entry because the CPU count is only known here. A spec without
// the map (an older object) is left alone.
func sizeExecScratch(spec *ebpf.CollectionSpec) error {
	m, ok := spec.Maps["exec_scratch"]
	if !ok {
		return nil
	}
	n, err := ebpf.PossibleCPU()
	if err != nil {
		return fmt.Errorf("size exec_scratch: possible CPUs: %w", err)
	}
	m.MaxEntries = uint32(n) //nolint:gosec // CPU count fits u32
	return nil
}

func archKprobeNames() ([]string, []string) { return kprobeNamesFor(runtime.GOARCH) }

// kprobeNamesFor returns the program names and, at the same index, the kernel
// symbol each attaches to, for one GOARCH. The two slices are parallel: an entry
// added to one and not the other shifts every later pair, so the tests pair
// them up by name (TestKprobeProgramsAttachToTheSyscallTheirNameSays).
func kprobeNamesFor(goarch string) ([]string, []string) {
	switch goarch {
	case "amd64":
		return []string{
				// openat family — kprobe stashes args, kretprobe emits w/ fd
				"kprobe_openat_x64", "kretprobe_openat_x64",
				"kprobe_openat2_x64", "kretprobe_openat2_x64",
				// open(2) and creat(2): musl's open, creat and fopen, and
				// glibc's creat, are these syscalls on x86_64.
				"kprobe_open_x64", "kretprobe_open_x64",
				"kprobe_creat_x64", "kretprobe_creat_x64",
				// the ia32 compat table (CONFIG_IA32_EMULATION; absent
				// otherwise, best-effort like any optional probe)
				"kprobe_open_ia32", "kretprobe_open_ia32",
				"kprobe_creat_ia32", "kretprobe_creat_ia32",
				"kprobe_openat_ia32", "kretprobe_openat_ia32",
				"kprobe_openat2_ia32", "kretprobe_openat2_ia32",
				// execve
				"kprobe_execve_x64",
				// file mutations
				"kprobe_unlinkat_x64", "kprobe_renameat2_x64", "kprobe_renameat_x64", "kprobe_fchmodat_x64",
				"kprobe_fchmodat2_x64", "kprobe_rename_x64", "kprobe_unlink_x64", "kprobe_rmdir_x64", "kprobe_chmod_x64",
				"kprobe_linkat_x64", "kprobe_link_x64",
				// file mutation returns (#13423): the event is emitted here
				"kretprobe_unlinkat_x64", "kretprobe_renameat2_x64", "kretprobe_renameat_x64", "kretprobe_fchmodat_x64",
				"kretprobe_fchmodat2_x64", "kretprobe_rename_x64", "kretprobe_unlink_x64", "kretprobe_rmdir_x64", "kretprobe_chmod_x64",
				"kretprobe_linkat_x64", "kretprobe_link_x64",
				// the ia32 table's file mutations (best-effort, like its opens)
				"kprobe_unlink_ia32", "kprobe_unlinkat_ia32", "kprobe_rmdir_ia32", "kprobe_rename_ia32",
				"kprobe_renameat_ia32", "kprobe_renameat2_ia32", "kprobe_link_ia32", "kprobe_linkat_ia32",
				"kprobe_chmod_ia32", "kprobe_fchmodat_ia32", "kprobe_fchmodat2_ia32",
				"kretprobe_unlink_ia32", "kretprobe_unlinkat_ia32", "kretprobe_rmdir_ia32", "kretprobe_rename_ia32",
				"kretprobe_renameat_ia32", "kretprobe_renameat2_ia32", "kretprobe_link_ia32", "kretprobe_linkat_ia32",
				"kretprobe_chmod_ia32", "kretprobe_fchmodat_ia32", "kretprobe_fchmodat2_ia32",
				// write — kprobe stashes args, kretprobe emits chunk(s) on success
				"kprobe_write_x64", "kretprobe_write_x64",
				"kprobe_pwrite_x64", "kretprobe_pwrite_x64",
				// network
				"kprobe_socket_x64", "kprobe_connect_x64", "kprobe_bind_x64",
				"kretprobe_connect_x64",
				"kprobe_security_socket_sendmsg",
				// security syscalls
				"kprobe_ptrace_x64", "kprobe_memfd_create_x64",
				"kprobe_mount_x64", "kprobe_mprotect_x64",
				"kprobe_prctl_x64", "kprobe_setsid_x64", "kprobe_setns_x64",
				"kprobe_init_module_x64", "kprobe_finit_module_x64",
				"kprobe_clone_x64", "kprobe_clone3_x64",
				"kprobe_dup2_x64", "kprobe_dup3_x64",
				"kprobe_copy_file_range_x64", "kprobe_splice_x64",
				"kprobe_sendfile_x64", "kprobe_sendfile64_x64",
				// mmap: vm_mmap_pgoff names the file mmap maps; the
				// syscall entry marks the call for it (or emits itself,
				// from the fd table, where vm_mmap_pgoff cannot be probed).
				"kprobe_vm_mmap_pgoff", "kprobe_mmap_x64", "kretprobe_mmap_x64",
				// V2 Phase 8 primary fork hook (Tetragon pattern):
				// kprobe/wake_up_new_task fires when child task_struct
				// is fully set up but before the child runs. Hereditary
				// insertion. Verified to fire for every fork via trace_pipe.
				// NOTE: empirically does NOT fix the deep-fork-chain
				// flake on its own. The remaining race is a userspace
				// dispatcher / ringbuf-event-loss issue documented in
				// memory/ebpf-canonical-patterns.md (TASK_STORAGE + fentry
				// migration). Keeping wake_up_new_task attached anyway —
				// it's the canonical fork hook + costs nothing when
				// attached but unhelpful.
				"kprobe_wake_up_new_task",
				procRenameProgram,
				// V1.4 read-tap (gated by read_tap_enabled map; cheap when off)
				"kprobe_read_x64", "kretprobe_read_x64",
				"kprobe_pread64_x64", "kretprobe_pread64_x64",
				"kprobe_close_x64",
			},
			[]string{
				"__x64_sys_openat", "__x64_sys_openat",
				"__x64_sys_openat2", "__x64_sys_openat2",
				"__x64_sys_open", "__x64_sys_open",
				"__x64_sys_creat", "__x64_sys_creat",
				// syscall_32.tbl routes ia32 open and openat to their compat
				// entries; __ia32_sys_open and __ia32_sys_openat exist but no
				// ia32 syscall reaches them.
				"__ia32_compat_sys_open", "__ia32_compat_sys_open",
				"__ia32_sys_creat", "__ia32_sys_creat",
				"__ia32_compat_sys_openat", "__ia32_compat_sys_openat",
				"__ia32_sys_openat2", "__ia32_sys_openat2",
				"__x64_sys_execve",
				"__x64_sys_unlinkat", "__x64_sys_renameat2", "__x64_sys_renameat", "__x64_sys_fchmodat",
				"__x64_sys_fchmodat2", "__x64_sys_rename", "__x64_sys_unlink", "__x64_sys_rmdir", "__x64_sys_chmod",
				"__x64_sys_linkat", "__x64_sys_link",
				"__x64_sys_unlinkat", "__x64_sys_renameat2", "__x64_sys_renameat", "__x64_sys_fchmodat",
				"__x64_sys_fchmodat2", "__x64_sys_rename", "__x64_sys_unlink", "__x64_sys_rmdir", "__x64_sys_chmod",
				"__x64_sys_linkat", "__x64_sys_link",
				"__ia32_sys_unlink", "__ia32_sys_unlinkat", "__ia32_sys_rmdir", "__ia32_sys_rename",
				"__ia32_sys_renameat", "__ia32_sys_renameat2", "__ia32_sys_link", "__ia32_sys_linkat",
				"__ia32_sys_chmod", "__ia32_sys_fchmodat", "__ia32_sys_fchmodat2",
				"__ia32_sys_unlink", "__ia32_sys_unlinkat", "__ia32_sys_rmdir", "__ia32_sys_rename",
				"__ia32_sys_renameat", "__ia32_sys_renameat2", "__ia32_sys_link", "__ia32_sys_linkat",
				"__ia32_sys_chmod", "__ia32_sys_fchmodat", "__ia32_sys_fchmodat2",
				"__x64_sys_write", "__x64_sys_write",
				"__x64_sys_pwrite64", "__x64_sys_pwrite64",
				"__x64_sys_socket", "__x64_sys_connect", "__x64_sys_bind",
				"__x64_sys_connect",
				SendHookSymbol,
				"__x64_sys_ptrace", "__x64_sys_memfd_create",
				"__x64_sys_mount", "__x64_sys_mprotect",
				"__x64_sys_prctl", "__x64_sys_setsid", "__x64_sys_setns",
				"__x64_sys_init_module", "__x64_sys_finit_module",
				"__x64_sys_clone", "__x64_sys_clone3",
				"__x64_sys_dup2", "__x64_sys_dup3",
				"__x64_sys_copy_file_range", "__x64_sys_splice",
				"__x64_sys_sendfile", "__x64_sys_sendfile64",
				"vm_mmap_pgoff", "__x64_sys_mmap", "__x64_sys_mmap",
				"wake_up_new_task",
				ProcRenameSymbol,
				"__x64_sys_read", "__x64_sys_read",
				"__x64_sys_pread64", "__x64_sys_pread64",
				"__x64_sys_close",
			}
	case "arm64":
		return []string{
				"kprobe_openat_arm64", "kretprobe_openat_arm64",
				"kprobe_openat2_arm64", "kretprobe_openat2_arm64",
				"kprobe_execve_arm64",
				"kprobe_unlinkat_arm64", "kprobe_renameat2_arm64", "kprobe_renameat_arm64", "kprobe_fchmodat_arm64",
				"kprobe_fchmodat2_arm64", "kprobe_linkat_arm64",
				"kretprobe_unlinkat_arm64", "kretprobe_renameat2_arm64", "kretprobe_renameat_arm64", "kretprobe_fchmodat_arm64",
				"kretprobe_fchmodat2_arm64", "kretprobe_linkat_arm64",
				"kprobe_write_arm64", "kretprobe_write_arm64",
				"kprobe_pwrite_arm64", "kretprobe_pwrite_arm64",
				"kprobe_socket_arm64", "kprobe_connect_arm64", "kprobe_bind_arm64",
				"kretprobe_connect_arm64",
				"kprobe_security_socket_sendmsg",
				"kprobe_ptrace_arm64", "kprobe_memfd_create_arm64",
				"kprobe_mount_arm64", "kprobe_mprotect_arm64",
				"kprobe_prctl_arm64", "kprobe_setsid_arm64", "kprobe_setns_arm64",
				"kprobe_init_module_arm64", "kprobe_finit_module_arm64",
				"kprobe_clone_arm64", "kprobe_clone3_arm64",
				"kprobe_dup3_arm64",
				"kprobe_copy_file_range_arm64", "kprobe_splice_arm64",
				"kprobe_sendfile_arm64", "kprobe_sendfile64_arm64",
				"kprobe_vm_mmap_pgoff", "kprobe_mmap_arm64", "kretprobe_mmap_arm64",
				// V2 Phase 8 primary fork hook (kernel-internal, arch-neutral).
				"kprobe_wake_up_new_task",
				procRenameProgram,
				"kprobe_read_arm64", "kretprobe_read_arm64",
				"kprobe_pread64_arm64", "kretprobe_pread64_arm64",
				"kprobe_close_arm64",
			},
			[]string{
				"__arm64_sys_openat", "__arm64_sys_openat",
				"__arm64_sys_openat2", "__arm64_sys_openat2",
				"__arm64_sys_execve",
				"__arm64_sys_unlinkat", "__arm64_sys_renameat2", "__arm64_sys_renameat", "__arm64_sys_fchmodat",
				"__arm64_sys_fchmodat2", "__arm64_sys_linkat",
				"__arm64_sys_unlinkat", "__arm64_sys_renameat2", "__arm64_sys_renameat", "__arm64_sys_fchmodat",
				"__arm64_sys_fchmodat2", "__arm64_sys_linkat",
				"__arm64_sys_write", "__arm64_sys_write",
				"__arm64_sys_pwrite64", "__arm64_sys_pwrite64",
				"__arm64_sys_socket", "__arm64_sys_connect", "__arm64_sys_bind",
				"__arm64_sys_connect",
				SendHookSymbol,
				"__arm64_sys_ptrace", "__arm64_sys_memfd_create",
				"__arm64_sys_mount", "__arm64_sys_mprotect",
				"__arm64_sys_prctl", "__arm64_sys_setsid", "__arm64_sys_setns",
				"__arm64_sys_init_module", "__arm64_sys_finit_module",
				"__arm64_sys_clone", "__arm64_sys_clone3",
				"__arm64_sys_dup3",
				"__arm64_sys_copy_file_range", "__arm64_sys_splice",
				"__arm64_sys_sendfile", "__arm64_sys_sendfile64",
				"vm_mmap_pgoff", "__arm64_sys_mmap", "__arm64_sys_mmap",
				"wake_up_new_task",
				ProcRenameSymbol,
				"__arm64_sys_read", "__arm64_sys_read",
				"__arm64_sys_pread64", "__arm64_sys_pread64",
				"__arm64_sys_close",
			}
	default:
		return nil, nil
	}
}

// Read blocks until the next event is available, then decodes it
// based on its event_type discriminator. Returns os.ErrDeadlineExceeded
// after a SetReadDeadline window expires; returns ringbuf.ErrFlushed
// after Flush() completes the drain (use IsFlushedError to detect).
//
// Exactly one of (*Event).Openat, .Execve, .FileOp, .Security is
// non-nil on a successful return.
func (c *Consumer) Read() (*Event, error) {
	// reader is nil only on a consumer Open never finished; Close leaves it
	// set (see Close) so this check cannot race with a concurrent Close.
	// A Read after Close returns os.ErrClosed from the reader itself.
	if c == nil || c.reader == nil {
		return nil, os.ErrClosed
	}
	// Reuse the same Record struct + RawSample backing buffer across
	// calls — cilium/ebpf's ReadInto fills the existing slice rather
	// than allocating fresh. Single-consumer guarantee (one dispatcher
	// goroutine) makes this safe; the caller MUST consume the returned
	// Event before the next Read() because ReadChunkEvent.Data points
	// into the reused buffer.
	if err := c.reader.ReadInto(&c.readRec); err != nil {
		return nil, err
	}
	return decodeEvent(c.readRec.RawSample)
}

// decodeEvent dispatches a raw ring-buffer record on its leading
// event_type field (first 4 bytes, little-endian).
func decodeEvent(raw []byte) (*Event, error) {
	if len(raw) < 4 {
		return nil, fmt.Errorf("event too short: %d bytes", len(raw))
	}
	evtType := binary.LittleEndian.Uint32(raw[0:])
	switch evtType {
	case EVT_OPENAT:
		o, err := decodeOpenatEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Openat: o}, nil
	case EVT_EXECVE:
		e, err := decodeExecveEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Execve: e}, nil
	case EVT_UNLINKAT, EVT_RENAMEAT, EVT_FCHMODAT, EVT_LINKAT:
		f, err := decodeFileOpEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, FileOp: f}, nil
	case EVT_SECURITY:
		s, err := decodeSecurityEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Security: s}, nil
	case EVT_WRITE:
		w, err := decodeWriteEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Write: w}, nil
	case EVT_SOCKET, EVT_CONNECT, EVT_BIND, EVT_CONNECT_RET:
		n, err := decodeNetEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Net: n}, nil
	case EVT_SENDMSG:
		sn, err := decodeSendEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Send: sn}, nil
	case EVT_READ_CHUNK, EVT_WRITE_CHUNK:
		// Identical struct layout — discriminated by Type at consumer.
		rc, err := decodeReadChunkEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, ReadChunk: rc}, nil
	case EVT_CLOSE:
		cl, err := decodeCloseEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, Close: cl}, nil
	case EVT_PROC_TARGET:
		pt, err := decodeProcTargetEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, ProcTarget: pt}, nil
	case EVT_PROC_RENAME:
		pr, err := decodeProcRenameEvent(raw)
		if err != nil {
			return nil, err
		}
		return &Event{Type: evtType, ProcRename: pr}, nil
	default:
		return nil, fmt.Errorf("unknown event_type=%d (raw len=%d)", evtType, len(raw))
	}
}

func decodeExecveEvent(raw []byte) (*ExecveEvent, error) {
	if len(raw) < execveEventSize {
		return nil, fmt.Errorf("execve event too short: %d < %d", len(raw), execveEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const argvLenOff = commOff + taskCommLen
	const flagsOff = argvLenOff + 4
	const fileOff = flagsOff + 4
	const imgOff = fileOff + maxPath
	const stateOff = imgOff + 16
	const kpathOff = stateOff + execImageStateLen
	const argvOff = kpathOff + execKPathLen
	argvLen := int(binary.LittleEndian.Uint32(raw[argvLenOff:]))
	if argvLen > execArgvMax {
		argvLen = execArgvMax // never trust a length past the buffer
	}
	if argvLen > len(raw)-argvOff {
		argvLen = len(raw) - argvOff // nor past the record
	}
	flags := binary.LittleEndian.Uint32(raw[flagsOff:])
	ev := &ExecveEvent{
		EventHeader:   h,
		Comm:          readCStr(raw[commOff : commOff+taskCommLen]),
		Filename:      readPath(raw[fileOff : fileOff+maxPath]),
		Argv:          append([]byte(nil), raw[argvOff:argvOff+argvLen]...),
		ArgvTruncated: flags&execFlagArgvTruncated != 0,
		ArgvUnread:    flags&execFlagArgvUnread != 0,
		FromEntry:     flags&execFlagFromEntry != 0,
	}
	if flags&execFlagKPath != 0 {
		if n := int(binary.LittleEndian.Uint32(raw[imgOff+12:])); n > 0 && n <= execKPathLen {
			ev.KPath = readCStr(raw[kpathOff : kpathOff+n])
		}
	}
	if flags&execFlagImageID != 0 {
		ev.ImageIno = binary.LittleEndian.Uint64(raw[imgOff:])
		ev.ImageDev = userDev(binary.LittleEndian.Uint32(raw[imgOff+8:]))
		ev.ImageIDValid = true
		ev.ImageNamed = flags&execFlagImageNamed != 0
	}
	if flags&execFlagMntNs != 0 {
		ev.MntNs = binary.LittleEndian.Uint32(raw[stateOff+12:])
		ev.MntNsValid = ev.MntNs != 0
	}
	if flags&execFlagImageState != 0 && ev.ImageIDValid { // the state describes the identified inode, never a bare one
		ev.ImageCtimeSec = int64(binary.LittleEndian.Uint64(raw[stateOff:])) //nolint:gosec // the kernel's time64_t
		ev.ImageCtimeNsec = binary.LittleEndian.Uint32(raw[stateOff+8:])
		ev.ImageSize = binary.LittleEndian.Uint64(raw[stateOff+16:])
		ev.ImageStateValid = true
	}
	return ev, nil
}

func decodeFileOpEvent(raw []byte) (*FileOpEvent, error) {
	if len(raw) < fileMutationEventSize {
		return nil, fmt.Errorf("file_op event too short: %d < %d", len(raw), fileMutationEventSize)
	}
	h := decodeEventHeader(raw)
	// After the header: mode(4) + flags(4) + kname(4) + pad(4) + comm(16) + path(4096) + path2(4096)
	const modeOff = cilockHdrSize
	const flagsOff = modeOff + 4
	const knameOff = flagsOff + 4
	const commOff = knameOff + 8 // past kname and pad
	const pathOff = commOff + taskCommLen
	const path2Off = pathOff + maxPath
	const retOff = path2Off + maxPath
	const identOff = retOff + 8
	ev := &FileOpEvent{
		EventHeader: h,
		Op:          h.EventType,
		Mode:        binary.LittleEndian.Uint32(raw[modeOff:]),
		Flags:       binary.LittleEndian.Uint32(raw[flagsOff:]),
		KName:       binary.LittleEndian.Uint32(raw[knameOff:]),
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		Path:        readPath(raw[pathOff : pathOff+maxPath]),
		Path2:       readPath(raw[path2Off : path2Off+maxPath]),
		Ret:         int32(binary.LittleEndian.Uint32(raw[retOff:])), //nolint:gosec // the kernel's signed return
		IdentOK:     binary.LittleEndian.Uint32(raw[retOff+4:]) != 0,
	}
	id := raw[identOff:]
	ev.Ident = PathIdent{
		ObjIno:    binary.LittleEndian.Uint64(id[0:]),
		OldDirIno: binary.LittleEndian.Uint64(id[8:]),
		NewDirIno: binary.LittleEndian.Uint64(id[16:]),
		ObjDev:    userDev(binary.LittleEndian.Uint32(id[24:])),
		OldDirDev: userDev(binary.LittleEndian.Uint32(id[28:])),
		NewDirDev: userDev(binary.LittleEndian.Uint32(id[32:])),
		Kind:      binary.LittleEndian.Uint32(id[36:]),
		OldName:   readPath(id[40 : 40+pathopNameLen]),
		NewName:   readPath(id[40+pathopNameLen : 40+2*pathopNameLen]),
	}
	return ev, nil
}

// userDev converts a device number as the BPF program reads it from the
// kernel's s_dev (MKDEV: major << 20 | minor, 20 minor bits) to stat(2)'s
// st_dev encoding. Every event is converted here, at decode, so a device
// from an eBPF event compares equal to the st_dev the ptrace tracer, the
// fanotify handler and os.Stat report for the same file. Zero stays zero
// (the kernel could not read the identity).
func userDev(k uint32) uint64 {
	if k == 0 {
		return 0
	}
	return unix.Mkdev(k>>20, k&(1<<20-1))
}

func decodeSecurityEvent(raw []byte) (*SecurityEvent, error) {
	if len(raw) < securityEventSize {
		return nil, fmt.Errorf("security event too short: %d < %d", len(raw), securityEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const syscallOff = commOff + taskCommLen
	const argsOff = syscallOff + 8 // 4 syscall_nr + 4 pad
	ev := &SecurityEvent{
		EventHeader: h,
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		SyscallNr:   binary.LittleEndian.Uint32(raw[syscallOff:]),
		Dev:         userDev(binary.LittleEndian.Uint32(raw[syscallOff+4:])),
	}
	for i := 0; i < 4; i++ {
		ev.Args[i] = binary.LittleEndian.Uint64(raw[argsOff+i*8:])
	}
	if ev.SyscallNr == SecWritePerm || ev.SyscallNr == SecWrote || ev.SyscallNr == SecUnread || ev.SyscallNr == SecReadOrder {
		// Same inode-lifetime layout as an mmap event; the BPF side always
		// read the identity from the struct file the kernel is checking.
		ev.Gen = uint32(ev.Args[1] >> 32)
		ev.Args[1] &= 0xffffffff
	}
	if (ev.SyscallNr == SecCopyFileRange || ev.SyscallNr == SecSplice || ev.SyscallNr == SecSendfile) && len(raw) >= securityXferEventSize {
		ident := func(off int) FileIdentity {
			return FileIdentity{
				Ino: binary.LittleEndian.Uint64(raw[off:]),
				Dev: userDev(binary.LittleEndian.Uint32(raw[off+8:])),
				Gen: binary.LittleEndian.Uint32(raw[off+12:]),
			}
		}
		ev.Src, ev.Dst = ident(securityEventSize), ident(securityEventSize+16)
	}
	if ev.SyscallNr == secMmap {
		// prot and flags are 32-bit; the BPF side packs the identity flag
		// into prot's bit 63 and the inode generation into flags' high word.
		ev.IdentityUnverified = ev.Args[0]>>63 == 1
		ev.Gen = uint32(ev.Args[1] >> 32)
		ev.Args[0] &= 0xffffffff
		ev.Args[1] &= 0xffffffff
	}
	return ev, nil
}

// secMmap is CILOCK_SEC_MMAP in openat_kprobe.bpf.c.
const secMmap = 116

// SecWritePerm is CILOCK_SEC_WRITE_PERM: a traced task asked the kernel for
// write permission on a regular file (security_file_permission, MAY_WRITE).
// Dev, Gen and Args[3] name the inode lifetime; Args[2] is -1 (no fd).
const SecWritePerm = 117

// SecWrote is CILOCK_SEC_WROTE: a write path called by a traced task changed
// a regular file (one of WriteHookPrograms). Dev, Gen and Args[3] name the
// inode lifetime the kernel changed; Args[0] is nonzero (the count a write
// path returned, fallocate's length, 1 for a truncation) and Args[1] the path
// (Wrote*).
const SecWrote = 118

// The write path a SecWrote event came from (WROTE_* in openat_kprobe.bpf.c).
const (
	WroteWrite         = 1  // write, pwrite64
	WroteWritev        = 2  // writev, pwritev, pwritev2
	WroteCopyFileRange = 3  // copy_file_range
	WroteSpliceDirect  = 4  // sendfile, copy_file_range's splice fallback
	WroteSplice        = 5  // splice from a pipe
	WroteTruncate      = 7  // O_TRUNC open, truncate, ftruncate that moved the size; Args[0] is 1
	WroteClone         = 8  // FICLONE, FICLONERANGE, copy_file_range's clone
	WroteFallocate     = 11 // fallocate that punched, zeroed, collapsed, inserted or grew; Args[0] is its length
)

// The write paths that name the real file under a stacked filesystem, so one
// write on overlayfs reports two identities: the overlay's (vfs_write) and
// the upper layer's (one of these).
const (
	WroteIterWrite   = 9  // vfs_iter_write: overlayfs to 6.6, nfsd, loop
	WroteBackingFile = 10 // backing_file_write_iter: overlayfs 6.8+, fuse passthrough
)

func decodeWriteEvent(raw []byte) (*WriteEvent, error) {
	if len(raw) < writeEventSize {
		return nil, fmt.Errorf("write event too short: %d < %d", len(raw), writeEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const fdOff = commOff + taskCommLen
	const devOff = fdOff + 4
	const bytesOff = devOff + 4
	const inoOff = bytesOff + 8
	const genOff = inoOff + 8
	const modeOff = genOff + 4
	return &WriteEvent{
		EventHeader: h,
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		FD:          int32(binary.LittleEndian.Uint32(raw[fdOff:])),
		Bytes:       binary.LittleEndian.Uint64(raw[bytesOff:]),
		Dev:         userDev(binary.LittleEndian.Uint32(raw[devOff:])),
		Ino:         binary.LittleEndian.Uint64(raw[inoOff:]),
		Gen:         binary.LittleEndian.Uint32(raw[genOff:]),
		Mode:        binary.LittleEndian.Uint32(raw[modeOff:]),
	}, nil
}

func decodeNetEvent(raw []byte) (*NetEvent, error) {
	if len(raw) < netEventSize {
		return nil, fmt.Errorf("net event too short: %d < %d", len(raw), netEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const fdOff = commOff + taskCommLen
	const familyOff = fdOff + 4
	const typeOff = familyOff + 4
	const protoOff = typeOff + 4
	const addrOff = protoOff + 4
	ev := &NetEvent{
		EventHeader: h,
		Op:          h.EventType,
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		FD:          int32(binary.LittleEndian.Uint32(raw[fdOff:])),
		Family:      binary.LittleEndian.Uint32(raw[familyOff:]),
		Type:        binary.LittleEndian.Uint32(raw[typeOff:]),
		Protocol:    int32(binary.LittleEndian.Uint32(raw[protoOff:])),
	}
	copy(ev.Addr[:], raw[addrOff:addrOff+32])
	return ev, nil
}

func decodeSendEvent(raw []byte) (*SendEvent, error) {
	if len(raw) < sendEventSize {
		return nil, fmt.Errorf("send event too short: %d < %d", len(raw), sendEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const familyOff = commOff + taskCommLen
	const typeOff = familyOff + 2
	const srcOff = typeOff + 2
	const nameLenOff = srcOff + 2 + 2
	const addrOff = nameLenOff + 4 + 4
	ev := &SendEvent{
		EventHeader: h,
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		SkFamily:    binary.LittleEndian.Uint16(raw[familyOff:]),
		SkType:      binary.LittleEndian.Uint16(raw[typeOff:]),
		DestSrc:     binary.LittleEndian.Uint16(raw[srcOff:]),
		NameLen:     binary.LittleEndian.Uint32(raw[nameLenOff:]),
	}
	copy(ev.Addr[:], raw[addrOff:addrOff+32])
	return ev, nil
}

func decodeReadChunkEvent(raw []byte) (*ReadChunkEvent, error) {
	if len(raw) < readChunkEventSize {
		return nil, fmt.Errorf("read_chunk event too short: %d < %d", len(raw), readChunkEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const fdOff = commOff + taskCommLen // 72
	const seqOff = fdOff + 4            // 76
	const lenOff = seqOff + 4           // 80
	const dataOff = lenOff + 4 + 4      // 88 (chunk_len + pad)
	chunkLen := binary.LittleEndian.Uint32(raw[lenOff:])
	if chunkLen > readChunkBytes {
		return nil, fmt.Errorf("read_chunk len %d > max %d", chunkLen, readChunkBytes)
	}
	// Copy Data so it survives the next ringbuf.ReadInto which
	// reuses the underlying buffer. The pool-of-bytes pattern below
	// avoids GC pressure: pull from a sync.Pool, fill, return when
	// the dispatcher's done with it (caller's responsibility).
	ev := &ReadChunkEvent{
		EventHeader: h,
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		FD:          int32(binary.LittleEndian.Uint32(raw[fdOff:])),
		Seq:         binary.LittleEndian.Uint32(raw[seqOff:]),
		ChunkLen:    chunkLen,
	}
	ev.Data = make([]byte, chunkLen)
	copy(ev.Data, raw[dataOff:dataOff+int(chunkLen)])
	return ev, nil
}

func decodeCloseEvent(raw []byte) (*CloseEvent, error) {
	if len(raw) < closeEventSize {
		return nil, fmt.Errorf("close event too short: %d < %d", len(raw), closeEventSize)
	}
	h := decodeEventHeader(raw)
	const commOff = cilockHdrSize
	const fdOff = commOff + taskCommLen
	const pathLenOff = fdOff + 4
	const sizeAtOpenOff = pathLenOff + 4
	const pathOff = sizeAtOpenOff + 8
	pathLen := binary.LittleEndian.Uint32(raw[pathLenOff:])
	if pathLen > closePathLen {
		pathLen = closePathLen
	}
	var path string
	if pathLen > 0 {
		// path field is NUL-terminated by bpf_probe_read_kernel — use
		// readPath which strips at the first NUL.
		path = readPath(raw[pathOff : pathOff+int(pathLen)])
	}
	return &CloseEvent{
		EventHeader: h,
		Comm:        readCStr(raw[commOff : commOff+taskCommLen]),
		FD:          int32(binary.LittleEndian.Uint32(raw[fdOff:])),
		Path:        path,
		SizeAtOpen:  binary.LittleEndian.Uint64(raw[sizeAtOpenOff:]),
	}, nil
}

// readCStr returns the bytes up to (but not including) the first NUL.
func readCStr(b []byte) string {
	if i := indexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// readPath is readCStr for a path field: the bytes up to the first NUL, in
// pathenc.SanitizePath's form. A path is bytes, not UTF-8, and a raw Go string of a
// name like "\xff\xfe" reaches the attestation as U+FFFD under encoding/json,
// so every path a record carries is escaped here, where it leaves the kernel,
// exactly as the ptrace tracer escapes it at readSyscallReg. Whatever opens
// a recorded path unsanitizes it first (pathenc.OSPath).
func readPath(b []byte) string {
	if i := indexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return pathenc.SanitizePath(b)
}

func indexByte(b []byte, c byte) int {
	for i, x := range b {
		if x == c {
			return i
		}
	}
	return -1
}

// SetReadDeadline applies a deadline to the underlying ringbuf reader.
// A zero time clears the deadline.
//
// WARNING: cilium/ebpf's Reader.SetDeadline acquires the same mutex
// Read holds during its blocking poll. Calling SetDeadline while
// Read is blocked deadlocks. Prefer Flush() for shutdown — it
// unblocks Read via the poller without taking the read mutex.
func (c *Consumer) SetReadDeadline(t time.Time) error {
	if c == nil || c.reader == nil {
		return nil
	}
	c.reader.SetDeadline(t)
	return nil
}

// Flush unblocks any in-flight Read so it returns pending records
// followed by ringbuf.ErrFlushed. Use this during shutdown: after
// c.Wait() returns, call Flush() so the consumer goroutine drains
// queued events and then exits cleanly. Flushes BOTH ringbufs.
func (c *Consumer) Flush() error {
	if c == nil {
		return nil
	}
	var firstErr error
	if c.reader != nil {
		if err := c.reader.Flush(); err != nil {
			firstErr = err
		}
	}
	return firstErr
}

// IsFlushedError reports whether err is the sentinel returned by
// Read() after Flush() completes the drain.
func IsFlushedError(err error) bool {
	return errors.Is(err, ringbuf.ErrFlushed)
}

// Close detaches kprobes and frees BPF resources. Safe to call
// multiple times.
// PathIdentityHooks reports how many of the five fentry/security_path_*
// hooks attached. Below five, some file mutations arrive without a
// kernel-resolved identity and are recorded unverified (#13423).
func (c *Consumer) PathIdentityHooks() int { return c.pathIdentHooks }

// SendHookSymbol is the kernel function every datagram, raw and packet send
// is observed at (#14821).
const SendHookSymbol = "security_socket_sendmsg"

// SendHookAttached reports whether the send probe attached. When it did not,
// the trace saw none of the build's datagram, raw or packet sends, and the
// tracer records that as egress it could not observe.
func (c *Consumer) SendHookAttached() bool { return c != nil && c.sendHook }

// WroteHooksAttached names the write-path programs that attached (SecWrote
// events). Files decide what the run wrote only when it is every one of
// WriteHookPrograms.
func (c *Consumer) WroteHooksAttached() []string {
	if c == nil {
		return nil
	}
	return c.wroteHooks
}

// WroteHooksNotInKernel names the write-path programs not attached because
// this kernel has no such function and its writes go through another hook
// (backing_file_write_iter before 6.8): not applicable, not missing.
func (c *Consumer) WroteHooksNotInKernel() []string {
	if c == nil {
		return nil
	}
	return c.wroteHooksNotInKernel
}

func (c *Consumer) Close() error {
	if c == nil || !c.closing.CompareAndSwap(false, true) {
		return nil
	}
	c.release()
	return nil
}

// CloseAsync releases the consumer in the background and returns at once, so
// the caller can spend the ~100 ms the kernel takes to detach the probes on
// work that does not need them. done, when not nil, is called once the
// release has finished; on a consumer that is already closing (or closed) it
// is called at once, so a caller that counts teardowns stays balanced. A Close
// that follows returns immediately without waiting for the release.
//
// The write watch's counts are read before it returns, on the caller's
// goroutine: the caller harvests the fanotify digests next, and a harvest that
// ran before a background snapshot found no count and credited no watched read
// (#24600). The read is a map walk, not a detach.
func (c *Consumer) CloseAsync(done func()) {
	if c == nil || !c.closing.CompareAndSwap(false, true) {
		if done != nil {
			done()
		}
		return
	}
	c.snapshotWriteWatch()
	go func() {
		c.release()
		if done != nil {
			done()
		}
	}()
}

func (c *Consumer) release() {
	c.snapshotWriteWatch() // while the hooks are attached and the map is open
	closers := make([]io.Closer, len(c.links))
	for i, l := range c.links {
		closers[i] = l
	}
	if c.closeLink != nil {
		closers = append(closers, c.closeLink)
		c.closeLink = nil
	}
	// An Open that failed inside its attach section leaves first-phase links.
	closers = append(closers, c.unusedPreattached()...)
	closeAll(closers)
	c.links = nil
	c.entryProbes, c.pmuReturns, c.tracefsReturns = nil, nil, nil
	// The reader pointer stays set: Read, Flush and the size probes run on
	// other goroutines while Close runs (the tracer closes the consumer from
	// its shutdown path when a flush fails), so clearing the field here would
	// race with their nil checks. A closed ringbuf.Reader answers every call
	// with os.ErrClosed, and its Close is idempotent, which is the behaviour
	// those callers want.
	if c.reader != nil {
		_ = c.reader.Close()
	}
	if c.coll != nil {
		c.coll.Close()
		c.coll = nil
	}
}

// closeAll closes every closer at once and returns when all are closed.
// Detaching a kprobe waits out a kernel synchronization period (about 30 ms
// each on 7.0.0-1014-aws); detached one after another, the 37 kprobes cost
// every traced step about 1.2 s after the build had exited. The detaches are
// independent, so running them together lets the waits overlap. Close calls
// this only after the collector has stopped and the ring buffer is drained,
// so no event depends on a link that is still being detached.
func closeAll(closers []io.Closer) {
	var wg sync.WaitGroup
	for _, c := range closers {
		wg.Add(1)
		go func(c io.Closer) {
			defer wg.Done()
			_ = c.Close()
		}(c)
	}
	wg.Wait()
}

// decodeOpenatEvent parses the raw ring-buffer bytes per the layout
// documented in openat_kprobe.bpf.c.
func decodeOpenatEvent(raw []byte) (*OpenatEvent, error) {
	// The record is emitted at its real length: the fixed part, then the
	// path up to its NUL. A record shorter than the fixed part is corrupt.
	if len(raw) < openatPathOff {
		return nil, fmt.Errorf("event too short: %d < %d", len(raw), openatPathOff)
	}
	h := decodeEventHeader(raw)
	// After hdr (56 bytes): dirfd(4) fd(4) path_len(4) flags(4)
	// size_at_open(8) ino(8) dev(4) mode(4) gen(4) pad(4) ns_pid(4) pad2(4)
	// comm(16) path(4096).
	const dirfdOff = cilockHdrSize        // 56
	const fdOff = dirfdOff + 4            // 60
	const pathLenOff = fdOff + 4          // 64
	const flagsOff = pathLenOff + 4       // 68
	const sizeOff = flagsOff + 4          // 72
	const inoOff = sizeOff + 8            // 80
	const devOff = inoOff + 8             // 88
	const modeOff = devOff + 4            // 92
	const genOff = modeOff + 4            // 96
	const padOff = genOff + 4             // 100: bits 8-15 are the writer state, bit 16 BORN_KEY_NOGEN
	const nsPIDOff = padOff + 4           // 104
	const fanSeqOff = nsPIDOff + 4        // 108: pad2, the fanotify event the open was hashed for
	const commOff = nsPIDOff + 8          // 112, past ns_pid and pad2
	const pathOff = commOff + taskCommLen // 128
	ev := &OpenatEvent{
		TimestampNs:  h.TimestampNs,
		PID:          h.PID,
		TGID:         h.TGID,
		PPID:         h.PPID,
		NsTGID:       h.NsTGID,
		Admission:    h.Admission,
		TaskLifetime: h.TaskLifetime,
		NsPID:        binary.LittleEndian.Uint32(raw[nsPIDOff:]),
		Dirfd:        int32(binary.LittleEndian.Uint32(raw[dirfdOff:])),
		FD:           int32(binary.LittleEndian.Uint32(raw[fdOff:])),
		PathLen:      binary.LittleEndian.Uint32(raw[pathLenOff:]),
		Flags:        binary.LittleEndian.Uint32(raw[flagsOff:]),
		SizeAtOpen:   binary.LittleEndian.Uint64(raw[sizeOff:]),
		Ino:          binary.LittleEndian.Uint64(raw[inoOff:]),
		Dev:          userDev(binary.LittleEndian.Uint32(raw[devOff:])),
		Mode:         binary.LittleEndian.Uint32(raw[modeOff:]),
		Gen:          binary.LittleEndian.Uint32(raw[genOff:]),
		WriterState:  uint8(binary.LittleEndian.Uint32(raw[padOff:]) >> 8),
		FanSeq:       binary.LittleEndian.Uint32(raw[fanSeqOff:]),
		Comm:         readCStr(raw[commOff : commOff+taskCommLen]),
		Path:         readPath(raw[pathOff:min(len(raw), pathOff+maxPath)]),
	}
	ev.Created = binary.LittleEndian.Uint32(raw[padOff:])&openCreated != 0
	ev.BornGen = ev.Gen
	if binary.LittleEndian.Uint32(raw[padOff:])&bornKeyNoGen != 0 {
		ev.BornGen = 0
	}
	return ev, nil
}
