# Observer blind spots

Each observer sees a different slice of "what the build read". The comparison is on distinct files (design §9),
and a file only one observer saw is evidence about the other observer, never a verdict on its own.
[V] read in source or docs; [I] inferred, with the test that would settle it.

## Kernel audit (`auditctl -a always,exit -S open,openat,openat2,creat,open_by_handle_at,execve,execveat,clone,fork,vfork,clone3`)

- Sees the pathname arguments of the open family at syscall exit, with success/failure and the resolved
  inode/dev per PATH record. Does not hash content. [V, audit(7)]
- Misses: io_uring opens (no syscall from the task; the io-wq worker issues an internal path lookup) [I: io-uring
  family under audit]; mmap reads through an existing fd (not an open) [V]; fd passing over SCM_RIGHTS (the receiver
  never opens) [V]; reads via sendfile/splice/copy_file_range (not opens) [V]; files inherited across exec [V].
- Loses records under backlog pressure: `auditctl -s` `lost` increments; `-b 65536` and `--backlog_wait_time 0`
  trade stalls for loss. The `lost` delta is the observer's own loss counter and is reported with every run. [V]
- 32-bit callers need the `arch=b32` twin rule or they are invisible. [V] A record without the `SYSCALL=<name>`
  enrichment is decoded by its arch's table (x86_64, i386, aarch64, and arm for AArch64's b32 rule); a number no
  table decodes is listed under `unresolved`, never classified as a read. [V] Scoping is by pid tree reconstructed from
  the run's own records by host ppid links, so a child whose first record was lost can be orphaned out of scope. [I]
  The child pid a clone/fork/vfork/clone3 returns is the id in the forker's pid namespace, not a host pid: a pid
  reached only that way (a child reparented to init, or an unrelated host process whose pid collides with a
  namespace-local id) is listed under `unconfirmed_pids` and its names under `unresolved`, never as reads or
  writes. [V]
- The capture records no process exits, so a reused pid is told apart only by its parent: a pid seen under two different
  parents is never confirmed as the build's (its names and its descendants' are listed under `unresolved`). A reused pid
  that happens to keep the same parent is not detectable. [V]
- A relative name with no CWD record in its event has no known directory: it is listed under `unresolved`, never
  joined to `/`. [V]
- Pathnames in PATH records are as named by the caller; relative names are resolved against the CWD record when
  the call used AT_FDCWD. A relative name under a real directory fd (`openat(dfd, "x.h")`) carries no directory
  in the record, so it is listed under `unresolved` and counted as `observer_unresolved`, never guessed. [V]
  Hex-encoded (unquoted) name/cwd values are decoded first. [V] A path
  through a symlink is reported as named, not as resolved, so the trace's kernel-canonical path (bpf_d_path) and
  audit's name can differ for the same file; the comparison keys on normalized names and will over-report
  "observer-only" files when symlinks are involved. [V] Inode+dev reconciliation is the fix; not done yet.
- Docker containers share the host audit subsystem; records carry host pids and host-visible paths as the
  container named them (container-relative), so a containerised build needs the overlay mount prefix added. [I]
- io_uring opens are audited by a separate filter these rules never install. `observe_run.py` refuses to run unless
  `kernel.io_uring_disabled` shows the build cannot use io_uring (2, or 1 with no `io_uring_group`); a kernel without the
  knob (before 6.6) is refused. Not verified on a real kernel.
- Records auditd fails to write (audit log filesystem full) do not move the kernel's lost counter. The observer requires
  1 GiB free on the log filesystem before and after the run, and `max_log_file_action`, `disk_full_action`,
  `disk_error_action`, `space_left_action` and `admin_space_left_action` set to safe values, but a build that fills the
  filesystem and frees it again between those two reads is not detected. Not closed.

## strace (`strace -f -ttt -y -e trace=%file,%process`)

- Sees every traced syscall of the tree, with `-y` resolving fds to paths. Slows the build 1.2-6.8x (FOR-DESIGN.md)
  and changes timing, so it is a tie-breaker, not a reference run.
- Cannot follow into a BuildKit daemon or across a docker socket (different process tree). Loses the tail of a
  process killed by SIGKILL (stop loss). Counts write-opens as opens, like audit. Cannot see io_uring opens either.

## cilock eBPF (the subject)

- openat/openat2 kretprobe pool is host-wide and finite; `open`/`creat`/compat/io_uring opens are witnessed by
  `security_file_open` and counted as `opens-unrecorded`, not recorded (FOR-DESIGN.md §1, DESIGN §9).
- Userspace admission can reject events whose parent it never saw (`events-rejected-by-userspace`) (FOR-DESIGN §2).
- Write-then-read in one process loses the read digest to `opens-unhashed` (FOR-DESIGN §3).
- Records kernel-canonical paths; a name opened through a symlink appears as its target.
- The observer's host assumptions (dedicated disposable worker, auditd retention, root-owned `python3 -I` launch) are in ../OBSERVER-RUNBOOK.md.
