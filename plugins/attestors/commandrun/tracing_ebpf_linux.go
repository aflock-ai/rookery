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

// eBPF tracing path (#167 V1). Runs the wrapped command without
// ptrace and observes its openat-class syscalls via an in-kernel
// kprobe. Each event is hashed in userspace with TOCTOU-stability
// classification.
//
// Mode is selected by selectTraceMode() in trace_mode_linux.go.
// CILOCK_TRACE_MODE=ebpf (or unset / "auto") routes here; ptrace
// mode bypasses this file.
//
// V1 scope:
//   - openat / openat2 capture via eBPF kprobe (this commit)
//   - other syscalls (clone, write, execve, ...) not yet observed
//     in eBPF — see runTrace ptrace path for the canonical handler
//   - userspace TOCTOU stat-comparison hashing
//
// Future:
//   - kretprobe-based stat-at-open capture in the BPF program
//     (SizeAtOpen and the file's identity come from the kernel; see CapturedIsOpened)
//   - PID-tree filtering in BPF map to drop non-tracee events
//   - capture for the other syscalls handleSyscall covers

package commandrun

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// AT_FDCWD is the dirfd value for "current working directory" as used
// by openat(2). Defined here to avoid importing `syscall` (deprecated)
// or `golang.org/x/sys/unix.AT_FDCWD` everywhere.
const atFDCWD = -100

// resolveOpenatPath converts a relative openat path to absolute by
// reading the opening task's cwd (dirfd=AT_FDCWD) or its descriptor dirfd
// (*at-relative paths). Called at event-arrival time while the
// tracee is still mid-syscall — the procfs entries are race-narrow
// reliable. Returns "" when resolution fails; caller leaves the path
// as-stashed. ambiguous reports that the opening thread's view cannot be
// read: the caller must then keep the path as the build gave it, not resolve
// it from a cached cwd either.
//
// Both are read from the opening thread's own /proc entry: a thread that
// called unshare(CLONE_FS) or unshare(CLONE_FILES) has its own cwd or
// descriptor table, which the leader's /proc/<tgid> does not show; and the
// event's numbers are kernel-global, which in a container name another
// process or nothing. A thread the trace cannot name exactly is named only
// through the descriptor its open returned (openedFDPath, checked against the
// event's inode); otherwise the open is ambiguous, as is one by a thread
// other than the leader that has exited by the time its event is handled.
//
// A path with a `..` component is never cleaned: after a symlink, `..`
// climbs out of the link's TARGET, so link/../input is other/input when link
// points into other/, and filepath.Join would name ./input instead. The
// descriptor the open returned names the file while it is still that file
// (its inode matches the event's); otherwise the path is placed under its
// base as the build gave it, which the kernel resolves to the same file.
func resolveOpenatPath(ev *ebpf.OpenatEvent) (resolved string, ambiguous bool) {
	if ev == nil || ev.Path == "" {
		return "", false
	}
	if filepath.IsAbs(ev.Path) {
		return ev.Path, false
	}
	dirs, exact := eventTaskDirs(ev)
	if !exact || hasDotDot(ev.Path) {
		if p, ok := openedFDPath(ev); ok {
			return p, false
		}
		if !exact {
			return "", true
		}
	}
	var entry string
	switch {
	case ev.Dirfd == atFDCWD:
		entry = "cwd" // AT_FDCWD — resolve against the tracee's cwd.
	case ev.Dirfd >= 0:
		entry = fmt.Sprintf("fd/%d", ev.Dirfd) // *at-style: against the open dirfd.
	default:
		return "", false
	}
	link, err := os.Readlink(dirs[0] + "/" + entry)
	if err != nil {
		// The cached cwd is the leader's view; another thread's may have
		// been its own, and that thread is gone.
		return "", ev.PID != ev.TGID
	}
	// Both sides are in the recorded (sanitized) form, and the escape is
	// per rune, so the join is the recorded form of the joined raw name.
	return joinTraceePath(recordedPath(link), ev.Path), false
}

// eventTaskDirs returns the /proc directories, as this process's procfs
// names them, of the thread that made ev, or of every thread it may be.
// Outside a nested pid namespace (the header's ns_tgid equals the global
// tgid, or the kernel could not read it) the event's numbers are this
// procfs's, so the thread is /proc/<tgid>/task/<tid> exactly. Inside one, the
// header carries the namespace number of the thread group only: the leader
// is /proc/<ns_tgid>, and any other thread is one of /proc/<ns_tgid>/task/*,
// exact false.
func eventTaskDirs(ev *ebpf.OpenatEvent) (dirs []string, exact bool) {
	switch {
	case ev.NsTGID == 0 || ev.NsTGID == ev.TGID:
		if ev.PID == ev.TGID {
			return []string{fmt.Sprintf("/proc/%d", ev.TGID)}, true
		}
		return []string{fmt.Sprintf("/proc/%d/task/%d", ev.TGID, ev.PID)}, true
	case ev.PID == ev.TGID:
		return []string{fmt.Sprintf("/proc/%d", ev.NsTGID)}, true
	}
	group := fmt.Sprintf("/proc/%d/task", ev.NsTGID)
	ents, err := os.ReadDir(group)
	if err != nil {
		return nil, false
	}
	for _, e := range ents {
		dirs = append(dirs, group+"/"+e.Name())
	}
	return dirs, false
}

// eventProcPID is the thread group's number in this process's procfs.
func eventProcPID(ev *ebpf.OpenatEvent) uint32 {
	if ev.NsTGID != 0 {
		return ev.NsTGID
	}
	return ev.TGID
}

// openedFDPath names the file ev's open returned through its descriptor,
// when the descriptor still holds that file: same device and inode as the
// event recorded. The descriptor is pinned first (an O_PATH open of the
// thread's fd link, kernel-served files only, #15610) and both its identity
// and its name are read from the pin, so a tracee that closes the number and
// opens another file on it in between cannot have the other file's name
// returned for the checked one. When the opening thread is one of several
// (eventTaskDirs), any of them whose descriptor holds the event's inode names
// that same file. A descriptor closed or reused before the pin names nothing.
func openedFDPath(ev *ebpf.OpenatEvent) (string, bool) {
	if ev.FD < 0 || ev.Ino == 0 {
		return "", false
	}
	dirs, _ := eventTaskDirs(ev)
	for _, d := range dirs {
		if p, ok := pinnedFDName(ev, fmt.Sprintf("%s/fd/%d", d, ev.FD)); ok {
			return p, true
		}
	}
	return "", false
}

// pinnedFDName pins link and returns the pinned file's name when it is ev's
// file (device and inode).
func pinnedFDName(ev *ebpf.OpenatEvent, link string) (string, bool) {
	pin, ok, served := pinKernelServedIno(int(eventProcPID(ev)), link, ev.Ino)
	if !ok || served {
		return "", false
	}
	defer func() { _ = unix.Close(pin) }()
	if g := openedFDPathGate; g != nil {
		g()
	}
	var st unix.Stat_t
	if unix.Fstat(pin, &st) != nil || st.Ino != ev.Ino || uint64(st.Dev) != ev.Dev { //nolint:unconvert // Dev is uint32 on some arches
		return "", false
	}
	target, err := procReadlink(pinnedLink(pin))
	if err != nil || !filepath.IsAbs(target) || strings.HasSuffix(target, " (deleted)") {
		return "", false
	}
	return recordedPath(target), true
}

// openedFDPathGate, when set, runs inside openedFDPath after the descriptor's
// identity is checked and before its name is read. Tests use it to replace
// the descriptor in that window.
var openedFDPathGate func()

// joinTraceePath places a relative tracee path under base, cleaning it only
// when it has no `..` component (see resolveOpenatPath).
func joinTraceePath(base, path string) string {
	if hasDotDot(path) {
		return strings.TrimSuffix(base, "/") + "/" + path
	}
	return filepath.Join(base, path)
}

// resolveCwdRelative resolves ev's relative path against the opening task's
// cwd once resolveOpenatPath could not read it live:
//  1. The task's own cached cwd (set at matchAndAdd time).
//  2. The parent's cached cwd (children inherit cwd from parent at
//     fork, so the parent's snapshot is a correct stand-in).
//  3. /proc/<ppid>/cwd live readlink (parent process is more
//     durable than its short-lived child like `as`). Outside a nested
//     pid namespace only: there the ppid is kernel-global, and
//     /proc/<ppid> in this procfs is some other process or none.
//  4. Guesses: rootCwd (cilock's tracee's cwd at trace start, which
//     tracees inherit unless they chdir) and the cwd last read for a
//     sibling (a child of the same parent, which inherited the same cwd
//     unless one of them chdir'd). A parent that only forks never emits,
//     so its own cwd is never cached, and a child that exits before the
//     dispatcher reaches its events leaves nothing to read (#16473). A
//     guess is taken only when its join is the file the kernel opened
//     (cwdNamesOpened); a join that is provably another file is never
//     recorded, and the path stays as the build gave it.
//
// Returns the resolved absolute path, or path unchanged if already
// absolute or every tier fails.
func resolveCwdRelative(watched *watchedSet, ev *ebpf.OpenatEvent, rootCwd string) string {
	path, pid, ppid := ev.Path, ev.PID, ev.PPID
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	cwd := watched.cwdFor(pid)
	if cwd == "" {
		cwd = watched.cwdFor(ppid)
	}
	sameNamespace := ev.NsTGID == 0 || ev.NsTGID == ev.TGID
	if cwd == "" && ppid != 0 && sameNamespace {
		if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", ppid)); err == nil {
			cwd = recordedPath(link)
		}
	}
	if cwd != "" {
		return joinTraceePath(cwd, path)
	}
	refuted := false
	for _, guess := range []string{rootCwd, watched.childCwdFor(ppid)} {
		if guess == "" {
			continue
		}
		switch cwdNamesOpened(ev, joinTraceePath(guess, path)) {
		case nameIsOpened:
			return joinTraceePath(guess, path)
		case nameIsOther:
			refuted = true
		}
	}
	if refuted || rootCwd == "" {
		return path
	}
	// Nothing could be checked (the file is gone, or the kernel read no
	// identity): the root's cwd, as before.
	return joinTraceePath(rootCwd, path)
}

// nameCheck is what cwdNamesOpened learned about a candidate name.
type nameCheck int

const (
	nameUnchecked nameCheck = iota // no identity to compare, or the name does not stat
	nameIsOpened                   // the name is the opened file: same device and inode
	nameIsOther                    // the name is some other file
)

// cwdNamesOpened compares the file name resolves to now with the identity
// the kernel read at ev's open (device, inode, file type).
func cwdNamesOpened(ev *ebpf.OpenatEvent, name string) nameCheck {
	if ev.Ino == 0 {
		return nameUnchecked
	}
	var st unix.Stat_t
	if unix.Stat(osPath(name), &st) != nil {
		return nameUnchecked
	}
	if st.Ino != ev.Ino || uint64(st.Dev) != ev.Dev || //nolint:unconvert // Dev is uint32 on some arches
		(ev.Mode != 0 && st.Mode&unix.S_IFMT != ev.Mode&unix.S_IFMT) {
		return nameIsOther
	}
	return nameIsOpened
}

// runEBPFTrace is the eBPF entry point. The child command has already
// been started by exec.Cmd (no SysProcAttr.Ptrace). We watch its
// process tree via BPF events and hash files openat-by-openat.
//
// On entry: c.Process is the running tracee; p.parentPid is its pid.
// r.ebpfConsumer must be non-nil — opened before c.Start() in runCmd
// so kprobes attach before any child syscall fires.
// arm into a helper just hides the goroutine/lifecycle interaction.
//
//nolint:gocognit // event-loop dispatch on a 4-variant union; pulling each
func (r *CommandRun) runEBPFTrace(c *exec.Cmd, actx *attestation.AttestationContext, pctx *ptraceContext) ([]ProcessInfo, error) {
	raw := r.ebpfConsumer
	if raw == nil {
		return nil, fmt.Errorf("internal: eBPF mode selected but consumer was not pre-opened before c.Start()")
	}
	consumer, ok := raw.(*ebpf.Consumer)
	if !ok {
		return nil, fmt.Errorf("internal: ebpfConsumer is %T, want *ebpf.Consumer", raw)
	}
	defer func() {
		_ = consumer.Close()
		r.ebpfConsumer = nil
	}()
	var origin unix.Timespec
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &origin) == nil {
		r.traceOriginNs = uint64(origin.Nano()) //nolint:gosec // G115: CLOCK_MONOTONIC is non-negative
	}

	// The BPF filter has already been enabled in preStartTracingSetup
	// with our pid set as root_parent_tgid, so the child's first
	// openat fires the kprobe via ppid match. The kprobe also adds
	// the child's pid to watched_pids in-kernel for follow-up events.
	//
	// Capture the TRACEE's working directory as the root cwd fallback.
	// All descendants of the root tracee inherit this cwd unless they
	// chdir; used as the LAST tier of openat path resolution when
	// /proc/<pid>/cwd is gone for both the tracee AND its parent
	// (fast-fork-and-exit cascade — `as`-class one-shot processes
	// can outpace our matchAndAdd readlinks for the whole ancestor
	// chain). c.Dir is set by commandrun.go to the AttestationContext
	// WorkingDir, which is the directory the user wants traced.
	// Recorded form, as every cwd here is: it is joined with event paths.
	rootCwd := recordedPath(c.Dir)
	if rootCwd == "" {
		// c.Dir empty means inherit cilock's own cwd.
		if link, err := os.Readlink("/proc/self/cwd"); err == nil {
			rootCwd = recordedPath(link)
		}
	}

	// Userspace mirrors the watched set so userspace-side filtering
	// remains exact. It never writes back into the kernel's set (#15879).
	//
	// rootParent is cilock's KERNEL-GLOBAL tgid (from the BPF sentinel). In
	// a nested PID namespace the BPF events carry global pids that never
	// equal c.Process.Pid (the namespace-local tracee pid), so the local
	// seed alone matches nothing; rootParent lets the tracee (ppid == our
	// global tgid) be recognised and tracked, while excluding cilock itself.
	watched := newWatchedSet(c.Process.Pid, r.ebpfConsumer.RootGlobalTgid())

	// Two-stage pipeline between the BPF ringbuf consumer and the
	// hasher pool: the consumer enqueues events to captureCh; the
	// capture pool opens /proc/<pid>/fd/<fd> in parallel (the time-
	// critical step that must happen before the tracee exits); the
	// hasher pool then computes the digest from the captured file.
	//
	// Why two pools, not one: os.Open on /proc/<pid>/fd/<fd> is fast
	// (microseconds) but must happen as soon as possible after the
	// tracee's openat — otherwise the fd is gone. Hashing is slow
	// (milliseconds, bandwidth-bound). Mixing them in one pool means
	// either (a) too few workers → openat-time backlog → tracee exits
	// before capture, or (b) too many workers → contention everywhere.
	// Splitting them lets each pool size for its own bottleneck.
	//
	// Why not inline capture in the dispatcher: tried, dropped 9M
	// openat events on defconfig. The single ringbuf consumer can't
	// drain at the kernel's emit rate while doing os.Open per event.
	//
	// captureCh and openatCh are deeply buffered (1M each) so neither
	// pool's slow moments can backpressure the dispatcher.
	// captureCh items carry zero held resources (just the event), so
	// it's safe to buffer deeply — absorbs dispatcher burst without
	// blocking the ringbuf consumer.
	captureCh := make(chan *pendingHash, 1024*1024)
	// openatCh items each hold ONE open file descriptor (the captured
	// /proc/<pid>/fd/<fd>). Bounded conservatively so the queue alone
	// can't push the process past its fd ulimit when the hasher pool
	// runs slower than the capturer pool. 512 + ~32 in-flight capturers
	// + baseline cilock fds (~150) leaves headroom under the typical
	// 1024 soft limit. Capturers block on send when full; consumer
	// stays unblocked because captureCh has its own 1M buffer.
	// startOpenPipeline makes openatCh with this size.
	const openatBuf = 512

	// V2: there is no per-close "fallback" channel. The hasher pool
	// runs HashOpenatEvent at openat-time for every read-capable
	// open — that result is the race-tight baseline and stays in
	// OpenedFiles forever. Read-tap may later upgrade to a stricter
	// kernel-context streaming hash when it completes the full file,
	// but if it doesn't, the baseline is what stands. No
	// post-close path-hash fallback — that would be a TOCTOU lie.

	stopCh := make(chan struct{})

	// The opens the trace saw, by (task, fd) and by inode, so write,
	// security and mmap events are named even when the process exits
	// before dispatch (ebpfOpenCache).
	opens := newEBPFOpenCache()
	openPaths, openByInode := opens.byFD, opens.byInode
	// Write-tap content is OFF (write chunks dropped in the loop below) and
	// the eBPF openat content-hash is skipped when fanotify is active —
	// fanotify (open-perm, hash-once) is the authoritative content source.
	// The openat path-hash is retained only as the no-fanotify fallback.
	openatHashDisabled := r.fanotifySession != nil
	pseudoFS := readPseudoFSDevs()

	var readTotal, matchedTotal, otherTotal atomic.Uint64
	// fallbackFailures: openat-time path-hash failures on the no-fanotify
	// fallback path (file gone / perm denied) → an honest nil-digest hole.
	var fallbackFailures atomic.Uint64
	// cacheReadsRecorded: read opens of paths the cache patterns name (module
	// cache, GOCACHE, temp), recorded as materials like any other read.
	var cacheReadsRecorded atomic.Uint64
	// poolHashesDeferred: captured opens the pool did not hash because
	// fanotify already held the path's digest (see fanotifyHoldsDigest).
	var poolHashesDeferred atomic.Uint64
	// eventsRejected / execsRejected: events the kernel emitted that the
	// trace stopped before recording (eventAdmission). Counted so the
	// receipt says how many it lost instead of losing them silently.
	var eventsRejected, execsRejected atomic.Uint64
	// eventsAdmittedUnproven / processesGroupOnly: events the kernel matched
	// by pid-number heuristics whose descent userspace could not prove,
	// admitted and flagged, and their distinct processes. lineageEvents:
	// events admitted proven, on the kernel's lineage bit or from a process
	// one proved (by its lifetime, #16198).
	var eventsAdmittedUnproven, processesGroupOnly, lineageEvents atomic.Uint64
	var fanHolder fanotifyDigestHolder
	if r.fanotifySession != nil && r.fanotifySession.h != nil {
		fanHolder = r.fanotifySession.h
	}
	// hashSilentByDigest / hashSilentByDedup decompose fallbackFailures:
	// "caught it elsewhere" vs "already recorded this gap".
	var hashSilentByDigest, hashSilentByDedup atomic.Uint64

	// V2 Phase 6/8: two-ringbuf architecture. The BPF program emits
	// classification-critical events (openat, execve, fileOps, etc.)
	// to the `events` ringbuf, and high-volume read-tap chunks to a
	// separate `read_tap_events` ringbuf. Each ringbuf is drained by
	// its OWN goroutine into evCh; the dispatcher reads only from
	// evCh, so it sees a single merged event stream while neither
	// reader can starve the other.
	//
	// Buffer size: must absorb the burst from BOTH readers when the
	// dispatcher hits a slow event (e.g. recordEBPFOpenat doing
	// /proc enrichment). JVM-class workloads emit 100k+ read-tap
	// events in a few seconds — under-sized evCh makes readers block,
	// which makes the BPF ringbuf fill, which causes drops. 1M slots
	// × 8B pointer = 8MB channel + ~280B/event × peak-in-flight ≈
	// 280MB worst case (most events are short-lived, peak in-flight
	// is much smaller).
	evCh := make(chan *ebpf.Event, 1024*1024)

	var readerWG sync.WaitGroup
	// Main events reader: openat / execve / fileOps / security /
	// write / network / close. NEVER allowed to starve.
	// drainRequested flips before Flush so the reader can tell the drain
	// sentinel it asked for from a collector that stopped under the build.
	// readerErr is written once by the reader goroutine and read after
	// consumerWG.Wait(): readerWG.Done → the closer's readerWG.Wait →
	// close(evCh) → the dispatcher's range ends → consumerWG.Done, so the
	// read is ordered after the write.
	var drainRequested atomic.Bool
	var readerErr error
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		readerErr = readCollectorEvents(consumer, evCh, stopCh, &drainRequested)
	}()
	// (The read-tap reader was removed — the read-tap is gone; fanotify is
	// the authoritative content source. Only the main events reader feeds
	// evCh now.)
	// Closer goroutine: once the reader exits (Flush or stopCh),
	// close evCh so the dispatcher's for-range terminates.
	go func() {
		readerWG.Wait()
		close(evCh)
	}()

	// Exec hash workers: the program each exec named is hashed here, off
	// the dispatcher and outside pctx.mu (execProgramHash). The dispatcher
	// closes execHashCh when it ends, and the trace waits for the workers
	// before it reads the records.
	execHashCh := make(chan *execProgramHash, 64*1024)
	var execHashWG sync.WaitGroup
	for range max(runtime.NumCPU(), 4) {
		execHashWG.Add(1)
		go func() {
			defer execHashWG.Done()
			for job := range execHashCh {
				job.run(pctx)
			}
		}()
	}

	var consumerWG sync.WaitGroup
	consumerWG.Add(1)
	go func() {
		defer consumerWG.Done()
		defer close(captureCh)
		defer close(execHashCh)

		// dispatch records one admitted event (see eventAdmission). It
		// reports false when the trace is stopping.
		dispatch := func(ev *ebpf.Event) bool {
			if eventAdmissionFlags(ev).Unproven() {
				if pid, tgid, _, ok := eventTask(ev); ok {
					pctx.markDescentUnproven(processOf(pid, tgid))
				}
			}
			switch {
			case ev.Openat != nil:
				matchedTotal.Add(1)
				// Resolve relative paths to absolute via /proc/<pid>/cwd
				// while the tracee is still alive. cc1/javac/many tools
				// call openat(AT_FDCWD, "hello.c", ...) with the path as
				// a relative string. After the tracee closes the fd or
				// exits, /proc/<pid>/fd/<fd> is gone; the path-hash
				// fallback then opens "hello.c" from cilock's cwd —
				// which is wrong — and the digest ends up nil. Reading
				// /proc/<pid>/cwd at event arrival time, while the
				// tracee is in the middle of the open syscall, is
				// race-narrow enough to be reliable. We also do it for
				// dirfd != AT_FDCWD by reading /proc/<pid>/fd/<dirfd>.
				if ev.Openat.Path != "" && !filepath.IsAbs(ev.Openat.Path) {
					if resolved, ambiguous := resolveOpenatPath(ev.Openat); resolved != "" {
						ev.Openat.Path = resolved
					} else if !ambiguous && ev.Openat.Dirfd == atFDCWD {
						ev.Openat.Path = resolveCwdRelative(watched, ev.Openat, rootCwd)
					}
				}
				// V1.4 read-tap: remember (pid, fd) → path so the
				// later EVT_CLOSE can record the streaming-hash
				// digest against the right path. fd<0 means the
				// kernel returned an error from openat; skip.
				//
				// Track ALL opens (including O_WRONLY and O_PATH)
				// so write events and close events can resolve
				// fd → path even when the writing process exits
				// fast and /proc/<pid>/fd/<fd> is gone by event-
				// dispatch time. The streamHashes path still
				// short-circuits via IsWriteOnly/IsPathOnly checks
				// at chunk time, so we don't waste cycles streaming
				// non-read fds.
				opens.noteOpen(ev.Openat)
				// Hand off to the parallel capture pool. Consumer stays
				// microsecond-per-event; capturers do os.Open in
				// parallel before the tracee can exit.
				ph := &pendingHash{ev: ev.Openat}
				select {
				case captureCh <- ph:
				case <-stopCh:
					return false
				}
			case ev.Execve != nil:
				otherTotal.Add(1)
				ev.Execve.Filename = resolveExecRelative(ev.Execve, execCwdCandidates(watched, ev.Execve, rootCwd))
				if job := recordEBPFExecveRecord(pctx, ev.Execve); job != nil {
					select {
					case execHashCh <- job:
					case <-stopCh:
						return false
					}
				}
			case ev.FileOp != nil:
				otherTotal.Add(1)
				if ebpfFileOpConsumeHook != nil {
					ebpfFileOpConsumeHook()
				}
				// The names are the kernel's absolute ones, walked
				// in the security_path_* hook (#13623): a relative
				// rename (Go's linker renames "prog-go-tmp-umask"
				// to "prog") needs no cwd to place it.
				recordEBPFFileOp(pctx, ev.FileOp)
			case ev.Security != nil:
				otherTotal.Add(1)
				// Resolve any fd-bearing syscalls' paths from the
				// in-flight openPaths table so SyscallEvent.Path /
				// Detail can carry the human-meaningful target.
				secEv := ev.Security
				openAt := func(fd int32) *ebpf.OpenatEvent {
					if oi := openPaths[pidFdKey{PID: secEv.PID, FD: fd}]; fd >= 0 && oi != nil {
						return oi.EV
					}
					return nil
				}
				resolvedPaths := resolveSecurityFds(secEv, openAt, openByInode)
				switch secEv.SyscallNr {
				case ebpf.SecWritePerm:
					recordEBPFWritePermission(pctx, secEv, openByInode[ebpfInode{dev: secEv.Dev, ino: secEv.Args[3], gen: secEv.Gen}])
				case ebpf.SecWrote:
					recordEBPFWrote(pctx, secEv)
				case ebpf.SecUnread:
					recordEBPFUnread(pctx, secEv)
				case ebpf.SecReadOrder:
					recordEBPFReadOrder(pctx, secEv)
				case ebpfSecMmap:
					recordEBPFMappedWrite(pctx, secEv)
					recordEBPFSecurity(pctx, secEv, resolvedPaths)
				default:
					recordEBPFSecurity(pctx, secEv, resolvedPaths)
				}
			case ev.Write != nil:
				otherTotal.Add(1)
				// A write to a socket, pipe or device is no file write;
				// through a reused descriptor number it used to be
				// recorded under the number's last open (cosign's DNS
				// queries as writes to /etc/hosts, envelope 1907c7d5).
				if !ev.Write.IsRegularFile() {
					break
				}
				// Named by the file the kernel read behind the
				// descriptor, not by the (tid, fd) pair's last open:
				// writeTarget. recordEBPFWrite falls back to a
				// /proc/<pid>/fd/<fd> readlink only when the trace
				// saw no open of the file (a short-lived process that
				// wrote before its openat event, a descriptor
				// inherited from outside the trace).
				writePath, writeID := opens.writeTarget(ev.Write)
				recordEBPFWrite(pctx, ev.Write, writePath, writeID)
			case ev.Net != nil:
				otherTotal.Add(1)
				recordEBPFNet(pctx, ev.Net)
			case ev.Send != nil:
				otherTotal.Add(1)
				recordEBPFSend(pctx, ev.Send)
			}
			return true
		}
		adm := newEventAdmission(watched)
		defer func() {
			eventsRejected.Add(adm.rejected)
			execsRejected.Add(adm.execsRejected)
			eventsAdmittedUnproven.Add(adm.heuristicEvents)
			processesGroupOnly.Add(uint64(len(adm.groupOnly)))
			lineageEvents.Add(adm.lineageEvents + adm.lifetimeEvents)
		}()
		for ev := range evCh {
			readTotal.Add(1)
			// A procfs resolution and a rename are kernel facts about an
			// inode and a task, true whoever reported them, so neither goes
			// through admission: a record from a process the trace could not
			// prove only adds a refusal (an extra rename) or an entry no
			// proven open joins.
			if ev.ProcTarget != nil || ev.ProcRename != nil {
				pctx.mu.Lock()
				if ev.ProcTarget != nil {
					pctx.proc.noteTarget(ev.ProcTarget)
				} else {
					pctx.proc.noteRename(ev.ProcRename)
				}
				pctx.mu.Unlock()
				continue
			}
			if !adm.admit(ev, dispatch) {
				return
			}
		}
	}()

	// Capture pool: pulls events from captureCh and opens
	// /proc/<pid>/fd/<fd> in parallel before the tracee can close
	// the fd. The captured *os.File holds the inode alive; the
	// hasher pool can then read at its own pace even if the tracee
	// has unlinked the file or exited.
	//
	// Sized generously (NumCPU*8) because each capturer is I/O-
	// bound on a fast kernel path — most of its wall time is the
	// open syscall and a Stat. Higher parallelism shrinks the
	// queue-latency window between BPF emit and our open.
	captureWorkers := runtime.NumCPU() * 8
	if captureWorkers < 16 {
		captureWorkers = 16
	}
	var captureAttempts, captureSucceeded, captureIdentityRefused atomic.Uint64
	// CILOCK_DEV_EBPF_NO_FD_CAPTURE=1 makes every capture fail, as a busy
	// build's fast open-and-close does (the fd is gone from /proc by the time
	// the pool reaches it): the hasher then takes the no-fd branch, and with
	// fanotify on a write-open stays unhashed for the born ledger to judge.
	// Dev-only, for the writer-identity tests; never an operator knob.
	noFdCapture := os.Getenv("CILOCK_DEV_EBPF_NO_FD_CAPTURE") == "1"
	capturer := &openCapturer{
		fan: fanHolder, hashDisabled: openatHashDisabled, noFd: noFdCapture,
		grab:         ebpf.CaptureFileForLaterHash,
		attempts:     &captureAttempts,
		succeeded:    &captureSucceeded,
		identityLost: &captureIdentityRefused,
	}
	captureOpen := capturer.capture
	releaseOpen := func(ph *pendingHash) {
		if ph.file != nil {
			_ = ph.file.Close()
		}
	}

	// Hasher pool: parallel hashing of files referenced by openat
	// events. V2 attestation-correctness pivot: every openat (except
	// write-only / O_PATH) gets an immediate race-tight path-hash
	// via /proc/<pid>/fd/<fd>. Read-tap may later upgrade to a
	// kernel-context streaming hash via finalizeReadTap; if it
	// doesn't, the openat-time path-hash is the authoritative
	// digest. No post-close fallback — TOCTOU is a lie.
	var hashedTotal, suspectTotal, errorTotal atomic.Uint64
	// Hasher pool size. CPU-bound + I/O-bound mix; more workers
	// than NumCPU helps because most workers spend time blocked
	// in open/read.
	hashWorkers := runtime.NumCPU() * 2
	if hashWorkers < 4 {
		hashWorkers = 4
	}
	if v := os.Getenv("CILOCK_HASH_WORKERS"); v != "" {
		if n, err := fmt.Sscanf(v, "%d", &hashWorkers); n == 1 && err == nil && hashWorkers > 0 {
			// override accepted
		}
	}
	hashOpen := func(ph *pendingHash) {
		ev := ph.ev
		// Userspace mirror only. The kernel already marked this task when it
		// emitted the event; writing its pid number back into watched_pids
		// here, after the hash queue, could land once the process had exited
		// and its number belonged to another one (#15879).
		watched.addAndReturnNew(ev.PID, ev.PPID)
		// Filter: fd<0 = openat syscall failed in the tracee
		// (ENOENT, EACCES, etc.). Nothing was opened; recording
		// it as a nil-digest entry would be a lie.
		if ev.FD < 0 {
			if ph.file != nil {
				_ = ph.file.Close()
			}
			return
		}
		// An O_PATH open reaches no fanotify open event, so it is not one
		// of the opens writerReadsAfterClose matches.
		if !ev.IsPathOnly() {
			pctx.mu.Lock()
			rec := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
			// fanotify names this process by its number in cilock's pid
			// namespace; in a container that is not the global tgid.
			rec.noteListenerPID(ev.NsTGID)
			rec.noteOpenOrder(ev.Path, openOrder{
				ts: ev.TimestampNs, tid: int(ev.PID), nsTid: int(ev.NsPID), read: !ev.IsWriteOnly(), write: isWriteIntentFlags(ev.Flags),
				id: fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}, fanSeq: ev.FanSeq, created: ev.Created,
			})
			pctx.mu.Unlock()
		}
		if ev.IsWriteOnly() || ev.IsPathOnly() || opensNoPriorContent(ev.Flags) {
			recordEBPFOpenatNoHash(pctx, ev)
			if ph.file != nil {
				_ = ph.file.Close()
			}
			return
		}
		// A readable open that can also change the file is a read AND a
		// write: record the write here, then hash it as a read below.
		recordEBPFWriteIntent(pctx, ev)
		// A read under the cache patterns (Go module cache, GOCACHE,
		// temp) is a material like any other: the module cache is
		// where a Go build reads its dependencies' source, the evidence
		// a vulnerability match runs on. The patterns classify what a
		// build WROTE; they never drop what it read. Counted so a
		// verifier can see how much of the read set they cover.
		if pctx.cacheMatcher != nil && pctx.cacheMatcher.Matches(ev.Path) {
			cacheReadsRecorded.Add(1)
		}
		// fanotify is the authoritative content source: don't hash
		// here, just record the open so fanotify reconciliation can
		// attach the kernel-synchronous digest. Only REGULAR,
		// still-present files are materials — non-regular files
		// (dirs/devices) and already-gone transient intermediates
		// (gcc/cgo /tmp/cc*.s) are neither materials nor gaps, so we
		// suppress them outright (an lstat is far cheaper than a
		// content hash). This keeps the gap list to real files only.
		// fanotify (open-perm, hash-once) is the authoritative content
		// source: where it saw the open, mergeFanotifyDigests OVERWRITES
		// whatever we record here with its kernel-synchronous digest. But
		// fanotify can MISS opens — virtiofs/overlay host-mounts that don't
		// deliver content events (e.g. Docker/colima bind mounts), a
		// FAN_Q_OVERFLOW burst, or a kernel that doesn't hook some
		// filesystem — which would leave a real material with NO digest in
		// OpenedFiles. So only DEFER to fanotify when we have nothing
		// better: with no captured fd, record the PATH as a gap for
		// fanotify to fill (dropping non-regular / already-gone opens via a
		// cheap lstat). When the capture pool DID pin the inode via
		// /proc/<pid>/fd, fall through and hash THAT as a reliable fallback
		// — fanotify still upgrades it to the kernel-synchronous digest
		// when it saw the open, so this never weakens the authoritative
		// path; it only closes the all-environments capture gap.
		if openatHashDisabled && ph.file == nil && !ph.deferred {
			res, ok := noFdOpenRecordEvent(ev, pseudoFS)
			if !ok {
				return
			}
			// fanotify names a file from cilock's root and the kernel
			// names the open from the task's: a chrooted task's read is
			// under a name fanotify holds nothing for, and no merge fills
			// it (#15947). The identity-bound fallback hashes it through
			// the task's root, or leaves the gap below. A read that can
			// also write stays for fanotify and the born ledger, as before.
			if !isWriteIntentFlags(ev.Flags) && !strings.HasPrefix(res.Reason, reasonPseudoFS) && !fanotifyHoldsDigest(fanHolder, ev.Path) {
				if h := ebpf.HashOpenatEvent(ev, pctx.hash); h.Status == ebpf.TOCTOUStable || h.Status == ebpf.TOCTOUSuspect {
					hashedTotal.Add(1)
					recordEBPFOpenat(pctx, ev, h)
					return
				}
			}
			recordEBPFOpenat(pctx, ev, res)
			return
		}
		// fanotify hashed this path at open-permission time, before
		// the tracee's open returned, and its digest overwrites
		// anything hashed here at merge. Hashing it again is the
		// cost that dominated a traced C build (72% of CPU, see
		// pool_hash_skip_linux_test.go). Record the open for the
		// merge to fill, as the no-fd branch does, and release the
		// captured fd. A path fanotify does not hold falls through
		// and is hashed here, as before.
		if ph.deferred || (openatHashDisabled && fanotifyHoldsDigest(fanHolder, ev.Path)) {
			recordHeldOpen(pctx, ph, &poolHashesDeferred)
			return
		}
		// There is no per-trace digest memo to consult here, and
		// reintroducing one is the change a reviewer should
		// refuse: every key it could use is a stat field a
		// tracee can hold still through a writable mapping while
		// the contents change. See the no-memo note above
		// digestForPath in tracing_linux.go. Files a build opens
		// many times are hashed many times; that note carries the
		// measured cost and the workload it was measured on.
		//
		// Race-tight capture branch: if the dispatcher
		// successfully held the inode via /proc/<pid>/fd/<fd>,
		// hash from THAT — works even when the tracee has
		// unlinked the file or exited. This is the path that
		// catches gcc's /tmp/cc*.s temp files (created, used,
		// unlinked within milliseconds).
		var res ebpf.HashResult
		if ph.file != nil {
			res = ebpf.HashCapturedFile(ev.Path, ph.file, ph.stat, pctx.hash)
		} else {
			// No captured fd: the capture failed (/proc already
			// gone), was not attempted, or CapturedIsOpened refused
			// it. HashOpenatEvent reopens the fd only if it is still
			// the file the openat opened (the same identity check),
			// and otherwise hashes the file at the path, only if it
			// too is the opened file, so neither a refused capture nor
			// another file at the name (a chroot's decoy, #15947) is
			// ever hashed.
			res = ebpf.HashOpenatEvent(ev, pctx.hash)
		}
		hashedTotal.Add(1)
		switch res.Status {
		case ebpf.TOCTOUStable:
			// Nothing to do. The digest travels in res and is
			// recorded below; there is no memo to fill, so this
			// arm exists only to keep "stable" out of the error
			// and suspect counters.
		case ebpf.TOCTOUSuspect:
			suspectTotal.Add(1)
		case ebpf.TOCTOUError, ebpf.TOCTOUMissing:
			errorTotal.Add(1)
			if strings.Contains(res.Reason, "is a directory") {
				return
			}
			fallbackFailures.Add(1)
		}
		switch recordEBPFOpenat(pctx, ev, res) {
		case recordOutcomeSilentByDigest:
			hashSilentByDigest.Add(1)
		case recordOutcomeSilentByDedup:
			hashSilentByDedup.Add(1)
		}
	}
	finishPools := startOpenPipeline(captureCh, stopCh, captureWorkers, hashWorkers, openatBuf, captureOpen, releaseOpen, hashOpen)

	// Wait for the tracee to exit, then drain the ring buffer before
	// closing. The drain step is critical: cat-class tracees finish
	// in <100ms and the kernel queues openat events into the ring
	// buffer faster than we pull them. If we close immediately on
	// c.Wait() return, we drop every event queued but not yet read.
	//
	// Flush() is the cilium/ebpf-idiomatic shutdown signal: it
	// unblocks the in-flight Read via the underlying poller (without
	// the lock-contention issue SetReadDeadline has), then Read
	// returns ringbuf.ErrFlushed once the buffer is drained. The
	// consumer goroutine exits on that sentinel.
	waitErr := c.Wait()
	// The command has exited: kill what it left running before the filter
	// stops, so nothing of the build acts after the trace and what each
	// survivor did until now is still recorded (#15935).
	r.killEBPFSurvivors(consumer)
	r.overhead.exited = r.fanotifySession.runEnded()
	// Disable the kernel-side filter first so no new events are generated,
	// flush so userspace drains what is left, then read the drop counters
	// BEFORE closing the consumer (Close releases the underlying maps). Every
	// failure on that path is kept in collectorErr (#12494).
	oDrops, rDrops, collectorErr := shutdownCollector(consumer, &drainRequested, consumerWG.Wait)
	r.collectBPFRunStats(consumer)
	// shutdownCollector returns only after the dispatcher has finished
	// (awaitReader), so captureCh is closed and the capture and hasher pools
	// end by channel closure alone: every queued open reaches the hasher.
	// stopCh must not close before they have. A capture worker selects
	// between handing its open on and stopCh, and with stopCh closed Go picks
	// either at random: closing it here used to drop a random share of the
	// opens still queued, with no counter and no gap. Those are the build's
	// LAST opens, e.g. the final link's crtendS.o, libgcc.a and crtn.o, which
	// tracebench's correctness harness found missing from 1 to 3 of 5 c-make
	// receipts on 2026-10-13.
	// Every exec the dispatcher recorded has its program hashed before the
	// records are read. execHashCh is closed by then (the dispatcher has
	// ended), so this ends by channel closure alone.
	execHashWG.Wait()
	// finishPools waits for the hasher pool, then closes stopCh
	// (startOpenPipeline; open_pipeline_test.go holds the order).
	finishPools()

	// Stash the diagnostics on CommandRun for buildTraceSummary to consume
	// after the trace returns (Summary is built AFTER trace() returns; a
	// direct r.Summary write here would be clobbered). They are recorded
	// whatever the counter query said: the numbers are what was measured,
	// and a failed measurement is reported as a health error below, never
	// hidden behind a zero. A non-zero drop count means the attestation
	// has gaps — log loud so operators can see they need to bump ringbuf
	// size or reduce concurrency.
	r.ringbufDropOpenat = oDrops
	r.ringbufDropReadTap = rDrops
	if oDrops > 0 {
		if by, err := consumer.RingbufDropCauses(); err == nil {
			r.ringbufDropsBy = by
		} else {
			log.Warnf("(ebpf) drop causes unreadable, diagnostics.ringbufDropsBy is absent: %v", err)
		}
	}
	pctx.mu.Lock()
	r.ebpfSendHookAttached = consumer.SendHookAttached()
	r.setWriteHooks(consumer.WroteHooksAttached(), consumer.WroteHooksNotInKernel())
	// Read before Close: the counts live on the links Close releases.
	r.probeMisses = ebpfProbeMisses(consumer.ProbesMissed())
	kp := consumer.KernelPreemption()
	r.preemption = &kp
	admission := consumer.AdmissionCapture()
	r.admissionCapture = &admission
	r.openWitness = ebpfOpenWitness(consumer.OpenWitness())
	r.openHooks = consumer.OpenHooksAttached()
	// Most counters are diagnostics (ScratchFail is also a ring drop, counted
	// there), but rank 2's x32 count decides a files gap, so a failed read is
	// recorded as unknown (countersUnread), never as zero; coverage turns it
	// into an uncounted opens-unrecorded gap on that rank.
	openCnt, openCntErr := consumer.OpenCaptureCounters()
	r.openCapture = openCaptureDiagnosticsFrom(consumer.OpenCapture(), openCnt)
	if openCntErr != nil {
		log.Warnf("(ebpf) open-capture counters unreadable, diagnostics.capture.open records them as unknown: %v", openCntErr)
		r.openCapture.CountersUnread = openCntErr.Error()
	}
	// The born ledger's verdicts: every open has been recorded (the pools
	// have ended), the tree is dead, and the ledger's maps and the hooks'
	// miss counts are still live.
	wc := consumer.WritersCapture()
	wc.Races, wc.RaceObserved = consumer.RaceEvents(wc)
	r.writersCapture = applyWriterVerdicts(pctx.processes, wc, consumer.BornClean)
	r.procCapture = pctx.proc.diagnostics(consumer.ProcCapture())
	// The unread reports are evidence only while every marking hook ran on
	// every call; otherwise none is kept, and no open is marked unread.
	if ok, why := consumer.UnreadObserved(); ok {
		r.unreadReleases = pctx.unreadReleases
		r.readOrders = pctx.readOrders
	} else {
		r.unreadUnobserved = why
		if len(pctx.unreadReleases) > 0 {
			log.Debugf("(ebpf) %d unread-open reports dropped: %s", len(pctx.unreadReleases), why)
		}
	}
	if !r.ebpfSendHookAttached {
		recordSendHookMissing(pctx)
	}
	r.execCmdlinesUnread = pctx.execCmdlinesUnread
	r.execCmdlinesTruncated = pctx.execCmdlinesTruncated
	r.execImagesUnnamed = pctx.execImagesUnnamed
	r.ebpfNamesUnverified = pctx.ebpfNamesUnverified
	r.ebpfUnnamedRmdirs = pctx.ebpfUnnamedRmdirs
	r.ebpfMmapsUnnamed = pctx.ebpfMmapsUnnamed
	r.unnamedMoves = pctx.unnamedMoves
	r.writtenFilesRecorded = pctx.writtenFilesRecorded
	pctx.mu.Unlock()
	r.poolHashesDeferred = poolHashesDeferred.Load()
	r.eventsRejected = eventsRejected.Load()
	r.execsRejected = execsRejected.Load()
	r.eventsAdmittedUnproven = eventsAdmittedUnproven.Load()
	r.processesGroupOnly = processesGroupOnly.Load()
	if n := eventsRejected.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "cilock-ebpf: %d events (%d execs) not recorded: the trace stopped before it could record them\n", n, execsRejected.Load())
	}
	if n := r.eventsAdmittedUnproven; n > 0 {
		log.Warnf("(trace) %d events from %d processes admitted by the kernel's pid-number heuristics, descent unproven "+
			"(%d admitted on lineage); they are in the trace and flagged (coverage gap %s)",
			n, r.processesGroupOnly, lineageEvents.Load(), GapProcessesGroupOnly)
	}
	r.fallbackHashFailures = fallbackFailures.Load()
	r.hashSilentByDigest = hashSilentByDigest.Load()
	r.hashSilentByDedup = hashSilentByDedup.Load()
	r.cacheReadsRecorded = cacheReadsRecorded.Load()
	switch {
	case oDrops > 0 || rDrops > 0:
		log.Errorf("(ebpf) RINGBUF DROPS — attestation has gaps: openat=%d read_tap=%d  "+
			"bump ringbuf size or reduce build parallelism",
			oDrops, rDrops)
		fmt.Fprintf(os.Stderr,
			"cilock-ebpf: WARNING: ringbuf dropped openat=%d read_tap=%d events; attestation incomplete\n",
			oDrops, rDrops)
	case collectorErr == nil && readerErr == nil:
		log.Debugf("(ebpf) ringbuf drops: openat=0 read_tap=0 — full capture")
	}
	health := errors.Join(readerErr, collectorErr)
	if health != nil {
		log.Errorf("(ebpf) collector unhealthy — the trace did not observe the whole build: %v", health)
	}

	// The probes detach in the background, beside the work that follows the
	// trace; the process waits for that before it exits (AwaitTraceTeardown).
	traceTeardown.Add(1)
	consumer.CloseAsync(traceTeardown.Done)

	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			r.ExitCode = exitErr.ExitCode()
			// Per-pid exit code on the parent's ProcessInfo
			pInfo := pctx.getProcInfo(pctx.parentPid)
			pInfo.ExitCode = r.ExitCode
		} else {
			return nil, errors.Join(fmt.Errorf("wait tracee: %w", waitErr), health)
		}
	} else {
		r.ExitCode = 0
	}
	pctx.exitCode = r.ExitCode

	log.Debugf("(ebpf) trace complete: read=%d matched=%d other=%d hashed=%d toctou-suspect=%d errors=%d capture-attempts=%d capture-succeeded=%d capture-identity-refused=%d",
		readTotal.Load(), matchedTotal.Load(), otherTotal.Load(),
		hashedTotal.Load(), suspectTotal.Load(), errorTotal.Load(),
		captureAttempts.Load(), captureSucceeded.Load(), captureIdentityRefused.Load())
	if v := os.Getenv("CILOCK_DIAGNOSE"); v == "1" {
		fmt.Fprintf(os.Stderr,
			"cilock-ebpf: parentPid=%d read=%d matched=%d other=%d hashed=%d suspect=%d errors=%d\n",
			pctx.parentPid, readTotal.Load(), matchedTotal.Load(), otherTotal.Load(),
			hashedTotal.Load(), suspectTotal.Load(), errorTotal.Load())
	}

	return pctx.procInfoArray(), collectorOutcome(health, pctx.exitCode)
}

// digestSetsEqual returns true when two DigestSets carry the same
// (algorithm, digest) pairs. Used to detect mid-build file mutation:
// the same path opened twice in the same process producing different
// digests signals an adversarial or build-script-driven content
// change between the opens.
func digestSetsEqual(a, b cryptoutil.DigestSet) bool {
	if len(a) != len(b) {
		return false
	}
	for k, va := range a {
		if vb, ok := b[k]; !ok || vb != va {
			return false
		}
	}
	return true
}

// RecordOutcome reports how recordEBPFOpenat dispositioned a hash
// result, so the caller can tally per-bucket counters without
// re-implementing the dispatch logic.
type recordOutcome int

const (
	recordOutcomeNone           recordOutcome = iota // success path (Stable/Suspect)
	recordOutcomeSilentByDigest                      // failure: OpenedFiles already had a digest
	recordOutcomeSilentByDedup                       // failure: UnhashedOpens already had an entry
	recordOutcomeUnhashedAdded                       // failure: new UnhashedOpens entry
)

// recordEBPFOpenat records one openat event + its hash result into
// the appropriate ProcessInfo. Concurrent-safe via pctx.mu, which
// guards both the processes-map and the ProcessInfo entries within.
// findUnhashed is the first UnhashedOpens entry of the record with this path
// that match accepts (nil: any), or -1, from the record's index
// (unhashed_index.go) rather than a scan. Callers hold pctx.mu.
func (pctx *ptraceContext) findUnhashed(rec *ProcessInfo, path string, match func(*UnhashedOpen) bool) int {
	if pctx.unhashedIdx == nil {
		pctx.unhashedIdx = map[*ProcessInfo]*unhashedIndex{}
	}
	x := pctx.unhashedIdx[rec]
	if x == nil {
		x = &unhashedIndex{}
		pctx.unhashedIdx[rec] = x
	}
	return x.find(rec.UnhashedOpens, path, match)
}

func recordEBPFOpenat(pctx *ptraceContext, ev *ebpf.OpenatEvent, res ebpf.HashResult) recordOutcome {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	outcome := recordOutcomeNone

	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	// Retry /proc enrichment if any of {Environ, Cmdline, ExeDigest}
	// is still empty. Execve kprobe fires BEFORE kernel completes
	// the exec, so /proc is stale at execve-event-time for short
	// programs. By the time the first openat fires, the dynamic
	// linker has been running for >microseconds — /proc has the
	// post-exec state. Cheap to retry: the inner enrichFromProc
	// short-circuits per field if already populated.
	needsEnrichment := procInfo.Comm == "" ||
		procInfo.Environ == "" ||
		procInfo.Cmdline == "" ||
		procInfo.ExeDigest == nil

	if procInfo.OpenedFiles == nil {
		procInfo.OpenedFiles = make(map[string]cryptoutil.DigestSet)
	}

	// The ledger's view of this read, kept whatever becomes of its hash: the
	// proof the bytes were the build's own (BuildWrittenReads) does not
	// depend on a digest, and an open fanotify later hashes loses its
	// UnhashedOpens entry, so the view lives here, per path, from the start.
	view := writerSnapshot{state: ev.WriterState, id: fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.BornGen}, gen: ev.Gen}
	procInfo.noteReadWriter(res.Path, view)

	// Digest write rules:
	//   - TOCTOUStable: we have a digest across which no change was
	//     observed -- not a verified one; see ebpf.TOCTOUStable for what
	//     the bracket does and does not cover. Store it on first
	//     observation. On subsequent observations, if the digest
	//     matches the stored one, no-op. If it DIFFERS, the file was
	//     mutated between the two opens — keep the FIRST digest (the
	//     earlier of the two observations is what we attest; the hash
	//     happens after the openat it is attributed to, so neither
	//     digest is the bytes the tracee itself read) and surface
	//     a SyscallEvent so verifiers can find the divergence.
	//     Silently overwriting would lose the signal that the file
	//     changed during the build, which is exactly the adversarial
	//     case attestation must catch.
	//   - TOCTOUSuspect: stat mismatched during hash but we have bytes;
	//     store the suspect digest ONLY if no prior stable digest
	//     exists. A transient suspect read shouldn't clobber a clean
	//     read from the same file moments earlier.
	//   - TOCTOUMissing / TOCTOUError: hash FAILED, no digest. We do
	//     NOT add or update an OpenedFiles entry — the attestation
	//     records only files we have content for. Without this rule,
	//     transient races (gcc unlinking temp files mid-build, fd
	//     reuse between fast-exiting processes) would leave nil-digest
	//     entries — exploitable holes where a file appears "captured"
	//     but its content isn't attested. Verifiers wouldn't be able
	//     to tell the difference between "file was opened with no
	//     known content" and "file was opened with KNOWN content"
	//     without explicit out-of-band metadata. Better to omit the
	//     entry entirely; the rest of the attestation (file events,
	//     fork tree, etc.) still reflects that something happened.
	switch res.Status {
	case ebpf.TOCTOUStable:
		if existing, ok := procInfo.OpenedFiles[res.Path]; ok && existing != nil {
			if !digestSetsEqual(existing, res.Digest) {
				// MID-BUILD MUTATION: same path produced two different
				// stable digests in the same process. Surface to the
				// verifier via SyscallEvents; keep the first digest.
				procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
					Syscall:   "openat",
					Detail:    fmt.Sprintf("TOCTOU-mutation: same path, different digest on second open (path=%s)", res.Path),
					Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				})
				// The digest kept is of the first bytes; this read was of
				// others. It is an unhashed open (counted), so the first
				// digest never stands for both (tracecheck swap-identity).
				// The entry names the file THIS open reached and carries the ledger's
				// view of it, as an open that did not hash does: each file is judged by
				// its own verdict, so a file the build wrote itself is accounted by its
				// credit and any other stays a counted gap. Two files the ledger could
				// credit are two entries (apart).
				seen := 0
				if i := pctx.findUnhashed(procInfo, res.Path, func(u *UnhashedOpen) bool {
					if !strings.HasPrefix(u.Reason, reasonPathReplaced) {
						return false
					}
					seen++
					return !u.writer.apart(view) || seen >= maxWriterViewsPerPath
				}); i >= 0 {
					u := &procInfo.UnhashedOpens[i]
					u.writer = u.writer.merge(view)
					u.joinOpen(ev.Dev, ev.Ino, ev.Gen, ev.Created, ev.TimestampNs)
				} else {
					procInfo.UnhashedOpens = append(procInfo.UnhashedOpens, UnhashedOpen{Path: res.Path, writer: view,
						Reason: reasonPathReplaced + ": another stable digest of this path in the same process; the recorded digest is of the first",
						Dev:    ev.Dev, Ino: ev.Ino, Gen: ev.Gen, OpenNs: ev.TimestampNs, Created: ev.Created && ev.Ino != 0})
				}
			}
			// Either equal (no-op) or different (kept first). Do not overwrite.
			break
		}
		procInfo.OpenedFiles[res.Path] = res.Digest
		// A stable hash is of the open's own file: the hasher checks what it
		// read against the event's dev and ino.
		procInfo.noteDigestFrom(res.Path, fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen})
	case ebpf.TOCTOUSuspect:
		if existing := procInfo.OpenedFiles[res.Path]; existing == nil {
			procInfo.OpenedFiles[res.Path] = res.Digest
		}
	default:
		// TOCTOUMissing / TOCTOUError: record into UnhashedOpens with
		// the failure reason. If the SAME path elsewhere produced a
		// stable digest in OpenedFiles, the OpenedFiles entry wins —
		// don't also pollute UnhashedOpens with a duplicate of a
		// path we successfully captured.
		if _, hashed := procInfo.OpenedFiles[res.Path]; hashed {
			outcome = recordOutcomeSilentByDigest
			break
		}
		// Non-regular files (directories, char/block devices, pipes,
		// sockets, symlinks) are not content gaps — there's nothing to
		// hash and they aren't materials. Every build opens /dev/null,
		// locale dirs, /proc subdirs, etc.; recording them as "unhashed
		// opens" is a false gap that pollutes the verifier view and trips
		// --require-zero-drops. Drop them (not a real gap). If a future
		// policy needs "what directories/devices did the build touch," add
		// a dedicated field; today suppression is the right call.
		if res.NonRegular || strings.HasPrefix(res.Reason, "directory open") {
			outcome = recordOutcomeSilentByDedup // bookkeeping: not a real gap
			break
		}
		// Avoid recording the same (path, reason) twice — gcc opens
		// /tmp/cc.s many times from many processes; one UnhashedOpen
		// per path per process is enough signal.
		//
		// An entry stands for every open of the path by this process that
		// reached its file, keeping the weaker of the ledger views. Two
		// creditable views of two files (cargo's journal, created and
		// unlinked twice) are two entries, each judged by its own file;
		// any other view joins the first entry, and the last of
		// maxWriterViewsPerPath takes every further file.
		seen := 0
		if i := pctx.findUnhashed(procInfo, res.Path, func(u *UnhashedOpen) bool {
			seen++
			return !u.writer.apart(view) || seen >= maxWriterViewsPerPath
		}); i >= 0 {
			u := &procInfo.UnhashedOpens[i]
			u.writer = u.writer.merge(view)
			u.joinOpen(ev.Dev, ev.Ino, ev.Gen, ev.Created, ev.TimestampNs)
			outcome = recordOutcomeSilentByDedup
		} else {
			procInfo.UnhashedOpens = append(procInfo.UnhashedOpens, UnhashedOpen{Path: res.Path, Reason: res.Reason, writer: view,
				Dev: ev.Dev, Ino: ev.Ino, Gen: ev.Gen, OpenNs: ev.TimestampNs, Created: ev.Created && ev.Ino != 0})
			outcome = recordOutcomeUnhashedAdded
		}
	}

	// Surface TOCTOU-suspect entries via SyscallEvents so verifiers
	// can find them at policy-evaluation time without re-scanning
	// every openedFile.
	if res.Status == ebpf.TOCTOUSuspect {
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "openat",
			Detail:    fmt.Sprintf("TOCTOU-suspect: %s (path=%s)", res.Reason, res.Path),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}

	// Populate Comm if we haven't yet seen this pid via execve handler.
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	if procInfo.ParentPID == 0 {
		procInfo.ParentPID = int(ev.PPID)
	}

	if needsEnrichment {
		enrichFromProc(pctx, procInfo)
	}
	return outcome
}

// recordEBPFOpenatNoHash records an openat we deliberately skipped
// hashing (O_WRONLY / O_PATH). The path goes into OpenedFiles with a
// nil digest so policy can still see WHAT was opened, but we don't
// emit a TOCTOU-suspect that would be a false positive (we know the
// race exists by construction — no point flagging it).
func recordEBPFOpenatNoHash(pctx *ptraceContext, ev *ebpf.OpenatEvent) {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	if procInfo.ParentPID == 0 {
		procInfo.ParentPID = int(ev.PPID)
	}
	// V2 attestation correctness: write-only / O_PATH opens DO NOT
	// belong in OpenedFiles (which carries "files read for content").
	// They're outputs tracked in FileOps.Writes below — and the
	// product attestor will hash the final on-disk state. Putting
	// them in OpenedFiles with nil digest creates phantom "holes"
	// that look like attestation gaps but aren't — they're outputs.

	addEBPFWriteIntentLocked(procInfo, ev)
}

// recordEBPFWriteIntent records a readable open's write intent. A readable
// open goes to the hasher, never to recordEBPFOpenatNoHash, so before #14190
// an O_RDWR open, or an O_RDONLY one with O_CREAT or O_TRUNC, left no write.
func recordEBPFWriteIntent(pctx *ptraceContext, ev *ebpf.OpenatEvent) {
	if ev.IsPathOnly() || !isWriteIntentFlags(ev.Flags) {
		return
	}
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	addEBPFWriteIntentLocked(pctx.getProcInfo(processOf(ev.PID, ev.TGID)), ev)
}

// addEBPFWriteIntentLocked records an open whose flags can change the file
// (isWriteIntentFlags) as a write. The caller holds pctx.mu.
//
// The sys_write kprobe may not fire for the actual write (gcc/ld + many
// other tools mmap the output and write via memory stores, never going
// through write(2)), so the OPEN is recorded as a synthetic write event.
// Without this, products written via mmap disappear from the trace.
func addEBPFWriteIntentLocked(procInfo *ProcessInfo, ev *ebpf.OpenatEvent) {
	if ev.IsPathOnly() || !isWriteIntentFlags(ev.Flags) {
		return
	}
	procInfo.noteWriteOpen(ev.Path)
	_, created := ebpfCreatedFile(ev)
	procInfo.noteWriteSpanCreated(fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}, ev.TimestampNs, false, created || ev.Created)
	if created {
		procInfo.noteWritten(fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}, time.Time{})
	}
	if procInfo.FileOps == nil {
		procInfo.FileOps = &FileActivity{}
	}
	// Dedup against any record of the same path and file: a file
	// unlinked and made again under the name is another file.
	if hasWrite(procInfo.FileOps, ev.Path, fileID{dev: ev.Dev, ino: ev.Ino}) {
		return
	}
	procInfo.FileOps.Writes = append(procInfo.FileOps.Writes, FileWrite{
		Path:      ev.Path,
		Bytes:     0, // unknown at open time; mmap writers never tell us
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		dev:       ev.Dev,
		ino:       ev.Ino,
	})
}

// ebpfCreatedFile reports the file an open made, as ptrace credits an
// O_CREAT|O_EXCL creation (tracing_linux.go, the openGrantsWrite branch): the
// kernel succeeds that open only if it made the file, and the born ledger's
// WriterStateCreatedNow says security_file_open saw this open create the
// inode (FMODE_CREATED). Such a file is the command's whatever filled it,
// FICLONE included, which no write hook counts (cp --reflink=auto, the
// coreutils default, opens a new destination O_EXCL and clones into it). An
// O_CREAT open without either may have found a file made a moment before the
// start, and proves nothing. The identity is the opened inode's at openat
// return; an open that failed, or whose inode the kernel could not read, names
// nothing.
func ebpfCreatedFile(ev *ebpf.OpenatEvent) (fileID, bool) {
	const oCreat, oExcl = 0o100, 0o200
	if ev.FD < 0 || ev.Ino == 0 || ev.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return fileID{}, false
	}
	if ev.Flags&(oCreat|oExcl) != oCreat|oExcl && ev.WriterState != ebpf.WriterStateCreatedNow {
		return fileID{}, false
	}
	return fileID{dev: ev.Dev, ino: ev.Ino, gen: ev.Gen}, true
}

// isWriteIntentFlags reports openat flags that can change the file: write
// access (O_WRONLY, or O_RDWR, which can write through a shared mapping with
// no write syscall), or create, truncate or append. The ptrace backend uses
// the same rule (openGrantsWrite).
func isWriteIntentFlags(flags uint32) bool {
	const oAccmode, oRdonly = 0o3, 0o0
	return flags&oAccmode != oRdonly || isCreateOrTrunc(flags)
}

// isCreateOrTrunc returns true for openat flags that imply the tracee
// is creating, truncating, or appending to a file — i.e., a write
// intent even when the access mode is RDWR rather than WRONLY.
func isCreateOrTrunc(flags uint32) bool {
	const (
		oCreat  = 0o100
		oTrunc  = 0o1000
		oAppend = 0o2000
	)
	return flags&(oCreat|oTrunc|oAppend) != 0
}

// opensNoPriorContent reports whether a readable open can find nothing that
// existed before it: O_CREAT|O_EXCL creates the file and O_TRUNC empties it.
// What such an open could read is empty or the process's own writes, never an
// input, so it is recorded as a write and not hashed as a read. Hashing it
// made the material depend on whether the hasher reached the open before or
// after the writes (git's lock files).
func opensNoPriorContent(flags uint32) bool {
	const (
		oCreat = 0o100
		oExcl  = 0o200
		oTrunc = 0o1000
	)
	return flags&oTrunc != 0 || flags&(oCreat|oExcl) == oCreat|oExcl
}

// recordEBPFExecve handles an EVT_EXECVE event. Since #12594 the event comes
// from tp_btf/sched_process_exec, after the exec succeeded, and carries the
// new image's comm and argv from the kernel, so the command line never
// depends on a /proc read racing a process that may already have exited.
// A second exec on a pid is a second image: the first record is kept as
// replaced, as the ptrace backend does. /proc is still read, best effort,
// for status and environ.
//
// An event flagged ArgvUnread (the entry-kprobe fallback on a kernel
// without BTF tracepoints, or a failed read) is counted as a gap; /proc may
// still supply a line for it afterwards, and the count says that line was
// not the kernel's.
func recordEBPFExecve(pctx *ptraceContext, ev *ebpf.ExecveEvent) {
	if job := recordEBPFExecveRecord(pctx, ev); job != nil {
		job.run(pctx)
	}
}

// execProgramHash is the ProgramDigest of one exec, taken after its record.
// The program is hashed on every exec, as before; the hash runs on the exec
// hash workers instead of the dispatcher, and outside pctx.mu. Inline, one
// goroutine hashed cc1 once per compile while holding the lock every other
// record needs: tracebench's c-make (300 compiles) built in 1.5 s and the
// trace took 6 s more to drain.
type execProgramHash struct {
	rec  *ProcessInfo
	path string
	// image, when set, is the exec'd image itself (/proc/<pid>/exe, opened
	// when the event was recorded), hashed instead of path: the kernel's name
	// of an unlinked image (a memfd) is reached by no path. ino / dev are the
	// kernel's identity of the image; any other file is not hashed. With
	// unlinked set and no image, nothing is hashed: path names no file.
	unlinked bool
	image    *os.File
	// rootImage, when set, is path opened in the exec'ing task's root
	// (/proc/<pid>/root + path), taken when the event was recorded because
	// that task's root is not cilock's (a chroot). There the caller's name and
	// the kernel's d_path are both relative to the task's root, so path opened
	// in cilock's root names another file or none. Hashed only if it is the
	// inode the kernel exec'd, like image.
	rootImage *os.File
	ino, dev  uint64
	// idValid: the event carries the kernel's identity of the image (ino,
	// dev), so whatever path names, the file hashed must be that inode: a
	// file renamed over it after the exec, or a name that resolves somewhere
	// else in cilock's process (a symlink to /proc/self/fd/N, an alternate
	// spelling of a magic link), is not hashed. kernelNamed: path is the
	// kernel's d_path, never hashed without that identity.
	kernelNamed bool
	idValid     bool
	// named: the identity is of the file the caller named (no interpreter
	// replaced it), the only identity the kernel's state is captured for.
	// execMono is the event's bpf_ktime_get_ns stamp, CLOCK_MONOTONIC.
	named    bool
	execMono uint64
	// fromEntry: the event came from the syscall-entry kprobe fallback, which
	// carries no identity of any image; only there is the name hashed as a
	// path (labelled not kernel-bound by run). A tracepoint event with no
	// identity (an interpreted exec whose first open was not seen) records no
	// digest.
	fromEntry bool
	// kernel is the kernel's record of the image inode at exec, the comparand
	// of the mapped-image proof (execImageBound). state.valid is false for an
	// event that carries none: the entry fallback, an interpreter's identity,
	// or a kernel whose struct inode the program could not read a ctime from.
	kernel kernelImageState
	// kpath: the kernel's d_path of the image when the record keeps the
	// caller's name. A caller's name that does not reach the image from
	// cilock's process (a symlink to /proc/self/fd/N reaches cilock's own
	// descriptor N) is not the program: kpath, checked against the same
	// identity, names and hashes it instead.
	kpath string
	// imagePath is the kernel's d_path of the image at the exec, whatever
	// name the caller used; "" when the event carries none or the image has
	// no name. It goes with a mapped-image digest (execImage).
	imagePath string
}

// digest is the digest the job records and the name it is recorded under:
// the file at path, or image, when it is the inode the kernel exec'd; else the
// kernel's name (kpath) when that is the inode; else no digest under path.
func (j *execProgramHash) digest(pctx *ptraceContext) (cryptoutil.DigestSet, string, hashedImage) {
	if j.rootImage != nil {
		defer func() { _ = j.rootImage.Close() }()
	}
	d, h := j.digestAt(pctx, j.path)
	if d == nil && j.rootImage != nil && j.idValid && !j.unlinked {
		d, h = j.digestOpened(pctx, j.rootImage)
	}
	if d != nil || !j.idValid || j.unlinked || j.kpath == "" {
		return d, j.path, h
	}
	if d, h := j.digestAt(pctx, j.kpath); d != nil {
		return d, j.kpath, h
	}
	return nil, j.path, hashedImage{}
}

// digestAt is the digest of the file at path (or of image) when it is the
// inode the kernel exec'd; nil otherwise.
func (j *execProgramHash) digestAt(pctx *ptraceContext, path string) (cryptoutil.DigestSet, hashedImage) {
	switch {
	case j.unlinked && j.image == nil:
		return nil, hashedImage{}
	case j.unlinked:
		defer func() { _ = j.image.Close() }()
		return j.digestOpened(pctx, j.image)
	case j.idValid:
		if pctx.stats != nil {
			t0 := time.Now()
			defer func() { pctx.stats.addHash(time.Since(t0), 0) }()
		}
		f, err := openForHashing(osPath(path)) // recorded paths are sanitized
		if err != nil {
			return nil, hashedImage{}
		}
		defer func() { _ = f.Close() }()
		return j.digestOpened(pctx, f)
	case j.kernelNamed || !j.fromEntry:
		return nil, hashedImage{}
	default:
		// The syscall-entry fallback: the path hash, labelled not
		// kernel-bound by run.
		d, _ := pctx.digestForPath(path)
		return d, hashedImage{}
	}
}

// digestOpened is the digest of f when f is the inode the kernel exec'd; nil
// otherwise. It also reports what the descriptor it hashed was, for the
// mapped-image proof: the post-read identity the bracket compared equal to
// the pre-read one, and whether the descriptor is a linked file on a
// filesystem the kernel serves, asked of the same descriptor and not of a
// name.
func (j *execProgramHash) digestOpened(pctx *ptraceContext, f *os.File) (cryptoutil.DigestSet, hashedImage) {
	d, id, idOK, err := pctx.digestFileWithIdentity(f)
	if err != nil || !idOK || id.ino != j.ino || id.dev != j.dev {
		return nil, hashedImage{}
	}
	return d, hashedImage{id: id, kernelFS: descriptorOnKernelOwnedFS(f)}
}

// openInTaskRoot opens name as the task pid resolves it, through
// /proc/<pid>/root, when that task's root is not cilock's; nil when it is the
// same root (name already resolves the same way here), the task is gone, or
// the open fails.
func openInTaskRoot(pid int, name string) *os.File {
	if !strings.HasPrefix(name, "/") {
		return nil
	}
	root := fmt.Sprintf("/proc/%d/root", pid)
	if target, err := os.Readlink(root); err != nil || target == "/" {
		return nil
	}
	f, err := openForHashing(root + name)
	if err != nil {
		return nil
	}
	return f
}

// run hashes the program and records it beside the program, and labels the
// digest it publishes as ExeDigest. A record that by now names another
// program, or already carries a digest, is left alone: Program and
// ProgramDigest describe the same bytes or the digest stays empty.
func (j *execProgramHash) run(pctx *ptraceContext) {
	d, name, h := j.digest(pctx)
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	if j.rec.Program != j.path || j.rec.ProgramDigest != nil {
		return
	}
	j.rec.setProgram(name, d)
	// ExeDigest is published whenever there is a digest, so consumers that
	// predate ExeDigestSource keep seeing a value; the label says what it is.
	// mapped-image only when execImageBound proves the bytes hashed are the
	// image the loader mapped. Everything else is a labelled path hash, and
	// the reason separates the two ways it can be one:
	//
	//   not-kernel-bound: the event has no kernel identity of the image to
	//   bind to. That is the syscall-entry fallback (no BTF tracepoint and no
	//   finalize_exec kprobe) and an interpreted exec (#! or binfmt_misc),
	//   whose identity is a check on the caller's name.
	//
	//   unprotected-measurement: the event names the image but the proof did
	//   not hold: no state captured, the hashed state differs from the
	//   kernel's, the file changed within 2 seconds of the exec, the
	//   filesystem is not one the kernel serves, or the kernel is 6.11/6.12.
	if j.rec.ExeDigest == nil && d != nil {
		src, reason := j.exeLabel(h, execRealtime(j.execMono, pctx.suspendBase))
		j.rec.setExeDigest(d, src, reason, execImage{id: h.id, path: j.imagePath, at: j.execMono})
	}
}

// exeLabel is the ExeDigestSource and downgrade reason for a digest taken
// from hashed, with execAt the exec's wall-clock time.
func (j *execProgramHash) exeLabel(hashed hashedImage, execAt time.Time) (source, reason string) {
	if j.fromEntry || !j.named {
		return ExeDigestSourcePathHash, ExeDigestDowngradeNotKernelBound
	}
	if execImageBound(j.kernel, hashed, execAt, kernelETXTBSYProtection()) {
		return ExeDigestSourceMappedImage, ""
	}
	return ExeDigestSourcePathHash, ExeDigestDowngradeUnprotected
}

// recordEBPFExecveRecord records the exec and returns the hash of the program
// it named, for the caller to run (nil when the event named no file).
func recordEBPFExecveRecord(pctx *ptraceContext, ev *ebpf.ExecveEvent) *execProgramHash {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()

	procInfo := pctx.recordForExec(processOf(ev.PID, ev.TGID))
	procInfo.ParentPID = int(ev.PPID)
	procInfo.execFromEntry = ev.FromEntry
	procInfo.execMntNs = ev.MntNs
	if ev.Comm != "" {
		procInfo.Comm = ev.Comm
	}
	switch {
	case ev.ArgvUnread:
		pctx.execCmdlinesUnread++
		procInfo.Argv = nil
	default:
		// A truncated copy keeps its prefix as the line and gives no list:
		// a prefix cannot show which flags are absent.
		procInfo.setCmdline(string(ev.Argv), !ev.ArgvTruncated)
		if ev.ArgvTruncated {
			pctx.execCmdlinesTruncated++
		}
	}

	// Every execve replaces the pid's image, so digests a previous event on
	// this pid recorded describe an image that is gone. Reset them, as the
	// ptrace backend does per SYS_EXECVE, so a record describes the pid's
	// latest exec rather than accumulating across execs.
	procInfo.setExeDigest(nil, "", "", execImage{})
	// Program and its digest are cleared as a PAIR. Clearing only the digest
	// would leave the previous exec's pathname standing beside no digest, and
	// then beside the next digest computed — the split this pairing exists to
	// prevent.
	procInfo.setProgram("", nil)

	// The file the syscall caller named. Its hash is ProgramDigest: the
	// bytes at the pathname at the moment we opened it. It is NOT the
	// mapped image; that comes from /proc/<pid>/exe in enrichFromProc.
	// The path is recorded now with no digest ("this path, digest not
	// available"), which also keeps enrichFromProc from naming
	// /proc/<pid>/exe instead; the digest comes from the returned job. A
	// failed hash leaves the digest nil rather than leaving a digest of
	// something else beside the name.
	var job *execProgramHash
	if name, image, ok := execImageName(ev); !ok {
		// A descriptor exec with no kernel name of its image: "/dev/fd/N"
		// would name cilock's descriptor N. The program is withheld and
		// counted, and /proc is not read: enrichFromProc would name the
		// image from /proc/<pid>/exe, a link read after the fact.
		pctx.execImagesUnnamed++
		return nil
	} else if name != "" {
		procInfo.setProgram(name, nil)
		job = &execProgramHash{rec: procInfo, path: name, unlinked: image, kernelNamed: name != ev.Filename,
			ino: ev.ImageIno, dev: ev.ImageDev, idValid: ev.ImageIDValid, fromEntry: ev.FromEntry,
			named: ev.ImageNamed, execMono: ev.TimestampNs,
			kernel: kernelImageState{valid: ev.ImageStateValid, dev: ev.ImageDev, ino: ev.ImageIno,
				ctimeSec: ev.ImageCtimeSec, ctimeNsec: int64(ev.ImageCtimeNsec), size: ev.ImageSize}}
		// A detached mount's "/" names no file (execImageName): no image path.
		if ev.KPath != "/" && strings.HasPrefix(ev.KPath, "/") && !strings.HasSuffix(ev.KPath, " (deleted)") {
			job.imagePath = ev.KPath
		}
		if name == ev.Filename && ev.KPath != name && strings.HasPrefix(ev.KPath, "/") && !strings.HasSuffix(ev.KPath, " (deleted)") {
			job.kpath = ev.KPath
		}
		if image && ev.ImageIDValid {
			// The image has no path (an unlinked file, a memfd). Open the
			// process's own image now, while it is most likely alive; the job
			// hashes it only if it is the inode the kernel exec'd.
			if f, err := openForHashing(fmt.Sprintf("/proc/%d/exe", procInfo.ProcessID)); err == nil {
				job.image = f
			}
		} else if ev.ImageIDValid {
			// A chroot'd task names its program relative to its own root.
			// Open it there now, while the task is most likely alive.
			job.rootImage = openInTaskRoot(procInfo.ProcessID, name)
		}
	}

	// /proc enrichment for the actually-loaded binary + environ + cmdline.
	// Best-effort: for sub-millisecond processes (Go's compile/asm
	// subprocs) /proc may already be gone.
	enrichFromProc(pctx, procInfo)

	// With no filename, enrichFromProc may have named /proc/<pid>/exe and
	// hashed it. That digest has no kernel identity to bind to either, so it
	// is labelled a path hash that is not kernel-bound.
	if procInfo.ExeDigest == nil && procInfo.ProgramDigest != nil {
		procInfo.setExeDigest(procInfo.ProgramDigest, ExeDigestSourcePathHash, ExeDigestDowngradeNotKernelBound, execImage{})
	}
	return job
}

// execMagicName reports whether name resolves through a per-process magic
// link: /dev/fd, /dev/std{in,out,err}, or /proc/{self,thread-self,<pid>}.
// Read in cilock's process, such a name reaches cilock's files, not the
// tracee's.
func execMagicName(name string) bool {
	name = filepath.Clean(name)
	if name == "/dev/fd" || strings.HasPrefix(name, "/dev/fd/") {
		return true
	}
	for _, s := range []string{"/dev/stdin", "/dev/stdout", "/dev/stderr"} {
		if name == s || strings.HasPrefix(name, s+"/") {
			return true
		}
	}
	rest, ok := strings.CutPrefix(name, "/proc/")
	if !ok {
		return false
	}
	first, _, _ := strings.Cut(rest, "/")
	if first == "self" || first == "thread-self" {
		return true
	}
	_, err := strconv.ParseUint(first, 10, 32)
	return err == nil
}

// resolveExecRelative places a relative exec name ("./configure",
// "../../node_modules/.bin/tsc") in the exec'ing process's directory. Opened
// as given it names a file in cilock's own cwd, so the hash job found another
// file or none and the exec was recorded execs-undigested. With the kernel's
// identity of the image, the first of cwds where the name is that inode is
// taken, and none if no cwd holds it: the job then leaves the exec
// undigested rather than hash another file. Without one, the first cwd known,
// as a relative open is placed (resolveCwdRelative). The join keeps ".."
// (joinTraceePath): cleaning it across a symlinked directory names another
// file. Absolute, empty and descriptor (/dev/fd) names are returned as given.
func resolveExecRelative(ev *ebpf.ExecveEvent, cwds []string) string {
	name := ev.Filename
	if name == "" || filepath.IsAbs(name) || execMagicName(name) {
		return name
	}
	for _, cwd := range cwds {
		if cwd == "" {
			continue
		}
		cand := joinTraceePath(cwd, name)
		if !ev.ImageIDValid {
			return cand
		}
		var st unix.Stat_t
		if unix.Stat(osPath(cand), &st) == nil && st.Ino == ev.ImageIno &&
			uint64(st.Dev) == ev.ImageDev { //nolint:unconvert // Dev is uint32 on some arches
			return cand
		}
	}
	return name
}

// execCwdCandidates is where an exec's relative name may be placed, best
// first: the process's cwd read now (an exec keeps its cwd, and the event
// arrives while the new image runs), then the snapshots taken when the task
// and its parent were first seen, then the trace root's.
func execCwdCandidates(watched *watchedSet, ev *ebpf.ExecveEvent, rootCwd string) []string {
	if ev.Filename == "" || filepath.IsAbs(ev.Filename) {
		return nil
	}
	procPID := ev.TGID
	if ev.NsTGID != 0 {
		procPID = ev.NsTGID
	}
	var live string
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", procPID)); err == nil {
		live = recordedPath(link)
	}
	return []string{live, watched.cwdFor(ev.PID), watched.cwdFor(ev.TGID), watched.cwdFor(ev.PPID), rootCwd}
}

// execImageName is the program name an exec event records. The caller's name
// (Filename) is kept unless it resolves through a per-process magic link
// (execMagicName): an execveat on a descriptor is named "/dev/fd/N" or
// "/dev/fd/N/rel" by the kernel, and an exec of /proc/self/fd/N names a magic
// link, so in cilock's process either names cilock's file. Those take the
// kernel's d_path of the image (KPath), and are not ok when the event carries
// none. An ordinary file under /dev or /proc (a binary in /dev/shm) keeps its
// name. image is true
// when the kernel's name reaches no file by path, so the image must be hashed
// through the process: an unlinked image (d_path appends " (deleted)"), and an
// image that is the root of a detached mount, whose d_path is exactly "/" (the
// containers/storage re-exec fexecve()s an O_PATH descriptor of a file bind
// mount it already detached). "/" is a directory in cilock's root, never the
// exec'd regular file, so it is not hashed by path.
func execImageName(ev *ebpf.ExecveEvent) (name string, image, ok bool) {
	if ev.Filename == "" || !execMagicName(ev.Filename) {
		return ev.Filename, false, true
	}
	if ev.KPath == "" {
		return "", false, false
	}
	unreachable := ev.KPath == "/" || !strings.HasPrefix(ev.KPath, "/") || strings.HasSuffix(ev.KPath, " (deleted)")
	return ev.KPath, unreachable, true
}

// pendingHash is one open travelling through the capture and hash pools.
type pendingHash struct {
	ev   *ebpf.OpenatEvent
	file *os.File // captured /proc/<pid>/fd/<fd>; nil = capture skipped (write-only/path-only), failed, or deferred
	stat os.FileInfo
	// deferred: the capture pool saw that fanotify already holds this path's
	// digest and did not open the descriptor; the hasher records the open for
	// the fanotify merge, as it does for a held path whose fd was captured.
	deferred bool
}

// shouldCaptureFD reports whether an open's descriptor is worth pinning for a
// later hash. Failed, write-only and O_PATH opens are never hashed from a held
// fd. With fanotify active the pool's hash is skipped for a path fanotify
// holds (pool_hash_skip_linux_test.go), so pinning it (an open, a fstat and a
// close on /proc/<pid>/fd) bought nothing and the capture pool spent its time
// on it instead of on the opens that do need a pinned fd.
func shouldCaptureFD(ev *ebpf.OpenatEvent, fan fanotifyDigestHolder, hashDisabled, noFd bool) bool {
	if ev.FD < 0 || ev.IsWriteOnly() || ev.IsPathOnly() || noFd {
		return false
	}
	return !(hashDisabled && fanotifyHoldsDigest(fan, ev.Path))
}

// openCapturer is the capture pool's work for one open.
type openCapturer struct {
	fan          fanotifyDigestHolder
	hashDisabled bool
	noFd         bool
	grab         func(pid uint32, fd int32) (*os.File, error)
	attempts     *atomic.Uint64
	succeeded    *atomic.Uint64
	identityLost *atomic.Uint64
}

func (c *openCapturer) capture(ph *pendingHash) {
	ev := ph.ev
	if !shouldCaptureFD(ev, c.fan, c.hashDisabled, c.noFd) {
		// A readable open of a path fanotify holds is the one case the hasher
		// must not mistake for a failed capture.
		ph.deferred = !c.noFd && ev.FD >= 0 && !ev.IsWriteOnly() && !ev.IsPathOnly() &&
			c.hashDisabled && fanotifyHoldsDigest(c.fan, ev.Path)
		return
	}
	c.attempts.Add(1)
	f, err := c.grab(ev.PID, ev.FD)
	if err != nil || f == nil {
		return
	}
	// The tracee may have closed this fd and opened another file on the same
	// number since the openat returned. A descriptor the kernel record does not
	// identify is released, and the hasher falls back to the path as for a
	// failed capture: the path's content, or nothing, never another file's.
	if !ebpf.CapturedIsOpened(ev, f) {
		_ = f.Close()
		c.identityLost.Add(1)
		return
	}
	ph.file = f
	if st, ferr := f.Stat(); ferr == nil {
		ph.stat = st
	}
	c.succeeded.Add(1)
}

// recordHeldOpen records an open the pool leaves to fanotify's digest: it
// releases any captured fd and files the placeholder the merge promotes.
func recordHeldOpen(pctx *ptraceContext, ph *pendingHash, deferred *atomic.Uint64) {
	if ph.file != nil {
		_ = ph.file.Close()
	}
	deferred.Add(1)
	recordEBPFOpenat(pctx, ph.ev, fanotifyAuthoritativeResult(ph.ev.Path))
}

// fanotifyDigestHolder is what the hasher pool asks before hashing an open
// itself: the fanotify handler, when a session is active.
type fanotifyDigestHolder interface {
	HasDigest(path string) bool
}

// fanotifyHoldsDigest reports whether fanotify already holds an open-time
// digest for path. With no session it is always false, so the pool hashes.
func fanotifyHoldsDigest(h fanotifyDigestHolder, path string) bool {
	// The handler keys its digests by the raw name its readlink returned.
	return h != nil && h.HasDigest(osPath(path))
}

// pseudoFSDevs maps the device (stat(2) st_dev encoding) of each proc, sysfs
// and cgroup mount to its filesystem type.
type pseudoFSDevs map[uint64]string

var pseudoFSTypes = map[string]bool{"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true}

// parsePseudoFSDevs reads a mountinfo table (proc(5)): field 3 is
// major:minor, and the filesystem type follows the " - " separator.
func parsePseudoFSDevs(r io.Reader) pseudoFSDevs {
	out := pseudoFSDevs{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		pre, post, ok := strings.Cut(line, " - ")
		if !ok {
			continue
		}
		f, tail := strings.Fields(pre), strings.Fields(post)
		if len(f) < 3 || len(tail) < 1 || !pseudoFSTypes[tail[0]] {
			continue
		}
		maj, mnr, ok := strings.Cut(f[2], ":")
		if !ok {
			continue
		}
		a, errA := strconv.ParseUint(maj, 10, 32)
		b, errB := strconv.ParseUint(mnr, 10, 32)
		if errA != nil || errB != nil {
			continue
		}
		out[unix.Mkdev(uint32(a), uint32(b))] = tail[0]
	}
	if err := sc.Err(); err != nil {
		log.Warnf("(ebpf) mount table read cut short, opens on unlisted proc/sysfs/cgroup mounts are judged by path: %v", err)
	}
	return out
}

// readPseudoFSDevs is parsePseudoFSDevs over this process's mount table;
// empty when it cannot be read, so every open is then judged by its path.
// nsfs is added from a namespace file of this process: its one superblock is
// an internal mount no mount table lists, and every namespace descriptor (an
// S_IFREG inode, named "user:[N]" by the kernel) is on it.
func readPseudoFSDevs() pseudoFSDevs {
	out := pseudoFSDevs{}
	if f, err := os.Open("/proc/self/mountinfo"); err == nil {
		out = parsePseudoFSDevs(f)
		_ = f.Close()
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	const ns = "/proc/self/ns/mnt"
	if unix.Statfs(ns, &fs) == nil && fs.Type == unix.NSFS_MAGIC && unix.Stat(ns, &st) == nil {
		if _, listed := out[st.Dev]; !listed {
			out[st.Dev] = "nsfs"
		}
	}
	return out
}

// noFdOpenRecordEvent is noFdOpenRecord with the kernel's own identity of
// the opened file: an open the kernel saw open a directory, pipe, socket or
// device is not a file read even when its name is gone by now, and a file on
// a kernel-generated filesystem is recorded with reasonPseudoFS. An event
// with no identity (Mode 0) falls back to the path.
func noFdOpenRecordEvent(ev *ebpf.OpenatEvent, pseudo pseudoFSDevs) (ebpf.HashResult, bool) {
	if ev.Mode != 0 && ev.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return ebpf.HashResult{}, false
	}
	if ev.Mode != 0 {
		if fs, ok := pseudo[ev.Dev]; ok {
			return ebpf.HashResult{Path: ev.Path, Status: ebpf.TOCTOUError,
				Reason: reasonPseudoFS + " (" + fs + "): kernel-generated content, never a package file"}, true
		}
	}
	return noFdOpenRecord(ev.Path)
}

// reasonFanotifyAuthoritative begins the reason of every unhashed open the
// eBPF hasher left to fanotify.
const reasonFanotifyAuthoritative = "fanotify-authoritative"

// noFdOpenRecord is the record for a readable open the pool leaves to
// fanotify because it has no captured fd, or false for an open that names no
// file content (a directory or device). The record is an UnhashedOpen naming
// fanotify: mergeFanotifyDigests promotes it when fanotify hashed the file,
// and otherwise it stays, counted as opens-unhashed.
//
// A file already gone when the pool reaches it (a read through a hard link
// removed before exit, a compiler temporary) is recorded the same way. It used
// to be dropped, which made fanotify suppress the gap eBPF alone counts for
// that read (#15640): the read was then neither a material nor a gap.
func noFdOpenRecord(path string) (ebpf.HashResult, bool) {
	s, err := os.Lstat(osPath(path))
	if err == nil && !s.Mode().IsRegular() {
		return ebpf.HashResult{}, false
	}
	reason := reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (no captured fd)"
	if err != nil {
		reason = reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (no captured fd, file gone before the hasher reached it)"
	}
	return ebpf.HashResult{Path: path, Status: ebpf.TOCTOUError, Reason: reason}, true
}

// fanotifyAuthoritativeResult is the record for an open the pool left to
// fanotify: an UnhashedOpen naming fanotify, which mergeFanotifyDigests
// promotes to an OpenedFiles entry carrying fanotify's digest.
func fanotifyAuthoritativeResult(path string) ebpf.HashResult {
	return ebpf.HashResult{
		Path:   path,
		Status: ebpf.TOCTOUError,
		Reason: reasonFanotifyAuthoritative + ": eBPF openat content hash skipped (fanotify holds the digest)",
	}
}

// processOf is the record key for an event: the thread group (the process),
// not the thread. Keyed by the kernel tid, every JVM thread became a
// "process" of its own and the writes Maven made were filed under them, not
// under java (#13338). An event with no tgid keeps its pid.
func processOf(pid, tgid uint32) int {
	if tgid != 0 {
		return int(tgid)
	}
	return int(pid)
}

// isGroupLeader reports whether the event came from the process's main
// thread. Only its comm names the process: a JVM's threads carry their own
// ("C2 CompilerThre"), and the first event to reach a record must not name
// the process after one of them (#13338).
func isGroupLeader(pid, tgid uint32) bool {
	return tgid == 0 || pid == tgid
}

// ebpfFileOpConsumeHook, when set, runs before each file-op event is consumed.
// Tests hold the consumer with it so a tracee can change the file system
// between a call and its naming (#13623); production never sets it.
var ebpfFileOpConsumeHook func()

// recordEBPFFileOp handles EVT_UNLINKAT, EVT_RENAMEAT, EVT_FCHMODAT and
// EVT_LINKAT at the syscall's return. Mirrors the ptrace handlers in tracing_linux.go and the
// same rule (#13423): a name read out of the tracee's memory is never
// recorded. A refused call records nothing. A name the kernel walked itself
// at the call (ev.KName) is recorded; anything else is counted unverified and
// not recorded: a counter does not make an unchecked name evidence.
func recordEBPFFileOp(pctx *ptraceContext, ev *ebpf.FileOpEvent) {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()

	if ev.Ret < 0 {
		return
	}
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	// The kernel names the object inside fentry/security_path_*, by walking
	// the dentry it acted on (kname_walk, #13623), and that name replaced the
	// user string in the event. A field the kernel did not name (the hook did
	// not attach, its stash was full, or the walk was too deep or raced a
	// rename) holds the string the tracee passed, which nothing binds to the
	// call: not recorded, counted unproven. No stat is made here: one made
	// after the call is what a tracee that swaps directories in between
	// defeats.
	want := ebpf.KNamePath
	if ev.Op == ebpf.EVT_RENAMEAT {
		want |= ebpf.KNamePath2
	}
	if ev.KName&want != want {
		// A successful rmdir removed an empty directory: no file's bytes,
		// read or written, went with it, so an unnamed one is counted apart
		// and is no files gap (Cole, 2026-11-02; gnulib's getcwd-path-max
		// test removes 1,309 directories nested past PATH_MAX, which no
		// walk can name). A refused one returned above. Any other unnamed
		// operation, an unlink of a file included, stays unproven.
		if ev.Op == ebpf.EVT_UNLINKAT && ev.Flags&unix.AT_REMOVEDIR != 0 {
			pctx.ebpfUnnamedRmdirs++
			return
		}
		pctx.ebpfNamesUnverified++
		keepUnnamedMove(pctx, ev)
		return
	}
	if procInfo.FileOps == nil {
		procInfo.FileOps = &FileActivity{}
	}
	switch ev.Op {
	case ebpf.EVT_UNLINKAT:
		procInfo.FileOps.Deletes = append(procInfo.FileOps.Deletes, FileDelete{
			Path:      ev.Path,
			Timestamp: ts,
		})
	case ebpf.EVT_RENAMEAT:
		procInfo.FileOps.Renames = append(procInfo.FileOps.Renames, FileRename{
			OldPath:   ev.Path,
			NewPath:   ev.Path2,
			Timestamp: ts,
		})
	case ebpf.EVT_FCHMODAT:
		mode := ev.Mode
		procInfo.FileOps.PermChanges = append(procInfo.FileOps.PermChanges, FilePermChange{
			Path:      ev.Path,
			Mode:      mode,
			SetExec:   mode&0o111 != 0,
			Timestamp: ts,
		})
	case ebpf.EVT_LINKAT:
		// A new name for content, not a move: the source keeps its name, so
		// this is a write of the new name with no byte count, hashed later
		// from the file that survives, as ptrace records it (#15629, #15640).
		// link(2) does not follow a symlink source, so the new name can be a
		// symlink, a device or a FIFO: a name, not content the build produced,
		// and the product hash would follow it to a file the build never
		// wrote. The type is the kernel's (the hook read it off the dentry it
		// linked), not a stat made after the call, which a swap would defeat;
		// 0 means the hook did not read it, and nothing is recorded.
		if ev.Mode&syscall.S_IFMT != syscall.S_IFREG {
			return
		}
		recordWriteOnce(procInfo.FileOps, ev.Path, fileID{})
	}
}

// keepUnnamedMove keeps where an unnamed rename or link put its object. The
// name stays unproven, but where the object went does not depend on it: the
// hook read the destination directory's inode and the last component off the
// kernel's own dentries (ev.Ident). Export asks the file found there whether
// it is one the build wrote (findUnnamedMoveProducts). A rename inside a
// container whose bind mount the walk cannot cross (mount_lock unreadable
// without CAP_SYSLOG) is how `python -m build --outdir` lost every wheel.
// Caller holds pctx.mu.
func keepUnnamedMove(pctx *ptraceContext, ev *ebpf.FileOpEvent) {
	if (ev.Op != ebpf.EVT_RENAMEAT && ev.Op != ebpf.EVT_LINKAT) || !ev.IdentOK {
		return
	}
	pctx.unnamedMoves = append(pctx.unnamedMoves, unnamedMove{
		dirDev: ev.Ident.NewDirDev, dirIno: ev.Ident.NewDirIno, name: ev.Ident.NewName,
		objDev: ev.Ident.ObjDev, objIno: ev.Ident.ObjIno,
	})
}

// recordEBPFSecurity handles EVT_SECURITY events for the long-tail
// syscalls the ptrace path captures as syscallEvents[]. Formats the
// human-readable Detail string per syscall_nr; numbers come from the
// CILOCK_SYS_*_X64/ARM64 macros in openat_kprobe.bpf.c.
// fdResolvedPaths holds path lookups for syscalls that carry file
// descriptors in their args. Index is positional in ev.Args; value
// is the resolved path (empty when openPaths had no entry).
type fdResolvedPaths struct {
	// Primary is the "main" file the syscall acts on (the mmap target,
	// the read source for sendfile/copy_file_range/splice).
	Primary string
	// Secondary is the destination side for two-fd transfers
	// (sendfile in→out, copy_file_range src→dst, splice in→out).
	Secondary string
}

// ebpfSecMmap is CILOCK_SEC_MMAP, the security event tag for a file-backed
// mmap with PROT_READ.
const ebpfSecMmap = 116

// ebpfInode is a file's identity from an eBPF event: st_dev (converted at
// decode) and the inode number.
type ebpfInode struct {
	dev uint64
	ino uint64
	gen uint32
}

// mmapPath names the file an mmap event mapped. The event carries the
// mapped inode lifetime (Dev, Args[3], Gen); the fd table's entry is used
// only when the open it remembers is that inode lifetime, because a reused
// or dup2'd fd number, or a reused inode number, would otherwise name a
// different file. Failing that, an open of that inode lifetime in the trace
// names it. A file the trace never saw opened stays unnamed
// (recordEBPFSecurity counts it), and so does an event whose identity the
// kernel side could not verify (IdentityUnverified).
func mmapPath(ev *ebpf.SecurityEvent, openAt func(fd int32) *ebpf.OpenatEvent, byInode map[ebpfInode]string) string {
	if ev.IdentityUnverified || ev.Args[3] == 0 {
		return ""
	}
	fd := int32(ev.Args[2]) //nolint:gosec // G115: the low 32 bits are the fd the BPF side read
	return pathOfFile(fd, ebpfInode{dev: ev.Dev, ino: ev.Args[3], gen: ev.Gen}, openAt, byInode)
}

// pathOfFile names the file id that descriptor fd held: the fd's last open
// when it opened that inode lifetime, else an open of it in byInode (nil for
// none), else nothing. A zero inode (the BPF side could not read the file) names nothing.
func pathOfFile(fd int32, id ebpfInode, openAt func(fd int32) *ebpf.OpenatEvent, byInode map[ebpfInode]string) string {
	if id.ino == 0 {
		return ""
	}
	if oe := openAt(fd); oe != nil && oe.Ino == id.ino && oe.Dev == id.dev && oe.Gen == id.gen {
		return oe.Path
	}
	return byInode[id]
}

// resolveSecurityFds names the files a security event's descriptors
// referenced: the mmap target (mmapPath), and both sides of a two-fd
// transfer. A transfer side is named only when the descriptor's own last
// recorded open is the file the BPF side sampled behind it (Src, Dst);
// otherwise it stays unnamed, never filled from the trace's open of that
// inode elsewhere, because an inherited descriptor has no recorded open to
// confirm the sample (#17125). Done at dispatch time, while openAt still
// holds the opens the descriptors may refer to.
//
// Remaining bound, the one #17092 accepts for writes (emit_write): the
// identities are sampled at syscall entry, before the kernel's fdget, so a
// dup2 from another thread in that window can make the fd's last open and
// the sample agree on a file the transfer did not use. That is strictly
// narrower than main, which named each side by the fd's last open with no
// identity check at all.
func resolveSecurityFds(
	ev *ebpf.SecurityEvent,
	openAt func(fd int32) *ebpf.OpenatEvent,
	byInode map[ebpfInode]string,
) fdResolvedPaths {
	if ev == nil || openAt == nil {
		return fdResolvedPaths{}
	}
	name := func(arg uint64, f ebpf.FileIdentity) string {
		fd := int32(arg) //nolint:gosec // G115: the low 32 bits are the fd
		return pathOfFile(fd, ebpfInode{dev: f.Dev, ino: f.Ino, gen: f.Gen}, openAt, nil)
	}
	switch ev.SyscallNr {
	case ebpfSecMmap:
		return fdResolvedPaths{Primary: mmapPath(ev, openAt, byInode)}
	case ebpf.SecCopyFileRange, ebpf.SecSplice:
		// copy_file_range(fd_in, off_in, fd_out, off_out, len, flags) and
		// splice(fd_in, off_in, fd_out, off_out, len, flags): a0=fd_in,
		// a1=off_in (a pointer), a2=fd_out. Reading fd_out from a1
		// resolved the offset pointer as a descriptor, so every record
		// named no destination.
		return fdResolvedPaths{Primary: name(ev.Args[0], ev.Src), Secondary: name(ev.Args[2], ev.Dst)}
	case ebpf.SecSendfile:
		// sendfile(out_fd, in_fd, offset, count): kernel API order.
		return fdResolvedPaths{Primary: name(ev.Args[1], ev.Src), Secondary: name(ev.Args[0], ev.Dst)}
	}
	return fdResolvedPaths{}
}

// recordEBPFWritePermission keeps the path of a regular file a traced task
// asked the kernel for write permission on. A file the trace never saw
// opened is unnamed and dropped: the evidence is for outputs, which the
// command opened.
func recordEBPFWritePermission(pctx *ptraceContext, ev *ebpf.SecurityEvent, path string) {
	if path == "" {
		return
	}
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	procInfo.permittedWrites = append(procInfo.permittedWrites, path)
}

// recordEBPFWrote keeps the file a write path returned > 0 on (one of
// ebpf.WriteHookPrograms): the inode lifetime of the struct file the kernel
// wrote in that call, so no fd rebind, zero-length or failed write can put a
// file here.
func recordEBPFWrote(pctx *ptraceContext, ev *ebpf.SecurityEvent) {
	if ev.Args[0] == 0 {
		return
	}
	addWrittenFile(pctx, ev, fileID{dev: ev.Dev, ino: ev.Args[3], gen: ev.Gen}, false)
}

// recordEBPFMappedWrite keeps the file of a shared writable mapping (lld,
// gold and mold write their output this way). A store through the mapping is
// no system call, so this is the one channel judged on the attempt: the
// kernel grants PROT_WRITE on a MAP_SHARED mapping only for a file opened for
// writing. An attempt is not a write: it widens the mtime floor, and a file
// admitted on it is unproven. The identity is the struct file the kernel mapped; one it could
// not verify names nothing.
func recordEBPFMappedWrite(pctx *ptraceContext, ev *ebpf.SecurityEvent) {
	const protWrite, mapShared = 0x2, 0x1
	if ev.IdentityUnverified || ev.Args[0]&protWrite == 0 || ev.Args[1]&mapShared == 0 {
		return
	}
	addWrittenFile(pctx, ev, fileID{dev: ev.Dev, ino: ev.Args[3], gen: ev.Gen}, true)
}

// addWrittenFile files id as a file the process wrote, or with mapped as one
// it mapped shared and writable (an attempt, ProcessInfo.mappedInodes).
func addWrittenFile(pctx *ptraceContext, ev *ebpf.SecurityEvent, id fileID, mapped bool) {
	if id.ino == 0 {
		return
	}
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	procInfo.noteWriteSpan(id, ev.TimestampNs, mapped)
	set := &procInfo.writtenInodes
	if mapped {
		set = &procInfo.mappedInodes
	} else {
		pctx.writtenFilesRecorded++
	}
	if *set == nil {
		*set = make(map[fileID]struct{})
	}
	(*set)[id] = struct{}{}
}

// writeHooksMissing names the write-path programs not in attached, in
// ebpf.WriteHookPrograms order.
func writeHooksMissing(attached []string) []string {
	return writeHooksMissingFrom(ebpf.WriteHookPrograms(), attached)
}

// writeHooksMissingFrom names the programs of want not in attached, in
// want's order.
func writeHooksMissingFrom(want, attached []string) []string {
	have := make(map[string]bool, len(attached))
	for _, a := range attached {
		have[a] = true
	}
	var missing []string
	for _, h := range want {
		if !have[h] {
			missing = append(missing, h)
		}
	}
	return missing
}

// setWriteHooks records which write paths reported their files. Files decide
// only when every required one did (ebpf.RequiredWriteHookPrograms): a
// product written through an unhooked byte-counting path would otherwise
// have no evidence and be dropped, so with any missing the run judges
// written files by name, as it did before written files were tracked. A
// missing channel hook (truncation, reflink, the real file under
// overlayfs) leaves files deciding: a product changed only that way is
// unproven, not dropped. Either way the attestation lists every
// missing hook. notInKernel are the channel hooks whose function this kernel
// does not have and whose writes go through another hook
// (backing_file_write_iter before 6.8): not applicable, so not missing; they
// are listed apart, as information. A required hook is never excused.
func (r *CommandRun) setWriteHooks(attached, notInKernel []string) {
	required := ebpf.RequiredWriteHookPrograms()
	r.writeHooksNotInKernel = nil
	for _, h := range notInKernel {
		if !slices.Contains(required, h) {
			r.writeHooksNotInKernel = append(r.writeHooksNotInKernel, h)
		}
	}
	r.writeHooksMissing = writeHooksMissing(append(append([]string(nil), attached...), r.writeHooksNotInKernel...))
	r.writtenFilesSeen = len(writeHooksMissingFrom(required, attached)) == 0
	r.writeSpansComplete = r.writtenFilesSeen && len(r.writeHooksMissing) == 0
}

func recordEBPFSecurity(pctx *ptraceContext, ev *ebpf.SecurityEvent, paths fdResolvedPaths) {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()

	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	ts := time.Now().UTC().Format(time.RFC3339Nano)

	se := classifyEBPFSecurityEvent(ev, paths)
	if se.Syscall == "" {
		return // filtered out (uninteresting prctl, mprotect without PROT_EXEC, etc.)
	}
	se.Timestamp = ts
	if se.Syscall == "mmap" && se.Path == "" {
		pctx.ebpfMmapsUnnamed++
	}
	procInfo.SyscallEvents = append(procInfo.SyscallEvents, se)
}

// classifyEBPFSecurityEvent decodes a SecurityEvent into the
// SyscallEvent fields cilock's predicate uses. Returns SyscallEvent
// with empty Syscall when the event isn't worth surfacing (matches
// ptrace's filtering, e.g. only mprotect with PROT_EXEC, only certain
// prctl options).
//
//nolint:gocyclo // per-syscall classifier, one short case per syscall — splitting hides the parity with the ptrace path.
func classifyEBPFSecurityEvent(ev *ebpf.SecurityEvent, paths fdResolvedPaths) SyscallEvent {
	// IDs must match CILOCK_SEC_* in openat_kprobe.bpf.c.
	const (
		secPtrace        = 100
		secMemfdCreate   = 101
		secMount         = 102
		secMprotect      = 103
		secPrctl         = 104
		secSetsid        = 105
		secSetns         = 106
		secInitModule    = 107
		secFinitModule   = 108
		secClone         = 109
		secClone3        = 110
		secDup2          = 111
		secDup3          = 112
		secCopyFileRange = 113
		secSplice        = 114
		secSendfile      = 115
		secMmap          = 116
	)
	nr := ev.SyscallNr
	switch nr {
	case secPtrace:
		return SyscallEvent{
			Syscall: "ptrace",
			Detail:  fmt.Sprintf("ptrace request=%d target_pid=%d — anti-debugging or process injection", ev.Args[0], ev.Args[1]),
			Args:    []int{int(ev.Args[0]), int(ev.Args[1])},
		}
	case secMemfdCreate:
		return SyscallEvent{
			Syscall: "memfd_create",
			Detail:  fmt.Sprintf("anonymous memory file (flags: %d) — used for fileless code execution", ev.Args[1]),
		}
	case secMount:
		return SyscallEvent{
			Syscall: "mount",
			Detail:  "mount syscall observed — potential container escape",
		}
	case secMprotect:
		prot := ev.Args[2]
		if prot&0x04 == 0 { // PROT_EXEC = 0x04
			return SyscallEvent{}
		}
		return SyscallEvent{
			Syscall: "mprotect",
			Detail:  fmt.Sprintf("made memory executable (addr=%#x len=%d prot=%d) — fileless payload indicator", ev.Args[0], ev.Args[1], prot),
			Args:    []int{int(ev.Args[0]), int(ev.Args[1]), int(prot)},
		}
	case secPrctl:
		option := ev.Args[0]
		switch option {
		case 15:
			return SyscallEvent{
				Syscall: "prctl",
				Detail:  fmt.Sprintf("PR_SET_NAME (arg=%#x) — hiding process identity", ev.Args[1]),
				Args:    []int{int(option), int(ev.Args[1])},
			}
		case 4:
			return SyscallEvent{
				Syscall: "prctl",
				Detail:  fmt.Sprintf("PR_SET_DUMPABLE=%d — may prevent forensic core dumps", ev.Args[1]),
				Args:    []int{int(option), int(ev.Args[1])},
			}
		case 38:
			return SyscallEvent{
				Syscall: "prctl",
				Detail:  fmt.Sprintf("PR_SET_NO_NEW_PRIVS=%d — seccomp setup", ev.Args[1]),
				Args:    []int{int(option), int(ev.Args[1])},
			}
		}
		return SyscallEvent{}
	case secSetsid:
		return SyscallEvent{
			Syscall: "setsid",
			Detail:  "created new session — daemonizing to detach from install process tree",
		}
	case secSetns:
		return SyscallEvent{
			Syscall: "setns",
			Detail:  fmt.Sprintf("joined namespace (fd=%d type=%d) — container escape or sandbox evasion", ev.Args[0], ev.Args[1]),
			Args:    []int{int(ev.Args[0]), int(ev.Args[1])},
		}
	case secInitModule, secFinitModule:
		return SyscallEvent{
			Syscall: "init_module",
			Detail:  "attempted to load kernel module — rootkit installation",
		}
	case secClone, secClone3:
		flags := ev.Args[0]
		// CLONE_NEW* flags. Definitions from <sched.h>:
		// CLONE_NEWNS=0x20000, CLONE_NEWUTS=0x4000000, CLONE_NEWIPC=0x8000000,
		// CLONE_NEWUSER=0x10000000, CLONE_NEWPID=0x20000000, CLONE_NEWNET=0x40000000.
		var names []string
		if flags&0x20000 != 0 {
			names = append(names, "CLONE_NEWNS")
		}
		if flags&0x20000000 != 0 {
			names = append(names, "CLONE_NEWPID")
		}
		if flags&0x40000000 != 0 {
			names = append(names, "CLONE_NEWNET")
		}
		if flags&0x10000000 != 0 {
			names = append(names, "CLONE_NEWUSER")
		}
		if len(names) == 0 {
			return SyscallEvent{}
		}
		return SyscallEvent{
			Syscall: "clone",
			Detail:  fmt.Sprintf("clone with namespace flags: %s — potential container escape or sandbox evasion", strings.Join(names, "|")),
			Args:    []int{int(flags)},
		}
	case secDup2, secDup3:
		oldFD := int(ev.Args[0])
		newFD := int(ev.Args[1])
		if newFD > 2 {
			return SyscallEvent{}
		}
		// Without the ptrace fd-table inspection we can't tell socket
		// from pipe here. Surface unconditionally with a hint and let
		// policy interpret.
		target := []string{"stdin", "stdout", "stderr"}[newFD]
		return SyscallEvent{
			Syscall: "dup2",
			Detail:  fmt.Sprintf("redirected fd %d to %s — possible reverse-shell pattern (verify fd source)", oldFD, target),
			Args:    []int{oldFD, newFD},
		}
	case secCopyFileRange:
		// copy_file_range(fd_in, off_in, fd_out, off_out, len, flags).
		// Zero-copy intra-FS copy — bytes move kernel-side without
		// firing our read kprobe. Read-tap can't see them. Surface so
		// the verifier knows: any output file produced via this call
		// has its CONTENT digest derived from the openat-time hash
		// or read-tap on OTHER reads, NOT from the bytes moved here.
		// Args[0..3] are fd_in, off_in, fd_out, off_out; len + flags
		// are beyond the 4-arg SecurityEvent capture window.
		// Zero-copy intra-FS copy. Bytes-not-captured is a property of
		// the syscall itself (documented once in commandrun docs); no
		// need to spell it out per event. Args + Path identify what
		// the kernel moved; verifier reasons from the syscall name.
		return SyscallEvent{
			Syscall:    "copy_file_range",
			Args:       []int{int(ev.Args[0]), int(ev.Args[2])},
			Path:       paths.Primary,
			TargetPath: paths.Secondary,
		}
	case secSplice:
		return SyscallEvent{
			Syscall:    "splice",
			Args:       []int{int(ev.Args[0]), int(ev.Args[2])},
			Path:       paths.Primary,
			TargetPath: paths.Secondary,
		}
	case secSendfile:
		// sendfile(out_fd, in_fd, offset, count). Source is in_fd.
		return SyscallEvent{
			Syscall:    "sendfile",
			Args:       []int{int(ev.Args[1]), int(ev.Args[0]), int(ev.Args[3])},
			Path:       paths.Primary,
			TargetPath: paths.Secondary,
		}
	case secMmap:
		// File-backed mmap with PROT_READ. Args layout: a0=prot,
		// a1=flags, a2=fd. The fact that mmap-reads bypass read-tap
		// is a property of mmap itself, documented in the schema —
		// not repeated per event.
		return SyscallEvent{
			Syscall: "mmap",
			Args:    []int{int(ev.Args[2]), int(ev.Args[0]), int(ev.Args[1])},
			Path:    paths.Primary,
		}
	}
	return SyscallEvent{}
}

// recordEBPFWrite handles EVT_WRITE events, as the SYS_WRITE/SYS_PWRITE64
// ptrace handler does: skip stdio, pipes and sockets, record (path, bytes)
// to fileOps.writes. path is the file writeTarget named and id the identity
// the kernel read behind the descriptor at the write's entry (zero when it
// read none). A write the trace cannot name from its opens is named from
// /proc/<pid>/fd/<fd>, read after the event, so only a name that still is
// the file the kernel read is taken; a close before dispatch defeats it
// (fast writers such as gcc finish before this handler runs), and then
// nothing is recorded by name and the file is in the written set only by
// identity, through the fexit write hooks (recordEBPFWrote).
func recordEBPFWrite(pctx *ptraceContext, ev *ebpf.WriteEvent, path string, id fileID) {
	if ev.Bytes == 0 {
		return // a zero-byte write is a no-op
	}
	// A stdio descriptor is a pipe or a terminal unless the kernel read a
	// regular file behind it: `cmd > out`, or a shell's `>&N` of an
	// inherited descriptor, writes the product on fd 1. ptrace records
	// those too (the fd <= 2 branch of its write handler); a descriptor
	// the kernel did not identify is taken as the noise it usually is.
	if ev.FD <= 2 && ev.Mode&unix.S_IFMT != unix.S_IFREG {
		return
	}
	if path == "" {
		path = resolveProcFD(int(ev.PID), int(ev.FD))
		if path != "" && id.ino != 0 && !pathIsFile(path, id) {
			path = ""
		}
	}
	if path == "" {
		return
	}
	if strings.HasPrefix(path, "pipe:") ||
		strings.HasPrefix(path, "socket:") ||
		strings.HasPrefix(path, "anon_inode:") {
		return
	}

	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	if procInfo.FileOps == nil {
		procInfo.FileOps = &FileActivity{}
	}
	procInfo.FileOps.Writes = append(procInfo.FileOps.Writes, FileWrite{
		Path:      path,
		Bytes:     int(ev.Bytes), //nolint:gosec // G115: write() count is bounded by SSIZE_MAX
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		dev:       id.dev,
		ino:       id.ino,
	})
}

// resolveProcFD reads /proc/<pid>/fd/<fd> symlink to resolve the fd
// to a filesystem path. Returns "" if /proc is gone or the fd is
// closed.
// pathIsFile reports whether the file at path now is the file id names
// (dev and ino; a filesystem reports no generation through stat). A path
// that cannot be stat'ed, or names another file, is not.
func pathIsFile(path string, id fileID) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	got, ok := identityFromInfo(info)
	return ok && got.dev == id.dev && got.ino == id.ino
}

func resolveProcFD(pid, fd int) string {
	target, err := procReadlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if err != nil {
		return ""
	}
	return recordedPath(target)
}

// recordEBPFNet handles EVT_SOCKET, EVT_CONNECT, EVT_BIND. Mirrors
// the ptrace SYS_SOCKET/CONNECT/BIND handlers.
func recordEBPFNet(pctx *ptraceContext, ev *ebpf.NetEvent) {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	if procInfo.Network == nil {
		procInfo.Network = &NetworkActivity{}
	}

	switch ev.Op {
	case ebpf.EVT_SOCKET:
		procInfo.Network.Sockets = append(procInfo.Network.Sockets, SocketInfo{
			Family:   socketFamilyName(int(ev.Family)),
			Type:     socketTypeName(int(ev.Type)),
			Protocol: int(ev.Protocol),
			FD:       int(ev.FD),
		})
	case ebpf.EVT_CONNECT, ebpf.EVT_BIND:
		conn := parseSockaddrEBPF(ev.Family, ev.Addr[:], opName(ev.Op))
		conn.FD = int(ev.FD)
		conn.Timestamp = time.Now().UTC().Format(time.RFC3339Nano)
		procInfo.Network.Connections = append(procInfo.Network.Connections, *conn)
		if ev.Op == ebpf.EVT_CONNECT {
			pctx.noteConnectDest(procInfo, conn)
		}
		// DNS heuristic: any connect to port 53.
		if ev.Op == ebpf.EVT_CONNECT && conn.Port == 53 {
			procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
				ServerAddress: conn.Address,
				ServerPort:    conn.Port,
			})
		}
	case ebpf.EVT_CONNECT_RET:
		// Return code lives in the family field (see emit_connect_ret).
		// Treat 0 as success, negative as errno.
		rc := int32(ev.Family)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "connect_result",
			Detail:    fmt.Sprintf("connect returned %d (%s)", rc, connectResultLabel(rc)),
			Args:      []int{int(rc)},
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}
}

// sendSyscall is the NetworkConnection.Syscall of every send the eBPF
// backend records. It is the name the ptrace backend gives an unconnected
// send, so cilock labels a send the same way whichever backend observed it.
const sendSyscall = "sendto"

// recordEBPFSend handles EVT_SENDMSG: one datagram, raw or packet send
// (#14821). Every send lands in Network.Connections, where cilock's egress
// filter counts it, except a send on a connected socket whose peer a
// connect() in this trace already recorded: that destination is egress
// already, and recording it twice would only give it a second label.
//
// A destination the probe could not read, or a send that named none, is
// recorded as UnobservedConnection: egress nobody could name, never no
// egress. DNS is a classification of the destination (53 or 5353), recorded
// in DNSLookups and as a dns_query event alongside the connection.
func recordEBPFSend(pctx *ptraceContext, ev *ebpf.SendEvent) {
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	procInfo := pctx.getProcInfo(processOf(ev.PID, ev.TGID))
	if procInfo.Comm == "" && isGroupLeader(ev.PID, ev.TGID) {
		procInfo.Comm = ev.Comm
	}
	if procInfo.Network == nil {
		procInfo.Network = &NetworkActivity{}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	conn := sendDestination(ev)
	conn.Timestamp = now

	if isDNSDestination(conn) {
		procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
			ServerAddress: conn.Address,
			ServerPort:    conn.Port,
		})
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "dns_query",
			Detail:    fmt.Sprintf("UDP DNS to %s — query payload not parsed", net.JoinHostPort(conn.Address, strconv.Itoa(conn.Port))),
			Timestamp: now,
		})
	}
	if ev.DestSrc == ebpf.SendDestPeer {
		if pctx.connectedBy(procInfo, &conn) {
			return
		}
	}
	// One connection per (process record, destination): the probe already
	// sends a non-DNS destination once per process, but every DNS query and
	// every LRU re-emission would otherwise add a duplicate row.
	seenKey := sendSeenKey{proc: procInfo, dest: sendDestKey(&conn)}
	if _, dup := pctx.sendSeen[seenKey]; dup {
		return
	}
	if pctx.sendSeen == nil {
		pctx.sendSeen = make(map[sendSeenKey]struct{})
	}
	pctx.sendSeen[seenKey] = struct{}{}
	procInfo.Network.Connections = append(procInfo.Network.Connections, conn)
}

// sendSeenKey is one destination one process record sent to.
type sendSeenKey struct {
	proc *ProcessInfo
	dest string
}

// sendDestination turns a send event into the connection it records.
func sendDestination(ev *ebpf.SendEvent) NetworkConnection {
	switch ev.DestSrc {
	case ebpf.SendDestMsgName, ebpf.SendDestPeer:
		n := int(ev.NameLen)
		if ev.DestSrc == ebpf.SendDestPeer || n > len(ev.Addr) {
			n = len(ev.Addr)
		}
		if n < 2 {
			// Not even a family: nothing about the destination was read.
			return UnobservedConnection(sendSyscall, FDNotObservable)
		}
		raw := ev.Addr[:n]
		family := uint32(raw[0]) | uint32(raw[1])<<8
		conn := parseSockaddrEBPF(family, raw, sendSyscall)
		conn.FD = FDNotObservable
		return *conn
	default:
		// SendDestNone, SendDestUnread, and any value this decoder does not
		// know: the send happened and its destination was not read.
		return UnobservedConnection(sendSyscall, FDNotObservable)
	}
}

// isDNSDestination reports whether a send went to a DNS port over IP.
func isDNSDestination(c NetworkConnection) bool {
	if c.Family != FamilyIPv4 && c.Family != FamilyIPv6 {
		return false
	}
	return c.Port == 53 || c.Port == 5353
}

// sendDestKey names a destination by family, address and port, so a send
// on a connected socket can be matched with the connect() that named it.
func sendDestKey(c *NetworkConnection) string {
	return c.Family + "|" + net.JoinHostPort(c.Address, strconv.Itoa(c.Port))
}

// recordSendHookMissing records, on the root process, that the send probe
// did not attach: every datagram, raw and packet send of this build went
// unseen, so the trace must not read as one that saw no egress. Caller holds
// pctx.mu.
func recordSendHookMissing(pctx *ptraceContext) {
	fmt.Fprintf(os.Stderr, "cilock-ebpf: WARNING: kprobe/%s did not attach; datagram, raw and packet sends are unobserved and counted as egress\n", ebpf.SendHookSymbol)
	root := pctx.getProcInfo(pctx.parentPid)
	if root.Network == nil {
		root.Network = &NetworkActivity{}
	}
	root.Network.Connections = append(root.Network.Connections, UnobservedConnection(sendSyscall, FDNotObservable))
}

// connectResultLabel turns a connect(2) return code into a short
// human-readable verdict for SyscallEvent.Detail.
func connectResultLabel(rc int32) string {
	switch {
	case rc == 0:
		return "success"
	case rc == -115:
		return "EINPROGRESS (non-blocking)"
	case rc < 0:
		return fmt.Sprintf("failed (errno=%d)", -rc)
	}
	return "unknown"
}

func opName(op uint32) string {
	switch op {
	case ebpf.EVT_CONNECT:
		return "connect"
	case ebpf.EVT_BIND:
		return "bind"
	}
	return "unknown"
}

// parseSockaddrEBPF parses 32 bytes of raw sockaddr into a
// NetworkConnection. Returns a connection with zero Address/Port
// when the family is unsupported (e.g., AF_NETLINK), still appending
// to the predicate so the syscall is observable.
//
// A family this decoder has no case for is NAMED (socketFamilyName) instead of
// being left blank. Blank was the fail-open: the kernel reported the domain,
// the decoder threw the number away, and a consumer that cannot classify a
// family drops the connection — which is how an AF_VSOCK connect() could leave
// cilock's NetworkEgress empty and the build signed hermetic. Named, it is
// either a family the vocabulary classifies or an "AF_<n>" the consumer
// conservatively counts as egress.
//
// A TRUNCATED sockaddr of a KNOWN family (the length guards below) still
// leaves Family empty, and that is also deliberate: unclassified, so
// conservatively counted, because a connect() whose destination bytes could
// not be read must not vanish either.
func parseSockaddrEBPF(family uint32, raw []byte, syscall string) *NetworkConnection {
	conn := &NetworkConnection{Syscall: syscall}
	switch family {
	case 2: // AF_INET — sockaddr_in: family(2) + port(2 big-endian) + addr(4) + pad
		if len(raw) >= 8 {
			conn.Family = FamilyIPv4
			conn.Port = int(uint16(raw[2])<<8 | uint16(raw[3]))
			conn.Address = net.IP(raw[4:8]).String()
		}
	case 10: // AF_INET6 — sockaddr_in6: family(2) + port(2) + flowinfo(4) + addr(16) + scope(4)
		if len(raw) >= 28 {
			conn.Family = FamilyIPv6
			conn.Port = int(uint16(raw[2])<<8 | uint16(raw[3]))
			conn.Address = net.IP(raw[8:24]).String()
		}
	case 1: // AF_UNIX — sockaddr_un: family(2) + path(...)
		conn.Family = FamilyUnix
		end := 2
		for end < len(raw) && raw[end] != 0 {
			end++
		}
		conn.Address = string(raw[2:end])
	default:
		// The kernel-reported domain, named. Domain 0 arrives here as
		// FamilyUnspecified — the AF_UNSPEC disconnect idiom — and that is
		// what it is on every build that resolves a hostname.
		//
		// KNOWN LIMIT, narrower than it looks and not closable from Go: the
		// probe zero-initialises the event and fills the family from the
		// sockaddr only when it has one to read, so a connect() whose sockaddr
		// the probe could not read also arrives as domain 0 and is
		// indistinguishable here from a real AF_UNSPEC. Closing it needs the
		// probe to report "read failed" as a value of its own; until then the
		// ptrace backend is the one that reports FamilyNotObservable.
		conn.Family = socketFamilyName(int(family))
	}
	return conn
}

// enrichFromProc reads /proc/<pid>/{exe, cmdline, environ, status}
// for the just-seen pid and populates ProcessInfo fields that match
// what the ptrace path captures from the SYS_EXECVE handler. Best-
// effort: process may have exited or have restricted /proc access;
// each read is independent and failures are silent.
//
// Must be called with pctx.mu held (it mutates procInfo).
// short-circuits; the linear shape matches the ptrace handler so the
// two stay obviously equivalent.
//
//nolint:gocognit // /proc reads are sequential best-effort with per-field
func enrichFromProc(pctx *ptraceContext, procInfo *ProcessInfo) {
	pid := procInfo.ProcessID
	if pid == 0 {
		return
	}

	procDir := fmt.Sprintf("/proc/%d", pid)

	// /proc/<pid>/status: spec_store_bypass mitigation + ppid sanity.
	if data, err := os.ReadFile(procDir + "/status"); err == nil { //nolint:gosec // G304: reading /proc by traced pid, mirroring ptrace path
		procInfo.SpecBypassIsVuln = getSpecBypassIsVulnFromStatus(data)
		if procInfo.ParentPID == 0 {
			if ppid, err := getPPIDFromStatus(data); err == nil {
				procInfo.ParentPID = ppid
			}
		}
	}

	// /proc/<pid>/comm: kernel-side comm is authoritative (matches
	// the BPF event but covers /proc reads if BPF comm is empty).
	if procInfo.Comm == "" {
		if data, err := os.ReadFile(procDir + "/comm"); err == nil { //nolint:gosec // G304: see above
			procInfo.Comm = cleanString(string(data))
		}
	}

	// /proc/<pid>/cmdline: argv joined by NULs.
	if procInfo.Cmdline == "" {
		if data, err := os.ReadFile(procDir + "/cmdline"); err == nil { //nolint:gosec // G304: see above
			// Read after the exec, not at it: the line, never a list.
			procInfo.setCmdline(string(data), false)
		}
	}

	// /proc/<pid>/environ: sensitive — pass through the attestation
	// context's environment capturer (which honors --env-* flags).
	if procInfo.Environ == "" && pctx.environmentCapturer != nil {
		if data, err := os.ReadFile(procDir + "/environ"); err == nil { //nolint:gosec // G304: see above
			allVars := strings.Split(string(data), "\x00")
			captured := pctx.environmentCapturer.Capture(allVars)
			env := make([]string, 0, len(captured))
			for k, v := range captured {
				env = append(env, fmt.Sprintf("%s=%s", k, v))
			}
			procInfo.Environ = strings.Join(env, " ")
		}
	}

	// NO mapped-image read here: this runs for the events that carry no
	// kernel identity of the image to bind to (the syscall-entry fallback and
	// an exec with no usable name), and a /proc/<pid>/exe read after the fact
	// is a fresh observation of a link the tracee can retarget by exec'ing
	// again before the drain (Codex review of judge#9045, round 3). The
	// mapped-image label is earned in execProgramHash.run, from the event's
	// own kernel-captured (dev, ino, ctime, size) of the image.
	//
	// /proc/<pid>/exe fills Program in only when the event carried no
	// filename, and then it sets the path and its digest TOGETHER.
	//
	// It must not overwrite a filename the event did carry. Program means "the
	// pathname the caller named" and ProgramDigest means "the bytes at that
	// pathname"; for a script exec the caller named the SCRIPT while
	// /proc/<pid>/exe is the INTERPRETER, so overwriting recorded the
	// interpreter's path beside the script's digest — two fields describing
	// different bytes in signed evidence (Codex review of judge#9045, round 4;
	// my regression from round 3, which lifted this out of a guard and left
	// the digest conditional). Pairing the write through setProgram is what
	// makes that unrepresentable rather than merely absent.
	exePath := procDir + "/exe"
	if procInfo.Program == "" {
		if link, err := os.Readlink(exePath); err == nil {
			resolved := recordedPath(link)
			d, _ := pctx.digestForPath(resolved)
			procInfo.setProgram(resolved, d)
		}
	}
}

// watchedSet tracks PIDs that belong to our trace tree. A pid is
// watched if it's the parent or any descendant we've observed via
// an event whose PPID is already watched.
//
// V1 limitation: this is approximate. If a child has done exec()
// before we see it, we may briefly miss its PPID link. We accept
// this for V1; a future BPF-side cgroup or pid-tree filter would be
// more precise.
type watchedSet struct {
	mu  sync.RWMutex
	pid map[uint32]bool
	// rootParent is cilock's KERNEL-GLOBAL tgid (recorded by the BPF
	// sentinel). An event whose ppid == rootParent is the tracee (cilock's
	// direct child) and is added to the set; cilock itself is NEVER a
	// member, so its own syscalls (e.g. its platform uploads) are excluded
	// from the build's traced activity. This makes the userspace filter
	// correct in nested PID namespaces, where the BPF events carry global
	// pids that never equal the namespace-local pid the tracer knows
	// (c.Process.Pid). Zero ⇒ host-namespace path, where the local-pid seed
	// already matches the global event pids.
	rootParent uint32
	// cwd caches the resolved cwd per-pid, captured at matchAndAdd
	// time (when we KNOW the pid is alive — it just fired an event).
	// Later openat events with relative paths use this cache to
	// resolve without re-reading /proc/<pid>/cwd, which may be gone
	// by event-dispatch time for fast-exiting processes (cc1, etc.).
	cwd map[uint32]string
	// childCwd is, per parent, the cwd last read live for one of its
	// children: a checked guess for a sibling whose own cwd and whose
	// parent's never were (resolveCwdRelative).
	childCwd map[uint32]string
}

func newWatchedSet(root int, rootParent uint32) *watchedSet {
	return &watchedSet{
		pid:        map[uint32]bool{uint32(root): true}, //nolint:gosec // G115: pid fits in u32 by Linux convention
		rootParent: rootParent,
		cwd:        map[uint32]string{},
		childCwd:   map[uint32]string{},
	}
}

func (w *watchedSet) match(pid, tgid, ppid uint32) bool {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.pid[pid] || w.pid[tgid] || w.pid[ppid] || w.isRootChild(ppid)
}

// isRootChild reports whether ppid is cilock's global tgid — i.e. the event
// is from the tracee (cilock's direct child). Caller holds the lock.
func (w *watchedSet) isRootChild(ppid uint32) bool {
	return w.rootParent != 0 && ppid == w.rootParent
}

// matchAndAdd is the dispatch-time variant of match: when match succeeds
// via parent descent (ppid in set), pid is ALSO added to the set so
// subsequent descendants see the parent immediately.
//
// Root cause of the ~40% deep-fork-chain flake before this:
//
//  1. depth=4 openat arrives at dispatcher → watched.match passes
//     (ppid=cilock=root) → enqueued to openatCh.
//  2. depth=3 openat arrives → watched.match: pid/tgid not in set,
//     ppid=depth=4 — depth=4 NOT YET in set because addAndReturnNew
//     runs in the HASHER goroutine which hasn't drained openatCh yet
//     → REJECTED. depth=3's events are dropped.
//  3. Hasher pulls depth=4 from openatCh, adds it to set. Too late
//     for depth=3 and everything beneath it.
//
// matchAndAdd resolves this by inlining the add at dispatch time.
// Verified: 50/50 PASS on TestPhase8Blocker_ForkChainStability after
// this change (baseline was 24-31/50).
//
// procPID is the task's tgid in the namespace this process's /proc shows
// (the event header's ns_tgid; 0 when the kernel could not read it): the
// event's pid and ppid are kernel-global, and in a nested pid namespace
// /proc/<global pid> is another process or nothing.
func (w *watchedSet) matchAndAdd(pid, tgid, ppid, procPID uint32) bool {
	w.mu.RLock()
	if w.pid[pid] || w.pid[tgid] {
		w.mu.RUnlock()
		return true
	}
	descent := w.pid[ppid] || w.isRootChild(ppid)
	w.mu.RUnlock()
	if !descent {
		return false
	}
	w.add(pid, ppid, procPID)
	return true
}

// markDescentUnproven records that pid's events were admitted without
// proven descent (eventAdmission): the process stays in the trace, flagged,
// and TraceInputs, TraceOutputs, TraceCacheArtifacts, TraceIntermediates and
// the legacy subjects leave it out.
func (p *ptraceContext) markDescentUnproven(pid int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.getProcInfo(pid).DescentUnproven = true
}

// addTask adds a task the kernel emitted an event for: pid and tgid join the
// set, each with a cwd snapshot, whatever userspace has seen of ppid, which
// in a nested pid namespace may be a fork-only parent that never emitted an
// event. Membership proves nothing (eventAdmission): it keeps the cwd that
// resolves the task's relative paths.
func (w *watchedSet) addTask(pid, tgid, ppid, procPID uint32) {
	w.add(pid, ppid, procPID)
	if tgid != pid {
		w.add(tgid, ppid, procPID)
	}
}

// add puts pid in the set with a snapshot of its cwd.
//
// The snapshot is read from /proc/<procPID>/cwd while the process is still
// alive, procPID being the task's number in the namespace /proc shows (never
// the kernel-global pid: in a container that names some other process, whose
// directory would then resolve this task's relative opens). Fast-exit
// processes (cc1, ld, etc.) take their /proc entry with them; reading cwd
// later returns ENOENT. Captured here so relative openat paths resolve
// correctly even after the tracee dies.
//
// Fallback: when /proc/<procPID>/cwd is already gone (sub-millisecond
// exec+exit, e.g. gcc's `as` invocation), or procPID is unknown (0), inherit
// cwd from the parent's cached snapshot. Children inherit cwd from their
// parent on fork; the parent's cached cwd is a correct stand-in.
func (w *watchedSet) add(pid, ppid, procPID uint32) {
	w.mu.RLock()
	known := w.pid[pid]
	w.mu.RUnlock()
	if known {
		return
	}
	var cwd string
	live := false
	if procPID != 0 {
		if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", procPID)); err == nil {
			cwd = recordedPath(link) // joined with the (sanitized) event paths
			live = true
		}
	}
	if cwd == "" {
		w.mu.RLock()
		cwd = w.cwd[ppid]
		w.mu.RUnlock()
	}
	w.mu.Lock()
	w.pid[pid] = true
	if cwd != "" {
		w.cwd[pid] = cwd
	}
	if live && ppid != 0 {
		w.childCwd[ppid] = cwd
	}
	w.mu.Unlock()
}

// childCwdFor returns the cwd last read live for a child of ppid, or "".
func (w *watchedSet) childCwdFor(ppid uint32) string {
	if ppid == 0 {
		return ""
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.childCwd[ppid]
}

// cwdFor returns the cached cwd for pid (snapshotted at first-seen
// time), or "" if we don't have it. Lookups are reads — fine under
// contention; add is the only writer.
func (w *watchedSet) cwdFor(pid uint32) string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.cwd[pid]
}

// addAndReturnNew adds (pid, ppid) to the watched set and returns
// true if pid was newly added.
func (w *watchedSet) addAndReturnNew(pid, ppid uint32) bool {
	w.mu.RLock()
	if w.pid[pid] {
		w.mu.RUnlock()
		return false
	}
	w.mu.RUnlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pid[pid] {
		return false
	}
	if w.pid[ppid] || w.isRootChild(ppid) {
		w.pid[pid] = true
		return true
	}
	return false
}

// openEBPFConsumer opens the consumer (which attaches kprobes
// globally). Exposed as a separate function so preStartTracingSetup
// in tracing_linux.go can call into the ebpf submodule without
// importing it directly.
func openEBPFConsumer() (*ebpf.Consumer, error) {
	return ebpf.Open()
}

// ebpfConsumerStart opens the consumer and arms it for the child about to be
// started. BootstrapRoot fires a sentinel prctl whose kprobe records cilock's
// KERNEL-GLOBAL tgid as the root — namespace-agnostic, so capture works in
// nested PID namespaces (Docker/colima/K8s), not just the host namespace. The
// filter is enabled NOW (before c.Start) so the child's first openat
// (typically /lib/ld-linux.so) is captured. A variable so tests can stand in
// for a kernel that passes the probe and still cannot run the programs.
var ebpfConsumerStart = func() (*ebpf.Consumer, error) {
	consumer, err := openEBPFConsumer()
	if err != nil {
		return nil, err
	}
	if err := consumer.BootstrapRoot(); err != nil {
		_ = consumer.Close()
		return nil, fmt.Errorf("eBPF filter setup: %w", err)
	}
	if err := consumer.EnableFilter(); err != nil {
		_ = consumer.Close()
		return nil, fmt.Errorf("eBPF filter enable: %w", err)
	}
	return consumer, nil
}

// traceModeIsAuto reports whether the operator left the backend to cilock
// (CILOCK_TRACE_MODE unset or "auto"), as opposed to asking for one.
func traceModeIsAuto() bool {
	m := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarTraceMode)))
	return m == "" || m == "auto"
}

// openCaptureDiagnosticsFrom is diagnostics.capture.open from what the eBPF
// consumer reports: the rank that captured the opens, so a matcher knows
// whether a zero miss count is a measurement (fexit, raw tracepoint) or only
// as good as where a kretprobe's misses were read.
func openCaptureDiagnosticsFrom(oc ebpf.OpenCapture, cnt ebpf.OpenCaptureCounters) *OpenCaptureDiagnostics {
	d := &OpenCaptureDiagnostics{
		Rank:             oc.Rank,
		Mechanism:        oc.Mechanism,
		Symbols:          oc.Symbols,
		KretprobeSymbols: oc.KretprobeSymbols,
		MissSource:       oc.MissSource,
		MaxActive:        oc.MaxActive,
		Forced:           oc.Forced,
		ExitNoEntry:      cnt.ExitNoEntry,
		InflightFail:     cnt.InflightFail,
		Emitted:          cnt.Emitted,
		ScratchFail:      cnt.ScratchFail,
		X32Opens:         cnt.X32Opens,
	}
	for _, a := range oc.TriedAndFailed {
		d.TriedAndFailed = append(d.TriedAndFailed, OpenCaptureAttempt{Rank: a.Rank, Mechanism: a.Mechanism, Reason: a.Reason})
	}
	return d
}

// recordEBPFUnread keeps one open the kernel reported released unread
// (ebpf.SecUnread), keyed as openOrder names the open: its thread, its
// record's kernel time and its file.
func recordEBPFUnread(pctx *ptraceContext, ev *ebpf.SecurityEvent) {
	k := unreadRelease{tid: int(ev.Args[0]), ts: ev.Args[2], id: fileID{dev: ev.Dev, ino: ev.Args[3], gen: ev.Gen}}
	if k.id.ino == 0 || k.ts == 0 {
		return
	}
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	if pctx.unreadReleases == nil {
		pctx.unreadReleases = map[unreadRelease]bool{}
	}
	pctx.unreadReleases[k] = true
}

// recordEBPFReadOrder keeps one release the kernel reported with how the open
// was read (ebpf.SecReadOrder), keyed as openOrder names the open. The event's
// own time is the release.
func recordEBPFReadOrder(pctx *ptraceContext, ev *ebpf.SecurityEvent) {
	k := unreadRelease{tid: ev.ReadOrderTid(), ts: ev.Args[2], id: fileID{dev: ev.Dev, ino: ev.Args[3], gen: ev.Gen}}
	if k.id.ino == 0 || k.ts == 0 || ev.TimestampNs == 0 {
		return
	}
	f := ev.ReadOrderFlags()
	pctx.mu.Lock()
	defer pctx.mu.Unlock()
	if pctx.readOrders == nil {
		pctx.readOrders = map[unreadRelease]readOrder{}
	}
	pctx.readOrders[k] = readOrder{
		releaseNs:   ev.TimestampNs,
		read:        f&ebpf.ReadOrderRead != 0,
		other:       f&ebpf.ReadOrderOther != 0,
		writeIntent: f&ebpf.ReadOrderWriteIntent != 0,
	}
}
