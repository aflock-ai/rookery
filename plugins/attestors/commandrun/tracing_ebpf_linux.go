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
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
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
// reading /proc/<pid>/cwd (for dirfd=AT_FDCWD) or /proc/<pid>/fd/<dirfd>
// (for *at-relative paths). Called at event-arrival time while the
// tracee is still mid-syscall — the procfs entries are race-narrow
// reliable. Returns "" when resolution fails; caller leaves the path
// as-stashed.
func resolveOpenatPath(ev *ebpf.OpenatEvent) string {
	if ev == nil || ev.Path == "" {
		return ""
	}
	if filepath.IsAbs(ev.Path) {
		return ev.Path
	}
	var base string
	if ev.Dirfd == atFDCWD {
		// AT_FDCWD — resolve against the tracee's cwd.
		link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", ev.PID))
		if err != nil {
			return ""
		}
		base = link
	} else if ev.Dirfd >= 0 {
		// *at-style: resolve against the open dirfd.
		link, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", ev.PID, ev.Dirfd))
		if err != nil {
			return ""
		}
		base = link
	} else {
		return ""
	}
	return filepath.Join(base, ev.Path)
}

// resolveRelative is the lightweight variant used by event types that
// only carry a path (no dirfd). Resolves relative paths against
// /proc/<pid>/cwd. Returns "" when the input is already absolute,
// empty, or readlink fails — caller leaves the path as-stashed in
// the empty case.
func resolveRelative(pid int, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return ""
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	if err != nil {
		return ""
	}
	return filepath.Join(link, path)
}

// resolveCwdRelative resolves a relative path against the tracee's
// cwd, with a four-tier fallback chain:
//  1. The tracee's own cached cwd (set at matchAndAdd time).
//  2. The parent's cached cwd (children inherit cwd from parent at
//     fork — the parent's snapshot is a correct stand-in).
//  3. /proc/<ppid>/cwd live readlink (parent process is more
//     durable than its short-lived child like `as`).
//  4. rootCwd — cilock's own cwd snapshotted at trace start. Tracees
//     inherit this from cilock at fork-exec; correct unless they
//     explicitly chdir. Last resort when a fast-fork-and-exit
//     cascade tore down /proc entries for the entire ancestor
//     chain before our readlinks landed.
//
// Returns the resolved absolute path, or path unchanged if already
// absolute or all four tiers fail.
func resolveCwdRelative(watched *watchedSet, pid, ppid uint32, path, rootCwd string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	cwd := watched.cwdFor(pid)
	if cwd == "" {
		cwd = watched.cwdFor(ppid)
	}
	if cwd == "" && ppid != 0 {
		if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", ppid)); err == nil {
			cwd = link
		}
	}
	if cwd == "" {
		cwd = rootCwd
	}
	if cwd == "" {
		return path
	}
	return filepath.Join(cwd, path)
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
	rootCwd := c.Dir
	if rootCwd == "" {
		// c.Dir empty means inherit cilock's own cwd.
		if link, err := os.Readlink("/proc/self/cwd"); err == nil {
			rootCwd = link
		}
	}

	// Userspace mirrors the watched set so userspace-side filtering
	// remains exact and so the cleanup AddWatchedPID calls keep the
	// in-kernel map in sync as new descendants are observed.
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
	type pendingHash struct {
		ev   *ebpf.OpenatEvent
		file *os.File // captured /proc/<pid>/fd/<fd>; nil = capture skipped (write-only/path-only) or failed
		stat os.FileInfo
	}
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
	openatCh := make(chan *pendingHash, 512)

	// V2: there is no per-close "fallback" channel. The hasher pool
	// runs HashOpenatEvent at openat-time for every read-capable
	// open — that result is the race-tight baseline and stays in
	// OpenedFiles forever. Read-tap may later upgrade to a stricter
	// kernel-context streaming hash when it completes the full file,
	// but if it doesn't, the baseline is what stands. No
	// post-close path-hash fallback — that would be a TOCTOU lie.

	stopCh := make(chan struct{})

	// Per-(pid, fd) → path map so write/security/close events can resolve
	// fd → path even when the process exits before dispatch. A reopen of
	// the same key overwrites the prior entry.
	//
	// Keyed by the TASK id, never the tgid, although records are filed by
	// tgid: threads of one process need not share an fd table (a thread
	// that calls unshare(CLONE_FILES) keeps its tgid), so a tgid key would
	// let one thread's fd 3 name another thread's file (#13338 review).
	type pidFdKey struct {
		PID uint32
		FD  int32
	}
	type openInfo struct {
		Path string
		EV   *ebpf.OpenatEvent
	}
	openPaths := make(map[pidFdKey]*openInfo)
	// Write-tap content is OFF (write chunks dropped in the loop below) and
	// the eBPF openat content-hash is skipped when fanotify is active —
	// fanotify (open-perm, hash-once) is the authoritative content source.
	// The openat path-hash is retained only as the no-fanotify fallback.
	openatHashDisabled := r.fanotifySession != nil

	var readTotal, matchedTotal, otherTotal atomic.Uint64
	// fallbackFailures: openat-time path-hash failures on the no-fanotify
	// fallback path (file gone / perm denied) → an honest nil-digest hole.
	var fallbackFailures atomic.Uint64
	// cacheReadsSkipped: read opens released without hashing because the path
	// classified as build-internal cache/temp (pctx.cacheMatcher).
	var cacheReadsSkipped atomic.Uint64
	// poolHashesDeferred: captured opens the pool did not hash because
	// fanotify already held the path's digest (see fanotifyHoldsDigest).
	var poolHashesDeferred atomic.Uint64
	// eventsRejected / execsRejected: events the kernel's ancestry filter
	// emitted whose ancestry never reached the userspace watched set, even
	// after they were held for their parent (eventAdmission). Counted so
	// the receipt says how many it lost instead of losing them silently.
	var eventsRejected, execsRejected atomic.Uint64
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

	var consumerWG sync.WaitGroup
	consumerWG.Add(1)
	go func() {
		defer consumerWG.Done()
		defer close(captureCh)

		// dispatch records one admitted event (see eventAdmission). It
		// reports false when the trace is stopping.
		dispatch := func(ev *ebpf.Event) bool {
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
					if resolved := resolveOpenatPath(ev.Openat); resolved != "" {
						ev.Openat.Path = resolved
					} else if ev.Openat.Dirfd == atFDCWD {
						ev.Openat.Path = resolveCwdRelative(watched,
							ev.Openat.PID, ev.Openat.PPID, ev.Openat.Path, rootCwd)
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
				if ev.Openat.FD >= 0 {
					// Remember (pid, fd) → path so later write/security/
					// close events can resolve fd → path even when the
					// process exits fast and /proc/<pid>/fd/<fd> is gone by
					// dispatch time. A reopen of the same (pid, fd) simply
					// overwrites the prior entry.
					k := pidFdKey{PID: ev.Openat.PID, FD: ev.Openat.FD}
					openPaths[k] = &openInfo{Path: ev.Openat.Path, EV: ev.Openat}
				}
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
				recordEBPFExecve(pctx, ev.Execve)
			case ev.FileOp != nil:
				otherTotal.Add(1)
				// Resolve relative Path/Path2 to absolute via the
				// tracee's cwd. Go's linker uses an atomic-rename
				// pattern: write "prog-go-tmp-umask", then
				// renameat2("prog-go-tmp-umask", "prog"). Both legs
				// arrive as relative paths and would otherwise be
				// keyed by the bare basename, causing classification
				// to fail on Stat from cilock's cwd. fchmodat,
				// unlinkat, and renameat2 all use the same struct.
				placeFileOpPaths(ev.FileOp, watched, rootCwd, resolveRelative)
				recordEBPFFileOp(pctx, ev.FileOp)
			case ev.Security != nil:
				otherTotal.Add(1)
				// Resolve any fd-bearing syscalls' paths from the
				// in-flight openPaths table so SyscallEvent.Path /
				// Detail can carry the human-meaningful target.
				secEv := ev.Security
				resolvedPaths := resolveSecurityFds(secEv, func(fd int32) string {
					if fd < 0 {
						return ""
					}
					oi, ok := openPaths[pidFdKey{PID: secEv.PID, FD: fd}]
					if !ok || oi == nil {
						return ""
					}
					return oi.Path
				})
				recordEBPFSecurity(pctx, secEv, resolvedPaths)
			case ev.Write != nil:
				otherTotal.Add(1)
				// Resolve fd → path from openPaths (the in-flight
				// (pid, fd) → openat info table). Falls back to
				// /proc/<pid>/fd/<fd> readlink ONLY if openPaths
				// doesn't have it (e.g., a short-lived process
				// that wrote before we saw its openat event).
				// Without this lookup, fast-exiting writers like
				// gcc lose their writes because /proc/<pid> is gone
				// by the time we resolve.
				var writePath string
				if oi := openPaths[pidFdKey{PID: ev.Write.PID, FD: ev.Write.FD}]; oi != nil {
					writePath = oi.Path
				}
				recordEBPFWrite(pctx, ev.Write, writePath)
			case ev.Net != nil:
				otherTotal.Add(1)
				recordEBPFNet(pctx, ev.Net)
			}
			return true
		}
		procRoot := ""
		if hostPidNamespace(watched.rootParent) {
			procRoot = "/proc"
		}
		adm := newEventAdmission(watched, procRoot)
		defer func() {
			adm.rejectHeld() // a stopped trace never replays what it held
			eventsRejected.Add(adm.rejected)
			execsRejected.Add(adm.execsRejected)
		}()
		for ev := range evCh {
			readTotal.Add(1)
			if !adm.admit(ev, dispatch) {
				return
			}
		}
		adm.flush(dispatch)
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
	var captureWG sync.WaitGroup
	var captureAttempts, captureSucceeded, captureIdentityRefused atomic.Uint64
	for i := 0; i < captureWorkers; i++ {
		captureWG.Add(1)
		go func() {
			defer captureWG.Done()
			for ph := range captureCh {
				ev := ph.ev
				// Only capture for read-capable opens with a valid
				// fd. Failed openats (fd<0), write-only, and O_PATH
				// pass through with file=nil — the hasher handles
				// those without needing a held fd.
				if ev.FD >= 0 && !ev.IsWriteOnly() && !ev.IsPathOnly() {
					captureAttempts.Add(1)
					if f, err := ebpf.CaptureFileForLaterHash(ev.PID, ev.FD); err == nil && f != nil {
						// The tracee may have closed this fd and opened
						// another file on the same number since the openat
						// returned. A descriptor the kernel record does not
						// identify is released, and the hasher falls back to
						// the path as for a failed capture: the path's
						// content, or nothing, never another file's.
						if !ebpf.CapturedIsOpened(ev, f) {
							_ = f.Close()
							captureIdentityRefused.Add(1)
						} else {
							ph.file = f
							if st, ferr := f.Stat(); ferr == nil {
								ph.stat = st
							}
							captureSucceeded.Add(1)
						}
					}
				}
				select {
				case openatCh <- ph:
				case <-stopCh:
					if ph.file != nil {
						_ = ph.file.Close()
					}
					return
				}
			}
		}()
	}
	// Close openatCh once the capture pool drains (after captureCh
	// is closed by the consumer's defer).
	go func() {
		captureWG.Wait()
		close(openatCh)
	}()

	// Hasher pool: parallel hashing of files referenced by openat
	// events. V2 attestation-correctness pivot: every openat (except
	// write-only / O_PATH) gets an immediate race-tight path-hash
	// via /proc/<pid>/fd/<fd>. Read-tap may later upgrade to a
	// kernel-context streaming hash via finalizeReadTap; if it
	// doesn't, the openat-time path-hash is the authoritative
	// digest. No post-close fallback — TOCTOU is a lie.
	var hashedTotal, suspectTotal, errorTotal atomic.Uint64
	var hasherWG sync.WaitGroup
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
	for i := 0; i < hashWorkers; i++ {
		hasherWG.Add(1)
		go func() {
			defer hasherWG.Done()
			for ph := range openatCh {
				ev := ph.ev
				if watched.addAndReturnNew(ev.PID, ev.PPID) {
					_ = consumer.AddWatchedPID(ev.PID)
				}
				// Filter: fd<0 = openat syscall failed in the tracee
				// (ENOENT, EACCES, etc.). Nothing was opened; recording
				// it as a nil-digest entry would be a lie.
				if ev.FD < 0 {
					if ph.file != nil {
						_ = ph.file.Close()
					}
					continue
				}
				if ev.IsWriteOnly() || ev.IsPathOnly() {
					recordEBPFOpenatNoHash(pctx, ev)
					if ph.file != nil {
						_ = ph.file.Close()
					}
					continue
				}
				// Build-internal cache/temp reads (Go module cache,
				// GOCACHE, /tmp scratch) are content-addressed storage
				// pinned by lockfiles, not meaningful materials. Skip
				// hashing them: on a cold build they are the bulk of
				// opens, and they churn (created/renamed in ms) so the
				// path-hash fallback racemost often FAILS — those
				// failures otherwise inflate fallbackHashFailures /
				// hashFailureSilentDrops and break --require-zero-drops.
				// We do NOT record an open for them (no nil-digest gap).
				if pctx.cacheMatcher != nil && pctx.cacheMatcher.Matches(ev.Path) {
					cacheReadsSkipped.Add(1)
					if ph.file != nil {
						_ = ph.file.Close()
					}
					continue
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
				if openatHashDisabled && ph.file == nil {
					if s, e := os.Lstat(ev.Path); e != nil || !s.Mode().IsRegular() {
						continue
					}
					recordEBPFOpenat(pctx, ev, ebpf.HashResult{
						Path:   ev.Path,
						Status: ebpf.TOCTOUError,
						Reason: "fanotify-authoritative: eBPF openat content hash skipped (no captured fd)",
					})
					continue
				}
				// fanotify hashed this path at open-permission time, before
				// the tracee's open returned, and its digest overwrites
				// anything hashed here at merge. Hashing it again is the
				// cost that dominated a traced C build (72% of CPU, see
				// pool_hash_skip_linux_test.go). Record the open for the
				// merge to fill, as the no-fd branch does, and release the
				// captured fd. A path fanotify does not hold falls through
				// and is hashed here, as before.
				if openatHashDisabled && fanotifyHoldsDigest(fanHolder, ev.Path) {
					if ph.file != nil {
						_ = ph.file.Close()
					}
					poolHashesDeferred.Add(1)
					recordEBPFOpenat(pctx, ev, fanotifyAuthoritativeResult(ev.Path))
					continue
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
					// and otherwise hashes the path, so a refused capture is
					// never hashed through the reopened fd.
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
						continue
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
		}()
	}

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
	// Disable the kernel-side filter first so no new events are generated,
	// flush so userspace drains what is left, then read the drop counters
	// BEFORE closing the consumer (Close releases the underlying maps). Every
	// failure on that path is kept in collectorErr (#12494).
	oDrops, rDrops, collectorErr := shutdownCollector(consumer, &drainRequested, consumerWG.Wait)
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
	hasherWG.Wait()
	close(stopCh) // nothing is left to unblock; releases the reader's select for good measure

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
	pctx.mu.Lock()
	r.execCmdlinesUnread = pctx.execCmdlinesUnread
	r.execCmdlinesTruncated = pctx.execCmdlinesTruncated
	r.ebpfNamesMismatched = pctx.ebpfNamesMismatched
	r.ebpfNamesUnverified = pctx.ebpfNamesUnverified
	r.ebpfNamesCheckedLate = pctx.ebpfNamesCheckedLate
	pctx.mu.Unlock()
	r.poolHashesDeferred = poolHashesDeferred.Load()
	r.eventsRejected = eventsRejected.Load()
	r.execsRejected = execsRejected.Load()
	if n := eventsRejected.Load(); n > 0 {
		fmt.Fprintf(os.Stderr, "cilock-ebpf: %d events (%d execs) discarded by the userspace watched set\n", n, execsRejected.Load())
	}
	r.fallbackHashFailures = fallbackFailures.Load()
	r.hashSilentByDigest = hashSilentByDigest.Load()
	r.hashSilentByDedup = hashSilentByDedup.Load()
	r.cacheReadsSkipped = cacheReadsSkipped.Load()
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

	_ = consumer.Close()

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
			}
			// Either equal (no-op) or different (kept first). Do not overwrite.
			break
		}
		procInfo.OpenedFiles[res.Path] = res.Digest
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
		alreadyRecorded := false
		for _, u := range procInfo.UnhashedOpens {
			if u.Path == res.Path {
				alreadyRecorded = true
				break
			}
		}
		if alreadyRecorded {
			outcome = recordOutcomeSilentByDedup
		} else {
			procInfo.UnhashedOpens = append(procInfo.UnhashedOpens, UnhashedOpen{
				Path:   res.Path,
				Reason: res.Reason,
			})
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

	// Write-intent: an openat with O_WRONLY/O_RDWR + O_CREAT/O_TRUNC
	// is a strong signal the tracee will write to this fd. The sys_write
	// kprobe may not fire for the actual write (gcc/ld + many other
	// tools mmap the output and write via memory stores, never going
	// through write(2)), so record the OPEN as a synthetic write event
	// here. Without this, products written via mmap disappear from the
	// trace.
	if !ev.IsPathOnly() && isWriteIntentFlags(ev.Flags) {
		if procInfo.FileOps == nil {
			procInfo.FileOps = &FileActivity{}
		}
		// Dedup against any sys_write events for the same path that
		// might have fired before/after.
		alreadyRecorded := false
		for _, w := range procInfo.FileOps.Writes {
			if w.Path == ev.Path {
				alreadyRecorded = true
				break
			}
		}
		if !alreadyRecorded {
			procInfo.FileOps.Writes = append(procInfo.FileOps.Writes, FileWrite{
				Path:      ev.Path,
				Bytes:     0, // unknown at open time; mmap writers never tell us
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			})
		}
	}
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
	pctx.mu.Lock()
	defer pctx.mu.Unlock()

	procInfo := pctx.recordForExec(processOf(ev.PID, ev.TGID))
	procInfo.ParentPID = int(ev.PPID)
	if ev.Comm != "" {
		procInfo.Comm = ev.Comm
	}
	switch {
	case ev.ArgvUnread:
		pctx.execCmdlinesUnread++
	default:
		procInfo.Cmdline = procCmdline(string(ev.Argv))
		if ev.ArgvTruncated {
			pctx.execCmdlinesTruncated++
		}
	}

	// Every execve replaces the pid's image, so digests a previous event on
	// this pid recorded describe an image that is gone. Reset them, as the
	// ptrace backend does per SYS_EXECVE, so a record describes the pid's
	// latest exec rather than accumulating across execs.
	procInfo.setExeDigest(nil, "", "")
	// Program and its digest are cleared as a PAIR. Clearing only the digest
	// would leave the previous exec's pathname standing beside no digest, and
	// then beside the next digest computed — the split this pairing exists to
	// prevent.
	procInfo.setProgram("", nil)

	// Hash the file the syscall caller named. This is ProgramDigest: the
	// bytes at the pathname at the moment we opened it. It is NOT the
	// mapped image; that comes from /proc/<pid>/exe in enrichFromProc.
	if ev.Filename != "" {
		// Paired: the path the caller named and the bytes at that path. A
		// failed hash leaves the digest nil rather than leaving a digest of
		// something else beside the name. The ExeDigest fallback that used to
		// live here is now the labelled downgrade below: assigning a path
		// hash to ExeDigest without saying so is the exact confusion
		// ExeDigestSource exists to end.
		d, _ := pctx.digestForPath(ev.Filename)
		procInfo.setProgram(ev.Filename, d)
	}

	// /proc enrichment for the actually-loaded binary + environ + cmdline.
	// Best-effort: for sub-millisecond processes (Go's compile/asm
	// subprocs) /proc may already be gone.
	enrichFromProc(pctx, procInfo)

	// The only digest this backend can stand behind is of the pathname the
	// caller named. Publish it as ExeDigest so consumers that predate
	// ExeDigestSource keep seeing a value, but LABEL it, and say WHY it is
	// not the mapped image: a verifier comparing ExeDigest against an image
	// allowlist must be able to refuse a path hash, because the path's bytes
	// can differ from the image the kernel mapped (the file can be replaced
	// between exec and our open; a symlink can be retargeted).
	//
	// The downgrade is unconditional here, not a fallback for a read that
	// failed. It is a property of where the event comes from — a syscall-
	// entry kprobe with no kernel identity in it — so it holds even when
	// /proc/<pid>/exe is perfectly readable. Recording the reason is what
	// keeps this distinguishable from a producer that simply never populated
	// the field.
	if procInfo.ExeDigest == nil && procInfo.ProgramDigest != nil {
		procInfo.setExeDigest(procInfo.ProgramDigest, ExeDigestSourcePathHash, ExeDigestDowngradeNotKernelBound)
	}
}

// fanotifyDigestHolder is what the hasher pool asks before hashing an open
// itself: the fanotify handler, when a session is active.
type fanotifyDigestHolder interface {
	HasDigest(path string) bool
}

// fanotifyHoldsDigest reports whether fanotify already holds an open-time
// digest for path. With no session it is always false, so the pool hashes.
func fanotifyHoldsDigest(h fanotifyDigestHolder, path string) bool {
	return h != nil && h.HasDigest(path)
}

// fanotifyAuthoritativeResult is the record for an open the pool left to
// fanotify: an UnhashedOpen naming fanotify, which mergeFanotifyDigests
// promotes to an OpenedFiles entry carrying fanotify's digest.
func fanotifyAuthoritativeResult(path string) ebpf.HashResult {
	return ebpf.HashResult{
		Path:   path,
		Status: ebpf.TOCTOUError,
		Reason: "fanotify-authoritative: eBPF openat content hash skipped (fanotify holds the digest)",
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

// ebpfVerifyNames switches the kernel-identity check on. Tests turn it off to
// show the race tests can fail; production never does.
var ebpfVerifyNames = true

// recordEBPFFileOp handles EVT_UNLINKAT, EVT_RENAMEAT, EVT_FCHMODAT at the
// syscall's return. Mirrors the ptrace handlers in tracing_linux.go and the
// same rule (#13423): a name read out of the tracee's memory is recorded only
// when the kernel is known to have acted on it. ev.Path and ev.Path2 are the
// user strings made absolute against the tracee's cwd; ev.Ident is what the
// kernel's own walk resolved (parent inode identity and last component). A
// refused call records nothing. A name whose parent and component agree with
// the identity is recorded; one that disagrees is a race, counted and not
// recorded; one with no identity to check (the hook is not attached, or its
// stash was full) is counted unverified and not recorded either: a counter
// does not make an unchecked name evidence.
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
	if ebpfVerifyNames {
		if !ev.IdentOK {
			pctx.ebpfNamesUnverified++
			return
		}
		ok, checked := nameCheckIdent(ev.Path, ev.Ident.OldDirDev, ev.Ident.OldDirIno, ev.Ident.OldName)
		if ok && ev.Op == ebpf.EVT_RENAMEAT {
			ok, checked = nameCheckIdent(ev.Path2, ev.Ident.NewDirDev, ev.Ident.NewDirIno, ev.Ident.NewName)
		}
		if !ok && checked && ev.Op == ebpf.EVT_FCHMODAT {
			// chmod follows a last symlink, and security_path_chmod names the
			// target's dentry: chmod("link") reaches "real" (review round 6
			// on #13510). The name is the link's target when that matches the
			// kernel; a link that does not resolve to it is not checkable.
			if real, err := filepath.EvalSymlinks(ev.Path); err == nil && real != ev.Path {
				if ok, checked = nameCheckIdent(real, ev.Ident.OldDirDev, ev.Ident.OldDirIno, ev.Ident.OldName); ok {
					ev.Path = real
				}
			} else if fi, err := os.Lstat(ev.Path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
				checked = false
			}
		}
		if !ok && checked && isMountRoot(ev.Path) {
			// A mount root's dentry is the mounted tree's root, whose parent
			// and name are the source's, not the mount point's: chmod of a
			// bind mount at /work/view reports /src/tree (review round 9 on
			// #13510). Nothing contradicts the kernel; it is not checkable.
			checked = false
		}
		if !checked {
			// The parent is gone by now, the last link cannot be followed, or
			// the path is a mount root: nothing says the name was rewritten.
			pctx.ebpfNamesUnverified++
			return
		}
		if !ok {
			// A mismatch is not evidence of a rewrite: the parent was stat'ed
			// after the call, and an ordinary unlink, rename of the directory
			// and mkdir of a new one before this event is consumed mismatches
			// just the same (review round 10 on #13510). Not recorded, counted
			// unproven, no tamper claim; a race verdict needs the name bound in
			// the kernel (#13623).
			pctx.ebpfNamesMismatched++
			pctx.noteNameEvent(processOf(ev.PID, ev.TGID), ebpfFileOpName(ev.Op),
				fmt.Sprintf("unproven: the path read at syscall entry (%q%s) does not match the kernel's identity (%q in directory %d:%d) as checked after the call; not recorded",
					ev.Path, renameSuffix(ev), ev.Ident.OldName, ev.Ident.OldDirDev, ev.Ident.OldDirIno))
			return
		}
		// The parent was compared by a stat made now, after the call: a
		// tracee that swaps directories before this event is consumed can
		// make a wrong name pass (review round 3 on #13510). Kept, declared,
		// until #13623 binds the name in the kernel.
		pctx.ebpfNamesCheckedLate++
		ev.Path = kernelPathName(ev.Path)
		if ev.Op == ebpf.EVT_RENAMEAT {
			ev.Path2 = kernelPathName(ev.Path2)
		}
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
	}
}

func ebpfFileOpName(op uint32) string {
	switch op {
	case ebpf.EVT_UNLINKAT:
		return "unlink"
	case ebpf.EVT_RENAMEAT:
		return "rename"
	case ebpf.EVT_FCHMODAT:
		return "chmod"
	}
	return "fileop"
}

func renameSuffix(ev *ebpf.FileOpEvent) string {
	if ev.Op != ebpf.EVT_RENAMEAT {
		return ""
	}
	return fmt.Sprintf(" to %q", ev.Path2)
}

// placeFileOpPaths makes a file op's relative paths absolute. The event has
// no dirfd, so joining with the process's cwd (resolve) is only a guess: a
// rename into a destination descriptor for /out from a process in /work is
// not /work/b (review round 7 on #13510). With the kernel's identity, the cwd
// join is kept only when its parent IS the kernel's directory; otherwise the
// path stays relative and placeRelativeFileOp places it by identity or leaves
// it unplaced, which recordEBPFFileOp counts as unverified, never as a race.
func placeFileOpPaths(ev *ebpf.FileOpEvent, watched *watchedSet, rootCwd string, resolve func(pid int, path string) string) {
	place := func(path string, dirDev uint32, dirIno uint64, name string) string {
		if path == "" || filepath.IsAbs(path) {
			return path
		}
		cand := resolve(int(ev.PID), path)
		if cand == "" {
			return path
		}
		if !ev.IdentOK || nameMatchesIdent(cand, dirDev, dirIno, name) {
			return cand
		}
		// chmod follows a last symlink: chmod("link") reaches "real"
		// (review round 8 on #13510).
		if ev.Op == ebpf.EVT_FCHMODAT {
			if real, err := filepath.EvalSymlinks(cand); err == nil && nameMatchesIdent(real, dirDev, dirIno, name) {
				return real
			}
		}
		return path
	}
	ev.Path = place(ev.Path, ev.Ident.OldDirDev, ev.Ident.OldDirIno, ev.Ident.OldName)
	if ev.Op == ebpf.EVT_RENAMEAT {
		ev.Path2 = place(ev.Path2, ev.Ident.NewDirDev, ev.Ident.NewDirIno, ev.Ident.NewName)
	} else if p := resolve(int(ev.PID), ev.Path2); p != "" {
		ev.Path2 = p
	}
	placeRelativeFileOp(ev, watched, rootCwd)
}

// placeRelativeFileOp places a file op path that is still relative because
// the process exited before its /proc/<pid>/cwd could be read (#13337: `cd
// src/main && mv a b` stayed "a" -> "b"). The kernel's dentry identity names
// the directory it acted in, so each candidate base (the process's and its
// parent's cached cwd, the parent's live cwd, the root's, every cwd the trace
// has cached) is tried and kept only when the joined path's parent IS that
// directory (nameMatchesIdent). Without an identity nothing is placed, and
// the record is left to the name check as before.
func placeRelativeFileOp(ev *ebpf.FileOpEvent, watched *watchedSet, rootCwd string) {
	if !ev.IdentOK || (filepath.IsAbs(ev.Path) && (ev.Op != ebpf.EVT_RENAMEAT || filepath.IsAbs(ev.Path2))) {
		return
	}
	bases := make([]string, 0, 8)
	if watched != nil {
		bases = append(bases, watched.cwdFor(ev.PID), watched.cwdFor(ev.PPID))
	}
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", ev.PPID)); err == nil {
		bases = append(bases, link)
	}
	bases = append(bases, rootCwd)
	if watched != nil {
		bases = append(bases, watched.cwds()...)
	}
	// One budget for the whole event: both rename endpoints, every base.
	budget := findDirByIdentLimit
	if p := placeRelativeByIdent(ev.Path, ev.Ident.OldDirDev, ev.Ident.OldDirIno, ev.Ident.OldName, bases, &budget); p != "" {
		ev.Path = p
	}
	if ev.Op == ebpf.EVT_RENAMEAT {
		if p := placeRelativeByIdent(ev.Path2, ev.Ident.NewDirDev, ev.Ident.NewDirIno, ev.Ident.NewName, bases, &budget); p != "" {
			ev.Path2 = p
		}
	}
}

// placeRelativeByIdent returns the first base/rel whose parent directory is
// (dirDev, dirIno) and whose last component is name, or "" when none is.
// An absolute rel is not placed. Bases are tried in the order given, so the
// same inputs always place the same path: two bind-mounted views of one tree
// both reach the kernel's directory, and the first base in order wins, never
// whichever a map happened to yield first (review of #13511). budget is the
// directory entries the identity search may still read, shared across calls.
func placeRelativeByIdent(rel string, dirDev uint32, dirIno uint64, name string, bases []string, budget *int) string {
	if rel == "" || filepath.IsAbs(rel) {
		return ""
	}
	seen := make(map[string]bool, len(bases))
	ordered := make([]string, 0, len(bases))
	for _, b := range bases {
		if b == "" || !filepath.IsAbs(b) || seen[b] {
			continue
		}
		seen[b] = true
		ordered = append(ordered, b)
		if cand := filepath.Join(b, rel); nameMatchesIdent(cand, dirDev, dirIno, name) {
			return cand
		}
	}
	// No base is the directory itself (a `cd` after the cwd was cached):
	// find the kernel's directory by identity under the bases. Only the
	// last component comes from the user string, and only if it is the
	// kernel's.
	if filepath.Base(rel) != name {
		return ""
	}
	for _, b := range ordered {
		if dir := findDirByIdent(b, dirDev, dirIno, budget); dir != "" {
			return filepath.Join(dir, name)
		}
	}
	return ""
}

// findDirByIdentLimit bounds the directory entries one event's searches read.
const findDirByIdentLimit = 20000

// findDirByIdentBatch is how many entries one ReadDir call reads, so a wide
// directory is read only as far as the budget reaches.
const findDirByIdentBatch = 256

// findDirByIdent walks root breadth-first, not following symlinks, for the
// directory whose (dev, ino) is the kernel's, and returns its path or "".
// Every entry read spends one unit of budget, and the walk stops when it is
// spent, so neither a wide directory nor a deep queue outlives it: the queue
// only ever holds directories whose entries were paid for.
func findDirByIdent(root string, dirDev uint32, dirIno uint64, budget *int) string {
	queue := []string{root}
	for len(queue) > 0 && *budget > 0 {
		d := queue[0]
		queue = queue[1:]
		var st unix.Stat_t
		if err := unix.Lstat(d, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
			continue
		}
		dev := uint64(st.Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
		if st.Ino == dirIno && unix.Major(dev)<<20|unix.Minor(dev) == dirDev {
			return d
		}
		// O_DIRECTORY|O_NOFOLLOW: the tracee can swap d for a FIFO after
		// the Lstat above, and a plain open of a FIFO blocks for a writer,
		// stopping event consumption (review round 3 on #13510). This
		// refuses anything that is not a directory without opening it.
		f, err := openSearchDir(d)
		if err != nil {
			continue
		}
		// Children are queued in name order, not the filesystem's, so two
		// views of the kernel's directory under one base (bind mounts) are
		// always found in the same order (review round 4 on #13510).
		var children []string
		for *budget > 0 {
			n := min(findDirByIdentBatch, *budget)
			entries, err := f.ReadDir(n)
			*budget -= len(entries)
			for _, e := range entries {
				if e.IsDir() {
					children = append(children, e.Name())
				}
			}
			if err != nil || len(entries) < n {
				break
			}
		}
		_ = f.Close()
		sort.Strings(children)
		for _, c := range children {
			queue = append(queue, filepath.Join(d, c))
		}
	}
	return ""
}

// openSearchDir opens d for reading its entries only if it is a directory
// reached without a final symlink; anything else is refused without being
// opened, so a FIFO cannot block the caller.
func openSearchDir(d string) (*os.File, error) {
	fd, err := unix.Open(d, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), d), nil
}

// isMountRoot reports whether path (following links) is the root of a mount.
func isMountRoot(path string) bool {
	var st unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, path, 0, unix.STATX_BASIC_STATS, &st); err != nil {
		return false
	}
	return st.Attributes_mask&unix.STATX_ATTR_MOUNT_ROOT != 0 && st.Attributes&unix.STATX_ATTR_MOUNT_ROOT != 0
}

// splitKernelPath splits abs into the parent the kernel walks and the last
// component it acts on, without cleaning: "/work/link/../f" has the parent
// "/work/link/..", which the kernel (and stat) resolves through the link
// before "..", not the lexical "/work" (review round 8 on #13510). A last
// component of "." or ".." is not a name a rename, unlink or chmod acts on
// by name.
func splitKernelPath(abs string) (parent, name string, ok bool) {
	t := strings.TrimRight(abs, "/")
	i := strings.LastIndex(t, "/")
	if i < 0 {
		return "", "", false
	}
	parent, name = t[:i], t[i+1:]
	if parent == "" {
		parent = "/"
	}
	if name == "" || name == "." || name == ".." {
		return "", "", false
	}
	return parent, name, true
}

// kernelPathName is abs with its parent resolved the way the kernel walked
// it, when the parent has a ".." the lexical form would misplace; otherwise
// abs unchanged.
func kernelPathName(abs string) string {
	parent, name, ok := splitKernelPath(abs)
	if !ok || !hasDotDot(parent) {
		return abs
	}
	real, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return abs
	}
	return filepath.Join(real, name)
}

// nameMatchesIdent reports whether abs, the tracer's resolution of the user
// string, names the object the kernel acted on: its parent directory is the
// inode (dev, ino) the kernel saw and its last component is the name the
// kernel saw. The parent is stat'ed now, after the fact; a directory renamed
// or removed since reads as a mismatch, which errs toward not recording.
// s_dev in the kernel and st_dev in stat(2) are the same encoding.
func nameMatchesIdent(abs string, dirDev uint32, dirIno uint64, name string) bool {
	match, _ := nameCheckIdent(abs, dirDev, dirIno, name)
	return match
}

// nameCheckIdent is nameMatchesIdent that also says whether the check could be
// made: a parent that cannot be stat'ed now (removed after the call) is no
// evidence either way, and is not a race (review round 4 on #13510).
func nameCheckIdent(abs string, dirDev uint32, dirIno uint64, name string) (match, checked bool) {
	if name == "" {
		return false, true
	}
	if abs == "" || !filepath.IsAbs(abs) {
		// Never placed (the process left before its cwd could be read, and
		// the identity search found nothing in budget): nothing contradicts
		// the kernel, so it is unverified, not a race (review round 5 on
		// #13510).
		return false, false
	}
	parent, last, ok := splitKernelPath(abs)
	if !ok {
		return false, false
	}
	if last != name {
		return false, true
	}
	var st unix.Stat_t
	if err := unix.Stat(parent, &st); err != nil {
		return false, false
	}
	// s_dev is the kernel's MKDEV encoding (major<<20 | minor); st_dev is
	// glibc's. Compare the way hasher.go does for the open identity.
	dev := uint64(st.Dev) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
	return st.Ino == dirIno && unix.Major(dev)<<20|unix.Minor(dev) == dirDev, true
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

// resolveSecurityFds looks up the file paths the security event's fd
// args reference. The lookup closure is supplied by the dispatcher
// (which holds openPaths in scope); done at dispatch time because
// the fd may be closed by the time recordEBPFSecurity runs.
func resolveSecurityFds(
	ev *ebpf.SecurityEvent,
	lookup func(fd int32) string,
) fdResolvedPaths {
	if ev == nil || lookup == nil {
		return fdResolvedPaths{}
	}
	const (
		secCopyFileRange = 113
		secSplice        = 114
		secSendfile      = 115
		secMmap          = 116
	)
	switch ev.SyscallNr {
	case secMmap:
		// Args layout: a0=prot, a1=flags, a2=fd
		if len(ev.Args) >= 3 {
			return fdResolvedPaths{Primary: lookup(int32(ev.Args[2]))}
		}
	case secCopyFileRange:
		// Args: a0=fd_in, a1=fd_out
		if len(ev.Args) >= 2 {
			return fdResolvedPaths{
				Primary:   lookup(int32(ev.Args[0])),
				Secondary: lookup(int32(ev.Args[1])),
			}
		}
	case secSplice:
		// Args: a0=fd_in, a2=fd_out
		if len(ev.Args) >= 3 {
			return fdResolvedPaths{
				Primary:   lookup(int32(ev.Args[0])),
				Secondary: lookup(int32(ev.Args[2])),
			}
		}
	case secSendfile:
		// Args: a0=out_fd, a1=in_fd (kernel API order)
		if len(ev.Args) >= 2 {
			return fdResolvedPaths{
				Primary:   lookup(int32(ev.Args[1])), // source (in_fd)
				Secondary: lookup(int32(ev.Args[0])), // destination (out_fd)
			}
		}
	}
	return fdResolvedPaths{}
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

// recordEBPFWrite handles EVT_WRITE events. Mirrors the SYS_WRITE/
// SYS_PWRITE64 ptrace handler: resolve fd → path, skip stdio +
// pipes + sockets, record (path, bytes) to fileOps.writes.
//
// preResolvedPath is the path the dispatcher looked up from its
// (pid, fd) → openat info map. Empty if the dispatcher couldn't
// resolve — we fall back to /proc/<pid>/fd/<fd> readlink. The
// caller's lookup is preferred because /proc disappears when the
// process exits, which is common for fast writers (gcc, javac, etc.)
// that complete before our async event handler runs.
func recordEBPFWrite(pctx *ptraceContext, ev *ebpf.WriteEvent, preResolvedPath string) {
	if ev.FD <= 2 || ev.Bytes == 0 {
		return // stdio writes are noise; zero-byte writes are no-ops
	}
	path := preResolvedPath
	if path == "" {
		path = resolveProcFD(int(ev.PID), int(ev.FD))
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
	})
}

// resolveProcFD reads /proc/<pid>/fd/<fd> symlink to resolve the fd
// to a filesystem path. Returns "" if /proc is gone or the fd is
// closed.
func resolveProcFD(pid, fd int) string {
	target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if err != nil {
		return ""
	}
	return target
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
		// DNS heuristic: any connect to port 53.
		if ev.Op == ebpf.EVT_CONNECT && conn.Port == 53 {
			procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
				ServerAddress: conn.Address,
				ServerPort:    conn.Port,
			})
		}
	case ebpf.EVT_DNS_QUERY:
		// udp_sendmsg to port 53/5353. Authoritative DNS signal —
		// catches both connected and unconnected UDP sends, where the
		// connect-based heuristic above misses unconnected sendto/
		// sendmsg patterns (which is how glibc's resolver actually
		// queries).
		conn := parseSockaddrEBPF(ev.Family, ev.Addr[:], "dns_query")
		procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
			ServerAddress: conn.Address,
			ServerPort:    conn.Port,
		})
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "dns_query",
			Detail:    fmt.Sprintf("UDP DNS to %s:%d — query payload not parsed (QNAME capture is V2 phase 6 follow-on)", conn.Address, conn.Port),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})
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
			procInfo.Cmdline = procCmdline(string(data))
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

	// NO mapped-image read here. The eBPF backend cannot prove the BOUND
	// property, so under the rule in exec_binding_linux.go it does not get to
	// claim the label.
	//
	// Its execve event comes from a syscall-ENTRY kprobe
	// (SEC("kprobe/__x64_sys_execve"), ebpf/bpf/openat_kprobe.bpf.c), fired
	// before the kernel has resolved, opened or mapped anything. So
	// ebpf.ExecveEvent carries the caller's pathname STRING and nothing else
	// — no device, no inode, no kernel identity of any kind. Every comparand
	// available by the time the event is drained is therefore a fresh
	// observation of a mutable pathname, and a tracee that replaces that path
	// and execs again before the drain makes the observation agree with
	// /proc/<pid>/exe while describing a DIFFERENT image. A userspace exec
	// counter cannot close it either: it counts events already DRAINED, so a
	// queued exec is invisible to it (Codex review of judge#9045, round 3).
	//
	// Fixing this properly means capturing the executed inode IN THE KERNEL
	// at exec — a kretprobe on sys_execve reading current->mm->exe_file,
	// carried in the event beside the filename — and then comparing against a
	// value the tracee could not have changed after the fact. Until the event
	// carries it, the honest record here is the path hash, labelled, with the
	// reason stated.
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
		if resolved, err := os.Readlink(exePath); err == nil {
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
}

func newWatchedSet(root int, rootParent uint32) *watchedSet {
	return &watchedSet{
		pid:        map[uint32]bool{uint32(root): true}, //nolint:gosec // G115: pid fits in u32 by Linux convention
		rootParent: rootParent,
		cwd:        map[uint32]string{},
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
func (w *watchedSet) matchAndAdd(pid, tgid, ppid uint32) bool {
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
	// New descendant — snapshot /proc/<pid>/cwd while it's still alive.
	// Fast-exit processes (cc1, ld, etc.) take their /proc entry with
	// them; reading cwd later returns ENOENT. Captured here so relative
	// openat paths resolve correctly even after the tracee dies.
	//
	// Fallback: when /proc/<pid>/cwd is already gone (sub-millisecond
	// exec+exit, e.g. gcc's `as` invocation), inherit cwd from the
	// parent's cached snapshot. Children inherit cwd from their parent
	// on fork; the parent's cached cwd is a correct stand-in.
	var cwd string
	if link, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid)); err == nil {
		cwd = link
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
	w.mu.Unlock()
	return true
}

// cwdFor returns the cached cwd for pid (snapshotted at first-seen
// time), or "" if we don't have it. Lookups are reads — fine under
// contention; matchAndAdd is the only writer.
func (w *watchedSet) cwdFor(pid uint32) string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.cwd[pid]
}

// cwds returns every cwd the set has cached, sorted.
func (w *watchedSet) cwds() []string {
	w.mu.RLock()
	defer w.mu.RUnlock()
	seen := make(map[string]bool, len(w.cwd))
	out := make([]string, 0, len(w.cwd))
	for _, c := range w.cwd {
		if c != "" && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

// addAndReturnNew adds (pid, ppid) to the watched set and returns
// true if pid was newly added. Callers use the return value to push
// only NEW pids into the BPF watched_pids map, avoiding repeated map
// updates for already-watched pids.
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
