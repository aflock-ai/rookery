// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"context"
	"crypto"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

// EnvVarFanotify selects the fanotify integrity gate. Values:
//   - "" (unset): DEFAULT — same as "auto" (enable if available).
//     fanotify is the authoritative, synchronous content-hash source
//     that closes the eBPF write-tap gap on kernels where the CO-RE
//     object (or its host-rebuilt variant) mis-hashes writes — e.g.
//     GitHub's Azure 6.17 runner, where the eBPF tap silently dropped
//     every product digest and shipped an empty product tree. Defaulting
//     it ON means correct product capture out of the box.
//   - "auto": enable if Probe succeeds; otherwise continue without it and
//     report the reason (fanotifyOutcome), which runCmd prints and records
//     as a summary.coverage gap. Never silent.
//   - "1" / "on": REQUIRE fanotify; error if Probe fails
//   - "0" / "off" / "off-explicit": explicitly disable (BPF-only)
const EnvVarFanotify = "CILOCK_FANOTIFY"

// fanotifySession bundles the running Handler and its goroutine so
// the trace path can stop + harvest digests cleanly at end-of-trace.
type fanotifySession struct {
	h      *fanotify.Handler
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// leaveNS moves the arming thread out of the build's mount namespace.
	leaveNS func() error
	// closeWatch is the eBPF tracer's record of who closed each written
	// file (ebpf.CloseWatch); nil without one (ptrace, or a kernel where
	// fentry/__fput would not attach). stop reads it and closes it.
	closeWatch closeRecorder
	// closeWrites is the handler's close-write records, read by stop.
	closeWrites []closeWriteRecord
	// lineage is the eBPF tracer's fork-lineage reader the handler admits
	// senders by (setBuildLineage); nil under ptrace, whose lineage the
	// handler reads from TracerPid. stop closes it.
	lineage *ebpf.LineageReader
	// exited is what stop decided about close-writes whose closer had
	// exited before the handler read them.
	exited exitedCloserResult
	// order is the handler's open and close-write order, set by stop for
	// mergeFanotifyDigests.
	order *fanotifyOrder
}

// exitedCloserResult is the attribution of exited closers for one run (see
// fanotify.Handler.AttributeExitedClosers).
type exitedCloserResult struct {
	// attributed and foreign count the closes decided each way; foreignPaths
	// names the foreign ones.
	attributed, foreign uint64
	// unread counts the foreign ones (every one: the record shows only the
	// build's closers, never that one was outside it);
	// unrecorded counts exited closes the handler could not hold (the
	// digest cap): never decided either way.
	unread, unrecorded uint64
	foreignPaths       []string
	foreignPids        []int
	// off names why no exited closer could be attributed ("" when it could).
	off string
}

// Why no exited closer could be attributed, as exitedCloserResult.off says.
const (
	closerRecordAbsent   = "no-closer-record"       // fentry/__fput would not attach, or no tracer kept a record
	closerRecordOverflow = "closer-record-overflow" // a close the record could not hold
	closerRecordUnread   = "closer-record-unread"   // the record could not be read, or held no entry, for some close
)

// closeRecorder is what attribution reads from ebpf.CloseWatch.
type closeRecorder interface {
	Lookup(dev, ino uint64, tgid int) (seen ebpf.CloserSeen, ok bool, err error)
	Overflowed() (uint64, error)
	Close()
}

// numberRecorder is a close record that knows when the trace freed a pid
// number (ptraceCloseRecord).
type numberRecorder interface {
	NumberHeld(pid int, seq uint64) bool
}

// queuedThrough is the handler's upper fence (fanotify.Handler.
// QueuedThrough), for the ptrace close record's first sightings; ok false
// without a running handler.
func (s *fanotifySession) queuedThrough() (uint64, bool) {
	if s == nil || s.h == nil {
		return 0, false
	}
	return s.h.QueuedThrough()
}

// readThrough is the handler's fence for a number about to be freed
// (fanotify.Handler.ReadThrough), after waiting up to wait for its queue to
// empty; ok false without a running handler.
func (s *fanotifySession) readThrough(wait time.Duration) (uint64, bool) {
	if s == nil || s.h == nil {
		return 0, false
	}
	f, _, ok := s.h.ReadThrough(wait)
	return f, ok
}

// closerDecision is what the close record shows about one exited close. Its
// zero value is closerUnread, so a branch that forgets to decide, or one
// added later, can only ever widen the coverage gap.
type closerDecision int

const (
	closerUnread closerDecision = iota // the record did not show the build alone closed it
	closerBuild                        // the record shows only the build's lineage
)

// decideExitedClose reads the record for one close. The one positive answer
// needs a whole entry for that exact (file, pid) with the build's lineage
// mark and no other closer. Other proves nothing either way: it is a closer
// with no lineage mark in its task storage, and a build task whose storage
// the fork could not allocate, or a lookup could not read, carries none
// either. So every other path (no identity, a lookup error, no entry, Other,
// an entry with neither mark) is closerUnread, and in the coverage gap.
func decideExitedClose(w closeRecorder, c fanotify.ExitedClose) closerDecision {
	if c.Path == "" || (c.Dev == 0 && c.Ino == 0) {
		return closerUnread
	}
	// A record keyed by pid number alone (the ptrace tracer's) speaks for a
	// number only while its tracee held it: a close read before the tracee
	// was seen, or after the number was freed, may be another holder's.
	if n, ok := w.(numberRecorder); ok && !n.NumberHeld(c.Pid, c.Seq) {
		return closerUnread
	}
	seen, ok, err := w.Lookup(c.Dev, c.Ino, c.Pid)
	if err == nil && ok && seen.Build && !seen.Other {
		return closerBuild
	}
	return closerUnread
}

// exitedCloserVerdict decides held exited closes against the close record:
// a close is the build's when its (file, pid) was closed by a task of the
// build's fork lineage and by no other. tally, called after the last isBuild,
// counts every close that is not (the record cannot show a closer to be
// outside the build, only that it carried no mark) and names why. The record
// must have been read after the fanotify group closed.
func exitedCloserVerdict(w closeRecorder) (isBuild func(fanotify.ExitedClose) bool, tally func() (unread uint64, off string)) {
	recordOff := ""
	switch {
	case w == nil:
		recordOff = closerRecordAbsent
	default:
		if n, err := w.Overflowed(); err != nil {
			recordOff = closerRecordUnread
		} else if n > 0 {
			recordOff = closerRecordOverflow
		}
	}
	var unread uint64
	return func(c fanotify.ExitedClose) bool {
			d := closerUnread
			if recordOff == "" {
				d = decideExitedClose(w, c)
			}
			if d == closerBuild {
				return true
			}
			unread++
			return false
		}, func() (uint64, string) {
			switch {
			case recordOff != "":
				return unread, recordOff
			case unread > 0:
				return unread, closerRecordUnread
			}
			return 0, ""
		}
}

// leaveMountNS is called on runCmd's goroutine once the build is forked (it
// has inherited the namespace) or the run is abandoned. Idempotent and
// nil-safe. An error means this thread's namespace, root or working directory
// could not be restored, so cilock must not go on reading files from it.
func (s *fanotifySession) leaveMountNS() error {
	if s != nil && s.leaveNS != nil {
		return s.leaveNS()
	}
	return nil
}

// setBuildPgid scopes the handler's blocking hash to the build's own process
// group, so foreign openers (the CI runner that launched cilock, sibling
// containers sharing this superblock) are released immediately instead of
// being stalled on a hash — a stall can make the runner miss our step shell's
// exit and hang to the job timeout. pid is the wrapped build's pid; with
// Setpgid (configureProcessReaping) the child is a group leader, so its pgid
// equals its pid. No-op on a nil session. Call once, right after the build
// starts.
func (s *fanotifySession) setBuildPgid(pid int) {
	if s == nil || s.h == nil {
		return
	}
	s.h.SetBuildPgid(pid)
}

// setBuildCredential tells the handler which user and group c will run the
// build as (the tracee drop's Credential, else cilock's own effective ids),
// so a file those may write gets no hash-once mark
// (fanotify.Handler.SetBuildCredential). Call once the drop is decided,
// before the build starts. No-op on a nil session.
func (s *fanotifySession) setBuildCredential(c *exec.Cmd) {
	if s == nil || s.h == nil {
		return
	}
	uid, gid := uint32(os.Geteuid()), uint32(os.Getegid()) //nolint:gosec // ids fit u32
	if c.SysProcAttr != nil && c.SysProcAttr.Credential != nil {
		uid, gid = c.SysProcAttr.Credential.Uid, c.SysProcAttr.Credential.Gid
	}
	s.h.SetBuildCredential(uid, gid)
}

// runStarted bounds the fanotify wait clock to the build's run and returns
// the cut time; with no session it is just now. runEnded likewise.
func (s *fanotifySession) runStarted() time.Time {
	if s == nil || s.h == nil {
		return time.Now()
	}
	return s.h.RunStarted()
}

func (s *fanotifySession) runEnded() time.Time {
	if s == nil || s.h == nil {
		return time.Now()
	}
	return s.h.RunEnded()
}

// lineageSource is the part of the eBPF consumer setBuildLineage reads.
type lineageSource interface {
	TakeLineage() *ebpf.LineageReader
}

// openBinder is the part of the eBPF consumer setBuildLineage reads to bind
// each hashed open to its record (ebpf.Consumer.BindFanotifyOpen).
type openBinder interface {
	BindFanotifyOpen(nsTid int, seq, dev, ino uint64) error
}

// writeWatcher is the part of the eBPF consumer setBuildLineage reads to arm
// the write watch before each hash and read its counts at harvest
// (ebpf.Consumer.ArmWriteWatch, #24600).
type writeWatcher interface {
	WriteWatchRuns() bool
	ArmWriteWatch(dev, ino uint64) (count uint64, armed bool, err error)
	WriteWatchCount(dev, ino uint64) (uint64, bool)
}

// setBuildLineage has the handler admit senders by the eBPF tracer's fork
// lineage rather than by process group, so a build process that called
// setsid or setpgid stays the build's (trbugs M4). consumer is the eBPF
// consumer, or nil (ptrace: the handler reads the lineage from TracerPid).
// Call before the build starts. No-op on a nil session.
func (s *fanotifySession) setBuildLineage(consumer any) {
	if s == nil || s.h == nil {
		return
	}
	if b, ok := consumer.(openBinder); ok {
		s.h.SetBindOpen(func(tid int, seq, dev, ino uint64) bool {
			return b.BindFanotifyOpen(tid, seq, dev, ino) == nil
		})
	}
	if w, ok := consumer.(writeWatcher); ok {
		s.h.SetWriteWatch(fanotify.WriteWatch{Runs: w.WriteWatchRuns, Arm: w.ArmWriteWatch, Count: w.WriteWatchCount})
	}
	src, ok := consumer.(lineageSource)
	if !ok {
		return
	}
	l := src.TakeLineage()
	if l == nil {
		return
	}
	if s.lineage != nil {
		s.lineage.Close()
	}
	s.lineage = l
	s.h.SetBuildLineage(l.Of)
}

// handlerStartTimeout bounds the wait for the fanotify handler to start polling.
const handlerStartTimeout = time.Second

// fanotifyProbe and fanotifyNew are the capability probe and constructor
// maybeStartFanotify uses; variables so tests can force "unavailable" on a
// host that has CAP_SYS_ADMIN.
var (
	fanotifyProbe = fanotify.Probe
	fanotifyNew   = fanotify.New
)

// maybeStartFanotify decides whether to enable the fanotify integrity
// gate, probes capability, and starts the handler goroutine. Returns
// the session and an outcome saying whether it is active, disabled, or
// unavailable (with the reason), or an error when fanotify was explicitly
// REQUIRED ("1"/"on", i.e. --hardening strict) but unavailable.
//
// The probe + activate sequence costs a few syscalls and is safe to
// call regardless of trace mode; we just gate on the env var.
func maybeStartFanotify(workingDir string, buildTempDir, buildHome string) (*fanotifySession, fanotifyOutcome, error) {
	mode := os.Getenv(EnvVarFanotify)
	switch mode {
	case "0", "off", "off-explicit":
		// Explicit opt-out — operator chose BPF-only.
		return nil, fanotifyOutcome{State: fanotifyDisabled, Reason: EnvVarFanotify + "=" + mode}, nil
	case "", "auto", "1", "on":
		// Unset now defaults to auto (enable-if-available). "1"/"on"
		// additionally REQUIRE it (see `required` below).
		// continue
	default:
		// Unknown value — treat as disabled but log so operators can
		// notice typos.
		log.Debugf("(fanotify) unknown %s=%q; disabled", EnvVarFanotify, mode)
		return nil, fanotifyOutcome{State: fanotifyDisabled, Reason: fmt.Sprintf("unrecognised %s=%q", EnvVarFanotify, mode)}, nil
	}

	if workingDir == "" {
		workingDir = "."
	}
	required := mode == "1" || mode == "on"

	// The marks go on the mounts of a namespace only the build will run in.
	// Without one the only marks left are host-wide, which is the freeze, so
	// fanotify is unavailable rather than armed host-wide.
	mounts, leave, err := enterMountNS()
	if err != nil {
		// A setup failure whose cleanup also failed leaves this thread in
		// the build namespace or under its root: stop, in every mode.
		if errors.Is(err, errThreadNotRestored) {
			return nil, fanotifyOutcome{}, err
		}
		if required {
			return nil, fanotifyOutcome{}, &fanotifyUnavailableError{cause: err}
		}
		log.Debugf("(fanotify) no private mount namespace (auto-mode, continuing without it): %v", err)
		return nil, fanotifyOutcome{State: fanotifyUnavailable, Reason: err.Error()}, nil
	}

	if err := fanotifyProbe(workingDir); err != nil {
		if lerr := leave(); lerr != nil {
			return nil, fanotifyOutcome{}, fmt.Errorf("leaving the build mount namespace: %w", lerr)
		}
		if required {
			return nil, fanotifyOutcome{}, &fanotifyUnavailableError{cause: err}
		}
		log.Debugf("(fanotify) probe failed (auto-mode, continuing without it): %v", err)
		return nil, fanotifyOutcome{State: fanotifyUnavailable, Reason: err.Error()}, nil
	}

	// The build's root as the handler's readlinks name it (SetBuildRoot), read
	// here, on the arming thread in the build's namespace. Without it the
	// handler's names cannot be put in the build's terms, so it is not armed.
	buildRoot, err := buildRootName()
	var h *fanotify.Handler
	if err == nil {
		h, err = fanotifyNew(workingDir, mounts...)
	}
	if err != nil {
		if lerr := leave(); lerr != nil {
			return nil, fanotifyOutcome{}, fmt.Errorf("leaving the build mount namespace: %w", lerr)
		}
		if required {
			return nil, fanotifyOutcome{}, &fanotifyUnavailableError{cause: err}
		}
		log.Debugf("(fanotify) New failed (auto-mode, continuing without it): %v", err)
		return nil, fanotifyOutcome{State: fanotifyUnavailable, Reason: err.Error()}, nil
	}
	h.FileGeneration = fdGeneration
	h.CloseGeneration = fdAnyGeneration
	h.SetBuildRoot(buildRoot)
	// The build's own $TMPDIR is scratch it rewrites files in, so those get
	// no hash-once mark (#15568).
	if buildTempDir != "" {
		h.SetBuildTempDir(buildTempDir, workingDir)
	}
	// Tool state a build rewrites through a shared mapping in place: the Go
	// toolchain's telemetry counters, which every go command maps writable
	// (measured: the only rewrite windows across the six tracebench
	// workloads, 4 on go-build). Not inputs, so they get no mark either.
	if buildHome != "" {
		h.SetBuildTempDir(filepath.Join(buildHome, ".config", "go", "telemetry"), workingDir)
	}

	ctx, cancel := context.WithCancel(context.Background())
	s := &fanotifySession{h: h, cancel: cancel, leaveNS: leave}
	s.wg.Add(1)
	ready := make(chan struct{})
	go func() {
		defer s.wg.Done()
		close(ready) // signal we entered the goroutine
		if err := h.Run(ctx); err != nil {
			log.Debugf("(fanotify) Run returned: %v", err)
		}
	}()
	// Wait for the handler goroutine to actually start polling.
	// Without this, the kernel mark IS armed (set in fanotify.New)
	// but events queue in the kernel buffer until userspace polls.
	// Under cold-start burst workloads we'd see the queue overflow
	// before the goroutine drained the first event. A short settling
	// period gives the goroutine its first poll cycle before c.Start()
	// races to fork the tracee.
	<-ready
	// Wait until Run is about to poll (its workers are up). This was a fixed
	// 50 ms sleep on every traced run; the signal takes microseconds. The
	// bound only keeps a Run that never reports from holding the build back.
	select {
	case <-h.Started():
	case <-time.After(handlerStartTimeout):
		log.Debugf("(fanotify) handler did not report it was polling within %v; starting the build anyway", handlerStartTimeout)
	}
	log.Debugf("(fanotify) integrity gate active on %s", workingDir)
	return s, fanotifyOutcome{State: fanotifyActive}, nil
}

// stop drains the handler and harvests its digests. Safe to call on
// nil session (the typical disabled case).
//
// The harvest comes AFTER the handler goroutine and its workers have
// finished (Run drains what the kernel had queued, and its workers finish
// every dispatched event before it returns) and after the fanotify fd is
// closed, because confirming the close-write digests re-reads the files.
// Harvesting first raced the build's final close-writes and could ship an
// earlier close-write digest as the final product (#12244).
//
// closeWriteUnresolved names written files whose event-time digest does not
// match their bytes now; the caller hashes them at attestation time.
func (s *fanotifySession) stop() (openDigests, closeWriteDigests map[string][32]byte, closeWriteUnresolved map[string]bool, stats fanotify.Stats) {
	if s == nil {
		return nil, nil, nil, fanotify.Stats{}
	}
	s.cancel()
	s.wg.Wait()
	_ = s.h.Close()
	// No event is read after Close, so the lineage reader has no caller.
	s.lineage.Close()
	s.lineage = nil
	digests, bound := s.h.HarvestOpenDigests()
	openDigests = recordedKeys(digests)
	s.order = &fanotifyOrder{readers: recordedKeys(s.h.ReadersAfterClose()), multiFile: recordedKeys(s.h.MultiFilePaths()),
		reusedNumber: recordedKeys(s.h.ReusedInodePaths()), identityOverflow: s.h.IdentityTrackingOverflowed(),
		reusedNumbers: s.h.ReusedInodeNumbers(), bound: bound}
	// After both digest harvests: the paths whose digest was dropped for a
	// change the handler could not see (#18315).
	s.order.changed = recordedKeys(s.h.ChangedAfterHash())
	s.order.unverified = recordedKeys(s.h.UnverifiedAtHarvest())
	s.order.removed = recordedKeys(s.h.RemovedBeforeHarvest())
	s.order.written = recordedKeys(s.h.WrittenAfterHash())
	s.order.boundWhy = s.h.BoundVerdicts()
	if files := s.h.DigestFiles(); len(files) > 0 {
		s.order.digestFiles = make(map[string]fileID, len(files))
		for p, f := range files {
			s.order.digestFiles[recordedPath(p)] = fileID{dev: f[0], ino: f[1], gen: uint32(f[2])} //nolint:gosec // DigestFiles widens a uint32
		}
	}
	if closed, opens, ok := s.h.OpenOrder(); ok {
		s.order.closed, s.order.opens = recordedKeys(closed), recordedKeys(opens)
		s.order.threads = s.h.ThreadsReported()
	} else {
		// No written path's read-back can be shown to follow its close-write:
		// every one stays unhashed. Said, because it changes the material set.
		log.Infof("(fanotify) open order not shown (an open went unnamed or a cap was hit): read-backs of build-written files keep no fanotify digest")
	}
	if st := s.h.GetStats(); st.OpenersGone+st.OpenersUnnamed > 0 {
		log.Infof("(fanotify) permission opens from threads that could not be named: %d gone mid-open (read nothing), %d other (withdraw the open order)", st.OpenersGone, st.OpenersUnnamed)
	}
	// Exited closers are decided before the close-write harvest, from the
	// close record read now that the group is closed and no close-write can
	// arrive that the record has not seen.
	isBuild, tally := exitedCloserVerdict(s.closeWatch)
	build, foreign := s.h.AttributeExitedClosers(isBuild)
	if s.closeWatch != nil {
		s.closeWatch.Close()
		s.closeWatch = nil
	}
	unread, off := tally()
	s.exited = exitedCloserResult{attributed: uint64(len(build)), foreign: uint64(len(foreign)), unread: unread, off: off}
	for _, c := range foreign {
		s.exited.foreignPaths = append(s.exited.foreignPaths, recordedPath(c.Path))
		s.exited.foreignPids = append(s.exited.foreignPids, c.Pid)
	}
	if len(build)+len(foreign) > 0 {
		log.Debugf("(fanotify) close-writes read after their closer exited: %d the build's, %d not shown to be (attribution off: %q)",
			len(build), len(foreign), s.exited.off)
	}
	confirmed, unresolved := s.h.FinalCloseWriteDigests()
	closeWriteDigests, closeWriteUnresolved = recordedKeys(confirmed), recordedKeys(unresolved)
	for _, c := range s.h.CloseWrites() {
		s.closeWrites = append(s.closeWrites, closeWriteRecord{path: recordedPath(c.Path), dev: c.Dev, ino: c.Ino, gen: c.Gen,
			startNs: c.StartNs, endNs: c.EndNs, digest: c.Digest, hasDigest: c.HasDigest, reason: c.Reason})
	}
	stats = s.h.GetStats()
	s.exited.unrecorded = stats.ExitedClosesUnrecorded
	return openDigests, closeWriteDigests, closeWriteUnresolved, stats
}

// recordedKeys re-keys a harvest by the recorded form of each path. The
// handler names files by the raw bytes /proc/self/fd/<fd> reads back, which
// is what it hands the kernel again when it re-reads them; the tracers record
// every path in sanitizePath's form, and the merge joins the two by path, so
// a name that is not UTF-8 would otherwise match nothing and reach the
// attestation as U+FFFD.
func recordedKeys[V any](m map[string]V) map[string]V {
	if m == nil {
		return nil
	}
	out := make(map[string]V, len(m))
	for k, v := range m {
		out[recordedPath(k)] = v
	}
	return out
}

// mergeFanotifyDigests folds fanotify-captured (path → SHA-256) into
// every process's OpenedFiles map. Fanotify digests are authoritative
// (kernel-synchronous, race-free) so they OVERWRITE any prior digest
// for the same path. Returns:
//   - touched: count of OpenedFiles entries upgraded
//   - fanotifyOnly: paths fanotify hashed that NO process recorded
//     an open for. These represent BPF-missed opens (dropped event,
//     fast-exiting process, watched-set miss) but the kernel-rooted
//     digest is still authoritative. The caller surfaces these as
//     Summary.FanotifyOnlyDigests so no observed open is silently lost.
//
// The model: fanotify digests are GLOBAL (whole-mount), not per-pid;
// but ProcessInfo.OpenedFiles is per-pid. We fold the same fanotify
// digest into every process that recorded an open for the path,
// providing per-pid attribution alongside the kernel-rooted digest.
// writeOpenClaimed (3rd return) is the set of paths whose OpenedFiles entry
// was a WRITE-open (recorded nil-digest to mark "opened to write, not read")
// that fanotify also hashed at open. fanotify hashes every open
// indiscriminately, so that digest is NOT read-evidence — and for an O_CREAT
// output it's the empty pre-write content (#14942) — so the entry stays nil:
// unobserved, never the pre-write bytes. TraceOutputs must exclude
// these from readPaths, otherwise a written product fanotify happened to hash
// gets counted as a read and dropped as an "intermediate" (empty product tree
// on GitHub's Azure runner when fanotify is on and the write-tap fails).
//
// closedReaders holds, per path the handler saw closed after a write, the
// pids (as fanotify reports them: ProcessInfo.fanotifyPID, cilock's own pid
// namespace, not the kernel-global tgid the eBPF tracer records as ProcessID)
// whose every open of it came after the last close-write
// (fanotify.Handler.ReadersAfterClose). For such a path the handler's digest
// is of an open queued after that close-write, re-read at harvest, so those
// pids read those bytes and take it, unless they opened the path with write
// intent themselves. No other process's record of the path changes.
//
// A process that opened the path with write intent takes it only for a
// read-back through a separate open after its own last close-write
// (writerReadsAfterClose).
func mergeFanotifyDigests(processes []ProcessInfo, fanDigests map[string][32]byte, order *fanotifyOrder) (touched int, fanotifyOnly map[string]string, writeOpenClaimed map[string]bool) {
	var closedReaders map[string]map[int]bool
	if order != nil {
		closedReaders = order.readers
	}
	if order != nil && len(order.removed) > 0 {
		// No digest is credited silently (#18315): one whose file was gone or
		// replaced at harvest could not be re-checked, so the read stays
		// unhashed and says why (declined, below).
		kept := make(map[string][32]byte, len(fanDigests))
		for path, d := range fanDigests {
			if !order.removed[path] {
				kept[path] = d
			}
		}
		fanDigests = kept
	}
	if len(fanDigests) == 0 && (order == nil || len(order.removed)+len(order.changed)+len(order.unverified)+len(order.written)+len(order.boundWhy) == 0) {
		return 0, nil, nil
	}
	// Pre-convert to cryptoutil.DigestSet once per path.
	dsCache := make(map[string]cryptoutil.DigestSet, len(fanDigests))
	hexCache := make(map[string]string, len(fanDigests))
	for path, raw := range fanDigests {
		h := hex.EncodeToString(raw[:])
		ds := cryptoutil.DigestSet{
			cryptoutil.DigestValue{Hash: crypto.SHA256}: h,
		}
		dsCache[path] = ds
		hexCache[path] = h
	}
	// Track which paths were claimed by at least one process.
	claimed := make(map[string]bool, len(fanDigests))
	// A nil OpenedFiles entry is a write-only open (recorded for inventory,
	// not a read), and writeOpens holds every open with write intent, the
	// readable ones included (O_RDWR, O_CREAT, O_TRUNC, O_APPEND). fanotify's
	// open-time hash of a path ANY process opened to write may be the empty
	// pre-write file, or the bytes at one process's open and not another's
	// (an O_RDWR creator that wrote and read back while a sibling read-only
	// open gave fanotify its digest), so it upgrades no process's entry for
	// that path: collect them before the per-process pass, or a reader walked
	// before the writer takes the hash (#14942). Each is flagged so
	// TraceOutputs does not demote the written product to an intermediate.
	//
	// A readable write-open of a path the handler saw closed after the write
	// claims it for every process but the readers whose every open came
	// after that close-write (closedReaders): the creator's read-back went
	// through a descriptor opened before its writes, and a reader of an
	// earlier version read other bytes, but those readers read the digest's.
	// Claimed for everyone, every object a linker reads and every binary
	// ld.so maps lost its digest, and the born ledger then credited the read
	// build-written, so the loss was not even a gap.
	// scoped: write-opened paths with a recorded close-write, whose digest
	// only closedReaders take.
	scoped := map[string]bool{}
	takes := func(p *ProcessInfo, path string) bool {
		if writeOpenClaimed[path] {
			return false
		}
		if p.wroteOpen(path) {
			return scoped[path] && order.writerReadsAfterClose(p, path)
		}
		return !scoped[path] || closedReaders[path][p.fanotifyPID()]
	}
	// declined is why takes refused p the path's digest (or why there was
	// none to take), in the words a reader of the trace needs to tell an
	// order the handler disproved from one it could not pair
	// (docs/design/planned/ebpf-unhashed-open-identity.md, step 1).
	declined := func(p *ProcessInfo, path string) string {
		switch {
		case order != nil && boundReason(p, path, order) != "":
			return boundReason(p, path, order)
		case order != nil && order.changed[path]:
			return reasonDigestChanged
		case order != nil && order.removed[path]:
			return reasonDigestRemoved
		case order != nil && order.unverified[path]:
			return reasonDigestUnverified
		case order != nil && order.written[path]:
			return reasonDigestWritten
		case dsCache[path] == nil:
			return "fanotify kept no digest of the path"
		case writeOpenClaimed[path]:
			return "the path's digest is a write-open's, which no read takes"
		case p.wroteOpen(path):
			return "this process opened the path to write and its read-back did not follow its last close-write"
		case order == nil || order.opens == nil:
			return "the fanotify handler kept no open order for the path"
		}
		if _, seen := order.opens[path][p.fanotifyPID()]; !seen {
			return "the fanotify handler recorded no open of the path by this process"
		}
		return "not every open of the path by this process followed the last close-write"
	}
	claim := func(path string) {
		if _, ok := dsCache[path]; !ok {
			return
		}
		if writeOpenClaimed == nil {
			writeOpenClaimed = make(map[string]bool)
		}
		writeOpenClaimed[path] = true
		claimed[path] = true
	}
	// written: every file any traced process opened with write intent, by
	// name and by identity, whether or not fanotify kept a digest of the path
	// (claim and scoped hold only those it did). A bound digest is never
	// credited for one (#18319).
	written := writeOpenedIn(processes)
	for i := range processes {
		for path, existing := range processes[i].OpenedFiles {
			if existing == nil {
				claim(path)
			}
		}
		for path := range processes[i].writeOpens {
			if _, closed := closedReaders[path]; closed {
				if _, ok := dsCache[path]; ok {
					claimed[path] = true
					scoped[path] = true
				}
				continue
			}
			claim(path)
		}
	}
	for i := range processes {
		// (1) Upgrade existing OpenedFiles entries to the fanotify
		//     digest — fanotify is kernel-synchronous, race-free, so
		//     it overwrites any BPF-time digest for the same path.
		if processes[i].OpenedFiles != nil {
			for path := range processes[i].OpenedFiles {
				if ds, ok := dsCache[path]; ok {
					claimed[path] = true
					if !takes(&processes[i], path) {
						continue // the write-open's entry stays nil, a reader's keeps its own digest
					}
					processes[i].OpenedFiles[path] = ds
					processes[i].noteDigestFrom(path, order.digestFile(path))
					touched++
				}
			}
		}
		// (2) Reconcile UnhashedOpens against fanotify. Any entry
		//     whose path fanotify successfully hashed is no longer
		//     "unhashed" — promote it back to OpenedFiles with the
		//     fanotify digest and drop the UnhashedOpens entry.
		//     Without this, --require-zero-drops fails on files
		//     that fanotify already rescued (smoke run 26421280285).
		if len(processes[i].UnhashedOpens) > 0 {
			kept := processes[i].UnhashedOpens[:0]
			for _, u := range processes[i].UnhashedOpens {
				if strings.HasPrefix(u.Reason, reasonPathReplaced) {
					// fanotify's one digest of the name is what this read
					// may not be of: it stays unhashed.
					kept = append(kept, u)
					continue
				}
				// An open the eBPF tracer left to fanotify that fanotify
				// hashed and bound to it (#18220) takes that open's digest,
				// but only when no traced process opened the file with write
				// intent, under this name or any other (writeOpenedFiles).
				// The binding says which bytes the open began on, not that
				// they were still the bytes when it read: a write-open of its
				// own, or any traced process's, may have written the file
				// between the hash and the read, and nothing here watches for
				// that (design 2.4, #18188). Such a read is left to the
				// path's digest under takes, or stays unhashed (#18319).
				if strings.HasPrefix(u.Reason, reasonFanotifyAuthoritative) && written.unwritten(&processes[i], u.Path) {
					if d, ok := processes[i].boundOpenDigest(u.Path, order.boundDigests()); ok {
						if processes[i].OpenedFiles == nil {
							processes[i].OpenedFiles = make(map[string]cryptoutil.DigestSet)
						}
						processes[i].OpenedFiles[u.Path] = cryptoutil.DigestSet{
							cryptoutil.DigestValue{Hash: crypto.SHA256}: hex.EncodeToString(d[:]),
						}
						touched++
						continue
					}
				}
				if ds, ok := dsCache[u.Path]; ok && takes(&processes[i], u.Path) {
					if processes[i].OpenedFiles == nil {
						processes[i].OpenedFiles = make(map[string]cryptoutil.DigestSet)
					}
					processes[i].OpenedFiles[u.Path] = ds
					processes[i].noteDigestFrom(u.Path, order.digestFile(u.Path))
					claimed[u.Path] = true
					touched++
					continue
				}
				if strings.HasPrefix(u.Reason, reasonFanotifyAuthoritative) {
					u.Reason += " [merge declined: " + declined(&processes[i], u.Path) + "]"
				}
				kept = append(kept, u)
			}
			processes[i].UnhashedOpens = kept
		}
	}
	touched += readsTheTraceMissed(processes, dsCache, order)
	// Anything fanotify saw that no process claimed → fanotify-only.
	for path, h := range hexCache {
		if !claimed[path] {
			if fanotifyOnly == nil {
				fanotifyOnly = make(map[string]string)
			}
			fanotifyOnly[path] = h
		}
	}
	return touched, fanotifyOnly, writeOpenClaimed
}

type fanotifyUnavailableError struct {
	cause error
}

func (e *fanotifyUnavailableError) Error() string {
	return "fanotify required but unavailable: " + e.cause.Error()
}

func (e *fanotifyUnavailableError) Unwrap() error { return e.cause }

// fanotifyOrder is the handler's view of who opened a written path when
// (fanotify.Handler.ReadersAfterClose and OpenOrder), keyed by recorded
// path. closed and opens are nil when the handler could not keep them.
type fanotifyOrder struct {
	// bound is each bound open's digest by its record's FanSeq
	// (fanotify.Handler.BoundDigests).
	bound map[uint32][32]byte
	// changed: paths whose digest the handler dropped because the file no
	// longer held the bytes hashed (fanotify.Handler.ChangedAfterHash).
	changed map[string]bool
	// unverified: paths whose digest the handler dropped because the file
	// could not be checked at harvest (fanotify.Handler.UnverifiedAtHarvest).
	unverified map[string]bool
	// removed: paths whose digest by path could not be re-checked because the
	// file was gone or another file (fanotify.Handler.RemovedBeforeHarvest);
	// the merge takes them out of the digests it credits.
	removed map[string]bool
	// written: paths whose digest the handler dropped because the file was
	// written after the hash, though it held the hashed bytes again at
	// harvest (fanotify.Handler.WrittenAfterHash, #24600).
	written map[string]bool
	// boundWhy: why a bound open's digest was not credited, by FanSeq
	// (fanotify.Handler.BoundVerdicts).
	boundWhy map[uint32]string
	readers  map[string]map[int]bool
	closed   map[string]uint64
	opens    map[string]map[int][]fanotify.Open
	// threads: each of opens names its thread (fanotify.Handler.ThreadsReported).
	threads bool
	// multiFile: paths under which more than one file was opened during the
	// run (fanotify.Handler.MultiFilePaths); see markMultiFileReads.
	multiFile map[string]bool
	// digestFiles is, per path, the file fanotify's digest of it was hashed
	// from (fanotify.Handler.DigestFiles), with the generation read from the
	// hashed descriptor (digestFile says when it counts).
	digestFiles map[string]fileID
	// reusedNumber: paths under which one dev/ino led to two files
	// (fanotify.Handler.ReusedInodePaths).
	reusedNumber map[string]bool
	// identityOverflow: the handler stopped tracking some path's file
	// identities (fanotify.Handler.IdentityTrackingOverflowed), so multiFile
	// and reusedNumber are incomplete.
	identityOverflow bool
	// reusedNumbers: dev/ino numbers that led to two files under any names
	// (fanotify.Handler.ReusedInodeNumbers).
	reusedNumbers map[[2]uint64]bool
}

// boundDigests is each bound open's digest by its record's FanSeq; nil
// without a session.
func (o *fanotifyOrder) boundDigests() map[uint32][32]byte {
	if o == nil {
		return nil
	}
	return o.bound
}

// reusedInodeNumbers is fanotify.Handler.ReusedInodeNumbers; nil without a
// session.
func (o *fanotifyOrder) reusedInodeNumbers() map[[2]uint64]bool {
	if o == nil {
		return nil
	}
	return o.reusedNumbers
}

// identityTrackingOverflowed reports fanotify.Handler.IdentityTrackingOverflowed;
// false without a session.
func (o *fanotifyOrder) identityTrackingOverflowed() bool {
	return o != nil && o.identityOverflow
}

// reusedInodePaths is fanotify's set of names under which one inode number
// led to two files (fanotify.Handler.ReusedInodePaths); nil without a session.
func (o *fanotifyOrder) reusedInodePaths() map[string]bool {
	if o == nil {
		return nil
	}
	return o.reusedNumber
}

// digestFile is the file fanotify's digest of path was hashed from; zero when
// unknown (no session, or an unidentified file).
//
// Its generation, read from the hashed descriptor, ties a read the tracer
// identified by generation to the digest when the inode number was reused
// under other names: gcc's deleted temporaries, whose numbers the next
// compile's temporaries take (#17697). It counts only under a name whose
// opens fanotify saw reach one file, by birth time, which the owner cannot
// set. The generation is not that: FS_IOC_SETVERSION sets it on ext2 and on
// ext4 without metadata_csum (see the born ledger's born_key_of), so a file
// an outsider created on the freed number under the same name can carry the
// build's. There fdGeneration gives none at all (generationFixed: only xfs
// and tmpfs generations are read), and such a read stays a gap until each
// digest is bound to the open it was taken for (#18197). Under a name that led to two files, or once fanotify stopped
// tracking identities, the generation is dropped and the file is named by
// dev and ino alone, which a reused number leaves ambiguous: a gap
// (pathReplacedReason).
func (o *fanotifyOrder) digestFile(path string) fileID {
	if o == nil {
		return fileID{}
	}
	id := o.digestFiles[path]
	if o.identityOverflow || o.multiFile[path] || o.reusedNumber[path] {
		id.gen = 0
	}
	return id
}

// multiFilePaths is fanotify's set of names whose opens reached more than one
// file (fanotify.Handler.MultiFilePaths); nil without a session.
func (o *fanotifyOrder) multiFilePaths() map[string]bool {
	if o == nil {
		return nil
	}
	return o.multiFile
}

// writerReadsAfterClose reports whether every read p made of path, a path
// it also opened with write intent, went through a read-only open queued
// after the path's last close-write: then it read the bytes the handler's
// digest holds. The process's opens of the path (ProcessInfo.openOrder, in
// kernel time order) are matched one for one with the handler's opens by
// its pid, thread by thread: one thread's syscalls are in the same order on
// both sides, and two threads' are not (a kernel timestamp and a queue
// position can disagree across CPUs), so equal counts across threads prove
// nothing about which open was the read. The handler names each open's
// thread when its group reports threads (fanotifyOrder.threads); without
// that, or when the tracer could not name a thread in that namespace (eBPF
// ns_pid 0), only opens all made by one thread are matched.
func (o *fanotifyOrder) writerReadsAfterClose(p *ProcessInfo, path string) bool {
	if o == nil || o.closed == nil {
		return false
	}
	closed, ok := o.closed[path]
	if !ok {
		return false
	}
	recs := p.openOrder[path]
	opens := o.opens[path][p.fanotifyPID()]
	if len(recs) == 0 || len(recs) != len(opens) {
		return false
	}
	named := o.threads
	for _, r := range recs {
		named = named && r.nsTid != 0 // the tracer could not name the thread in the handler's namespace
	}
	if !named {
		for _, r := range recs {
			if r.tid != recs[0].tid {
				return false
			}
		}
		return readsFollowClose(recs, opens, closed)
	}
	byTid := map[int][]openOrder{}
	for _, r := range recs {
		byTid[r.nsTid] = append(byTid[r.nsTid], r)
	}
	opensBy := map[int][]fanotify.Open{}
	for _, op := range opens {
		opensBy[op.Tid] = append(opensBy[op.Tid], op)
	}
	if len(byTid) != len(opensBy) {
		return false
	}
	reads := 0
	for tid, rs := range byTid {
		if len(rs) != len(opensBy[tid]) {
			return false
		}
		n, ok := threadReadsFollowClose(rs, opensBy[tid], closed)
		if !ok {
			return false
		}
		reads += n
	}
	return reads > 0
}

// readsFollowClose is writerReadsAfterClose for opens one thread made: recs
// and opens (queue order) are paired one for one in kernel time order.
func readsFollowClose(recs []openOrder, opens []fanotify.Open, closed uint64) bool {
	n, ok := threadReadsFollowClose(recs, opens, closed)
	return ok && n > 0
}

// threadReadsFollowClose pairs one thread's opens of a path, as the tracer
// saw them (recs) and as the handler queued them (opens, same length), and
// counts the reads. ok is false when a read was an open with write intent or
// was queued at or before the last close-write, or when a write open was
// queued after it (the close-write that would show its writes done is not
// the one recorded).
func threadReadsFollowClose(recs []openOrder, opens []fanotify.Open, closed uint64) (reads int, ok bool) {
	sorted := append([]openOrder(nil), recs...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].ts < sorted[j].ts })
	for i, r := range sorted {
		if r.write && opens[i].Seq > closed {
			return 0, false
		}
		if !r.read {
			continue
		}
		if r.write || opens[i].Seq <= closed {
			return 0, false
		}
		reads++
	}
	return reads, true
}

// readsTheTraceMissed gives a build process the digest of a written path
// fanotify saw it open, every time after the path's last close-write
// (fanotifyOrder.readers), when the trace has no record of the process
// opening the path at all. The ptrace tracer records no open it cannot name:
// a task sharing the descriptor table that frees a descriptor while the open
// runs leaves it counted unproven and unrecorded. fanotify named the file
// from the descriptor the kernel handed it, and the handler keeps a digest of
// such a path only from an open after that close-write, re-read at harvest:
// the bytes the process read. Without this a written path whose only reader
// went unrecorded was no material and no fanotify-only read either, since
// the writer's open claims it. It returns how many entries it added.
func readsTheTraceMissed(processes []ProcessInfo, dsCache map[string]cryptoutil.DigestSet, order *fanotifyOrder) int {
	if order == nil || len(order.readers) == 0 {
		return 0
	}
	byPid := make(map[int]int, len(processes))
	for i := range processes {
		byPid[processes[i].fanotifyPID()] = i
	}
	added := 0
	for path, readers := range order.readers {
		ds, ok := dsCache[path]
		if !ok {
			continue
		}
		for pid := range readers {
			i, ok := byPid[pid]
			if !ok || processes[i].recordsOpenOf(path) {
				continue
			}
			if processes[i].OpenedFiles == nil {
				processes[i].OpenedFiles = make(map[string]cryptoutil.DigestSet)
			}
			processes[i].OpenedFiles[path] = ds
			processes[i].noteDigestFrom(path, order.digestFile(path))
			added++
		}
	}
	return added
}

// recordsOpenOf reports whether the trace recorded any open of path by this
// process: a read (hashed or not) or an open with write intent.
func (rec *ProcessInfo) recordsOpenOf(path string) bool {
	if _, ok := rec.OpenedFiles[path]; ok {
		return true
	}
	if rec.wroteOpen(path) {
		return true
	}
	for _, u := range rec.UnhashedOpens {
		if u.Path == path {
			return true
		}
	}
	return false
}

// The reasons a declined read gives, by cause (#18315).
const (
	reasonDigestChanged    = "fanotify dropped its digest of the path: the file no longer held the bytes it hashed (#18315)"
	reasonDigestUnverified = "fanotify dropped its digest of the path: the file it hashed could not be checked at harvest, being removed, replaced or unreadable (#18315)"
	reasonDigestWritten    = "fanotify dropped its digest of the path: the file was written after it hashed it, so a read may have seen other bytes, though it held the hashed bytes again at harvest (#24600)"
	reasonDigestRemoved    = "removed-before-harvest: fanotify's digest of the path could not be re-checked, the file being gone or replaced, and a write the handler cannot see may have come before the read (#18315)"
)

// boundReason is why one of p's opens of path, bound to a fanotify digest, was
// not credited ("" when none was refused). The harvest keeps the cause per open
// (FanSeq), so an older open of a replaced file and a newer open of its
// replacement each say their own.
func boundReason(p *ProcessInfo, path string, order *fanotifyOrder) string {
	seen := map[string]bool{}
	for _, o := range p.openOrder[path] {
		if w := order.boundWhy[o.fanSeq]; w != "" {
			seen[w] = true
		}
	}
	var out []string
	for _, w := range []string{"removed", "changed", "written", "unverified"} {
		if !seen[w] {
			continue
		}
		switch w {
		case "removed":
			out = append(out, reasonDigestRemoved)
		case "changed":
			out = append(out, reasonDigestChanged)
		case "written":
			out = append(out, reasonDigestWritten)
		default:
			out = append(out, reasonDigestUnverified)
		}
	}
	return strings.Join(out, "; ")
}
