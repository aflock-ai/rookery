// Copyright 2026 The Witness Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

// Package fanotify implements a zero-drop file-content capture path
// using Linux's fanotify FAN_OPEN_PERM permission events. Unlike BPF
// ringbufs (which silently drop under load), fanotify synchronously
// blocks the tracee on each open() until userspace responds — natural
// backpressure built into the kernel since 2.6.36.
//
// Production patterns used here: ClamAV's clamonacc, fapolicyd, and
// commercial EDR agents all use FAN_OPEN_PERM to intercept opens,
// inspect the file, and grant/deny access. We use the same primitive
// but for attestation: read every byte, compute SHA-256, allow.
//
// Limitations (documented honestly):
//   - mmap reads (page faults) bypass fanotify; BPF read-tap is still
//     needed for those.
//   - zero-copy syscalls (splice/sendfile/copy_file_range) don't fire
//     fanotify; same gap as today.
//   - O_PATH opens don't trigger FAN_OPEN_PERM.
//
// Response contract (CRITICAL): the kernel has NO per-event timeout for
// permission events — an opener blocks UNINTERRUPTIBLY inside open() ->
// fanotify_get_response() (wait_event_killable, no timeout) until userspace
// writes a FAN_ALLOW/FAN_DENY response, or the fanotify fd is closed (which
// auto-allows all in-flight waiters via fanotify_release). cilock MUST write
// a response for EVERY permission event, and it must NEVER gate that response
// on unbounded work: a blocking read (pipe/socket) or a pathologically slow
// hash would otherwise strand the opener forever (uninterruptible D-state,
// holding inherited pipes — hangs the whole build). hashWithDeadline bounds
// the hash by HandlerBudget so the FAN_ALLOW is always emitted in bounded
// time regardless of what the fd does when read.
package fanotify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Stats is the snapshot type returned by GetStats. The Handler
// stores atomic counters internally (statsAtomic) so workers can
// increment concurrently; GetStats reads them with atomic.Load.
type Stats struct {
	EventsReceived uint64
	EventsHashed   uint64
	HashErrors     uint64
	// HashDeadlines counts permission events where hashWithDeadline timed
	// out (the hash exceeded HandlerBudget) and we released the opener with
	// FAN_ALLOW WITHOUT a digest. Distinct from HashErrors (a hard hash
	// failure) — this is the bounded-hash safety valve that prevents the
	// opener from stranding in uninterruptible D-state. Non-zero means a
	// file took too long to hash; the opener still proceeded.
	HashDeadlines     uint64
	HandlerTimeouts   uint64 // events where reading took > budget
	HandlerLatencyP99 time.Duration
	BytesHashed       uint64
	MarkFailures      uint64
	UnknownFamily     uint64 // events without a usable fd
	QueueOverflows    uint64 // FAN_Q_OVERFLOW events — kernel dropped
	// DigestsCapHit counts paths where the handler hashed the file
	// but DID NOT store the digest because the per-trace cap was
	// reached. The tracee was still allowed to proceed; the
	// attestation lacks the path's entry. Non-zero = resource cap
	// degraded the attestation.
	DigestsCapHit uint64
	// IgnoreMarksAdded counts inode FAN_MARK_IGNORE marks added by the
	// "hash once" optimization. After first hashing an
	// inode we tell the kernel to stop sending FAN_OPEN_PERM for it
	// (re-armed on modify), collapsing repeat-open storms in-kernel.
	IgnoreMarksAdded uint64
	// IgnoreMarkErrors counts failures to add an ignore mark (does not
	// affect correctness — the file was still hashed; we just keep
	// getting events for it).
	IgnoreMarkErrors uint64
	// IgnoreMarksRemoved counts ignore marks taken off an inode because it
	// was written (FAN_CLOSE_WRITE, or a writable shared mapping the eBPF
	// tracer saw). A store through a shared mapping raises no FS_MODIFY, so
	// the kernel keeps the mark through it; without the removal the build's
	// next open of the file is never delivered and the file is missing from
	// the materials (#15568).
	IgnoreMarksRemoved uint64
	// UnobservedRewriteWindows counts close-writes of files that held a live
	// ignore mark: a read of such a file during the in-flight write (between
	// the write's first store through a shared mapping and its close) was not
	// delivered. write(2) leaves no window, but the handler cannot tell the
	// two apart, so every one is a coverage gap (fanotify-rewrite-window).
	// Workspace and scratch files, and files the build may write
	// (buildMayWrite), never hold a mark, so builds rarely hit it.
	UnobservedRewriteWindows uint64
	// SharedWritesWhileIgnored counts writable shared mappings (seen by the
	// eBPF tracer) of files that held a live ignore mark: reads between the
	// first store and the mark's removal were not delivered. A coverage gap.
	SharedWritesWhileIgnored uint64
	// IgnoreMarkRemoveErrors counts removals the kernel refused. The file's
	// next open is then not delivered, so a material can be missing: the
	// trace reports it as a coverage gap (fanotify-events-lost), and the
	// next close-write of the file retries.
	IgnoreMarkRemoveErrors uint64
	// HashRaces counts open-time hashes discarded because the file changed
	// (size, mtime or ctime) between the open and the end of the hash: the
	// bytes hashed are no state the file was in. The open is left unhashed.
	HashRaces uint64
	// OpensBound counts open-time hashes BindOpen bound to the open they were
	// taken for; OpenBindFailures the ones it could not (no record of the
	// binding: that open falls back to the path join).
	OpensBound, OpenBindFailures uint64
	// IgnoreMarkRaces counts hash-once marks taken off again because the file
	// changed before the mark landed: that change raised its modify before the
	// mark existed, so nothing would have cleared it.
	IgnoreMarkRaces uint64
	// ForeignSkips counts permission events released WITHOUT hashing because
	// the opener was not in the build's process group (buildPgid) — the CI
	// runner, sibling containers, host daemons. These are not the build's
	// materials, and crucially we must NOT block them (see buildPgid). A high
	// value is expected and healthy on a busy host; it is the count of opens
	// we deliberately stayed out of the way of.
	ForeignSkips uint64
	// OpenersGone counts permission opens whose thread exited while the open
	// waited on the handler: they read nothing and are left out of the open
	// order (unnamedOpener). OpenersUnnamed counts the other opens whose
	// thread could not be mapped to its process: each withdraws every order.
	OpenersGone    uint64
	OpenersUnnamed uint64
	// ReaderFailures counts Runs that ended in an error. Each closed the
	// group fd on the way out, which makes the kernel allow every open still
	// waiting and stop queueing new ones (fanotify_release), so the build
	// ran on unobserved from then: a coverage gap, never a hang (#15605).
	ReaderFailures uint64
	// KernelDenials counts permission events the kernel answered FAN_DENY
	// itself because it could not create their fd in this process (EMFILE,
	// ENFILE): the build's open failed with EPERM. Each is counted, from the
	// event's fd under FAN_REPORT_FD_ERROR (6.13) or from the EMFILE of a
	// one-event read before it. The in-flight cap keeps the handler's own fds
	// from causing them; a count means something else in cilock took the fds.
	KernelDenials uint64
	// InflightStalls counts the times the reader waited for workers to
	// close event fds before reading more (the in-flight cap). The events
	// stay queued in the kernel meanwhile; the build waits, nothing is lost.
	InflightStalls uint64
	// PreStartEvents counts events the gate placed before SetBuildPgid;
	// PreStartBuild those taken as the build's (the sender's group leader is
	// cilock's child); PreStartUndecided those whose leader could not be read,
	// taken as foreign and counted for the coverage gap.
	PreStartEvents    uint64
	PreStartBuild     uint64
	PreStartUndecided uint64
	// CloseWritesNoFd counts close-writes the kernel delivered with no fd: a
	// write to a file the trace cannot name.
	CloseWritesNoFd uint64
	// PreStartWindowNanos is the time from arming the marks to SetBuildPgid.
	PreStartWindowNanos uint64
	// PermWait is how long openers waited on the handler's permission
	// responses (permClock): the trace overhead fanotify put on the build.
	PermWait PermWait
	// ExitedClosesUnrecorded counts close-writes whose closer had exited
	// that the handler could not hold for attribution (the MaxDigests cap).
	// Each also counts as a close that may have gone unrecorded.
	ExitedClosesUnrecorded uint64
	// PgidLeaderUnbound counts events whose opener's pgid was the build's
	// but which could not be proven the build's: the handler holds no pidfd
	// for the build's leader (pidfd_open, Linux 5.3, missing or failed), and
	// the opener is not traced by cilock's ptrace tracer thread (or its
	// TracerPid could not be read). They are treated as foreign (#15879).
	PgidLeaderUnbound uint64
	// LineageAdmitted counts events admitted because their sender is of the
	// build's fork lineage (SetBuildLineage, or cilock's ptrace tracer thread
	// traces it), whatever its process group: a build process that called
	// setsid or setpgid is admitted here.
	LineageAdmitted uint64
	// LineageRejected counts events the lineage source showed are not of the
	// build's lineage: foreign. Each is a foreign skip too. They are trusted
	// only as far as the source is: a fork the kernel failed to mark
	// (ebpf AdmissionCapture.LineageFail) is one of them, so the caller
	// counts them as a gap when the source reports such a failure.
	LineageRejected uint64
	// LineageDisputed counts events whose sender is in the build's process
	// group but which the lineage source says is not of the build's lineage.
	// Group membership is not descent (setpgid can join a group), so they are
	// treated as foreign; a lineage source that missed a build process would
	// show here, so each is a coverage gap. Each is also counted in
	// LineageRejected.
	LineageDisputed uint64
	// LineageUndecided counts events from a live sender outside the build's
	// process group whose lineage could not be decided (no lineage source, or
	// it failed): possibly a setsid child of the build. Treated as foreign
	// and counted as a coverage gap, never dropped silently.
	LineageUndecided uint64
}

// statsAtomic holds the live counters mutated by worker goroutines.
// Snapshot via toStats() (Atomic.Load). All adds use atomic.AddUint64.
type statsAtomic struct {
	EventsReceived   atomic.Uint64
	EventsHashed     atomic.Uint64
	HashErrors       atomic.Uint64
	HashDeadlines    atomic.Uint64
	HandlerTimeouts  atomic.Uint64
	BytesHashed      atomic.Uint64
	MarkFailures     atomic.Uint64
	UnknownFamily    atomic.Uint64
	QueueOverflows   atomic.Uint64
	DigestsCapHit    atomic.Uint64
	IgnoreMarksAdded atomic.Uint64
	IgnoreMarkErrors atomic.Uint64
	ForeignSkips     atomic.Uint64
	OpenersGone      atomic.Uint64
	OpenersUnnamed   atomic.Uint64

	IgnoreMarksRemoved       atomic.Uint64
	IgnoreMarkRemoveErrors   atomic.Uint64
	UnobservedRewriteWindows atomic.Uint64
	SharedWritesWhileIgnored atomic.Uint64
	HashRaces                atomic.Uint64
	OpensBound               atomic.Uint64
	OpenBindFailures         atomic.Uint64
	IgnoreMarkRaces          atomic.Uint64
	ReaderFailures           atomic.Uint64
	KernelDenials            atomic.Uint64
	InflightStalls           atomic.Uint64
	PreStartEvents           atomic.Uint64
	PreStartBuild            atomic.Uint64
	PreStartUndecided        atomic.Uint64
	CloseWritesNoFd          atomic.Uint64
	PreStartWindowNanos      atomic.Uint64
	ExitedClosesUnrecorded   atomic.Uint64
	PgidLeaderUnbound        atomic.Uint64
	LineageAdmitted          atomic.Uint64
	LineageRejected          atomic.Uint64
	LineageDisputed          atomic.Uint64
	LineageUndecided         atomic.Uint64
}

func (s *statsAtomic) toStats() Stats {
	return Stats{
		EventsReceived:   s.EventsReceived.Load(),
		EventsHashed:     s.EventsHashed.Load(),
		HashErrors:       s.HashErrors.Load(),
		HashDeadlines:    s.HashDeadlines.Load(),
		HandlerTimeouts:  s.HandlerTimeouts.Load(),
		BytesHashed:      s.BytesHashed.Load(),
		MarkFailures:     s.MarkFailures.Load(),
		UnknownFamily:    s.UnknownFamily.Load(),
		QueueOverflows:   s.QueueOverflows.Load(),
		DigestsCapHit:    s.DigestsCapHit.Load(),
		IgnoreMarksAdded: s.IgnoreMarksAdded.Load(),
		IgnoreMarkErrors: s.IgnoreMarkErrors.Load(),
		ForeignSkips:     s.ForeignSkips.Load(),
		OpenersGone:      s.OpenersGone.Load(),
		OpenersUnnamed:   s.OpenersUnnamed.Load(),

		IgnoreMarksRemoved:       s.IgnoreMarksRemoved.Load(),
		IgnoreMarkRemoveErrors:   s.IgnoreMarkRemoveErrors.Load(),
		UnobservedRewriteWindows: s.UnobservedRewriteWindows.Load(),
		SharedWritesWhileIgnored: s.SharedWritesWhileIgnored.Load(),
		HashRaces:                s.HashRaces.Load(),
		OpensBound:               s.OpensBound.Load(),
		OpenBindFailures:         s.OpenBindFailures.Load(),
		IgnoreMarkRaces:          s.IgnoreMarkRaces.Load(),
		ReaderFailures:           s.ReaderFailures.Load(),
		KernelDenials:            s.KernelDenials.Load(),
		InflightStalls:           s.InflightStalls.Load(),
		PreStartEvents:           s.PreStartEvents.Load(),
		PreStartBuild:            s.PreStartBuild.Load(),
		PreStartUndecided:        s.PreStartUndecided.Load(),
		CloseWritesNoFd:          s.CloseWritesNoFd.Load(),
		PreStartWindowNanos:      s.PreStartWindowNanos.Load(),
		ExitedClosesUnrecorded:   s.ExitedClosesUnrecorded.Load(),
		PgidLeaderUnbound:        s.PgidLeaderUnbound.Load(),
		LineageAdmitted:          s.LineageAdmitted.Load(),
		LineageRejected:          s.LineageRejected.Load(),
		LineageDisputed:          s.LineageDisputed.Load(),
		LineageUndecided:         s.LineageUndecided.Load(),
	}
}

// Handler runs the fanotify capture loop. Construct with New, start
// with Run, query digests via Digests, close via Close.
//
// Goroutine model:
//   - One reader goroutine pulls events from the fanotify fd.
//   - For each event we hash the file ON THE SAME GOROUTINE before
//     responding. fanotify serializes per-event so the tracee waits
//     until we respond — parallelizing without care risks reordering
//     responses, which the kernel does NOT allow (response fd must
//     match event fd; out-of-order is fine but each response must be
//     written before the kernel times out).
//   - For now: synchronous-per-event. If throughput becomes an issue
//     we can pool workers later.
type Handler struct {
	fd     int
	closed atomic.Bool
	// started is closed (Started) once Run is about to poll, or has returned
	// without polling. Made on first use, so a Handler built without New has
	// one too.
	started                   chan struct{}
	startedInit, startedClose sync.Once
	// wakeFd is an eventfd Run polls beside fd. Cancelling Run's context
	// or calling Close writes it, so Run stops at once instead of on its
	// next poll timeout. Before it, Run noticed a cancel only when poll's
	// 200 ms timeout ran out, and the last fanotify event of a build
	// arrives as the build exits, so every traced step waited out that
	// timeout after the build was done: 0.2 s, or 0.4 s whenever the eBPF
	// detach in between ran past 200 ms (tracebench java-small,
	// 2026-10-25). 0 when absent (a Handler not made by New).
	wakeFd int
	// running counts Run calls in progress, so Close can wait for them to
	// leave poll before it closes the fds they poll. runMu orders a Run
	// starting against Close.
	runMu    sync.Mutex
	running  sync.WaitGroup
	stats    statsAtomic
	perm     permClock
	digestMu sync.Mutex
	digests  map[string][32]byte
	// closeWriteDigests holds the FINAL content hash of files the tracee
	// closed after writing (FAN_CLOSE_WRITE). Unlike `digests` (open-time,
	// = inputs/reads), these are PRODUCTS — the kernel hashes the file at
	// close, so the digest is the finished output, captured zero-drop
	// (modulo queue overflow, which is counted) and independent of the
	// lossy eBPF write-tap. Scoped to workspaceRoot to bound overhead.
	closeWriteDigests map[string][32]byte
	// closeWrites is every close-write by the build, in or out of the
	// workspace, with its file generation and hash window
	// (close_records_linux.go); closeCap bounds the size hashed outside
	// the workspace (capBytes: 0 reads EnvVarCloseWriteCap).
	closeWrites []CloseWrite
	closeCap    int64
	// written names every path closed after writing, in or out of
	// workspaceRoot, with the queue sequence of its last close-write.
	// FAN_OPEN_PERM hashes a file when it is opened, and an O_CREAT output
	// is empty then: that digest describes bytes the file never held once
	// written (#14942: 1,303 copies recorded as sha256("")). An open queued
	// before a path's last close-write is never kept; one queued after it
	// read the written content (the linker reading an object) and is kept
	// if the file still holds it at harvest (Digests). Guarded by digestMu;
	// capped like digests. Once the cap is hit the handler can no longer
	// tell a written path from a read one, so writtenFull stops it storing
	// any new open-time digest (see markWritten).
	written     map[string]uint64
	writtenFull bool
	// openers holds, per path and pid, the queue sequence (and, under
	// FAN_REPORT_TID, the thread) of every FAN_OPEN_PERM of it in queue
	// order, for OpenOrder and ReadersAfterClose. Capped like digests, and at
	// maxOpensPerPid per pid: past the first cap, or once an open could not
	// be named, no order is shown; past the second that pid's is not
	// (openersFull).
	openers     map[string]map[int][]Open
	openersFull map[string]map[int]bool
	openersLost bool
	// taskGone reports whether no task has a thread number (noSuchTask when
	// nil); a test replaces it.
	taskGone func(tid int) bool
	// digestSeq is the queue sequence of the open each digests entry came
	// from, and written holds each path's last close-write sequence. Workers
	// handle events in any order; comparing sequences makes the result a
	// function of the order the kernel queued them in (see handleEvent).
	digestSeq map[string]uint64
	// writtenFile is written keyed by the file instead of its name, and
	// digestFile names the file each held digest came from. A close-write
	// reports the name the file has when a worker reads the event, so a
	// file renamed in between (git's index.lock committed to index) would
	// otherwise keep the empty digest of its O_CREAT open.
	writtenFile map[fileID]uint64
	digestFile  map[string]fileID
	fileDigests map[fileID][]string
	// digestGen is the inode generation of the descriptor each held digest
	// was hashed from (FileGeneration), by path beside digestFile. It is kept
	// per digest, not per fileID: two files that share a number and a birth
	// time tick are one fileID, and a generation keyed by it would name the
	// later one for the earlier one's digest.
	digestGen map[string]uint32
	// writtenAnon is written for the close-writes whose file could not be
	// identified. Only these, and the file's own close-writes, can have
	// changed what an open of an identified file read: a close-write of
	// another file under the same name (git replacing a work-tree file) did
	// not touch the bytes that open saw.
	writtenAnon map[string]uint64
	// closeUnrecorded is set when a close-write may have gone unrecorded (a
	// queue overflow, an event with no fd, a name that would not resolve).
	// A digest of a file the harvest can no longer reach stands only on the
	// close-writes the handler saw, so with this set it does not stand.
	closeUnrecorded atomic.Bool
	// superseded holds, per path, the newest open-time digest of each other
	// identified file read under that name, older than the one in digests.
	// A path has one digest, the newest open's, but that open may be a
	// writer's: git's O_CREAT|O_EXCL of a replacement work-tree file is a
	// FAN_OPEN_PERM like a read, its empty digest takes the slot, and the
	// replacement's close-write drops it. The read of the file it replaced
	// still happened, and comes back from here (see dropDigestLocked).
	// Every entry is older than the path's held digest, and is dropped by
	// the close-writes that would have dropped it in digests. Capped by
	// MaxDigests; supersededByFile indexes it by file for those drops.
	superseded       map[string][]heldDigest
	supersededByFile map[fileID][]string
	// multiFile names each path under which open-time events saw more than one
	// identified file (a rename over it, RENAME_EXCHANGE, unlink plus link).
	// digests keeps one per name, so a process's read of such a name may have
	// been of another file than the digest's (MultiFilePaths).
	multiFile map[string]bool
	// firstOpenFile is the first identified file an open of each path reached
	// (noteOpenFile); capped by MaxDigests.
	firstOpenFile map[string]fileID
	// openNumbers is, per path, the first file seen under each device and
	// inode number its opens reached; reusedNumber names each path under which
	// one number led to two files (another birth time): the number was reused,
	// and dev/ino alone cannot tell them apart (ReusedInodePaths). openNumbers
	// holds at most MaxDigests identities in all (openNumbersN).
	openNumbers  map[string]map[[2]uint64]fileID
	openNumbersN int
	reusedNumber map[string]bool
	// numberFirst is the first file seen under each device and inode number
	// by any path; reusedNumbers names each number that led to two files
	// (ReusedInodeNumbers). Capped by MaxDigests numbers.
	numberFirst   map[[2]uint64]fileID
	reusedNumbers map[[2]uint64]bool
	// identityOverflow: a path's opens went untracked in firstOpenFile or
	// openNumbers (the MaxDigests cap), so MultiFilePaths and
	// ReusedInodePaths cannot vouch for every path (IdentityTrackingOverflowed).
	identityOverflow bool
	supersededN      int
	// seq numbers events in the order they are read from the fanotify fd,
	// which is the kernel's queue order.
	seq atomic.Uint64
	// seqBroken: an event was read that the read sequence does not count as
	// exactly one 24-byte event, so QueuedThrough no longer answers.
	seqBroken atomic.Bool
	// readMu makes a read and the reservation of its events' sequence one
	// step for QueuedThrough; batchBase is the sequence before the last
	// read's first event (read, processBatchToWorkers: the reader only).
	readMu    sync.Mutex
	batchBase uint64
	// workspaceRoot bounds FAN_CLOSE_WRITE hashing to the build workspace:
	// products live there, and hashing every closed file across the whole
	// marked filesystem (every /tmp/go-build/*.a) would be ruinous. Reads
	// stay filesystem-wide; only product capture is scoped.
	workspaceRoot string
	// tempRoots are scratch directories the build may rewrite files in
	// (fixedTempRoots, plus the build's $TMPDIR via SetBuildTempDir); such
	// files get no hash-once mark.
	tempRoots []string
	// buildCred is the build's uid and gid as uid<<32|gid, plus one so that
	// zero means not yet known (SetBuildCredential). A file the build's
	// credentials may write gets no hash-once mark.
	buildCred atomic.Uint64
	// Per-event handler budget. Default 2s. The kernel imposes NO
	// per-event timeout on permission events (the opener blocks
	// uninterruptibly until we respond), so this is OUR self-imposed
	// bound: hashWithDeadline gives up on a hash that exceeds it and
	// releases the opener anyway, so a FAN_ALLOW response is never gated
	// on an unbounded read. Configurable for stress tests. Zero/negative
	// disables the deadline (hash inline — test/diagnostic use only).
	HandlerBudget time.Duration
	// MaxDigests caps the digests map size to bound memory under
	// adversarial / pathological workloads (tracee opens 1M files).
	// Once reached, we still hash + respond FAN_ALLOW (tracee runs)
	// but stop storing new path → digest entries; the cap-hit
	// counter surfaces the degradation. Zero = unbounded (default
	// 200_000, set in New).
	MaxDigests int
	// FileGeneration reads the inode generation of the open file fd, whose
	// st_ino is ino: the i_generation the eBPF tracer reports with an open,
	// and false where the filesystem gives none. Each held digest keeps the
	// generation of the descriptor it was hashed from (DigestFiles), so a
	// read the tracer identified by dev, ino and generation can be tied to
	// that digest when the inode number was reused under another name. It is
	// a metadata call on the event's file before the answer
	// (FS_IOC_GETVERSION, or fstatfs and name_to_handle_at where the
	// filesystem has no such ioctl), bounded like the handler's statx and
	// fstat (formal/fanotify-trace, H1). Nil leaves every generation
	// unknown. Set before Run; read-only after.
	FileGeneration func(fd int, ino uint64) (uint32, bool)
	// CloseGeneration reads the generation a close-write record names its
	// file by: the i_generation on every filesystem, as the eBPF tracer
	// reports it (close_records_linux.go).
	CloseGeneration func(fd int, ino uint64) (uint32, bool)
	// bindOpenFn is SetBindOpen's function, read by the workers.
	bindOpenFn atomic.Pointer[func(tid int, seq, dev, ino uint64) bool]
	// writeWatch is SetWriteWatch's watch, read by the workers and the
	// harvest (write_watch_linux.go, #24600).
	writeWatch atomic.Pointer[WriteWatch]
	// boundDigests is each bound open's digest by the low 32 bits of its
	// read sequence (BoundDigests), under digestMu.
	boundDigests map[uint32][32]byte
	// boundHeld is each boundDigests entry's file and its state at the hash,
	// digestSnap the same for each digests entry (held_still_holds_linux.go),
	// and changedAfterHash the paths a harvest dropped a digest of because
	// the file no longer held the bytes (#18315). All under digestMu.
	boundHeld  map[uint32]boundHeld
	digestSnap map[string]hashSnap
	verdicts   harvestVerdicts
	// buildRoot is the build's root directory as /proc/self/fd names it
	// from cilock's own root (SetBuildRoot); "" or "/" when the two agree.
	buildRoot string

	// ignoreOnce is the "hash each inode once" optimization: New turns it
	// on for every run, and only a test's control turns it off (measured on
	// GitHub Actions' Azure runners: 71% fewer synchronous hashes and 16%
	// less wall on a cold Hugo build). After first
	// hashing an inode's open we add an
	// inode FAN_MARK_IGNORE for FAN_OPEN_PERM so the kernel stops
	// notifying us about repeat opens of that inode — collapsing the
	// repeat-open storm of a cold build at the source. We deliberately
	// do NOT set FAN_MARK_IGNORED_SURV_MODIFY, so a modify RE-ARMS
	// notification (a rewritten material gets re-hashed — correctness).
	ignoreOnce bool
	// ignoredInodes dedupes the FanotifyMark syscall: once an inode is
	// ignored we don't re-issue the mark. The value holds the flag that
	// added the mark, which removing it must use, and the path it was added
	// through. ignoreMu guards it and is held across the mark syscalls, so an
	// add and a removal for one inode never interleave (a removal that ran
	// first would leave the late add's mark).
	ignoreMu      sync.Mutex
	ignoredInodes map[inodeKey]ignoreMark
	// neverIgnore holds the inodes that must not be ignore-marked again
	// (guarded by ignoreMu): every file closed after writing, and every file
	// the eBPF tracer saw mapped writable and shared. A write can change
	// such a file without waking the kernel's ignore mask, so its reads must
	// always be delivered (#15568). An open queued before the close-write and
	// handled after it is refused the same way. Every close-write on the
	// marked filesystems lands here, a foreign process's included, so it is
	// capped by MaxDigests; past the cap neverIgnoreFull refuses every new
	// mark, since an inode no longer remembered as written must not get one.
	neverIgnore     map[inodeKey]struct{}
	neverIgnoreFull bool
	// legacyIgnoreMask is set once the kernel has refused FAN_MARK_IGNORE
	// (Linux 6.0) with EINVAL: from then on ignore marks are added with
	// FAN_MARK_IGNORED_MASK, the flag every fanotify kernel takes (#15560).
	legacyIgnoreMask atomic.Bool

	// hashFn is the hash SEAM: handleOne calls it (via hashWithDeadline)
	// to compute the content digest of an event fd. Defaults to the
	// package func hashFD; tests inject a blocking implementation to
	// exercise the deadline path (proving the opener is released even
	// when the hash never returns). Named hashFn so it doesn't shadow
	// the package func hashFD.
	hashFn func(fd int) (digest [32]byte, n int64, err error)
	// readFn reads events from the group fd: unix.Read when nil. Tests put a
	// fake kernel here (formal_reader_helper_linux_test.go).
	readFn func(fd int, buf []byte) (int, error)
	// inflight counts events read and not yet finished: each holds an fd the
	// kernel created in this process's table when it was read. A read never
	// asks for more than maxInflight-inflight events, because an event whose
	// fd the kernel cannot create is answered FAN_DENY by the kernel itself
	// (fanotify_read, #15605). maxInflight <= 0 means defaultMaxInflight.
	// finished wakes a reader waiting at the cap.
	inflight    atomic.Int64
	maxInflight int
	finished    chan struct{}
	// fdErrors: the group reports an fd the kernel could not create in the
	// event (FAN_REPORT_FD_ERROR, Linux 6.13). Without it the reader reads one
	// event at a time, so a denial is never hidden behind events already read.
	fdErrors bool
	// reportsTID: the group was made with FAN_REPORT_TID (Linux 4.20), so
	// the kernel names an event's sender by its thread id. handleEvent maps
	// it to the thread's process (threadGroup) before anything else reads
	// meta.Pid, and keeps the thread for OpenOrder. readThread reads a
	// thread's process and start time (readTask); a variable for tests.
	// threads holds, under tidMu, each thread a permission event proved,
	// with that event's queue sequence: see threadGroup.
	reportsTID bool
	readThread func(tid int) (taskID, error)
	// readStart and readTgid are procThreadStart and procThreadTgid, variables
	// for tests; threadGroup uses them when readThread is nil.
	readStart func(tid int) (uint64, error)
	readTgid  func(tid int) (int, error)
	tidMu     sync.Mutex
	threads   map[int]provedThread
	// selfPID is os.Getpid(), cached at construction. handleOne skips
	// (immediately FAN_ALLOWs, never hashes) events whose meta.Pid is our
	// own PID: cilock's own opens land under the global marks and, if we
	// tried to hash them, we'd re-enter our own permission wait inside the
	// handler — a self-deadlock under load.
	selfPID int
	// scopeBeforeStart: New sets it. Before SetBuildPgid the gate then places
	// a sender by its group leader's parent (preStartNotBuild) instead of
	// taking every event as the build's. readPPID reads a process's parent
	// (procPPID) and getpgid its group (unix.Getpgid); both are variables
	// for tests.
	scopeBeforeStart bool
	armedAt          time.Time
	readPPID         func(pid int) (int, error)
	getpgid          func(pid int) (int, error)

	// buildPgid is the process-group id of the wrapped build, set by the
	// command-run attestor right after the build starts (the build child is a
	// group leader via Setpgid, so its pgid == its pid; descendants inherit
	// it). handleOne hashes ONLY opens by processes in this group — the build
	// and its children. Every OTHER opener is released immediately without a
	// blocking hash, because the marked mounts can be reached by processes
	// outside the build (one that setns'd into the build's mount namespace;
	// before mount-scoped marks, every process on the superblock: the CI
	// runner that launched cilock, sibling containers, host daemons). Blocking THOSE (even briefly,
	// to hash) perturbs their process lifecycle — most consequentially the
	// GitHub Actions runner, which relies on a prompt SIGCHLD/reap of its step
	// shell; a fanotify-stalled open in its reaper path makes .NET's
	// Process.Exited never fire and the step hangs to the job timeout. Zero
	// until set (the brief pre-build window): events are hashed, matching the
	// prior whole-host behavior.
	buildPgid atomic.Int64
	// buildLeader is a pidfd for the task whose pid was buildPgid when
	// SetBuildPgid ran: the build's group leader. A pgid is a number, and
	// once the build's whole group is gone the number can be handed to
	// another process, which can make itself a group leader with it
	// (#15879). While the leader runs it holds the number, so no other group
	// can have it; the gate polls the pidfd after reading the opener's pgid. Nil where pidfd_open (Linux 5.3)
	// is missing or failed. Then, under the ptrace tracer, buildTracer names
	// the build instead; with neither the gate fails closed and counts
	// PgidLeaderUnbound. (A start time in clock ticks is not used: it cannot
	// tell the leader from a group that reused its pid in the same tick.)
	buildLeader atomic.Pointer[os.File]
	// pidfdOpen is unix.PidfdOpen; a test makes it fail to stand in for a
	// kernel without pidfd_open. Nil means unix.PidfdOpen.
	pidfdOpen func(pid, flags int) (int, error)
	// buildTracer is the tid of the cilock thread that ptrace-traces the
	// build's leader, recorded by SetBuildPgid when no pidfd could be taken;
	// 0 when the leader is not traced by this process (the eBPF tracer).
	buildTracer atomic.Int64
	// readTracerPid reads /proc/<pid>/status TracerPid; a test replaces it.
	// Nil means procTracerPid.
	readTracerPid func(pid int) (int, error)
	// pollPidfd reports whether the process behind a pidfd has exited; a test
	// replaces it. Nil means pidfdExited.
	pollPidfd func(fd int) (exited bool, err error)
	// lineage is the build's fork-lineage source (SetBuildLineage): the eBPF
	// tracer's task_storage.lineage, read through a pidfd. Nil without one.
	lineage atomic.Pointer[Lineage]
	// lineageSeen caches the lineage source's answer per task (lineageCache):
	// every lookup is a bpf(2) map syscall, which holds bpf_prog_active on its
	// CPU, and a task preempted inside one makes every kprobe program on that
	// CPU skip (probe-events-missed).
	lineageSeen lineageCache

	// closeWriteDelay holds each close-write this long before its closer is
	// looked up (CloseWriteDelay): a test's way to have the closer
	// exit first, as it does under load. Zero in every real run.
	closeWriteDelay time.Duration
	// exited holds the close-writes whose closer had exited before the event
	// was read (getpgid: ESRCH), for AttributeExitedClosers to decide once
	// the build's process tree is known. Guarded by digestMu, capped by
	// MaxDigests.
	exited []ExitedClose
	// exitedBuildPaths are the workspace paths whose last close-write an
	// exited closer in the build's tree made (AttributeExitedClosers): products
	// with no event-time digest, returned unresolved. Guarded by digestMu.
	exitedBuildPaths map[string]bool
}

// New opens a fanotify group and marks, with FAN_MARK_MOUNT only, the mount
// holding markPath (the build workspace; required) and each of mounts
// (best-effort). Returns an error describing why fanotify isn't available
// when it cannot; the caller falls back to BPF-only.
//
// CAP_SYS_ADMIN is required; without it FanotifyInit returns EPERM.
//
// The marks are mount marks, never filesystem marks. A FAN_OPEN_PERM
// filesystem mark hooks every opener on the superblock, host-wide: sshd, the
// CI runner, the strace writing this process's own trace. When this process
// stops answering (ptrace-stopped, SIGSTOP, a wedged handler) every open on
// the host blocks, which froze an EC2 box under `strace -ff -- cilock run`.
// The caller instead marks the mounts of a private mount namespace that only
// the build runs in (enterBuildMountNS in package commandrun), so a stall
// blocks the build and nothing else. Paths resolve in the calling thread's
// mount namespace; call New from that thread. See
// docs/design/fanotify-mount-scoped-marks.md.
func New(markPath string, mounts ...string) (*Handler, error) {
	if markPath == "" {
		return nil, errors.New("fanotify: empty markPath")
	}
	// FAN_CLASS_CONTENT enables permission events; FAN_NONBLOCK lets
	// us poll(). We don't use FAN_REPORT_FID — keeping the simpler
	// fd-based path matching ClamAV's pattern.
	//
	// Note: FAN_UNLIMITED_QUEUE was trialed (drops the 16384-event cap)
	// and removed — the cap never overflowed in practice (0 FAN_Q_OVERFLOW
	// across local + GHA Azure cold builds), because the blocking
	// permission handler throttles the queue. Re-add the flag here under
	// CAP_SYS_ADMIN if a high-core-count workload ever shows overflows.
	const fanFlags = unix.FAN_CLASS_CONTENT | unix.FAN_NONBLOCK | unix.FAN_CLOEXEC
	const eventFlags = unix.O_RDONLY | unix.O_LARGEFILE | unix.O_CLOEXEC
	// Every permission event the kernel denies for want of an fd is counted
	// (#15605). From Linux 6.13 FAN_REPORT_FD_ERROR delivers such an event
	// with the error in its fd, so a batched read shows each one. Before it,
	// the read just stops at that event, and a read past its first event
	// would hide the denial; so the reader takes one event per read there,
	// and every denial is that read's EMFILE.
	//
	// FAN_REPORT_TID (Linux 4.20) names each event's sender by its thread, so
	// a process's opens of a path can be matched with the tracer's thread by
	// thread (OpenOrder); without it they are matched only when one thread
	// made them all. A kernel that rejects it gets the group without it.
	fdErrors, reportsTID := true, true
	fd, err := unix.FanotifyInit(fanFlags|unix.FAN_REPORT_FD_ERROR|unix.FAN_REPORT_TID, eventFlags)
	if errors.Is(err, unix.EINVAL) {
		fdErrors = false
		fd, err = unix.FanotifyInit(fanFlags|unix.FAN_REPORT_TID, eventFlags)
	}
	if errors.Is(err, unix.EINVAL) {
		reportsTID = false
		fd, err = unix.FanotifyInit(fanFlags, eventFlags)
	}
	if err != nil {
		return nil, fmt.Errorf("FanotifyInit: %w", err)
	}
	// FAN_OPEN_PERM (permission, blocks the tracee → zero-drop reads) for
	// materials; FAN_CLOSE_WRITE (notification) for products — the kernel
	// hashes the final content when a written file is closed, so product
	// digests no longer depend on the lossy eBPF write-tap.
	mask := uint64(unix.FAN_OPEN_PERM | unix.FAN_CLOSE_WRITE)

	if err := markMounts(fd, mask, markPath, mounts); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	wakeFd, err := unix.Eventfd(0, unix.EFD_NONBLOCK|unix.EFD_CLOEXEC)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("eventfd: %w", err)
	}

	h := &Handler{
		fd:                fd,
		wakeFd:            wakeFd,
		digests:           make(map[string][32]byte),
		closeWriteDigests: make(map[string][32]byte),
		workspaceRoot:     markPath,
		tempRoots:         append(fixedTempRoots(), resolvedRoots(markPath)...),
		HandlerBudget:     2 * time.Second,
		MaxDigests:        defaultMaxDigestsFromEnv(),
		ignoreOnce:        true,
		ignoredInodes:     make(map[inodeKey]ignoreMark),
		hashFn:            hashFD,
		selfPID:           os.Getpid(),
		scopeBeforeStart:  true,
		armedAt:           time.Now(),
		fdErrors:          fdErrors,
		reportsTID:        reportsTID,
		closeWriteDelay:   CloseWriteDelay,
	}
	return h, nil
}

func (h *Handler) startedChan() chan struct{} {
	h.startedInit.Do(func() { h.started = make(chan struct{}) })
	return h.started
}

func (h *Handler) markStarted() {
	ch := h.startedChan()
	h.startedClose.Do(func() { close(ch) })
}

// Started is closed once Run is about to poll for its first event (its
// workers are running), or has returned without polling. Events that arrive
// earlier are not lost, the kernel queues them; a caller that wants the
// handler answering before it starts the build waits for this.
func (h *Handler) Started() <-chan struct{} { return h.startedChan() }

// SetBuildPgid records the wrapped build's process group so handleOne can
// scope the (blocking) hash to the build's own process tree and immediately
// release every foreign opener — see the buildPgid field doc. Call once,
// right after the build process is started. Safe to call concurrently with a
// running handler (atomic). A pgid <= 0 is ignored (leaves the gate off).
func (h *Handler) SetBuildPgid(pgid int) {
	if pgid > 0 {
		var leader *os.File
		open := h.pidfdOpen
		if open == nil {
			open = unix.PidfdOpen
		}
		if fd, err := open(pgid, 0); err == nil {
			leader = os.NewFile(uintptr(fd), "build-leader-pidfd")
		}
		// Recorded with or without a pidfd: it is what the gate falls back to
		// when the pidfd cannot be probed.
		h.buildTracer.Store(h.ownTracerOf(pgid))
		// Replaced either way, so a leader recorded by an earlier call never
		// vouches for this pgid.
		if old := h.buildLeader.Swap(leader); old != nil {
			_ = old.Close()
		}
		h.buildPgid.Store(int64(pgid))
		if !h.armedAt.IsZero() {
			h.stats.PreStartWindowNanos.Store(uint64(time.Since(h.armedAt))) //nolint:gosec // a duration since a past instant is non-negative
		}
	}
}

// groupVerdict is the gate's verdict on a pgid that matched the build's.
type groupVerdict int

const (
	groupOurs    groupVerdict = iota // the opener is proven the build's
	groupGone                        // the leader exited: the number may become another group's
	groupUnbound                     // nothing ties the opener to the build
)

// buildGroupState decides whether opener, whose pgid matched the build's,
// is the build's.
//
// With a pidfd for the leader, it is polled: a pidfd turns readable when its
// process exits (Linux 5.3, with pidfd_open), and polling needs no permission
// over the process. Not readable: the leader is running, holds the pgid
// number, so no other group can have it. Readable: the leader exited, and
// once it is reaped the number can lead another group, so the opener is not
// the build's: a process still running then outlived the command (the
// tracers kill such survivors). The leader may also be an unreaped zombie
// whose own last close-writes are read now; handleOne holds a close-write on
// groupGone as an exited close, so it is decided from the close record or
// counted, never dropped uncounted. Signal 0 through the pidfd is not used: a
// seccomp filter or an LSM can answer it EPERM without looking at the
// process, after it was reaped too.
//
// When there is no pidfd, or polling it fails, under the ptrace tracer the
// opener is the build's when cilock's tracer thread traces it, which no
// foreign process can arrange; any other answer, a read error included, is
// unbound. An error is never taken for a live leader.
func (h *Handler) buildGroupState(opener int) groupVerdict {
	if f := h.buildLeader.Load(); f != nil {
		if exited, err := h.leaderExited(f); err == nil {
			if exited {
				return groupGone
			}
			return groupOurs
		}
	}
	if t := h.buildTracer.Load(); t > 0 {
		read := h.readTracerPid
		if read == nil {
			read = procTracerPid
		}
		if tp, err := read(opener); err == nil && int64(tp) == t {
			return groupOurs
		}
	}
	return groupUnbound
}

// leaderExited polls the leader's pidfd.
func (h *Handler) leaderExited(f *os.File) (bool, error) {
	probe := h.pollPidfd
	if probe == nil {
		probe = pidfdExited
	}
	rc, err := f.SyscallConn()
	if err != nil {
		return false, err
	}
	var exited bool
	var perr error
	if err := rc.Control(func(fd uintptr) { exited, perr = probe(int(fd)) }); err != nil {
		return false, err
	}
	return exited, perr
}

// pidfdPollEINTRTries bounds the zero-timeout poll's EINTR retries.
const pidfdPollEINTRTries = 3

// pidfdExited reports whether the process behind pidfd has exited: a zero
// timeout poll finds the pidfd readable. POLLNVAL (not a descriptor poll
// can use) is an error, never an answer. EINTR is retried a bounded number
// of times and then returned as an error, which the gate never takes for a
// live leader.
func pidfdExited(fd int) (bool, error) {
	pfd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}} //nolint:gosec // G115: an fd
	for tries := 0; ; tries++ {
		n, err := unix.Poll(pfd, 0)
		if errors.Is(err, unix.EINTR) && tries < pidfdPollEINTRTries {
			continue
		}
		if err != nil {
			return false, err
		}
		if pfd[0].Revents&unix.POLLNVAL != 0 {
			return false, fmt.Errorf("poll pidfd %d: POLLNVAL", fd)
		}
		return n > 0 && pfd[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0, nil
	}
}

// ownTracerOf returns the tid of the thread of this process that ptrace-traces
// pid, or 0 when pid is not traced by this process.
func (h *Handler) ownTracerOf(pid int) int64 {
	tid, err := procTracerPid(pid)
	if err != nil || tid <= 0 {
		return 0
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/self/task/%d", tid)); err != nil {
		return 0
	}
	return int64(tid)
}

// procTracerPid returns the TracerPid line of /proc/<pid>/status: the tid of
// the thread tracing pid, or 0.
//
// A zombie (State Z, or X while it is torn down) has exited: a tracee the
// tracer has reaped goes back to its real parent with TracerPid 0 until that
// parent reaps it, so its TracerPid says nothing about whose it was. It
// answers ESRCH, as a pid that is gone does, and the caller holds its close for
// the close record (errSenderGone).
func procTracerPid(pid int) (int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	tracer, found := 0, false
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "State:"); ok {
			if st := strings.TrimSpace(v); strings.HasPrefix(st, "Z") || strings.HasPrefix(st, "X") {
				return 0, fmt.Errorf("/proc/%d/status: %s: %w", pid, st, unix.ESRCH)
			}
		}
		if v, ok := strings.CutPrefix(line, "TracerPid:"); ok {
			if tracer, err = strconv.Atoi(strings.TrimSpace(v)); err != nil {
				return 0, err
			}
			found = true
		}
	}
	if !found {
		return 0, fmt.Errorf("/proc/%d/status: no TracerPid", pid)
	}
	return tracer, nil
}

// CloseWriteDelay holds every close-write that long before the handler looks
// its closer up, so a closer that exits at once has exited by then. Tests set
// it (a close-write is a notification, so it holds no process of the build,
// only a handler worker); New reads it. Zero in every real run.
var CloseWriteDelay time.Duration

// DefaultMaxDigests is the compiled-in cap on the digests map size,
// applied when CILOCK_FANOTIFY_MAX_DIGESTS is unset or unparseable.
// Operators tune via the env var; exposed for the override-audit
// regression test.
const DefaultMaxDigests = 200_000

// EnvVarFanotifyMaxDigests is the env-var name operators set to
// override the fanotify digests-map cap. Advanced knob — there is
// no CLI flag because tuning it is uncommon and the env-var surface
// keeps `cilock run --help` from drowning in resource-tuning flags.
const EnvVarFanotifyMaxDigests = "CILOCK_FANOTIFY_MAX_DIGESTS"

// defaultMaxDigestsFromEnv returns the effective MaxDigests for a
// new Handler. Resolves CILOCK_FANOTIFY_MAX_DIGESTS if set to a
// positive integer; otherwise falls back to DefaultMaxDigests.
// A non-positive or unparseable value is logged and ignored — the
// fail-safe is the default, not a silent zero (which would mean
// "unbounded" and could OOM on adversarial workloads).
func defaultMaxDigestsFromEnv() int {
	v := os.Getenv(EnvVarFanotifyMaxDigests)
	if v == "" {
		return DefaultMaxDigests
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		// Don't import the project log package here — fanotify is
		// already loaded very early; just write to stderr. Operators
		// running with a typo'd env var get one visible warning
		// instead of a silent fall-through.
		fmt.Fprintf(os.Stderr,
			"cilock: ignoring invalid %s=%q (want positive integer); using default %d\n",
			EnvVarFanotifyMaxDigests, v, DefaultMaxDigests)
		return DefaultMaxDigests
	}
	return n
}

// fanotifyMark is the kernel mark call; a variable so tests can record the
// flags without marking anything.
var fanotifyMark = unix.FanotifyMark

// markMounts places a FAN_MARK_MOUNT mark on the mount holding primary, which
// must succeed, then on each of mounts, best-effort: a mount the kernel will
// not mark is skipped and reads through it surface as eBPF gaps. There is no
// fallback to FAN_MARK_FILESYSTEM; see New.
func markMounts(fd int, mask uint64, primary string, mounts []string) error {
	flags := uint(unix.FAN_MARK_ADD | unix.FAN_MARK_MOUNT)
	if err := fanotifyMark(fd, flags, mask, unix.AT_FDCWD, primary); err != nil {
		return fmt.Errorf("fanotify mount mark on %q: %w", primary, err)
	}
	for _, m := range mounts {
		if m == primary {
			continue
		}
		_ = fanotifyMark(fd, flags, mask, unix.AT_FDCWD, m)
	}
	return nil
}

// Probe returns nil if fanotify with FAN_OPEN_PERM is available for
// the given path. Use this for capture-mode auto-detect without
// allocating a long-running Handler.
func Probe(markPath string) error {
	const fanFlags = unix.FAN_CLASS_CONTENT | unix.FAN_NONBLOCK | unix.FAN_CLOEXEC
	const eventFlags = unix.O_RDONLY | unix.O_LARGEFILE | unix.O_CLOEXEC
	fd, err := unix.FanotifyInit(fanFlags, eventFlags)
	if err != nil {
		return fmt.Errorf("FanotifyInit: %w (CAP_SYS_ADMIN required)", err)
	}
	defer func() { _ = unix.Close(fd) }()
	// A mount mark only, as in New: the group is closed on return, but a
	// filesystem mark would hook every opener on the superblock meanwhile.
	if err := fanotifyMark(fd, uint(unix.FAN_MARK_ADD|unix.FAN_MARK_MOUNT), uint64(unix.FAN_OPEN_PERM), unix.AT_FDCWD, markPath); err != nil {
		return fmt.Errorf("FanotifyMark MOUNT: %w", err)
	}
	return nil
}

// Run is the handler loop. It returns when ctx is cancelled or the
// fanotify fd is closed. Blocking call — caller spawns in a goroutine.
//
// Architecture: one reader goroutine pulls events from the fanotify
// fd and feeds N worker goroutines via an unbuffered channel. Each
// worker hashes the file and writes its FAN_ALLOW response. The
// kernel only requires that EACH response includes the matching
// event fd — out-of-order responses are valid. Parallelism caps at
// runtime.NumCPU (min 2, max 16) to bound contention on the
// response write (sequential under a mutex) and the digests map.
//
// Per-event flow:
//  1. Reader: poll → read events → parse → forward each via chan.
//  2. Worker: read user's path via /proc/self/fd readlink → fstat
//     to filter non-regular files → SHA-256 the fd → write
//     FAN_ALLOW response → close the event fd.
func (h *Handler) Run(ctx context.Context) (err error) {
	// A starter waiting on Started must never be left waiting: this releases
	// it if Run returns before it ever polls.
	defer h.markStarted()
	h.runMu.Lock()
	if h.closed.Load() {
		h.runMu.Unlock()
		return nil
	}
	h.running.Add(1)
	h.runMu.Unlock()
	defer h.running.Done()
	// The group fd is never left open without a reader (#15605). A Run that
	// returns an error closes it, after its workers have answered what they
	// hold (the deferred wait below runs first): the kernel then allows every
	// open still waiting and queues no more, so the build runs on unobserved
	// (a counted gap) instead of sleeping forever in fanotify_get_response.
	defer func() {
		if err != nil {
			h.abandon(err)
		}
	}()
	if h.maxInflight <= 0 {
		h.maxInflight = defaultMaxInflight()
	}
	if h.finished == nil {
		h.finished = make(chan struct{}, 1)
	}
	// A wake is meant for the Run it stopped. Left readable, it would make
	// every poll of this Run return at once and spin a core while the build
	// is quiet, so this Run starts with it cleared. A Close racing this
	// start has already set closed, which the loop checks before it polls.
	h.clearWake()

	// Wake poll as soon as ctx is cancelled. The loop below then sees
	// ctx.Done and drains what the kernel already queued. Run waits for
	// the watcher before it returns, so a wake never lands after Close
	// has closed wakeFd (and its number may name another file).
	runDone, watchDone := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			h.wake()
		case <-runDone:
		}
	}()
	defer func() {
		close(runDone)
		<-watchDone
	}()

	const workerChanBuffer = 1024
	workerCount := runtime.NumCPU()
	if workerCount < 2 {
		workerCount = 2
	}
	if workerCount > 16 {
		workerCount = 16
	}
	work := make(chan queuedEvent, workerChanBuffer)

	var wg sync.WaitGroup
	for i := 0; i < workerCount; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for e := range work {
				h.handleEventAt(&e.meta, e.seq, e.readAt)
				if e.meta.Fd >= 0 {
					h.finish()
				}
			}
		}()
	}
	defer func() {
		close(work)
		wg.Wait()
	}()

	buf := make([]byte, 4096)
	pollFds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLIN}}
	if h.wakeFd > 0 {
		pollFds = append(pollFds, unix.PollFd{Fd: int32(h.wakeFd), Events: unix.POLLIN})
	}
	h.markStarted() // the workers are up and the next call is the first poll
	for {
		if h.closed.Load() {
			return nil
		}
		select {
		case <-ctx.Done():
			h.drainQueued(buf, work)
			return nil
		default:
		}
		// wakeFd ends this wait on cancel or Close. The timeout is only a
		// backstop for a Handler without one. Once the wake fd is written
		// this Run is on its way out, so it is cleared only by the next Run.
		_, err := unix.Poll(pollFds, 200)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if h.closed.Load() {
				return nil
			}
			return fmt.Errorf("fanotify poll: %w", err)
		}
		if pollFds[0].Revents&unix.POLLIN == 0 {
			continue
		}
		room := h.room(len(buf))
		if room == 0 {
			h.awaitRoom(ctx, 200*time.Millisecond)
			continue
		}
		n, err := h.read(buf[:room])
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) {
				// The kernel denied the event it could not make an fd for.
				// Count it and read on: ending Run here would turn one
				// denied open into a hung build.
				h.lostToFdExhaustion(ctx, 50*time.Millisecond)
				continue
			}
			if h.closed.Load() {
				return nil
			}
			return fmt.Errorf("fanotify read: %w", err)
		}
		// Parse + dispatch events to worker pool. Reader stays fast;
		// workers do the hashing in parallel.
		h.processBatchToWorkers(buf[:n], work)
	}
}

// eventSize is the size of one event: FAN_EVENT_METADATA_LEN, with no info
// records (the group reports no FID).
const eventSize = 24

// defaultMaxInflight is the in-flight cap for this process: a quarter of its
// soft RLIMIT_NOFILE, at least 16 and at most 1024. Go has already raised the
// soft limit to the hard one (syscall/rlimit.go); the other three quarters
// are left to the rest of cilock.
func defaultMaxInflight() int {
	var lim unix.Rlimit
	if unix.Getrlimit(unix.RLIMIT_NOFILE, &lim) != nil || lim.Cur == unix.RLIM_INFINITY {
		return 1024
	}
	return int(min(1024, max(16, lim.Cur/4)))
}

// room is how many bytes the next read may take: whole events, no more than
// the in-flight cap has left, at most n bytes.
func (h *Handler) room(n int) int {
	free := int64(h.maxInflight) - h.inflight.Load()
	if free <= 0 {
		return 0
	}
	if !h.fdErrors {
		free = 1
	}
	return int(min(int64(n/eventSize), free)) * eventSize
}

// awaitRoom waits for a worker to finish an event, ctx to end, or d. The
// events the reader leaves unread stay queued in the kernel.
func (h *Handler) awaitRoom(ctx context.Context, d time.Duration) {
	h.stats.InflightStalls.Add(1)
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-h.finished:
	case <-ctx.Done():
	case <-t.C:
	}
}

// lostToFdExhaustion records the one event a read could not make an fd for
// (fs/notify/fanotify/fanotify_user.c fanotify_read): a permission event the
// kernel denied, or a close-write it dropped. Without FAN_REPORT_FD_ERROR the
// reader cannot tell which, so it counts a denial (the gap may over-count,
// never hide one) and marks close-writes unrecorded, so every held digest is
// re-checked at harvest. It waits only for an fd of its own to come back: with
// none in flight nothing will, and a wait would hold every open queued behind
// this one (2000 queued opens at 50 ms each is a build stalled 100 s).
func (h *Handler) lostToFdExhaustion(ctx context.Context, d time.Duration) {
	h.stats.KernelDenials.Add(1)
	h.closeUnrecorded.Store(true)
	if h.inflight.Load() > 0 {
		h.awaitRoom(ctx, d)
	}
}

// finish records that a worker has closed an event's fd.
func (h *Handler) finish() {
	h.inflight.Add(-1)
	select {
	case h.finished <- struct{}{}:
	default:
	}
}

// abandon closes the group fd of a Run that failed, unless Close already
// has. The kernel answers every waiting permission event FAN_ALLOW and stops
// queueing (fanotify_release). A close-write may have gone unseen, so every
// held digest is re-checked at harvest. EBADF means the fd is no longer
// ours, and its number may already name another file, so it is not closed.
func (h *Handler) abandon(cause error) {
	h.stats.ReaderFailures.Add(1)
	h.closeUnrecorded.Store(true)
	h.runMu.Lock()
	first := h.closed.CompareAndSwap(false, true)
	h.runMu.Unlock()
	if !first {
		return
	}
	if h.wakeFd > 0 {
		_ = unix.Close(h.wakeFd)
	}
	if !errors.Is(cause, unix.EBADF) {
		_ = unix.Close(h.fd)
	}
}

// fanotifyEventSize is one event's length: metadata only, since the group
// reports neither file handles nor pidfds.
const fanotifyEventSize = 24

// QueuedThrough is an upper fence in the handler's read sequence
// (ExitedClose.Seq): every event the kernel queued before it was read has a
// sequence at or below it. It is the events read so far plus the events
// still queued (FIONREAD), both read under readMu, so no read falls between
// them. A queued permission event the kernel cancels (its task killed)
// lowers every later event's sequence, so this bounds earlier events only:
// it is the ptrace record's fence for a number's first sighting, never for a
// number being freed (ReadThrough). ok is false when the queue cannot be
// read, the group is closed, or the read sequence stopped counting events
// one for one.
func (h *Handler) QueuedThrough() (fence uint64, ok bool) {
	h.readMu.Lock()
	defer h.readMu.Unlock()
	read := h.seq.Load()
	n, err := unix.IoctlGetInt(h.fd, unix.TIOCINQ) // FIONREAD: the bytes queued
	if err != nil || n < 0 || n%fanotifyEventSize != 0 || h.seqBroken.Load() {
		return 0, false
	}
	return read + uint64(n/fanotifyEventSize), true //nolint:gosec // n is non-negative
}

// ReadThrough is a fence for a number about to be freed: every event queued
// after it returns has a read sequence above it, even if the kernel drops a
// queued permission event (fanotify removes one whose waiting task is killed
// without read(2) ever returning it, so FIONREAD can count an event that
// never gets a sequence, and QueuedThrough is not safe for this). It waits up
// to wait for the reader to empty the queue, so every event queued before it
// is already read and the fence covers them; drained is false when the queue
// did not empty in time, and the fence is then the events read so far, still
// below every later event. ok is false when the queue cannot be read or the
// read sequence stopped counting events one for one.
func (h *Handler) ReadThrough(wait time.Duration) (fence uint64, drained, ok bool) {
	deadline := time.Now().Add(wait)
	for {
		h.readMu.Lock()
		read := h.seq.Load()
		n, err := unix.IoctlGetInt(h.fd, unix.TIOCINQ) // FIONREAD: the bytes queued
		broken := h.seqBroken.Load()
		h.readMu.Unlock()
		if err != nil || broken {
			return 0, false, false
		}
		if n == 0 || !time.Now().Before(deadline) {
			return read, n == 0, true
		}
		time.Sleep(100 * time.Microsecond)
	}
}

// read reads events from the group fd and reserves their read sequence
// (batchBase), under readMu: QueuedThrough, which takes the same lock, never
// sees events the kernel has handed over that hold no sequence yet.
func (h *Handler) read(buf []byte) (int, error) {
	h.readMu.Lock()
	defer h.readMu.Unlock()
	var n int
	var err error
	if h.readFn != nil {
		n, err = h.readFn(h.fd, buf)
	} else {
		n, err = unix.Read(h.fd, buf)
	}
	if n > 0 {
		k := h.countEvents(buf[:n])
		h.batchBase = h.seq.Add(k) - k
	}
	return n, err
}

// countEvents counts the events in one read. An event that is not exactly
// one 24-byte event breaks the read sequence (seqBroken): it no longer
// counts the queue event for event.
func (h *Handler) countEvents(data []byte) uint64 {
	var k uint64
	for len(data) >= fanotifyEventSize {
		l := int(binary.LittleEndian.Uint32(data[0:]))
		if l != fanotifyEventSize {
			h.seqBroken.Store(true)
		}
		if l < fanotifyEventSize || l > len(data) {
			break
		}
		k++
		data = data[l:]
	}
	if len(data) != 0 {
		h.seqBroken.Store(true)
	}
	return k
}

// drainBudget bounds drainQueued.
const drainBudget = time.Second

// drainQueued dispatches events the kernel had already queued when the run
// was cancelled. Cancellation comes after the wrapped build exited, so its
// last FAN_CLOSE_WRITE notifications are sitting in the queue. Bounded
// because a daemon the build left behind may keep the queue busy; the
// digests are confirmed against the files at harvest whatever this misses.
func (h *Handler) drainQueued(buf []byte, work chan<- queuedEvent) {
	deadline := time.Now().Add(drainBudget)
	pollFds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLIN}}
	for time.Now().Before(deadline) {
		n, err := unix.Poll(pollFds, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 || pollFds[0].Revents&unix.POLLIN == 0 {
			return
		}
		room := h.room(len(buf))
		if room == 0 {
			h.awaitRoom(context.Background(), 10*time.Millisecond)
			continue
		}
		m, err := h.read(buf[:room])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EMFILE) || errors.Is(err, unix.ENFILE) {
			h.lostToFdExhaustion(context.Background(), 10*time.Millisecond)
			continue
		}
		if err != nil {
			return
		}
		h.processBatchToWorkers(buf[:m], work)
	}
}

// processBatchToWorkers parses one read()'s worth of events and
// forwards each to the worker pool. Same parsing as processBatch
// but writes to a channel instead of handling inline.
func (h *Handler) processBatchToWorkers(data []byte, work chan<- queuedEvent) {
	const metadataSize = 24
	readAt := time.Now() // one clock read per read(2), for permClock
	next := h.batchBase
	for len(data) >= metadataSize {
		var meta unix.FanotifyEventMetadata
		meta.Event_len = binary.LittleEndian.Uint32(data[0:])
		meta.Vers = data[4]
		meta.Reserved = data[5]
		meta.Metadata_len = binary.LittleEndian.Uint16(data[6:])
		meta.Mask = binary.LittleEndian.Uint64(data[8:])
		meta.Fd = int32(binary.LittleEndian.Uint32(data[16:]))
		meta.Pid = int32(binary.LittleEndian.Uint32(data[20:]))

		if meta.Event_len < metadataSize || int(meta.Event_len) > len(data) {
			break
		}
		if meta.Fd >= 0 {
			h.inflight.Add(1)
		}
		// The sequence read reserved for this batch, in order.
		next++
		e := queuedEvent{meta: meta, seq: next}
		if meta.Fd >= 0 && meta.Mask&unix.FAN_OPEN_PERM != 0 {
			e.readAt = readAt
			h.perm.begin(readAt)
		}
		work <- e
		data = data[meta.Event_len:]
	}
}

// handleOne processes a single fanotify event and writes the
// response. Thread-safe via atomic counters + digestMu — N workers
// can call concurrently from the Run loop.
//
// Always responds FAN_ALLOW even on hash failure — we're here for
// attestation, not access control. Closing the event fd is REQUIRED;
// without it we leak fds and the kernel eventually stalls.
//
// handleOne takes meta as the next event in queue order.
func (h *Handler) handleOne(meta *unix.FanotifyEventMetadata) {
	h.handleEvent(meta, h.seq.Add(1))
}

// fileID names one file for its whole life, independent of its path. An
// inode number is reused once a file is unlinked and closed, so the birth
// time is part of the name: a file created later in the same inode is
// another file, and its close-write must not drop a digest of the first
// (Codex, #15447 round 2). A filesystem that reports no birth time gives no
// fileID, and its files are tracked by path alone, as before.
type fileID struct {
	dev, ino  uint64
	btimeSec  int64
	btimeNsec uint32
}

func fdFileID(fd int32) (fileID, bool) {
	id, _, ok := fdFileState(fd)
	return id, ok
}

// fdFileState is fdFileID, plus whether the file is still as before showed it
// (same, by changedSince). One statx serves both, so the check after a hash
// costs no extra call.
func fdFileState(fd int32, before ...*syscall.Stat_t) (id fileID, same, ok bool) {
	var stx unix.Statx_t
	const want = unix.STATX_INO | unix.STATX_BTIME | unix.STATX_SIZE | unix.STATX_MTIME | unix.STATX_CTIME
	if unix.Statx(int(fd), "", unix.AT_EMPTY_PATH, want, &stx) != nil {
		return fileID{}, false, false
	}
	if len(before) == 1 && before[0] != nil {
		same = stx.Mask&(unix.STATX_INO|unix.STATX_SIZE|unix.STATX_MTIME|unix.STATX_CTIME) ==
			unix.STATX_INO|unix.STATX_SIZE|unix.STATX_MTIME|unix.STATX_CTIME &&
			!changedSince(before[0], stx.Ino, int64(stx.Size), stx.Mtime, stx.Ctime) //nolint:gosec // st_size is non-negative
	}
	if stx.Mask&(unix.STATX_INO|unix.STATX_BTIME) != unix.STATX_INO|unix.STATX_BTIME {
		return fileID{}, same, false
	}
	return fileID{
		dev:       unix.Mkdev(stx.Dev_major, stx.Dev_minor),
		ino:       stx.Ino,
		btimeSec:  stx.Btime.Sec,
		btimeNsec: stx.Btime.Nsec,
	}, same, true
}

// changedSince reports whether a file's inode, size, mtime or ctime differ
// from before's. A write the coarse timestamp clock cannot tell apart (same
// size, same tick) passes; multigrain timestamps (Linux 6.13) close that.
func changedSince(before *syscall.Stat_t, ino uint64, size int64, mtime, ctime unix.StatxTimestamp) bool {
	return uint64(before.Ino) != ino || before.Size != size || //nolint:unconvert // Stat_t field widths differ across GOARCH
		before.Mtim.Sec != mtime.Sec || before.Mtim.Nsec != int64(mtime.Nsec) ||
		before.Ctim.Sec != ctime.Sec || before.Ctim.Nsec != int64(ctime.Nsec)
}

// heldDigest is one open-time digest: the file it was read from and the queue
// sequence of the open.
type heldDigest struct {
	id     fileID
	seq    uint64
	digest [32]byte
	gen    uint32 // the descriptor's inode generation; 0 unknown
	snap   hashSnap
}

// queuedEvent is one event and its place in the kernel's queue.
type queuedEvent struct {
	meta unix.FanotifyEventMetadata
	seq  uint64
	// readAt is when the read(2) that returned a permission event came
	// back, zero for any other event; permClock has begun it.
	readAt time.Time
}

// handleEvent is handleOne for the event the kernel queued seq-th.
func (h *Handler) handleEvent(meta *unix.FanotifyEventMetadata, seq uint64) {
	h.handleEventAt(meta, seq, time.Time{})
}

// handleEventAt is handleEvent for an event read at readAt. A permission
// event with a read time is ended in permClock when it returns: every path
// through here responds to a permission event, and nothing but the event
// fd's close follows the response.
func (h *Handler) handleEventAt(meta *unix.FanotifyEventMetadata, seq uint64, readAt time.Time) {
	if !readAt.IsZero() {
		defer func() { h.perm.end(readAt, time.Now()) }()
	}
	h.stats.EventsReceived.Add(1)

	start := time.Now()
	defer func() {
		if elapsed := time.Since(start); elapsed > h.HandlerBudget {
			h.stats.HandlerTimeouts.Add(1)
		}
	}()

	// FAN_Q_OVERFLOW: the kernel dropped events because our handler
	// fell behind. Count these explicitly — they're the canonical
	// signal that fanotify lost data. The kernel emits this synthetic
	// event with Fd == FAN_NOFD (a fanotify-specific sentinel = -1).
	if meta.Mask&unix.FAN_Q_OVERFLOW != 0 {
		h.stats.QueueOverflows.Add(1)
		h.closeUnrecorded.Store(true)
		// No fd to close, no response to write.
		return
	}

	// fd<0 means kernel had no fd to give us (rare; OOM, anonymous
	// inode). Allow anyway — we can't hash but the tracee shouldn't
	// be blocked.
	if meta.Fd < 0 {
		h.stats.UnknownFamily.Add(1)
		if h.fdErrors && meta.Mask&unix.FAN_OPEN_PERM != 0 {
			// The kernel could not create this event's fd and has answered
			// it FAN_DENY already (fanotify_read).
			h.stats.KernelDenials.Add(1)
		}
		if meta.Mask&unix.FAN_CLOSE_WRITE != 0 {
			// The file is unknown: a write the trace cannot place, counted
			// for the coverage gap as well as re-checked at harvest.
			h.stats.CloseWritesNoFd.Add(1)
			h.closeUnrecorded.Store(true)
		}
		h.respond(meta.Fd, true)
		return
	}
	defer func() { _ = unix.Close(int(meta.Fd)) }()

	isOpenPerm := meta.Mask&unix.FAN_OPEN_PERM != 0
	isCloseWrite := meta.Mask&unix.FAN_CLOSE_WRITE != 0

	// respondIfPerm writes the kernel response only for permission
	// events. FAN_CLOSE_WRITE is a notification — responding to it is
	// wrong (the kernel isn't waiting). Centralizing this keeps every
	// early-return path correct for both event classes.
	respondIfPerm := func() {
		if isOpenPerm {
			h.respond(meta.Fd, true)
		}
	}

	// Under FAN_REPORT_TID the sender is a thread: name its process, which is
	// what every check below reads meta.Pid as, and keep the thread for the
	// open order. cilock's main thread is its process and needs no read. A
	// close-write whose thread cannot be shown to be the one that queued it
	// (gone, or its number now another thread's) is held as an exited
	// closer's, as a gone process's is, for the close record to decide. The read is of /proc/<tid>/status,
	// and procfs is never marked (MountPointsToMark), so it queues no event
	// for a worker to answer.
	tid := 0
	if h.reportsTID && meta.Pid > 0 && int(meta.Pid) != h.selfPID {
		tid = int(meta.Pid)
		tgid, known, err := h.threadGroup(tid, isOpenPerm, seq)
		if err != nil {
			if isOpenPerm {
				h.unnamedOpener(tid, err)
			}
			if isCloseWrite {
				h.closeWriteNotShownBuild(h.readEventFile(meta.Fd), known, errSenderGone, seq)
				h.unignoreFD(meta.Fd)
			}
			h.stats.ForeignSkips.Add(1)
			respondIfPerm()
			return
		}
		meta.Pid = int32(tgid) //nolint:gosec // a tgid read from /proc fits the field it came beside
	}

	// PID self-exclusion: never hash cilock's OWN opens. The handler itself
	// opens files under the same global marks (the /proc/self/fd readlink
	// target, hashFD's read, the FanotifyMark ignore-path). Hashing those
	// would make the handler block on a permission event of its own — the
	// classic fanotify self-deadlock — and under load it strands the whole
	// worker pool. A permission event from our own PID is released at once.
	//
	// A close-write in our name is still a close of the build's file: reading
	// a tracee's /proc/<pid>/fd/<n> takes a reference on its open file for a
	// moment (fget_task), and when the tracee closes the file meanwhile our
	// release is the last one, so the kernel queues its FAN_CLOSE_WRITE with
	// our pid. The file changed and its last writer is done: it is marked
	// written, as any close is, and nothing is hashed for it here.
	if int(meta.Pid) == h.selfPID {
		if isCloseWrite {
			if f := h.readEventFile(meta.Fd); f.path != "" {
				h.markWritten(f.path, f.id, seq)
			} else {
				h.closeUnrecorded.Store(true)
			}
			h.unignoreFD(meta.Fd)
		}
		respondIfPerm()
		return
	}

	// Build-scope gate. Only the wrapped build's own process tree produces
	// materials/products we must hash. Our marks can be reached by other
	// processes (see the buildPgid field), so without
	// this we ALSO intercept (and, by hashing, briefly BLOCK) every other
	// process's opens — above all the CI runner that launched us. Stalling a
	// foreign opener perturbs its lifecycle: the GitHub Actions runner relies
	// on a prompt SIGCHLD/reap of its step shell, and a fanotify-delayed open
	// in its reaper path makes .NET's Process.Exited never fire — the step
	// then hangs to the job timeout (runner ProcessInvoker has no fallback if
	// that event is missed). senderNotBuild decides by the build's fork
	// lineage where a source for it exists (the ptrace tracer, the eBPF
	// tracer's task storage), else by process group (the build child is its
	// own group leader: Setpgid, set by configureProcessReaping). Foreign
	// opener → release at once, no hash. Before SetBuildPgid, with no
	// lineage answer, a handler armed by New places the sender by its group
	// leader's parent (preStartNotBuild), and only a handler built without
	// New (tests) takes every event as the build's (#15892).
	if isCloseWrite && !isOpenPerm && h.closeWriteDelay > 0 {
		time.Sleep(h.closeWriteDelay)
	}
	notBuild, pidErr := h.senderNotBuild(int(meta.Pid))
	if notBuild {
		// Not hashed: the sender cannot be shown to be the build's (it
		// may simply have exited first). The file still changed, so the
		// open-time digests queued before this close are dropped.
		if isCloseWrite {
			// A closer that could not be read (ESRCH: it exited before
			// this event was read) may be the build's:
			// AttributeExitedClosers decides once the build's process
			// tree is known, and counts what it cannot decide.
			h.closeWriteNotShownBuild(h.readEventFile(meta.Fd), int(meta.Pid), pidErr, seq)
			h.unignoreFD(meta.Fd)
		}
		h.stats.ForeignSkips.Add(1)
		respondIfPerm()
		return
	}

	if !isOpenPerm && !isCloseWrite {
		// An event we didn't ask for. Only release the tracee if it's a
		// permission class event; notifications need no response.
		respondIfPerm()
		return
	}

	// Resolve path via /proc/self/fd/<fd> readlink — works because
	// we OWN this fd (kernel handed it to us). The path is the
	// canonical kernel-resolved path the tracee actually opened/closed,
	// relative to the build's root (fdPath).
	realPath, named := h.fdPath(meta.Fd)
	if !named {
		h.stats.HashErrors.Add(1)
		if isCloseWrite {
			h.closeUnrecorded.Store(true)
		}
		if isOpenPerm {
			h.digestMu.Lock()
			h.openersLost = true // an open of some path by some pid went unnamed
			h.digestMu.Unlock()
		}
		respondIfPerm()
		return
	}
	if isOpenPerm {
		h.noteOpener(realPath, int(meta.Pid), tid, seq)
		if id, ok := fdFileID(meta.Fd); ok {
			h.noteOpenFile(realPath, id)
		}
	}

	if isCloseWrite {
		id, _ := fdFileID(meta.Fd)
		h.markWritten(realPath, id, seq)
		h.unignoreFD(meta.Fd)
	}

	// Product capture (close-write) is scoped to the build workspace —
	// hashing every closed file across the whole marked filesystem (every
	// /tmp/go-build/*.a) would be ruinous, and products live in the
	// workspace. Reads (open-perm) stay filesystem-wide so materials are
	// captured wherever they're read from.
	// Outside it a close-write is hashed for its record only
	// (close_records_linux.go), up to closeCap bytes.
	inWorkspace := h.underWorkspace(realPath)

	// Skip non-regular files AND any fd we can't stat. Pipes/sockets/devices
	// must NOT be hashed — reading them drains the tracee's content or blocks
	// forever with no writer — and an un-stattable fd is just as unsafe to
	// read. Release the opener immediately on EITHER condition rather than
	// fall through to a read that could strand it (the old `err == nil` guard
	// let a Fstat error fall through to hashFD — a stranding path).
	var stat syscall.Stat_t
	// A close-write of a file already unlinked is no product either: the
	// link reads "<path> (deleted)", a name no file has, and keyed by it the
	// digest came back as a phantom unresolved product. Its write was
	// marked above; the tracer's write set names the file it was.
	if err := syscall.Fstat(int(meta.Fd), &stat); err != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		(isCloseWrite && stat.Nlink == 0) {
		respondIfPerm()
		return
	}

	// hashWithDeadline bounds the read by HandlerBudget: the kernel never
	// times out a FAN_OPEN_PERM wait, so the response must never be gated on
	// an unbounded read. On budget expiry we release the opener anyway and
	// record a coverage gap (HashDeadlines) instead of stranding it.
	var rec CloseWrite
	if isCloseWrite {
		rec = CloseWrite{Path: realPath, Dev: uint64(stat.Dev), Ino: stat.Ino} //nolint:gosec,unconvert // Stat_t.Dev widths differ by GOARCH
		if h.CloseGeneration != nil {
			rec.Gen, _ = h.CloseGeneration(int(meta.Fd), stat.Ino)
		}
		if !inWorkspace && stat.Size > h.capBytes() {
			rec.Reason = overCap(stat.Size)
			h.noteCloseWrite(rec)
			return
		}
		rec.StartNs = monotonicNs()
	}
	hashStart := time.Now()
	snap := snapOf(&stat)
	if isOpenPerm {
		snap = h.armWatch(int(meta.Fd), snap) // before the hash: a write after it is a write after the arm
	}
	digest, nBytes, err := h.hashWithDeadline(int(meta.Fd))
	if isOpenPerm && !readAt.IsZero() {
		h.perm.addHash(time.Since(hashStart))
	}
	if err != nil {
		if errors.Is(err, errHashDeadline) {
			h.stats.HashDeadlines.Add(1)
		} else {
			h.stats.HashErrors.Add(1)
		}
		respondIfPerm()
		return
	}
	h.stats.EventsHashed.Add(1)
	h.stats.BytesHashed.Add(uint64(nBytes))

	id, same, _ := fdFileState(meta.Fd, &stat)
	if isCloseWrite {
		rec.EndNs = monotonicNs()
		if same {
			rec.Digest, rec.HasDigest = digest, true
		} else {
			rec.Reason = "changed while hashed"
		}
		h.noteCloseWrite(rec)
		if !inWorkspace {
			return
		}
	}
	if isOpenPerm && !same {
		// The file changed while it was hashed (or cannot be shown not to
		// have): the digest is of no state it was in, and a hash-once mark
		// now would outlive the change that raised its modify. Keep neither.
		h.stats.HashRaces.Add(1)
		respondIfPerm()
		return
	}
	if isOpenPerm {
		h.bindOpen(tid, seq, &stat, digest, realPath, id, snap)
	}
	// The generation of the descriptor just hashed: the digest's file in the
	// eBPF tracer's terms (dev, ino, generation).
	var gen uint32
	if isOpenPerm && id != (fileID{}) && h.FileGeneration != nil {
		if g, ok := h.FileGeneration(int(meta.Fd), stat.Ino); ok {
			gen = g
		}
	}
	h.digestMu.Lock()
	if isCloseWrite {
		// FINAL written content → product. Authoritative (content at
		// close), overrides any earlier open-time entry for this path.
		if h.MaxDigests <= 0 || len(h.closeWriteDigests) < h.MaxDigests {
			h.closeWriteDigests[realPath] = digest
		} else if _, existing := h.closeWriteDigests[realPath]; existing {
			h.closeWriteDigests[realPath] = digest
		} else {
			h.stats.DigestsCapHit.Add(1)
		}
	}
	closed, w := h.lastCloseLocked(realPath, id)
	if isOpenPerm && ((w && seq < closed) || (!w && h.writtenFull)) {
		// Queued before the path's last close-write: these bytes are not
		// what the file held once written (#14942). Past the cap the
		// handler cannot tell, so it keeps nothing. Leave it unobserved.
		if !w {
			h.stats.DigestsCapHit.Add(1)
		}
	} else if isOpenPerm && seq < h.digestSeq[realPath] {
		// A later-queued open of this path is already held; it stands. An
		// open of another file under the name is kept beside it.
		if held := h.digestFile[realPath]; id != (fileID{}) && held != id {
			h.stashLocked(realPath, heldDigest{id: id, seq: seq, digest: digest, gen: gen, snap: snap})
			h.noteMultiFileLocked(realPath, held)
		}
	} else if isOpenPerm {
		// Open-time content → read/material.
		if h.MaxDigests > 0 && len(h.digests) >= h.MaxDigests {
			if _, existing := h.digests[realPath]; !existing {
				h.stats.DigestsCapHit.Add(1)
				h.digestMu.Unlock()
				h.respond(meta.Fd, true)
				return
			}
		}
		if held, ok := h.digestFile[realPath]; ok && held != id {
			h.stashLocked(realPath, heldDigest{id: held, seq: h.digestSeq[realPath], digest: h.digests[realPath], gen: h.digestGen[realPath], snap: h.digestSnap[realPath]})
			if id != (fileID{}) {
				h.noteMultiFileLocked(realPath, held)
			}
		}
		h.unstashLocked(realPath, func(e heldDigest) bool { return e.id == id })
		h.digests[realPath] = digest
		if h.digestSnap == nil {
			h.digestSnap = make(map[string]hashSnap)
		}
		h.digestSnap[realPath] = snap
		if h.digestSeq == nil {
			h.digestSeq = make(map[string]uint64)
		}
		h.digestSeq[realPath] = seq
		if h.digestFile == nil {
			h.digestFile = make(map[string]fileID)
			h.fileDigests = make(map[fileID][]string)
		}
		if old, ok := h.digestFile[realPath]; !ok || old != id {
			h.unindexLocked(realPath)
			if id != (fileID{}) {
				h.digestFile[realPath] = id
				h.fileDigests[id] = append(h.fileDigests[id], realPath)
			}
		}
		if id != (fileID{}) {
			h.setDigestGenLocked(realPath, gen)
		}
	}
	h.digestMu.Unlock()

	// "hash once": now that this inode's content
	// is captured, stop the kernel notifying us about repeat opens of it.
	// Only for a file the build cannot rewrite: a store through a shared
	// mapping does not clear the mark, so a reread of a rewritten material
	// would go unseen (#15568).
	if h.ignoreOnce && isOpenPerm && !h.buildMayRewrite(realPath, &stat) &&
		h.maybeIgnoreInode(statInode(&stat), int(meta.Fd), realPath, &stat) {
		// The file changed before the mark landed, so the bytes the opener
		// is about to read may not be the ones hashed: the digest this open
		// saved goes too, and the read is left to the trace as unhashed
		// (or matched against another file's digest, which #16782 gaps).
		h.digestMu.Lock()
		if s, ok := h.digestSeq[realPath]; ok && s == seq && h.digestFile[realPath] == id {
			h.dropDigestLocked(realPath)
		}
		h.digestMu.Unlock()
	}

	respondIfPerm()
}

// markWritten records that path was closed after writing as the seq-th
// queued event, and drops the open-time digest held for it if that open was
// queued earlier: those bytes are gone. An open queued after the close (a
// linker reading a compiler's object) read the written content and stays.
// Remembering paths is capped by MaxDigests. Past the cap a written path
// cannot be remembered, so its digest is dropped whatever its order and
// writtenFull stops every later open-time digest from being stored: a gap,
// counted as DigestsCapHit, never a pre-write hash.
func (h *Handler) markWritten(path string, id fileID, seq uint64) {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	if id != (fileID{}) {
		if h.writtenFile == nil {
			h.writtenFile = make(map[fileID]uint64)
		}
		retained := true
		if prev, ok := h.writtenFile[id]; ok {
			h.writtenFile[id] = max(prev, seq)
		} else if h.MaxDigests > 0 && len(h.writtenFile) >= h.MaxDigests {
			// Capped like written: past it, writtenFull stops every open of
			// a path not already remembered from being stored.
			h.stats.DigestsCapHit.Add(1)
			h.writtenFull = true
			retained = false
		} else {
			h.writtenFile[id] = seq
		}
		// The file may hold a digest under a name it no longer has. That
		// index is bounded by the digests it names, so it works past the cap.
		// A file the set cannot remember could not be checked at harvest, so
		// every digest of it goes, whatever its order (Codex, #15447 round 3).
		// Its superseded digests go first, so none is restored below.
		for _, p := range append([]string(nil), h.supersededByFile[id]...) {
			h.unstashLocked(p, func(e heldDigest) bool { return e.id == id && (!retained || e.seq < seq) })
		}
		for _, p := range append([]string(nil), h.fileDigests[id]...) {
			if !retained || h.digestSeq[p] < seq {
				h.dropDigestLocked(p)
			}
		}
	}
	if h.written == nil {
		h.written = make(map[string]uint64)
	}
	if prev, ok := h.written[path]; ok {
		if seq > prev {
			h.written[path] = seq
		}
	} else if h.MaxDigests > 0 && len(h.written) >= h.MaxDigests {
		h.stats.DigestsCapHit.Add(1)
		h.writtenFull = true
		h.dropDigestLocked(path)
		return
	} else {
		h.written[path] = seq
	}
	if id == (fileID{}) {
		// writtenAnon's keys are written's, so written's cap bounds it.
		if h.writtenAnon == nil {
			h.writtenAnon = make(map[string]uint64)
		}
		h.writtenAnon[path] = max(h.writtenAnon[path], seq)
		// An unidentified write may have changed any file under the name.
		h.unstashLocked(path, func(e heldDigest) bool { return e.seq < seq })
	}
	// A digest of another identified file under this name was handled above
	// by file, not by name: this write did not change what it read.
	if other := h.digestFile[path]; other != (fileID{}) && id != (fileID{}) && other != id {
		return
	}
	if h.digestSeq[path] < h.written[path] {
		h.dropDigestLocked(path)
	}
}

// lastCloseLocked is the queue sequence of the last close-write that can have
// changed what an open of file id under path read, and whether there was one.
// For an identified file that is its own close-writes and any unidentified
// one under the name; for an unidentified file, every close-write under the
// name. Callers hold digestMu.
func (h *Handler) lastCloseLocked(path string, id fileID) (uint64, bool) {
	if id == (fileID{}) {
		c, ok := h.written[path]
		return c, ok
	}
	c, ok := h.writtenFile[id]
	if a, aok := h.writtenAnon[path]; aok {
		c, ok = max(c, a), true
	}
	return c, ok
}

// dropDigestLocked drops path's held digest. The newest superseded digest of
// another file read under the name, if any, takes its place: it was older
// than the dropped one only, and the close-writes that invalidate it have
// already removed it.
func (h *Handler) dropDigestLocked(path string) {
	delete(h.digests, path)
	delete(h.digestSeq, path)
	delete(h.digestSnap, path)
	h.unindexLocked(path)
	es := h.superseded[path]
	if len(es) == 0 {
		return
	}
	best := es[0]
	for _, e := range es[1:] {
		if e.seq > best.seq {
			best = e
		}
	}
	h.unstashLocked(path, func(e heldDigest) bool { return e.id == best.id })
	h.digests[path] = best.digest
	if h.digestSnap == nil {
		h.digestSnap = make(map[string]hashSnap)
	}
	h.digestSnap[path] = best.snap
	h.digestSeq[path] = best.seq
	h.digestFile[path] = best.id
	h.fileDigests[best.id] = append(h.fileDigests[best.id], path)
	h.setDigestGenLocked(path, best.gen)
}

// SetBindOpen sets the function told of each open the handler hashed,
// before it answers: the opening thread (as FAN_REPORT_TID names it), the
// event's read sequence and the file hashed (dev in stat(2)'s encoding,
// ino). The thread is blocked in that open until the answer, so the eBPF
// tracer can stamp the open's record with the sequence
// (ebpf.Consumer.BindFanotifyOpen) and the read is bound to the digest taken
// for it, with no identity guess (#18197). bind reports whether the binding
// was stored. Safe while Run handles events; an open hashed before it is set
// is not bound.
func (h *Handler) SetBindOpen(bind func(tid int, seq, dev, ino uint64) bool) {
	h.bindOpenFn.Store(&bind)
}

// bindOpen binds the open thread tid is blocked in, the one event seq is for,
// to digest (SetBindOpen). It runs before the answer, so the open's exit sees
// the binding. tid 0 (no thread named: no FAN_REPORT_TID) and a sequence past
// 32 bits bind nothing. Past MaxDigests a binding is refused, not stored, so
// no record carries a sequence the harvest does not hold.
func (h *Handler) bindOpen(tid int, seq uint64, st *syscall.Stat_t, digest [32]byte, path string, id fileID, snap hashSnap) {
	bind := h.bindOpenFn.Load()
	if bind == nil || *bind == nil || tid <= 0 || seq == 0 || seq > math.MaxUint32 {
		return
	}
	h.digestMu.Lock()
	full := h.MaxDigests > 0 && len(h.boundDigests) >= h.MaxDigests
	h.digestMu.Unlock()
	if full || !(*bind)(tid, seq, uint64(st.Dev), uint64(st.Ino)) { //nolint:unconvert // Stat_t field widths differ across GOARCH
		h.stats.OpenBindFailures.Add(1)
		return
	}
	h.digestMu.Lock()
	if h.boundDigests == nil {
		h.boundDigests = make(map[uint32][32]byte)
	}
	h.boundDigests[uint32(seq)] = digest
	if h.boundHeld == nil {
		h.boundHeld = make(map[uint32]boundHeld)
	}
	h.boundHeld[uint32(seq)] = boundHeld{path: path, id: id, snap: snap}
	h.digestMu.Unlock()
	h.stats.OpensBound.Add(1)
}

// BoundDigests returns each bound open's digest by the low 32 bits of its
// read sequence (an open record's FanSeq). The map is a copy.
func (h *Handler) BoundDigests() map[uint32][32]byte {
	v := h.newVerifierFor(h.fd > 0 && !h.closed.Load())
	b := h.boundDigestsWith(v)
	h.noteVerdicts(v)
	return b
}

func (h *Handler) boundDigestsWith(v *verifier) map[uint32][32]byte {
	h.digestMu.Lock()
	out := make(map[uint32][32]byte, len(h.boundDigests))
	held := make(map[uint32]boundHeld, len(h.boundHeld))
	for k, v := range h.boundDigests {
		out[k] = v
		if b, ok := h.boundHeld[k]; ok {
			held[k] = b
		}
	}
	h.digestMu.Unlock()
	// A bound digest is of the bytes the open began on. Drop the ones whose
	// file no longer holds them (a write the handler cannot see came between
	// the hash and the read) or can no longer be checked (#18315).
	for k, b := range held {
		if !v.holdsBound(b.path, b.id, b.snap, out[k], k) {
			delete(out, k)
		}
	}
	return out
}

// setDigestGenLocked records gen as the generation of path's held digest;
// 0 (unknown) records nothing. Callers hold digestMu.
func (h *Handler) setDigestGenLocked(path string, gen uint32) {
	if gen == 0 {
		delete(h.digestGen, path)
		return
	}
	if h.digestGen == nil {
		h.digestGen = make(map[string]uint32)
	}
	h.digestGen[path] = gen
}

// DigestFiles returns, for each path with a digest whose file was identified,
// that file's device (st_dev encoding), inode and inode generation (0 when
// FileGeneration gave none): the file Digests' digest of the path was read
// from. The map is a copy.
func (h *Handler) DigestFiles() map[string][3]uint64 {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	out := make(map[string][3]uint64, len(h.digests))
	for k := range h.digests {
		if id := h.digestFile[k]; id != (fileID{}) {
			out[k] = [3]uint64{id.dev, id.ino, uint64(h.digestGen[k])}
		}
	}
	return out
}

// noteOpenFile records the file an open of path reached, before any rule on
// digests or written paths decides what is kept: a name whose opens reached
// two identified files is a multi-file path whatever digest it ends up with.
func (h *Handler) noteOpenFile(path string, id fileID) {
	if id == (fileID{}) {
		return
	}
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	first, seen := h.firstOpenFile[path]
	switch {
	case !seen:
		if h.firstOpenFile == nil {
			h.firstOpenFile = make(map[string]fileID)
		}
		if h.MaxDigests <= 0 || len(h.firstOpenFile) < h.MaxDigests {
			h.firstOpenFile[path] = id
		} else {
			h.identityOverflow = true
		}
	case first != id:
		h.noteMultiFileLocked(path, first)
	}
	num := [2]uint64{id.dev, id.ino}
	h.noteNumberLocked(num, id)
	switch had, ok := h.openNumbers[path][num]; {
	case ok && had != id:
		if h.reusedNumber == nil {
			h.reusedNumber = make(map[string]bool)
		}
		h.reusedNumber[path] = true
	case !ok:
		if h.MaxDigests > 0 && h.openNumbersN >= h.MaxDigests {
			h.identityOverflow = true
			return
		}
		if h.openNumbers == nil {
			h.openNumbers = make(map[string]map[[2]uint64]fileID)
		}
		if h.openNumbers[path] == nil {
			h.openNumbers[path] = make(map[[2]uint64]fileID)
		}
		h.openNumbers[path][num] = id
		h.openNumbersN++
	}
}

// noteNumberLocked records the first file seen under a device and inode
// number, by any path, and marks the number reused when another birth time
// comes under it: a file written under one name and deleted can lend its
// number to a file under another (ReusedInodeNumbers).
func (h *Handler) noteNumberLocked(num [2]uint64, id fileID) {
	had, ok := h.numberFirst[num]
	switch {
	case ok && had != id:
		if h.reusedNumbers == nil {
			h.reusedNumbers = make(map[[2]uint64]bool)
		}
		h.reusedNumbers[num] = true
	case !ok:
		if h.MaxDigests > 0 && len(h.numberFirst) >= h.MaxDigests {
			h.identityOverflow = true
			return
		}
		if h.numberFirst == nil {
			h.numberFirst = make(map[[2]uint64]fileID)
		}
		h.numberFirst[num] = id
	}
}

// IdentityTrackingOverflowed reports whether the open-time identity of some
// path went untracked (the MaxDigests cap): MultiFilePaths and
// ReusedInodePaths are then incomplete, and a reader must take every path as
// possibly multi-file and reused.
func (h *Handler) IdentityTrackingOverflowed() bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	return h.identityOverflow
}

// ReusedInodeNumbers returns the device and inode numbers that led to two
// files (two birth times) during the run, under any paths: a number is reused
// across names when a file is deleted and another is created, and a file
// identity of dev and ino alone cannot say which of them it is. The map is a
// copy.
func (h *Handler) ReusedInodeNumbers() map[[2]uint64]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	out := make(map[[2]uint64]bool, len(h.reusedNumbers))
	for k := range h.reusedNumbers {
		out[k] = true
	}
	return out
}

// ReusedInodePaths returns the paths under which one device and inode number
// led to two files (two birth times) during the run: the number was reused,
// and a file identity of dev and ino alone (DigestFiles, an eBPF open on a
// filesystem with no generation) cannot say which of them it is. The map is a
// copy.
func (h *Handler) ReusedInodePaths() map[string]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	out := make(map[string]bool, len(h.reusedNumber))
	for k := range h.reusedNumber {
		out[k] = true
	}
	return out
}

// noteMultiFileLocked records that path led to another identified file than
// held, the file its digest is of.
func (h *Handler) noteMultiFileLocked(path string, held fileID) {
	if held == (fileID{}) {
		return
	}
	if h.multiFile == nil {
		h.multiFile = make(map[string]bool)
	}
	h.multiFile[path] = true
}

// MultiFilePaths returns the paths under which more than one identified file
// was opened during the run. A process's read of one of them may have been of
// a file other than the one its digest is of. The map is a copy.
func (h *Handler) MultiFilePaths() map[string]bool {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	out := make(map[string]bool, len(h.multiFile))
	for k := range h.multiFile {
		out[k] = true
	}
	return out
}

// stashLocked keeps e as a superseded digest of path, replacing an older one
// of the same file.
func (h *Handler) stashLocked(path string, e heldDigest) {
	if e.id == (fileID{}) {
		return // an unidentified file is tracked by name only, in digests
	}
	es := h.superseded[path]
	for i := range es {
		if es[i].id == e.id {
			if e.seq > es[i].seq {
				es[i] = e
			}
			return
		}
	}
	if h.MaxDigests > 0 && h.supersededN >= h.MaxDigests {
		h.stats.DigestsCapHit.Add(1)
		return
	}
	if h.superseded == nil {
		h.superseded = make(map[string][]heldDigest)
		h.supersededByFile = make(map[fileID][]string)
	}
	h.superseded[path] = append(es, e)
	h.supersededByFile[e.id] = append(h.supersededByFile[e.id], path)
	h.supersededN++
}

// unstashLocked removes path's superseded digests that drop reports.
func (h *Handler) unstashLocked(path string, drop func(heldDigest) bool) {
	es := h.superseded[path]
	kept := es[:0]
	for _, e := range es {
		if !drop(e) {
			kept = append(kept, e)
			continue
		}
		h.supersededN--
		ps := h.supersededByFile[e.id]
		for i, p := range ps {
			if p == path {
				ps = append(ps[:i], ps[i+1:]...)
				break
			}
		}
		if len(ps) == 0 {
			delete(h.supersededByFile, e.id)
		} else {
			h.supersededByFile[e.id] = ps
		}
	}
	if len(kept) == 0 {
		delete(h.superseded, path)
	} else {
		h.superseded[path] = kept
	}
}

// unindexLocked forgets which file path's digest came from.
func (h *Handler) unindexLocked(path string) {
	id, ok := h.digestFile[path]
	if !ok {
		return
	}
	delete(h.digestFile, path)
	delete(h.digestGen, path)
	ps := h.fileDigests[id]
	for i, p := range ps {
		if p == path {
			ps = append(ps[:i], ps[i+1:]...)
			break
		}
	}
	if len(ps) == 0 {
		delete(h.fileDigests, id)
	} else {
		h.fileDigests[id] = ps
	}
}

// maybeIgnoreInode adds an inode FAN_MARK_IGNORE for FAN_OPEN_PERM so the
// kernel stops sending us open-permission events for an inode we've already
// hashed — the in-kernel collapse of a cold build's repeat-open storm.
//
// We deliberately do NOT pass FAN_MARK_IGNORE_SURV (survive-modify): a
// write to the file CLEARS the ignore mask, so the next open re-notifies
// and we re-hash. That preserves attestation correctness for materials
// rewritten mid-build — "ignore forever" would silently freeze a stale
// digest. Dedup via ignoredInodes keeps this to one syscall per inode.
//
// The mark is added through the event fd, so it lands on the inode that was
// opened (and hashed) even if a rename(2) replaced the name meanwhile: a mark
// by path would land on the new, never-hashed file and silence its opens.
// before, when given, is the file's state before the hash; a file changed
// since then (before the mark landed, so its modify cleared nothing) has the
// mark taken off again and is never marked again, and it reports true: the
// caller then keeps no digest of this open either.
func (h *Handler) maybeIgnoreInode(ino inodeKey, fd int, path string, before *syscall.Stat_t) (raced bool) {
	if ino.ino == 0 {
		return false // fstat failed earlier; can't safely dedup by inode
	}
	h.ignoreMu.Lock()
	defer h.ignoreMu.Unlock()
	if _, done := h.ignoredInodes[ino]; done {
		return false
	}
	if _, never := h.neverIgnore[ino]; never || h.neverIgnoreFull {
		return false
	}
	flag, err := h.addIgnoreMark(fd)
	if err != nil {
		// Not recorded, so a later event for the same inode retries.
		h.stats.IgnoreMarkErrors.Add(1)
		return false
	}
	m := ignoreMark{flag: flag, path: path}
	h.ignoredInodes[ino] = m
	h.stats.IgnoreMarksAdded.Add(1)
	if before == nil {
		return false
	}
	var now syscall.Stat_t
	if syscall.Fstat(fd, &now) == nil && !changedSince(before, uint64(now.Ino), now.Size, //nolint:unconvert // Stat_t field widths differ across GOARCH
		unix.StatxTimestamp{Sec: now.Mtim.Sec, Nsec: uint32(now.Mtim.Nsec)},   //nolint:gosec // tv_nsec < 1e9
		unix.StatxTimestamp{Sec: now.Ctim.Sec, Nsec: uint32(now.Ctim.Nsec)}) { //nolint:gosec // tv_nsec < 1e9
		return false
	}
	h.stats.IgnoreMarkRaces.Add(1)
	h.removeMarkLocked(ino, m, fd, "")
	h.blockIgnoreLocked(ino)
	return true
}

// buildMayRewrite reports whether the traced build could rewrite the file
// it just read, in which case it gets no hash-once ignore mark. A store
// through a shared mapping does not clear an ignore mark, and the writer's
// close-write reaches the handler after the kernel let a reread through
// unseen (measured: 5 of 5 immediate rereads after a mapped rewrite lost;
// a write(2) rewrite clears the mark in the kernel and loses none). The
// files a build rewrites are its workspace and its scratch directories, so
// those get no mark; toolchains and system headers keep hash-once.
//
// A file outside both that the build rewrites through a shared mapping
// and reads again before the handler sees the close is the residual: it is
// counted (UnobservedRewriteWindows), and the eBPF tracer's view of the
// mapping makes it a coverage gap (SharedWritableMapping). Judging by the
// build's credentials as well cost 47% on a root-run c-make build (every
// system header lost hash-once) for that rare case.
// The workspace is also one of tempRoots in its resolved form (New), since
// the paths compared are the kernel's resolved ones.
//
// Nor does a file the build's own credentials may write (st, from the open
// being handled): a build rewrites its caches in place wherever they live
// (lane 0 baseline, #18055: every window was a cache file outside both,
// uv's ~/.cache/uv index and go's GOCACHE action entries, and the windows
// refused 7 of 42 training targets). A file with no mark has every open
// delivered and hashed, so no read of it can be hidden. A build running as
// root may write every root-owned file, so for it only world-writable
// files lose the mark, which keeps hash-once on system headers (the 47%
// above); its rewrites of the rest stay counted.
func (h *Handler) buildMayRewrite(path string, st *syscall.Stat_t) bool {
	return h.underWorkspace(path) || h.underTempRoot(path) || h.buildMayWrite(st)
}

// SetBuildCredential gives the uid and gid the build runs as. Until it is
// called no file is taken to be writable by the build. Safe to call while
// Run handles events.
func (h *Handler) SetBuildCredential(uid, gid uint32) {
	h.buildCred.Store((uint64(uid)<<32 | uint64(gid)) + 1)
}

// buildMayWrite reports whether the mode bits of st let the build's uid or
// primary gid write the file, or anyone (world-writable). Supplementary
// groups and capabilities are not read: a file they make writable keeps its
// mark, and a rewrite of it stays counted.
func (h *Handler) buildMayWrite(st *syscall.Stat_t) bool {
	c := h.buildCred.Load()
	if c == 0 || st == nil {
		return false
	}
	c--
	uid, gid := uint32(c>>32), uint32(c) //nolint:gosec // the halves SetBuildCredential packed
	switch {
	case st.Mode&0o002 != 0:
		return true
	case uid == 0:
		return false
	case st.Uid == uid && st.Mode&0o200 != 0:
		return true
	}
	return st.Gid == gid && st.Mode&0o020 != 0
}

// SetBuildTempDir names the build's own $TMPDIR (from the command's
// environment, not cilock's) as a scratch directory whose files get no
// hash-once mark, beside /tmp, /var/tmp and /dev/shm. Call before Run.
// A relative dir is the build's, so it is joined to workDir (the build's
// working directory), and symlinks are resolved, because the paths it is
// compared with are the kernel's resolved ones.
func (h *Handler) SetBuildTempDir(dir, workDir string) {
	if dir == "" {
		return
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(workDir, dir)
	}
	h.tempRoots = append(h.tempRoots, resolvedRoots(dir)...)
}

// SetBuildRoot tells the handler where the build's root directory is, as
// readlink of /proc/self/fd names it from cilock's own threads. Call before
// Run.
//
// The handler names each event's file by that readlink, and the kernel
// resolves it (d_path) up to the READER's root. The build runs in a mount
// namespace of its own (enterBuildMountNS), whose mounts are copies: when
// cilock is itself chrooted, the walk up from a build file never meets
// cilock's root (another namespace's mount) and runs on to the namespace's
// root, so every name carries the chroot's host path as a prefix
// (/jail/dep.whl for the build's /dep.whl). The tracers name the same file
// relative to the build's root (the eBPF walker stops at the task's root), so
// the digests joined to nothing and the read was no material (#17174).
// Readlink of the build's root directory runs the same walk, so its name is
// exactly that prefix.
func (h *Handler) SetBuildRoot(root string) {
	h.buildRoot = root
}

// fdPath names the file fd refers to as the build names it: relative to the
// build's root. ok is false when /proc/self/fd will not resolve, or when the
// file is not under the build's root, which no build open reaches except
// through a descriptor from outside it or a chroot escape. Such a file has no
// name in the build's tree, so it is left unnamed, as an unreadable link is,
// never given a name another file may have there.
func (h *Handler) fdPath(fd int32) (string, bool) {
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", false
	}
	return underBuildRoot(h.buildRoot, p)
}

// underBuildRoot is name with the build root's own name removed from its
// front: "/" for the root itself, root+"/x" as "/x". Removing one fixed prefix
// is one-to-one, and a name without it is refused rather than passed through,
// so no two files' names become one. An empty or "/" root keeps every name.
func underBuildRoot(root, name string) (string, bool) {
	if root == "" || root == "/" {
		return name, true
	}
	if name == root {
		return "/", true
	}
	// root+"/" would name the root a second time; readlink never gives it.
	rest, ok := strings.CutPrefix(name, root)
	if !ok || !strings.HasPrefix(rest, "/") || rest == "/" {
		return "", false
	}
	return rest, true
}

// resolvedRoots is dir as given (cleaned) and with symlinks resolved, when
// that differs: an event names the resolved path, a caller may hold either.
func resolvedRoots(dir string) []string {
	dir = filepath.Clean(dir)
	roots := []string{dir}
	if r, err := filepath.EvalSymlinks(dir); err == nil && r != dir {
		roots = append(roots, r)
	}
	return roots
}

// fixedTempRoots are the scratch directories every build may write to;
// SetBuildTempDir adds the build's $TMPDIR.
func fixedTempRoots() []string {
	return []string{"/tmp", "/var/tmp", "/dev/shm"}
}

// underTempRoot reports whether path is under one of h.tempRoots.
func (h *Handler) underTempRoot(path string) bool {
	for _, root := range h.tempRoots {
		if root == "" {
			continue
		}
		if root = filepath.Clean(root); root == "/" || path == root || strings.HasPrefix(path, root+"/") {
			return true
		}
	}
	return false
}

// ignoreMark is a live hash-once mark: the flag it was added with and the
// path it was added through.
type ignoreMark struct {
	flag uint
	path string
}

// unignoreWritten handles a close-write of inode ino; fd is the event's
// descriptor for it. The inode is never ignore-marked again. If it held a
// mark, the mark is removed: the kernel clears an ignore mask on FS_MODIFY,
// but a store through a shared mapping raises none, so without this the
// build's next open of the file is never delivered and the file goes
// missing from the materials (#15568). The mark is removed through fd, the
// inode the event names, not a path.
//
// A close-write that found a live mark is counted as an unobserved rewrite
// window: a read of the file while that write was in flight (between its
// first store and this close) may not have been delivered. Nothing here can
// tell an mmap store from write(2), which leaves no such window, so each is
// reported as a coverage gap.
func (h *Handler) unignoreWritten(ino inodeKey, fd int) {
	h.ignoreMu.Lock()
	defer h.ignoreMu.Unlock()
	if !h.ignoreOnce {
		return
	}
	h.blockIgnoreLocked(ino)
	m, ok := h.ignoredInodes[ino]
	if !ok {
		return
	}
	if removed, live := h.removeMarkLocked(ino, m, fd, ""); !removed || !live {
		return
	}
	h.stats.UnobservedRewriteWindows.Add(1)
}

// SharedWritableMapping tells the handler that the build mapped inode (dev,
// ino) writable and shared, which the eBPF tracer sees. Stores through
// that mapping do not clear an ignore mark, so the inode is never
// ignore-marked again, and a live mark is removed. A live mark is counted
// (SharedWritesWhileIgnored): reads between the first store and the removal
// were not delivered, a coverage gap the trace reports. dev is st_dev.
func (h *Handler) SharedWritableMapping(dev, ino uint64) {
	if h == nil || ino == 0 {
		return
	}
	k := inodeKey{dev: dev, ino: ino}
	h.ignoreMu.Lock()
	defer h.ignoreMu.Unlock()
	if !h.ignoreOnce {
		return
	}
	h.blockIgnoreLocked(k)
	m, ok := h.ignoredInodes[k]
	if !ok {
		return
	}
	// Remove through a descriptor for the path only once it is shown to be
	// this inode: the file may have been renamed since the mark was added,
	// and a failed or foreign lookup says nothing about the mark. Then the
	// inode stays on the books (its next close-write removes the mark
	// through the event's own descriptor) and the refusal is counted.
	fd, err := unix.Open(m.path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		h.stats.SharedWritesWhileIgnored.Add(1)
		h.stats.IgnoreMarkRemoveErrors.Add(1)
		return
	}
	defer func() { _ = unix.Close(fd) }()
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || statInode(&st) != k {
		h.stats.SharedWritesWhileIgnored.Add(1)
		h.stats.IgnoreMarkRemoveErrors.Add(1)
		return
	}
	if _, live := h.removeMarkLocked(k, m, fd, ""); live {
		h.stats.SharedWritesWhileIgnored.Add(1)
	}
}

func (h *Handler) blockIgnoreLocked(k inodeKey) {
	if h.neverIgnoreFull {
		return
	}
	if _, ok := h.neverIgnore[k]; ok {
		return
	}
	if h.MaxDigests > 0 && len(h.neverIgnore) >= h.MaxDigests {
		h.neverIgnoreFull = true
		h.neverIgnore = nil
		return
	}
	if h.neverIgnore == nil {
		h.neverIgnore = make(map[inodeKey]struct{})
	}
	h.neverIgnore[k] = struct{}{}
}

// removeMarkLocked removes k's mark through dirfd and path (an empty path
// marks dirfd's own object). removed reports that k is off the books; live
// that the kernel held the mark, so reads may have been hidden by it.
// ENOENT: the kernel holds no such mark (the inode was evicted, and its
// mark with it, and the number may since name another file), so nothing
// was suppressed. Any other refusal keeps the inode on the books so a later
// write of it retries, and is counted: its reads stay undelivered, a gap.
func (h *Handler) removeMarkLocked(k inodeKey, m ignoreMark, dirfd int, path string) (removed, live bool) {
	err := fanotifyMark(h.fd, unix.FAN_MARK_REMOVE|m.flag, unix.FAN_OPEN_PERM, dirfd, path)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		h.stats.IgnoreMarkRemoveErrors.Add(1)
		return false, false
	}
	delete(h.ignoredInodes, k)
	h.stats.IgnoreMarksRemoved.Add(1)
	return true, err == nil
}

// inodeKey names an inode across the marked filesystems: an inode number
// alone repeats on another device, and a close-write there must not take
// this file's ignore mark off the books.
type inodeKey struct{ dev, ino uint64 }

func statInode(st *syscall.Stat_t) inodeKey {
	return inodeKey{dev: uint64(st.Dev), ino: uint64(st.Ino)} //nolint:unconvert // Stat_t field widths differ across GOARCH
}

// unignoreFD is unignoreWritten for a close-write event's descriptor.
func (h *Handler) unignoreFD(fd int32) {
	var st syscall.Stat_t
	if syscall.Fstat(int(fd), &st) == nil {
		h.unignoreWritten(statInode(&st), int(fd))
	}
}

// addIgnoreMark adds the inode ignore mark for FAN_OPEN_PERM on the file fd
// is open on (pathname NULL: the mark names dirfd's own object).
// FAN_MARK_IGNORE is Linux 6.0; an older kernel (RHEL 8's 4.18) rejects the
// unknown flag with EINVAL, and every ignore mark used to fail there, so the
// optimization was silently off and each repeat open was hashed again (#15560).
// On EINVAL it retries with FAN_MARK_IGNORED_MASK and keeps using it. For a
// regular file's inode mark the two mean the same thing: the open-perm event
// is ignored, and a modify clears the mask (neither SURV flag is passed).
// FAN_MARK_IGNORE differs only for directory and child events, which these
// marks never ask about.
// It returns the flag the mark was added with.
func (h *Handler) addIgnoreMark(fd int) (uint, error) {
	if !h.legacyIgnoreMask.Load() {
		err := fanotifyMark(h.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_IGNORE, unix.FAN_OPEN_PERM, fd, "")
		if !errors.Is(err, unix.EINVAL) {
			return unix.FAN_MARK_IGNORE, err
		}
		h.legacyIgnoreMask.Store(true)
	}
	err := fanotifyMark(h.fd, unix.FAN_MARK_ADD|unix.FAN_MARK_IGNORED_MASK, unix.FAN_OPEN_PERM, fd, "")
	return unix.FAN_MARK_IGNORED_MASK, err
}

// underWorkspace reports whether path is at or beneath the build
// workspace root. Used to scope FAN_CLOSE_WRITE product hashing.
func (h *Handler) underWorkspace(path string) bool {
	if h.workspaceRoot == "" {
		return true
	}
	if path == h.workspaceRoot {
		return true
	}
	root := h.workspaceRoot
	if !strings.HasSuffix(root, "/") {
		root += "/"
	}
	return strings.HasPrefix(path, root)
}

// errHashDeadline signals that hashWithDeadline abandoned a hash that
// exceeded HandlerBudget. handleOne treats it as a coverage gap (bumps
// HashDeadlines) and STILL releases the opener: the cardinal rule is that a
// FAN_OPEN_PERM response is never gated on an unbounded read.
var errHashDeadline = errors.New("fanotify: hash exceeded handler budget")

// errLeaderExited marks a sender whose pgid matched while the build's leader
// had exited (groupGone): its close is held like a closer that exited.
var errLeaderExited = errors.New("fanotify: the build's group leader had exited")

// hashWithDeadline computes the content digest of an event fd but bounds the
// wait by h.HandlerBudget, so the caller can ALWAYS write a FAN_ALLOW response
// in bounded time even if the underlying read blocks forever (a FIFO/socket
// with no writer, a stalled FUSE/network mount). The kernel imposes no
// per-event timeout on FAN_OPEN_PERM — fanotify_get_response() waits
// uninterruptibly — so this self-imposed bound is what keeps the opener from
// stranding in D-state.
//
// Cancellation is leak-free: it dups the fd and hashes the dup on a goroutine,
// and the SELECT owner closes the dup EXACTLY ONCE (either branch). On timeout
// the close unblocks the goroutine's in-flight read (EBADF); the goroutine then
// sends its (now-stale) result to the buffered channel and exits — the send
// never blocks. h.HandlerBudget<=0 disables the deadline (inline hash) for
// tests/diagnostics, which reproduces the pre-fix respond-after-blocking-hash.
func (h *Handler) hashWithDeadline(fd int) ([32]byte, int64, error) {
	if h.HandlerBudget <= 0 {
		return h.hashFn(fd)
	}
	dup, err := unix.Dup(fd)
	if err != nil {
		// Can't dup the fd to hash it on a cancellable goroutine. Do NOT fall
		// back to an inline hash: h.hashFn can block (a regular file on a
		// stalled FUSE/network mount), which would re-gate FAN_ALLOW on an
		// unbounded read and reintroduce the D-state strand. Skip the hash
		// (coverage gap) and release the opener — the invariant holds.
		return [32]byte{}, 0, errHashDeadline
	}
	type result struct {
		digest [32]byte
		n      int64
		err    error
	}
	ch := make(chan result, 1) // buffered: the goroutine never blocks on send
	go func() {
		d, n, e := h.hashFn(dup)
		ch <- result{d, n, e}
	}()
	timer := time.NewTimer(h.HandlerBudget)
	defer timer.Stop()
	select {
	case r := <-ch:
		_ = unix.Close(dup) // goroutine is done reading; safe to close
		return r.digest, r.n, r.err
	case <-timer.C:
		_ = unix.Close(dup) // unblock the stuck read so the goroutine exits
		return [32]byte{}, 0, errHashDeadline
	}
}

// hashFD streams SHA-256 over the file descriptor's content. The fd
// is at offset 0 (kernel always provides a fresh fd for fanotify
// events). We seek explicitly to be defensive against future kernel
// changes.
func hashFD(fd int) ([32]byte, int64, error) {
	if _, err := unix.Seek(fd, 0, io.SeekStart); err != nil {
		var zero [32]byte
		return zero, 0, fmt.Errorf("seek: %w", err)
	}
	h := sha256.New()
	buf := make([]byte, 64*1024)
	var total int64
	for {
		n, err := unix.Read(fd, buf)
		if n > 0 {
			h.Write(buf[:n])
			total += int64(n)
		}
		if err == nil && n == 0 {
			break
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			var zero [32]byte
			return zero, total, err
		}
		if n < len(buf) {
			break
		}
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, total, nil
}

// respond writes the FAN_ALLOW / FAN_DENY decision back to the
// fanotify fd. Must be called for every received event or the
// kernel will time out (5s) and default to FAN_ALLOW with a
// degraded counter.
func (h *Handler) respond(eventFd int32, allow bool) {
	resp := unix.FanotifyResponse{Fd: eventFd}
	if allow {
		resp.Response = unix.FAN_ALLOW
	} else {
		resp.Response = unix.FAN_DENY
	}
	buf := make([]byte, 8)
	binary.LittleEndian.PutUint32(buf[0:], uint32(resp.Fd))
	binary.LittleEndian.PutUint32(buf[4:], resp.Response)
	// Write to the fanotify fd; ignore short writes (kernel writes
	// the whole struct or fails).
	_, _ = unix.Write(h.fd, buf)
}

// Digests returns a snapshot of paths → SHA-256 open-time digests. Safe to
// call concurrently with Run; the map is copied.
//
// A path the build wrote keeps a digest only from an open queued after its
// last close-write, and only when the file still holds those bytes: a later
// write whose close-write was lost (killed writer, queue overflow) would
// otherwise leave the digest of content the file no longer has. Confirming
// re-reads the file, so while the fanotify fd is open no written path is
// returned. A written path that is gone at harvest (a renamed-away lock file)
// is absent every time, never sometimes.
func (h *Handler) Digests() map[string][32]byte {
	v := h.newVerifierFor(h.fd > 0 && !h.closed.Load())
	d := h.digestsWith(v)
	h.noteVerdicts(v)
	return d
}

func (h *Handler) digestsWith(v *verifier) map[string][32]byte {
	h.digestMu.Lock()
	out := make(map[string][32]byte, len(h.digests))
	// After a close-write may have gone unseen, every digest is checked: the
	// unseen one may have been a write to any file after its read.
	unrecorded := h.closeUnrecorded.Load()
	check := map[string]fileID{}
	for k, v := range h.digests {
		out[k] = v
		id := h.digestFile[k]
		if _, w := h.lastCloseLocked(k, id); w || unrecorded {
			check[k] = id
		}
	}
	snaps := make(map[string]hashSnap, len(h.digestSnap))
	files := make(map[string]fileID, len(h.digestSnap))
	// Every held digest is checked, the close-written ones too: the handler's
	// own rule below keeps a written path's digest when the file is gone, and a
	// truncate by path after the open may have changed it first (#18315).
	for k := range out {
		snaps[k] = h.digestSnap[k]
		files[k] = h.digestFile[k]
	}
	h.digestMu.Unlock()
	live := h.fd > 0 && !h.closed.Load()
	// A digest the close-write rules did not already re-check: the file may
	// have changed where the handler cannot see a write (#18315).
	for k, snap := range snaps {
		if !v.holds(k, files[k], snap, out[k]) {
			delete(out, k)
		}
	}
	for k, id := range check {
		if live {
			delete(out, k)
			continue
		}
		now, nowID, res := hashRegularFileID(k)
		// Replaced only when that is shown: nothing under the name, or
		// another identified file. A failure to re-read the same file, or
		// a file the filesystem cannot name, proves nothing and drops it.
		if id != (fileID{}) && (res == rehashGone || (nowID != (fileID{}) && nowID != id)) {
			// The name no longer leads to the file that was read (git
			// replaced it), so its bytes cannot be re-read. The open came
			// after that file's last close-write the handler saw; it stands
			// unless a close-write may have gone unseen.
			if unrecorded {
				delete(out, k)
			}
			continue
		}
		if res != rehashed || now != out[k] {
			delete(out, k)
		}
	}
	return out
}

// maxOpensPerPid bounds the opens of one path by one pid that OpenOrder
// keeps; a pid past it has no order for the path.
const maxOpensPerPid = 64

// Open is one FAN_OPEN_PERM of a path: its queue sequence and the thread
// that made it (Tid, 0 unless the group reports threads: ThreadsReported).
type Open struct {
	Seq uint64
	Tid int
}

// unnamedOpener handles a permission open whose thread could not be mapped to
// its process. A thread that no longer exists exited while its open waited on
// this handler's answer, which has not been written yet: a fatal signal ended
// the wait, the open failed, and nothing was read through it. It leaves no open
// to order: the tracers record no completed open for it either. Any other
// failure names a thread that may be alive and about to read: an open of some
// process the order does not hold, so a reader whose earlier open went unnamed
// would look like one that opened only after the close-write (Codex round 3 on
// #17488), and no order is shown at all. Withdrawing every order for a thread
// killed mid-open (a process exiting with a pool thread waiting here, as npm's
// node does) cost every read-back of the run its digest, in some runs and not
// others (opennextjs on #17488: 806 or 1186 materials).
//
// A failed /proc read alone does not show the thread gone: a procfs mounted
// hidepid=2, or one of another pid namespace, hides live tasks (Codex on
// #17749). The thread is gone only when kill(tid, 0) also finds no task with
// that number in cilock's pid namespace, the namespace fanotify reports it in:
// no procfs is consulted, and a number reused since would name a live task.
func (h *Handler) unnamedOpener(tid int, err error) {
	taskGone := h.taskGone
	if taskGone == nil {
		taskGone = noSuchTask
	}
	gone := (errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ESRCH)) && taskGone(tid)
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	if gone {
		h.stats.OpenersGone.Add(1)
		return
	}
	h.stats.OpenersUnnamed.Add(1)
	h.openersLost = true
}

// noSuchTask reports whether no task has number tid in this process's pid
// namespace: kill(tid, 0) fails ESRCH. EPERM means one exists.
func noSuchTask(tid int) bool {
	return errors.Is(unix.Kill(tid, 0), unix.ESRCH)
}

// noteOpener records pid's open of path at queue sequence seq by thread tid
// (0 when the group does not report threads).
func (h *Handler) noteOpener(path string, pid, tid int, seq uint64) {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	if h.openers == nil {
		h.openers = make(map[string]map[int][]Open)
	}
	byPid := h.openers[path]
	if byPid == nil {
		if h.MaxDigests > 0 && len(h.openers) >= h.MaxDigests {
			h.openersLost = true
			return
		}
		byPid = make(map[int][]Open)
		h.openers[path] = byPid
	}
	if len(byPid[pid]) >= maxOpensPerPid {
		if h.openersFull == nil {
			h.openersFull = make(map[string]map[int]bool)
		}
		if h.openersFull[path] == nil {
			h.openersFull[path] = make(map[int]bool)
		}
		h.openersFull[path][pid] = true
		return
	}
	// Workers handle events out of queue order; keep the list sorted.
	opens := append(byPid[pid], Open{Seq: seq, Tid: tid})
	for i := len(opens) - 1; i > 0 && opens[i].Seq < opens[i-1].Seq; i-- {
		opens[i], opens[i-1] = opens[i-1], opens[i]
	}
	byPid[pid] = opens
}

// OpenOrder returns, for each path the handler saw closed after a write,
// the queue sequence of its last close-write (closed) and, per pid, every
// open of it in queue order (opens), each with its thread when the group
// reports threads (ThreadsReported). ok is false once an open went
// unrecorded or a cap was hit, and then neither says anything. A pid with
// more than maxOpensPerPid opens of a path is left out of it.
func (h *Handler) OpenOrder() (closed map[string]uint64, opens map[string]map[int][]Open, ok bool) {
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	if h.openersLost || h.writtenFull {
		return nil, nil, false
	}
	closed = make(map[string]uint64, len(h.written))
	opens = make(map[string]map[int][]Open, len(h.written))
	for path, c := range h.written {
		closed[path] = c
		byPid := map[int][]Open{}
		for pid, seqs := range h.openers[path] {
			if h.openersFull[path][pid] {
				continue
			}
			byPid[pid] = append([]Open(nil), seqs...)
		}
		opens[path] = byPid
	}
	return closed, opens, true
}

// ReadersAfterClose returns, for each path the handler saw closed after a
// write (FAN_CLOSE_WRITE, anywhere on the marked filesystems), the pids
// whose every open of it was queued after its last close-write. Digests
// keeps a digest of such a path only from an open queued after that
// close-write and re-reads it at harvest, so it is what those pids read; a
// pid that also opened the path earlier may have read an older version,
// and is left out. A path whose close-write went unrecorded, or that a cap
// kept out, is absent, and so is every path once an open went unrecorded.
func (h *Handler) ReadersAfterClose() map[string]map[int]bool {
	closed, opens, ok := h.OpenOrder()
	out := make(map[string]map[int]bool, len(closed))
	if !ok {
		return out
	}
	for path, c := range closed {
		readers := map[int]bool{}
		for pid, seqs := range opens[path] {
			if len(seqs) > 0 && seqs[0].Seq > c {
				readers[pid] = true
			}
		}
		out[path] = readers
	}
	return out
}

// ThreadsReported reports whether the group names senders by thread
// (FAN_REPORT_TID), so OpenOrder's opens carry their threads. Nil-safe.
func (h *Handler) ThreadsReported() bool {
	return h != nil && h.reportsTID
}

// maxThreadGroups bounds the thread-to-process cache (Handler.tgidOf).
const maxThreadGroups = 1 << 16

// taskID names one thread for the boot: its process and its start time
// (/proc/<tid>/stat starttime). A thread id is reused once its thread exits;
// a reused number starts at another time.
type taskID struct {
	tgid  int
	start uint64
}

// provedThread is a thread a permission event showed alive, and that event's
// queue sequence.
type provedThread struct {
	id  taskID
	seq uint64
}

// errThreadReplaced is threadGroup's error for a close-write whose thread
// number now names a thread the handler never saw open anything: it may not
// be the thread that queued the event.
var errThreadReplaced = errors.New("fanotify: the sender thread cannot be shown to be the one that queued the event")

// threadGroup maps a sender thread to its process.
//
// A permission event's thread waits in the kernel on this handler's answer,
// so the thread /proc names (readThread) is the sender: its process is taken,
// and the thread is remembered with its start time.
//
// A notification's thread may have exited since the kernel queued it, and the
// number may name another thread by now, in another process (Codex on
// #17488). It is taken only when /proc names a thread the handler proved by a
// permission event queued BEFORE the notification, same number and start
// time: that thread was alive at that event, before the notification was
// queued, and is alive now, so it held the number throughout and queued the
// notification. A proof queued after it (a replacement's open a worker
// reached first) shows nothing about who queued it. Any other close-write
// fails (errThreadReplaced, or the read's error) and is held for the close
// record, which binds a close to its process at close time
// (AttributeExitedClosers). known is the process last proved for the number,
// else tid, handed on with the held close; the record decides.
//
// The start time is read for every event, the process only for a thread not
// already proved with that start time (readTask). A thread's process is fixed
// for its life: a non-leader that execs takes the leader's number and start
// time, so it keeps that pair's process. Two lives of one number share a start
// time only if the pid allocator wraps to that number within one clock tick of
// the first's exit, which the existing proof (same number, same start) already
// assumes cannot happen.
func (h *Handler) threadGroup(tid int, perm bool, seq uint64) (tgid, known int, err error) {
	now, err := h.readTask(tid)
	h.tidMu.Lock()
	defer h.tidMu.Unlock()
	proved, seen := h.threads[tid]
	known = tid
	if seen {
		known = proved.id.tgid
	}
	if err != nil {
		return 0, known, err
	}
	if perm {
		if h.threads == nil || len(h.threads) >= maxThreadGroups {
			h.threads = make(map[int]provedThread)
		}
		h.threads[tid] = provedThread{id: now, seq: seq}
		return now.tgid, now.tgid, nil
	}
	if !seen || proved.id != now || proved.seq >= seq {
		return 0, known, errThreadReplaced
	}
	return now.tgid, now.tgid, nil
}

// readTask names thread tid: its start time, read now, and its process, taken
// from the proved entry for the same number and start time, else read. The
// start time is read first: a process read after it that names the same
// thread's process is of that thread, or of a later holder whose start
// differs, which threadGroup's check refuses.
func (h *Handler) readTask(tid int) (taskID, error) {
	if h.readThread != nil {
		return h.readThread(tid)
	}
	readStart, readTgid := h.readStart, h.readTgid
	if readStart == nil {
		readStart = procThreadStart
	}
	if readTgid == nil {
		readTgid = procThreadTgid
	}
	start, err := readStart(tid)
	if err != nil {
		return taskID{}, err
	}
	h.tidMu.Lock()
	proved, seen := h.threads[tid]
	h.tidMu.Unlock()
	if seen && proved.id.start == start {
		return taskID{tgid: proved.id.tgid, start: start}, nil
	}
	g, err := readTgid(tid)
	if err != nil {
		return taskID{}, err
	}
	return taskID{tgid: g, start: start}, nil
}

// procFileHead reads up to len(buf) bytes of a /proc file with one open, one
// read and one close: os.ReadFile's stat and growing reads cost more than the
// handler's whole per-event decision on an open-heavy build.
func procFileHead(path string, buf []byte) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	defer unix.Close(fd) //nolint:errcheck // a read-only procfs fd
	n, err := unix.Read(fd, buf)
	if err != nil {
		return nil, &fs.PathError{Op: "read", Path: path, Err: err}
	}
	return buf[:n], nil
}

// procThreadStart reads thread tid's start time (/proc/<tid>/stat starttime,
// field 22). A thread's id is not listed in /proc but is a valid /proc/<id>.
// The whole stat line fits the buffer: comm is at most 64 bytes and the 52
// numeric fields after it at most about 1 KiB.
func procThreadStart(tid int) (uint64, error) {
	var buf [2048]byte
	b, err := procFileHead("/proc/"+strconv.Itoa(tid)+"/stat", buf[:])
	if err != nil {
		return 0, err
	}
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, fmt.Errorf("/proc/%d/stat: no comm terminator", tid)
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 {
		return 0, fmt.Errorf("/proc/%d/stat: short", tid)
	}
	start, err := strconv.ParseUint(f[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("/proc/%d/stat starttime: %w", tid, err)
	}
	return start, nil
}

// procThreadTgid reads thread tid's process (/proc/<tid>/status Tgid). Tgid
// is the fourth line, after Name (at most 64 bytes, escaped up to 4x), Umask
// and State, so it lies inside the first 512 bytes.
func procThreadTgid(tid int) (int, error) {
	var buf [512]byte
	b, err := procFileHead("/proc/"+strconv.Itoa(tid)+"/status", buf[:])
	if err != nil {
		return 0, err
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, "Tgid:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, fmt.Errorf("/proc/%d/status: no Tgid", tid)
}

// HasDigest reports whether an open-time digest for path has been captured.
// One map lookup under the digest lock: the eBPF hasher pool asks this for
// every captured open, to leave the hashing to this handler when it already
// did it. Nil-safe.
func (h *Handler) HasDigest(path string) bool {
	if h == nil {
		return false
	}
	h.digestMu.Lock()
	defer h.digestMu.Unlock()
	_, ok := h.digests[path]
	return ok
}

// CloseWriteDigests returns the confirmed half of FinalCloseWriteDigests.
func (h *Handler) CloseWriteDigests() map[string][32]byte {
	d, _ := h.FinalCloseWriteDigests()
	return d
}

// FinalCloseWriteDigests returns paths → SHA-256 of their FINAL written
// content, captured at FAN_CLOSE_WRITE. These are PRODUCTS (outputs the
// tracee wrote and closed), distinct from Digests() (open-time reads).
//
// A cached digest is only the content at the last close-write the handler
// managed to hash. A later write whose close-write was skipped (sender
// exited before the event was read, so its process group cannot be proven),
// failed to hash, or was never read leaves it describing earlier bytes
// (#12244). Neither the sender's pid nor the file's stat proves otherwise: a
// pid number is reused, and a same-size rewrite within one timestamp tick
// keeps every stat field. So each digest is confirmed by re-hashing the
// file: it is returned only when the bytes there now hash to it, and every
// other cached path comes back in unresolved, for the caller to hash at
// attestation time.
//
// The re-hash opens each file, which on a live handler raises a permission
// event nobody will answer. While the fanotify fd is open nothing is
// confirmed: every path is returned unresolved.
func (h *Handler) FinalCloseWriteDigests() (confirmed map[string][32]byte, unresolved map[string]bool) {
	h.digestMu.Lock()
	cached := make(map[string][32]byte, len(h.closeWriteDigests))
	for k, v := range h.closeWriteDigests {
		cached[k] = v
	}
	exitedBuild := make([]string, 0, len(h.exitedBuildPaths))
	for p := range h.exitedBuildPaths {
		exitedBuild = append(exitedBuild, p)
	}
	h.digestMu.Unlock()

	live := h.fd > 0 && !h.closed.Load()
	confirmed = make(map[string][32]byte, len(cached))
	unresolved = make(map[string]bool)
	for path, d := range cached {
		if !live {
			if now, ok := hashRegularFile(path); ok && now == d {
				confirmed[path] = d
				continue
			}
		}
		unresolved[path] = true
	}
	for _, p := range exitedBuild {
		// Its last close was an exited closer's: no event-time digest stands
		// for those bytes, an earlier close's included.
		delete(confirmed, p)
		unresolved[p] = true
	}
	return confirmed, unresolved
}

// hashRegularFile hashes the regular file at path, never following a final
// symlink and never blocking on a FIFO. ok is false if it cannot.
func hashRegularFile(path string) (digest [32]byte, ok bool) {
	digest, _, res := hashRegularFileID(path)
	return digest, res == rehashed
}

// rehashResult is what re-reading a path at harvest found.
type rehashResult int

const (
	rehashed     rehashResult = iota // a regular file, hashed
	rehashGone                       // nothing under the name
	rehashFailed                     // something there that could not be hashed
)

// harvestHash hashes what the harvest re-reads; a variable so a test can make
// it fail.
var harvestHash = hashFD

// hashRegularFileID is hashRegularFile that also names the file it found
// (the zero fileID where the filesystem gives none), even when it could not
// hash it, and says whether the name led to nothing at all.
func hashRegularFileID(path string) (digest [32]byte, id fileID, res rehashResult) {
	digest, id, _, res = hashRegularFileAfter(path)
	return digest, id, res
}

// hashRegularFileAfter is hashRegularFileID that also returns the file's state
// taken after the hash, so a write that put the bytes back during the re-read
// still shows in its mtime (#24600).
func hashRegularFileAfter(path string) (digest [32]byte, id fileID, after unix.Stat_t, res rehashResult) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.ENOENT) {
		return digest, id, after, rehashGone
	}
	if err != nil {
		return digest, id, after, rehashFailed
	}
	defer func() { _ = unix.Close(fd) }()
	id, _ = fdFileID(int32(fd))
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return digest, id, after, rehashFailed
	}
	digest, _, err = harvestHash(fd)
	if err != nil || unix.Fstat(fd, &after) != nil {
		return digest, id, after, rehashFailed
	}
	return digest, id, after, rehashed
}

// RunStarted bounds the permission-wait clock to the build's run from now,
// and returns the time it cut at. RunEnded ends that window the same way.
func (h *Handler) RunStarted() time.Time { return h.perm.windowStart() }

// RunEnded: see RunStarted.
func (h *Handler) RunEnded() time.Time { return h.perm.windowEnd() }

// GetStats returns a snapshot of operational counters.
func (h *Handler) GetStats() Stats {
	s := h.stats.toStats()
	s.PermWait = h.perm.snapshot()
	return s
}

// clearWake resets the eventfd counter. One read takes the whole count;
// EAGAIN means nothing was pending.
func (h *Handler) clearWake() {
	if h.wakeFd > 0 {
		var buf [8]byte
		_, _ = unix.Read(h.wakeFd, buf[:])
	}
}

// wake ends a Run that is waiting in poll. Writing an eventfd fails only
// when its counter would overflow, and then it is already readable.
func (h *Handler) wake() {
	if h.wakeFd > 0 {
		var one [8]byte
		binary.NativeEndian.PutUint64(one[:], 1)
		_, _ = unix.Write(h.wakeFd, one[:])
	}
}

// Close drops the fanotify mark and closes the fd. A Run in progress
// returns nil, and Close waits for it before closing the fds it polls, so
// no poll ever runs on a closed (or reused) fd number. Closing the group
// makes the kernel allow every permission event still unanswered, so no
// opener is left blocked.
func (h *Handler) Close() error {
	h.runMu.Lock()
	first := h.closed.CompareAndSwap(false, true)
	h.runMu.Unlock()
	if !first {
		return nil
	}
	h.wake()
	h.running.Wait()
	if f := h.buildLeader.Swap(nil); f != nil {
		_ = f.Close()
	}
	if h.wakeFd > 0 {
		_ = unix.Close(h.wakeFd)
	}
	return unix.Close(h.fd)
}

// preStartNotBuild is the build-scope gate before SetBuildPgid. The build is
// the one child cilock starts as a process-group leader (Setpgid; enforced
// across rookery by TestOnlyTheBuildIsStartedAsAGroupLeader), so until
// SetBuildPgid the build's group is the one group whose leader is cilock's
// child and leads its own group. A sender is the build's only when its group
// leader L satisfies both: getpgid(L) == L and L's parent is cilock.
//
// Why a reused number cannot pass: a process outside cilock's tree never has
// cilock as parent. A cilock child other than the build (a helper started
// without Setpgid) is in cilock's own group, so getpgid(L) != L. And while
// the sender is alive its group exists, so the number L cannot be handed to
// another process. Anything that cannot be read (the sender or its leader
// gone, /proc unreadable) is not shown to be the build's: foreign, and counted
// (PreStartUndecided) for the coverage gap. A sender or leader that is gone
// is returned as senderErr, so its close-write is held for
// AttributeExitedClosers exactly as after SetBuildPgid (goneErr).
func (h *Handler) preStartNotBuild(pid int) (notBuild bool, senderErr error) {
	h.stats.PreStartEvents.Add(1)
	getpgid := h.getpgid
	if getpgid == nil {
		getpgid = unix.Getpgid
	}
	leader, err := getpgid(pid)
	if err != nil {
		if !errors.Is(err, unix.ESRCH) {
			h.stats.PreStartUndecided.Add(1)
		}
		return true, err
	}
	read := h.readPPID
	if read == nil {
		read = procPPID
	}
	ppid, err := read(leader)
	if err != nil {
		h.stats.PreStartUndecided.Add(1)
		return true, goneErr(err)
	}
	if ppid != h.selfPID {
		return true, nil
	}
	leads, err := getpgid(leader)
	if err != nil {
		h.stats.PreStartUndecided.Add(1)
		return true, goneErr(err)
	}
	if leads != leader {
		return true, nil
	}
	h.stats.PreStartBuild.Add(1)
	return false, nil
}

// goneErr is err when it says the process it read is gone (ESRCH, or its
// /proc entry missing), else nil. A gone leader is a gone sender's case: its
// close may be the build's, so the caller holds it for
// AttributeExitedClosers instead of dropping it uncounted. The sender is
// often its own leader, read between its exit and its reap (getpgid answers
// for a zombie) and reaped before its parent was read (#16657: the shell's
// last close-write, lost about 1 in 13 runs of
// TestHandler_CancelKeepsQueuedEvents).
func goneErr(err error) error {
	if errors.Is(err, unix.ESRCH) || errors.Is(err, os.ErrNotExist) {
		return unix.ESRCH
	}
	return nil
}

// procPPID reads pid's parent from /proc/<pid>/stat. The comm field may hold
// spaces and parentheses, so the fields after it are found from the last ')'.
func procPPID(pid int) (int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	return parsePPID(pid, b)
}

// parsePPID reads the parent from a /proc/<pid>/stat line. The kernel fills
// ppid only while it can lock the task's sighand, and release_task clears
// that pointer after unhashing the pid: a read that raced a reap succeeds
// with ppid 0 and pgid -1 (fs/proc/array.c do_task_stat). That pair is a
// reaped task, reported as gone; a live pid 1 reads ppid 0 with its real pgid.
func parsePPID(pid int, b []byte) (int, error) {
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, fmt.Errorf("/proc/%d/stat: no comm terminator", pid)
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 3 {
		return 0, fmt.Errorf("/proc/%d/stat: short", pid)
	}
	ppid, err := strconv.Atoi(f[1])
	if err == nil && ppid == 0 && f[2] == "-1" {
		return 0, fmt.Errorf("/proc/%d/stat: parent 0 and group -1, the task was reaped mid-read: %w", pid, os.ErrNotExist)
	}
	return ppid, err
}
