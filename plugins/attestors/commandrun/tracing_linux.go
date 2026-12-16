// Copyright 2021 The Witness Contributors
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

package commandrun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"golang.org/x/sys/unix"
)

const MAX_PATH_LEN = 4096

type ptraceContext struct {
	// closeRecord, when fanotify runs, records at each PTRACE_EVENT_EXIT
	// stop the files the exiting tracee holds open to write: the close
	// record for closers that exited before the handler read their close.
	closeRecord *ptraceCloseRecord
	// suspendBase is the suspended time sampled before the child started
	// (CommandRun.suspendBase), the baseline execRealtime checks against.
	suspendBase suspendSample
	// lastWaitFence is the close record's fence read before the last wait4;
	// reportFence is the one read before the wait that took the report being
	// served (stopReport.fence).
	lastWaitFence, reportFence uint64
	// attachStopTaken holds the auto-attached tids whose attach SIGSTOP has
	// been swallowed (attachStop). A tid leaves it when it is reaped.
	attachStopTaken map[int]bool
	// stopSiginfo is ptraceStopSiginfo unless a test replaces it.
	stopSiginfo func(tid int) (code, sender int32, ok bool)
	// userspaceServed names, per record, the files recorded unhashed because
	// a userspace filesystem serves them, or nothing decided their mount
	// (ptrace_userspace_fs_linux.go), each under its reason: one open that
	// was undecided does not hide a later one decided FUSE (#24816). The
	// end-of-trace retry leaves them alone for the same reason.
	userspaceServed map[*ProcessInfo]map[userspaceOpen]bool
	// unhashedIdx indexes each record's UnhashedOpens by path for the eBPF
	// record path's dedup (findUnhashed, unhashed_index.go). Guarded by mu.
	unhashedIdx         map[*ProcessInfo]*unhashedIndex
	parentPid           int
	mainProgram         string
	processes           map[int]*ProcessInfo
	exitCode            int
	hash                []cryptoutil.DigestValue
	environmentCapturer attestation.EnvironmentCapturer
	// tlsPendingFDs tracks file descriptors that connected to port 443
	// so we can extract TLS SNI from the first write on that fd.
	// Key: "pid:fd". The value names the RECORD the connection was filed
	// under, not just an index: the fd survives an exec, and after one the
	// pid's current record is a different image with its own Connections.
	tlsPendingFDs map[string]pendingTLS

	// replaced holds the records of images a later exec on the same pid
	// replaced (see recordForExec). They ran; the record says so.
	replaced []*ProcessInfo
	// execRecorded marks pids whose current record already describes a
	// successful exec.
	execRecorded map[int]bool
	// reaped marks tids whose exit the trace loop has waited for. Their ids
	// are free for the kernel to reuse, so killTracees must never signal
	// them.
	reaped map[int]bool
	// seen marks every tid a wait in the trace loop has reported, recorded
	// or not. A tid whose stop the loop consumed and never resumed is
	// reported no more, so killTracees can only reach it through this set.
	seen map[int]bool
	// digestIdentity holds, per record, the identity of the file each
	// OpenedFiles digest was taken from, so a re-open is re-hashed only
	// when the file changed (recheckReopen).
	digestIdentity map[*ProcessInfo]map[string]fileIdentity
	// threadGroup maps a tid the loop has seen to its thread group (the
	// process), read from /proc/<tid>/status at the tid's first report.
	// Records are kept per process: a thread files its activity under its
	// thread group, never under a record of its own (#13338).
	threadGroup map[int]int
	// pendingOpens holds an open's arguments from its entry stop until its
	// exit stop, per tid: the open is recorded at exit, through the
	// descriptor the kernel returned (see handleOpenatExit).
	pendingOpens map[int]pendingOpen

	// proc records what the eBPF tracer resolved for /proc/<n>/ opens and which
	// tasks were renamed (proc_targets.go). Guarded by mu.
	proc procRecords

	// fsVerityState is the opportunistic fs-verity sealing state for
	// the trace. Set by runCmd before tracing starts when
	// CILOCK_FSVERITY enables it. nil when disabled.
	fsVerityState *fsVerityState

	// cacheMatcher classifies opened paths as build-internal cache/temp.
	// When set, the eBPF hasher skips hashing matching read opens: they
	// are content-addressed storage (Go module cache, GOCACHE, /tmp)
	// pinned by lockfiles, not meaningful materials, and hashing them on
	// a cold build both wastes cycles and produces churning-file TOCTOU
	// failures that would otherwise count as drops/gaps. nil = hash all.
	cacheMatcher *attestation.CachePathMatcher

	// There is deliberately NO per-file digest memo here. See the
	// "no digest memo" note above digestForPath: every open this attestor
	// hashes at all, it hashes afresh, which costs roughly 3.5-4x on the
	// hashing path (measured; see that note for the workload).

	// testDuringHashedRead, when set, runs inside digestOpenFile between the
	// pre-read fstat and the hash -- the window a write has to land in to be
	// invisible to a bracket that is not settled. Tests use it to mutate the
	// world mid-measurement; production leaves it nil.
	testDuringHashedRead func()
	// testAfterHashedRead, when set, runs after the hash bracket has closed
	// and before the digest is returned: the window a write has to land in
	// to be cached as the digest's identity by a stat taken after the hash.
	// Production leaves it nil.
	testAfterHashedRead func()

	// pendingExec holds the program path each thread passed to execve, read
	// at syscall ENTRY (the only point the argument is in the tracee's
	// memory), until the PTRACE_EVENT_EXEC stop confirms the exec succeeded
	// and the new image is loaded. Keyed by the calling thread's tid.
	pendingExec map[int]string

	// syscallStopsLost counts syscall stops whose registers or arguments
	// could not be read (typically: the thread was SIGKILLed while stopped).
	// Each is an event this trace did not record. Published as
	// diagnostics.ptraceSyscallStopsLost (a hard drop for
	// --require-zero-drops) and a coverage gap; never fatal.
	syscallStopsLost uint64
	// syscallStopsUnneeded counts syscall stops that could not be read and
	// cost nothing (lostStop): an exit stop of a call the tracer records
	// nothing for, or an entry stop whose thread was killed there, so the
	// call never ran.
	syscallStopsUnneeded uint64
	// syscallExitRecords is, for each thread from its entry stop until its
	// exit stop, whether that syscall's exit stop records anything
	// (exitRecords); heldLostStops are unread stops waiting for the thread's
	// next report (lostStop).
	syscallExitRecords map[int]bool
	// stopInfo is the kernel's record of the syscall stop being handled
	// (PTRACE_GET_SYSCALL_INFO), read when it classified the stop, and
	// stopInfoOK whether there is one: there is none on a kernel that does
	// not report (before Linux 5.3). foreignInSyscall marks the threads
	// between the entry and the exit stop of a syscall made through another
	// ABI (ptrace_foreign_abi_linux.go).
	stopInfo         syscallStopInfo
	stopInfoOK       bool
	foreignInSyscall map[int]bool
	// stopWasEntry: the syscall stop handleSyscallStop last handled was
	// read as an entry.
	stopWasEntry bool
	// seccompActive: the root carries the tracer's seccomp filter
	// (tracing_seccomp_linux.go), so a tracee resumes with PTRACE_CONT and
	// stops only on the syscalls the filter traps. seccompStatus begins
	// diagnostics.ptraceSeccomp: "" when the filter was not asked for.
	seccompActive bool
	seccompStatus string
	// awaitingExit marks, under the filter, the tids resumed with
	// PTRACE_SYSCALL: those owed a syscall's exit stop.
	awaitingExit map[int]bool
	// traceeSeccompRefused counts the attempts of traced processes to set a
	// seccomp policy of their own that the tracer refused because it relies
	// on its own filter (refuseTraceeSeccomp).
	traceeSeccompRefused uint64
	// clone3Refused counts the clone3 calls refused under the filter
	// (refuseUntracedClone).
	clone3Refused uint64
	heldLostStops map[int]bool

	// syscallStops says how a syscall stop is told apart as an entry or an
	// exit. Linux 5.3 and later report it in the ptrace event message
	// (PTRACE_EVENTMSG_SYSCALL_ENTRY/EXIT, added with PTRACE_GET_SYSCALL_INFO).
	// Older kernels, such as the 4.18 of RHEL and Rocky Linux 8, leave the
	// message unset, so every stop matched neither and the trace recorded
	// processes but no opens, reads, writes or execs. There the tracer keeps
	// track itself (inSyscall), as strace did before 5.3. Decided at the first
	// syscall stop (decideSyscallStops).
	syscallStops syscallStopSource
	// syscallInfoOp reads PTRACE_GET_SYSCALL_INFO's op for a stopped tracee;
	// nil is the kernel's (ptraceSyscallInfoOp). Tests stand in for it.
	syscallInfoOp func(pid int) (uint8, error)
	// syscallInfo reads PTRACE_GET_SYSCALL_INFO's op, arch and entry number
	// for a stopped tracee; nil is the kernel's (ptraceSyscallInfo). Tests
	// stand in for it.
	syscallInfo func(pid int) (syscallStopInfo, error)

	// inSyscall is, when syscallStops is syscallStopsTracked, whether each
	// thread's last syscall stop was an entry, so that its next one is that
	// syscall's exit. Every tracee is resumed with PTRACE_SYSCALL, so its
	// syscall stops alternate entry, exit.
	inSyscall map[int]bool
	// pathsResolvedAtEntry counts rename and unlink names the walk placed
	// somewhere the lexical join does not (it followed a symlink, a procfs
	// link or `..`): bound to the filesystem as the entry stop saw it, which
	// any process can change before the kernel walks the same path.
	pathsResolvedAtEntry uint64

	// survivorsUnconfirmed counts processes killSurvivors could not confirm
	// dead; a coverage gap.
	survivorsUnconfirmed uint64
	// nameRaces counts opens whose entry-time path named another file than
	// the kernel opened; namesUnproven the recorded names that could not be
	// proven. See ptrace_name_verify_linux.go (#13423).
	nameRaces     uint64
	namesUnproven uint64
	nameEvents    int
	// ebpfNamesUnverified is the eBPF backend's counterpart
	// (recordEBPFFileOp): mutations the kernel did not name (#13623).
	ebpfNamesUnverified uint64
	// ebpfUnnamedRmdirs: successful directory removals the kernel did not
	// name (recordEBPFFileOp); counted, no files gap.
	ebpfUnnamedRmdirs uint64
	// ebpfMmapsUnnamed counts file-backed mmaps (recordEBPFSecurity) whose
	// descriptor the tracer could not name: the read is real and its file
	// is unknown (#15576).
	ebpfMmapsUnnamed uint64
	// unreadReleases are the opens the eBPF tracer reported released unread
	// (ebpf.SecUnread), by opening thread, open time and file
	// (markUnreadOpens).
	unreadReleases map[unreadRelease]bool
	// readOrders are the releases of opens with write intent, or of an inode
	// a traced task write-opened, by the open they name (ebpf.SecReadOrder,
	// read_order.go).
	readOrders map[unreadRelease]readOrder
	// unnamedMoves: the destinations the kernel's hook read for renames and
	// links it could not name (recordEBPFFileOp). TraceOutputs looks there,
	// once the build has exited, for the file the build wrote.
	unnamedMoves []unnamedMove
	// writtenFilesRecorded counts the wrote events recordEBPFWrote kept
	// (TraceDiagnostics.WrittenFilesRecorded).
	writtenFilesRecorded uint64
	// connectDests holds every destination a connect() named, per process
	// record, so a send on a socket that process's connect() already
	// recorded can be told from one on a socket connected some other way
	// (io_uring, an inherited fd, one received over SCM_RIGHTS). Keyed per
	// process so one process's connect never hides another's send to the
	// same endpoint. Both backends fill and read it: recordEBPFSend, and
	// recordConnectedSend on ptrace (#15457).
	connectDests map[sendSeenKey]struct{}
	// sendSeen holds the destinations already recorded per process record
	// by a send: recordEBPFSend on the eBPF backend, recordSend on ptrace.
	sendSeen map[sendSeenKey]struct{}
	// inheritedSeeded: the inherited descriptors recordInheritedReads hashed
	// as reads at attach.
	inheritedSeeded []inheritedRead
	// denyIOUring: io_uring_setup is refused with ENOSYS (EnvVarPtraceIOUring).
	// ioUringSkipped holds the tasks stopped in a refused io_uring_setup
	// until its exit stop. ioUringDeniedCount counts the refusals, and
	// ioUringUntraced the rings set up and the io_uring_enter and
	// io_uring_register calls that ran: I/O through them is not recorded.
	denyIOUring        bool
	ioUringSkipped     map[int]unix.Errno
	ioUringDeniedCount uint64
	ioUringUntraced    uint64
	// denyOpenat2: openat2 is refused with ENOSYS (EnvVarPtraceOpenat2).
	// openat2Skipped holds the tasks stopped in a refused openat2 until its
	// exit stop; openat2RefusedCount counts the refusals.
	// openat2UnprovenCount counts the allowed openat2 calls whose O_CREAT
	// and O_TRUNC nothing proves (resolveOpenat2Mode, open-mode-unproven).
	denyOpenat2          bool
	openat2Skipped       map[int]bool
	openat2RefusedCount  uint64
	openat2UnprovenCount uint64
	// clonesInFlight holds the tasks inside a clone or clone3, from its
	// entry stop until its fork, vfork or clone event; clonesUntraced counts
	// the calls that returned a child with no event (noteCloneExit).
	clonesInFlight map[int]bool
	clonesUntraced uint64
	// setIDBrokered counts set-id helper execs the tracer ran on a task's
	// behalf (ptrace_setid_broker_linux.go). fanotifyArmed: a fanotify group
	// is open, so a process cilock starts goes through startWithoutCollector.
	setIDBrokered uint64
	fanotifyArmed bool
	// brokeredExit holds the tasks whose execve became exit_group for a
	// brokered helper. A task that reaches any syscall stop afterwards was not
	// ended by it (an inherited seccomp filter can refuse exit_group where
	// execve was allowed): it is killed, never resumed into its own code.
	brokeredExit map[int]bool
	// setIDBrokerContinued counts tasks killed for surviving that exit_group.
	setIDBrokerContinued uint64
	// pendingPasses holds the tasks inside a descriptor-passing call, and
	// whether a task sharing their table has mutated it since the entry
	// (notePassEntry).
	pendingPasses map[int]bool
	// passTables holds, for each task inside a descriptor-passing call, the
	// regular files its descriptor table held at the entry (regularFDs), or
	// nil when the table could not be read; filesReceived counts the regular
	// files those calls added (passExit). The files-received gap.
	passTables    map[int]map[int]fdFile
	filesReceived uint64
	// pendingVM holds each process_vm_readv or process_vm_writev call's
	// target from its entry stop to its exit stop; memoryCrossProcess counts
	// the calls that moved bytes to or from a process outside the trace
	// (ptrace_vm_access_linux.go). The memory-cross-process gap.
	pendingVM          map[int]pendingVMAccess
	memoryCrossProcess uint64
	// pendingPathOps holds a rename's or unlink's names from its entry stop until its
	// exit stop: it is recorded there, and only if the kernel succeeded.
	pendingPathOps map[int]pendingPathOp

	// lookups is the state of the stat, access, readlink and getdents
	// handlers (ptrace_lookups_linux.go).
	lookups lookupState
	// pendingWrites holds, per task, the write-family call it entered and
	// has not left: its descriptor, the file the descriptor named at entry
	// and the descriptor mutations that could replace it (keepFDWrite).
	pendingWrites map[int]pendingWrite
	// fdMutations holds, per task, the descriptors a dup2, dup3, close or
	// close_range it has entered and not yet left can replace or free
	// (noteFDMutation).
	fdMutations map[int]fdRange
	// fdMutationsResumed: the tasks in fdMutations the tracer has resumed
	// from that call's entry stop (noteResumed). Only such a call can have
	// run, and only it can have finished (fdMutationSettled).
	fdMutationsResumed map[int]bool

	// eBPF only (#12594): execs whose argv the kernel did not deliver, and
	// execs whose argv was longer than the kernel-side buffer. Each becomes
	// a coverage gap. The ptrace backend reads argv at the exec stop, with
	// the tracee held, so it never counts here.
	execCmdlinesUnread    uint64
	execCmdlinesTruncated uint64
	// execImagesUnnamed: eBPF descriptor execs (execveat on an fd) whose
	// image the kernel did not name; their program is withheld.
	execImagesUnnamed uint64

	// stopQueue holds the reports nextStop has taken from the kernel and not
	// yet handed to the loop; stopHead is the next one to hand out.
	stopQueue []stopReport
	stopHead  int
	// instantWaits counts the blocking waits in a row that found a report
	// pending (nextStop).
	instantWaits int

	// park holds the tracees whose hash is running off the tracer thread
	// (tracing_park_linux.go).
	park parker
	// openSeq numbers open events in the order their stops were handled;
	// openDigestSeq holds, per record and path, the event whose digest the
	// record carries. Hashes may finish in any order; the record keeps the
	// EARLIEST open's digest, as hashing inline did.
	openSeq       uint64
	openDigestSeq map[*ProcessInfo]map[string]uint64
	// openFailed holds, per record and path, the latest open whose hash
	// produced no digest and is not yet reported: whether it is a second
	// read (a TOCTOU-suspect) depends on an earlier open's hash, which may
	// finish after it (finishOpen).
	openFailed map[*ProcessInfo]map[string]openFailure
	// hashFailed holds, per record and path, why a read open of a regular
	// file could not be hashed (flushHashFailedReads).
	hashFailed map[*ProcessInfo]map[string]error

	// stats is the tracer thread's profile, nil unless CILOCK_PTRACE_STATS
	// names a file (tracing_stats_linux.go).
	stats *traceStats
	// busy is the tracer loop's wall time not spent waiting for a stop: the
	// time some tracee was stopped on the tracer (trace overhead,
	// diagnostics.overhead.ptraceStop). Always on: two clock reads a stop.
	busy ptraceBusy

	// mu guards the processes map and the ProcessInfo entries within
	// it. Required for the eBPF tracing path, where multiple hash
	// workers update process state concurrently. Uncontended in the
	// serial ptrace path.
	mu sync.Mutex
}

// No digest memo, and no sound way to reintroduce one here
// --------------------------------------------------------
//
// Earlier revisions of this file memoised digests for the life of a trace.
// The key was first (path, size, mtime), then -- after four review rounds --
// the kernel's own (dev, ino, ctime, size) guarded by an age rule. Every one
// of those keys rests on a single premise: that some field the kernel
// maintains moves whenever the file's contents move. That premise is false,
// and no key built on stat(2) can repair it.
//
// A tracee that holds a writable MAP_SHARED mapping of a file changes the
// file's bytes by storing into memory. The kernel stamps ctime and mtime in
// the write FAULT that first makes a clean page writable -- not in the
// stores that follow, while the page is already dirty and the PTE already
// writable. Once that one fault is taken, the tracee can rewrite the file as
// often as it likes with ctime, mtime, dev, ino and size all unchanged. Two
// stats cannot see it, and waiting longer before the first stat does not
// help: waiting changes WHEN a stamp is read, not WHETHER one was ever
// written. mapped_write_linux_test.go stages exactly this and asserts the
// invisibility rather than assuming it.
//
// So a memo keyed on anything stat(2) reports can be made to serve one
// file's digest for another file's bytes, for the remainder of the trace, by
// an unprivileged same-uid tracee. That is precisely the failure this
// repository has shipped once before: an attestation binding a digest that
// never corresponded to the bytes that ran. The answer is not a cleverer
// key. It is to hash on every read, so an attacker has to win a race on each
// one instead of poisoning a map once (Codex review of judge#9044, round 8).
//
// THE PRICE, measured on the path this change actually alters. Replaying a
// build-shaped open sequence -- 5000 opens over 400 real Go source files
// (mean 8.6 KB), a 92% repeat rate, every file aged past the settle window so
// neither arm pays it -- the hashing path went from a median of 34-40 ms to
// 136-142 ms across two independent five-run samples. Roughly 3.5-4x, on the
// repeat rate most favourable to a memo. Larger materials would widen the
// absolute gap, since the memo's saving scales with bytes hashed.
//
// That figure is the HASHING PATH, not trace wall clock. Hashing sits
// alongside ptrace/BPF event handling and record keeping in a real trace, so
// the whole-trace cost is smaller -- and this change did not measure it. An
// earlier draft of this note quoted "18-23% of trace wall clock"; that came
// from outside this change and was never reproduced against this repo's
// workload, so it is not repeated here. Two things are certain and they are
// enough: the memo is the difference between hashing once and hashing every
// time, and a memo that can return a digest for bytes that were never
// executed is not worth any amount of it.
//
// The price is stated here rather than amortised into a footnote because it
// is the whole trade. Buying it back needs an actual content-stability
// mechanism rather than a better observation: a reflink or filesystem
// snapshot taken before the read, or fs-verity, which
// makes the contents immutable and kernel-checked on every read. (An IMA
// measurement alone is not one -- it records a hash, it does not hold the
// bytes still.) None is available on the filesystems this runs on today;
// judge#9054 tracks carrying the distinction on the wire if one becomes so.
//
// SCOPE. "No memo" is about digests, and it is exact: no digest this
// attestor produces is ever served from a previous read. It is NOT a claim
// that every openat is hashed. Both trace backends keep a per-process
// short-circuit -- a path a process has already recorded is not recorded
// again (see recordOpenAt and recordEBPFOpenat) -- so a second open of the
// same path by the same process is not recorded as a second digest. That is
// a decision about what to RECORD rather than a cache of what was measured:
// hashing every repeat open of every path costs far more than the
// measurement above. Both backends keep the FIRST digest and raise a
// SyscallEvent when a later read of a path disagrees. Here a repeat open is
// hashed again whenever the file's identity differs from the one the first
// digest's bracket validated (recheckReopen), so the identity decides only
// whether to look again, never what was read (#13339).

// digestOpenFile is digestOpenFileStat with this trace's hash set and its
// test hook. The measurement itself lives in file_hashing.go, where the program
// record (program_record.go) uses the same bracket on every platform.
func (p *ptraceContext) digestOpenFile(f *os.File) (cryptoutil.DigestSet, error) {
	d, _, _, err := p.digestFileWithIdentity(f)
	return d, err
}

// digestForPath returns the digest set for `path`, hashing it on every call.
// Returns (nil, false) when the file is missing, unreadable, not a regular
// file, or -- the case that matters -- when a change WAS observed across the
// read. A false here means the caller records NO digest for this path, which
// is the same contract the eBPF side gives a TOCTOUError: a refusal records
// nothing rather than a placeholder a verifier cannot tell from a real
// entry. It does not mean the digests it does return are proven; see
// observedUnchanged for what the checks cover and what they miss.
//
// The path is resolved once, by the open, and never again: the bytes and the
// stats both come from that one descriptor.
//
// Concurrent access (eBPF path): the hasher pool calls this from multiple
// worker goroutines. It holds no shared state, so it needs no lock.
func (p *ptraceContext) digestForPath(path string) (cryptoutil.DigestSet, bool) {
	d, _, _, err := p.digestWithIdentity(path)
	return d, err == nil
}

// digestWithIdentity is digestForPath that also returns the identity of the
// state the digest was taken from (digestFileWithIdentity). A non-nil err
// says why no digest was taken (unreadable, not a regular file, changed
// across the read).
func (p *ptraceContext) digestWithIdentity(path string) (d cryptoutil.DigestSet, id fileIdentity, idOK bool, err error) {
	if p.stats != nil {
		t0 := time.Now()
		defer func() { p.stats.addHash(time.Since(t0), 0) }()
	}
	f, err := openForHashing(osPath(path)) // recorded paths are sanitized
	if err != nil {
		return nil, fileIdentity{}, false, err
	}
	defer func() { _ = f.Close() }()
	return p.digestFileWithIdentity(f)
}

// digestFileWithIdentity hashes f and returns, with the digest, the
// identity of the state it was taken from: the post-read fstat of the
// hashed descriptor, which the bracket has just compared equal to the
// pre-read one. A caller that caches an identity for a digest must cache
// this one. A stat taken after the hash returns describes whatever the file
// is by then, and a write landing in between would be cached as the
// identity of bytes it replaced. idOK is false when the stat carries no
// comparable identity; the digest still stands, but nothing may be cached
// for it.
func (p *ptraceContext) digestFileWithIdentity(f *os.File) (d cryptoutil.DigestSet, id fileIdentity, idOK bool, err error) {
	d, after, err := digestOpenFileStat(f, p.hash, p.testDuringHashedRead)
	if err != nil {
		return nil, fileIdentity{}, false, err
	}
	if p.testAfterHashedRead != nil {
		p.testAfterHashedRead()
	}
	id, idOK = identityFromInfo(after)
	return d, id, idOK, nil
}

// traceModeNamePtrace is the CILOCK_TRACE_MODE value selecting ptrace.
// Used in three places (enableTracing, the trace-mode test, the
// startup log) — promote to a const to satisfy goconst.
const traceModeNamePtrace = "ptrace"

func enableTracing(_ *exec.Cmd, _ ...bool) {
	// Deliberately empty on Linux. Whether the child starts under ptrace
	// depends on the RESOLVED backend, which only preStartTracingSetup knows
	// (auto mode probes eBPF first). Deciding here from the raw
	// CILOCK_TRACE_MODE request was the bug: in auto mode with eBPF
	// unavailable the tracer resolved to ptrace, but the child was started
	// WITHOUT PTRACE_TRACEME, ran untraced to completion, and runTrace then
	// hit ESRCH on the reaped pid ("attestor command-run failed: no such
	// process") in every unprivileged container.
}

// pinTracerThread locks the calling goroutine to its OS thread when c will
// start under PTRACE_TRACEME, and returns the unlock. Call it before
// c.Start() and unlock after the trace. A TRACEME child is traced by the
// THREAD that forked it, and the kernel accepts ptrace requests for it from
// that thread only (ptrace_check_attach: child->parent == current). Unpinned,
// the scheduler could move the goroutine between the fork and runTrace's own
// lock; every request then failed with ESRCH and the child was left in
// ptrace-stop (#10481). syscall.SysProcAttr.Ptrace documents the same rule.
func pinTracerThread(c *exec.Cmd) (unpin func()) {
	if c.SysProcAttr == nil || !c.SysProcAttr.Ptrace {
		return func() {}
	}
	runtime.LockOSThread()
	return runtime.UnlockOSThread
}

// configureTraceeForMode is the single place the child's ptrace flag is
// decided, from the backend that was actually resolved.
func configureTraceeForMode(c *exec.Cmd, mode traceMode) {
	if c.SysProcAttr == nil {
		c.SysProcAttr = &unix.SysProcAttr{}
	}
	c.SysProcAttr.Ptrace = mode == traceModePtrace
}

// applyTraceePrivilegeDrop ensures the traced child runs with the
// invoker's real (un-elevated) uid/gid when cilock was started via
// sudo. Without this, a tracee inherits the root + caps that cilock
// needs for BPF / fanotify, defeating the purpose of attestation
// (the tracee could escalate via its inherited caps). The cilock
// PARENT keeps its caps; only the forked child is downgraded.
//
// No-op when:
//   - SUDO_UID/SUDO_GID env vars are absent (running native, not
//     via sudo) — the parent's uid IS the user's uid.
//   - cilock isn't running as root (no elevation to drop FROM).
//   - The Credential field is already set (caller explicitly chose).
//
// Errors during env parsing are non-fatal: log + skip the drop and
// surface a diagnostic. The build proceeds with parent's uid, but
// honesty requires the operator know we couldn't downgrade.
func applyTraceePrivilegeDrop(c *exec.Cmd) {
	if os.Getuid() != 0 {
		return
	}
	if c.SysProcAttr == nil {
		c.SysProcAttr = &unix.SysProcAttr{}
	}
	if c.SysProcAttr.Credential != nil {
		return
	}
	sudoUidStr := os.Getenv("SUDO_UID")
	sudoGidStr := os.Getenv("SUDO_GID")
	if sudoUidStr == "" || sudoGidStr == "" {
		return
	}
	sudoUid, err := strconv.ParseUint(sudoUidStr, 10, 32)
	if err != nil {
		log.Debugf("(tracee-priv-drop) invalid SUDO_UID=%q: %v", sudoUidStr, err)
		return
	}
	sudoGid, err := strconv.ParseUint(sudoGidStr, 10, 32)
	if err != nil {
		log.Debugf("(tracee-priv-drop) invalid SUDO_GID=%q: %v", sudoGidStr, err)
		return
	}
	if sudoUid == 0 {
		// Sudo run as root user; nothing to downgrade to.
		return
	}
	c.SysProcAttr.Credential = &syscall.Credential{
		Uid:         uint32(sudoUid),
		Gid:         uint32(sudoGid),
		NoSetGroups: true,
	}
	// AmbientCaps left at the zero value: the child will not inherit
	// any of cilock's elevated capabilities through the ambient set.
	c.SysProcAttr.AmbientCaps = nil
	// sudo leaves HOME at root's: a build as the invoker then fails on
	// mkdir /root/.cache, or writes to root's dirs where it can.
	setTraceeIdentityEnv(c, uint32(sudoUid))

	// PR_SET_NO_NEW_PRIVS via setpriv(1) prefix. setpriv is part of
	// util-linux and present on every modern Linux distro. Calling
	// prctl(PR_SET_NO_NEW_PRIVS, 1) before exec makes a setuid /
	// file-capability binary fail to elevate. Closes the
	// "compromised toolchain re-escalates via setuid /bin/su" vector.
	//
	// We wrap the original command rather than re-exec'ing cilock
	// because (a) Go stdlib doesn't expose PR_SET_NO_NEW_PRIVS in
	// SysProcAttr, (b) setpriv is well-tested + battle-hardened,
	// (c) wrapping is more transparent to the verifier (the
	// argv shows what was wrapped).
	//
	// Skipped (with log) when setpriv isn't on PATH — older /
	// minimal images.
	if setpriv, err := exec.LookPath("setpriv"); err == nil {
		newArgs := make([]string, 0, len(c.Args)+3)
		newArgs = append(newArgs, setpriv, "--no-new-privs", "--")
		newArgs = append(newArgs, c.Args...)
		c.Path = setpriv
		c.Args = newArgs
	} else {
		log.Debugf("(tracee-priv-drop) setpriv not in PATH; PR_SET_NO_NEW_PRIVS not applied")
	}
}

// preStartTracingSetup is invoked from runCmd BEFORE c.Start(). For
// eBPF mode this opens the consumer (attaching kprobes globally) so
// that the moment the child runs its first openat, the kernel-side
// probe is already in place. Without this pre-open the test race
// where the child finishes before kprobes attach is real and easy
// to hit on small programs like /bin/cat.
//
// Returns the human-readable trace-mode error if eBPF was requested
// but unavailable so runCmd can short-circuit before forking the
// child.
func (r *CommandRun) preStartTracingSetup(c *exec.Cmd) error {
	mode, reason, why, err := selectTraceModeDetailed()
	if err != nil {
		return err
	}
	if mode == traceModeEBPF && r.ebpfConsumer == nil {
		r.enableBPFRunStats()
		consumer, err := ebpfConsumerStart()
		if err == nil {
			r.ebpfConsumer = consumer
			r.suspendBase = sampleSuspend()
			// fentry/__fput's record of who closed each written file
			// outlives the trace: fanotify's close-writes are read after it.
			if w := consumer.TakeCloseWatch(); w != nil {
				r.closeWatch = w
			}
		} else {
			// The probe only proves bpf(2), a hash map and a kprobe load.
			// The tracer's programs need more (a task_storage map, Linux
			// 5.11), so a kernel such as RHEL 8's 4.18 passes the probe and
			// still cannot run them. In auto mode the operator asked for any
			// backend: fall back while the child is not yet started, and say
			// why. An explicit eBPF request keeps the hard error.
			if !traceModeIsAuto() {
				return fmt.Errorf("eBPF tracing requested but failed to attach kprobes: %w", err)
			}
			why = &ptraceWhy{kind: ptraceWhyTracerFail, startErr: err}
			mode = traceModePtrace
			reason = "auto; eBPF probe passed but the tracer could not start: " + err.Error()
		}
	}
	// Resolve ONCE. trace() dispatches on this recorded backend rather than
	// probing again: a second probe both repeated the fallback warning and
	// could disagree with the first, leaving the child started for one
	// backend and traced by the other.
	r.resolvedTraceBackend = mode.String()
	r.traceBackendReason = reason
	if mode == traceModePtrace && why != nil {
		warnPtraceBackend(*why)
	}
	configureTraceeForMode(c, mode)
	// V2: read-tap is ON BY DEFAULT in trace mode. It's the only mode
	// that produces correct digests for short-lived processes opening
	// relative paths (cc1/javac/many compilers). The pre-V2 path-hash
	// fallback re-opens the file from cilock's cwd after the syscall —
	// which is wrong for any tracee with a different cwd, and silently
	// drops the digest when the fd is closed before userspace can read
	// /proc/<pid>/fd/<fd>. Read-tap streams content from kernel ringbuf
	// as the tracee reads, so digests are authoritative regardless of
	// process lifetime or path resolution.
	//
	// V2 attestation-correctness pivot: read-tap is OFF by default.
	//
	// Read-tap is enabled by default now that classification-critical
	// events (openat, execve, fileOps) live in their own ringbuf — the
	// high-volume read-tap chunks can no longer evict them. Read-tap
	// gives us the strictly stronger correctness: we hash exactly the
	// bytes the kernel returned to the tracee on read(), not the
	// bytes that happened to be on disk at openat-event-time. The
	// openat-time path-hash (via the capture pool) remains as the
	// fallback for files where read-tap didn't complete the full read
	// before the tracee exited.
	// Read-tap is permanently OFF. Experiments (local 6.8 + GHA Azure 6.17
	// Hugo) proved it net-negative: it nearly DOUBLED the materials set with
	// pure GOCACHE/module-cache + /tmp cgo-temp NOISE (it never honored the
	// cache-skip fanotify applies), made materials non-deterministic, and
	// caused all the partial-read fallbacks + the 1GiB ringbuf. fanotify
	// (default-on, synchronous, zero-drop) is the authoritative materials
	// source; the openat-time path-hash remains as the no-fanotify fallback.
	// EnableReadTap is intentionally never called (the tap content path is
	// being removed; this locks in the validated default).
	return nil
}

func (r *CommandRun) trace(c *exec.Cmd, actx *attestation.AttestationContext) ([]ProcessInfo, error) {
	pctx := &ptraceContext{
		parentPid:           c.Process.Pid,
		mainProgram:         c.Path,
		processes:           make(map[int]*ProcessInfo),
		hash:                actx.Hashes(),
		environmentCapturer: actx.EnvironmentCapturer(),
		tlsPendingFDs:       make(map[string]pendingTLS),
		fsVerityState:       r.fsVerityState,
		cacheMatcher:        r.cacheMatcher,
		denyIOUring:         ptraceIOUringDenied(),
		denyOpenat2:         ptraceOpenat2Denied(),
		fanotifyArmed:       r.fanotifySession != nil,
		suspendBase:         r.suspendBase,
	}

	// Dispatch on the backend preStartTracingSetup resolved before
	// c.Start(): the child was started for THAT backend (under ptrace or
	// not), so tracing it with any other would be tracing a different run.
	// No recorded backend means the child's tracing was never configured;
	// refuse rather than guess.
	mode, ok := traceModeFromBackend(r.resolvedTraceBackend)
	if !ok {
		if c.Process != nil {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
		return nil, fmt.Errorf("tracing: backend %q was not resolved before the command started; refusing to trace an unconfigured child", r.resolvedTraceBackend)
	}
	requested := strings.ToLower(strings.TrimSpace(os.Getenv(EnvVarTraceMode)))
	logTraceModeStartup(mode, requested)

	// Record the resolved capture mode + concrete backend so the run summary
	// reports them honestly. This fixes a latent bug: resolvedCaptureMode was
	// never assigned anywhere, so summary.captureMode was always empty even on
	// a successful trace. Set from the RESOLVED mode (not the env request) so
	// auto-select runs still name their backend ("ebpf"/"ptrace+seccomp"),
	// which downstream hermeticity derivation needs.
	r.resolvedCaptureMode = string(attestation.CaptureTrace)

	switch mode {
	case traceModeEBPF:
		return r.runEBPFTrace(c, actx, pctx)
	case traceModePtrace:
		// Fall through to the existing ptrace path.
	}

	if r.fanotifySession != nil && r.closeWatch == nil {
		pctx.closeRecord = newPtraceCloseRecord(0, r.fanotifySession.readThrough, r.fanotifySession.queuedThrough)
	}
	err := pctx.runTrace()
	r.overhead.exited = r.fanotifySession.runEnded()
	r.overhead.ptrace = pctx.busy.blocked()
	if pctx.closeRecord != nil {
		// Read after the trace, as the eBPF record is: every exit stop the
		// build made is in it.
		r.closeWatch = pctx.closeRecord
	}
	r.ptraceSyscallStopsLost = pctx.syscallStopsLost
	r.ptraceSeccomp = pctx.seccompReport()
	r.ptracePathsResolvedAtEntry = pctx.pathsResolvedAtEntry
	r.ptraceNameRaces, r.ptraceNamesUnproven = pctx.nameRaces, pctx.namesUnproven
	r.inheritedSeeded = pctx.inheritedSeeded
	r.ptraceIOUringDenied, r.ptraceIOUringUntraced = pctx.ioUringDeniedCount, pctx.ioUringUntraced
	r.ptraceOpenat2Refused = pctx.openat2RefusedCount
	r.ptraceOpenat2Unproven = pctx.openat2UnprovenCount
	if err != nil {
		// runCmd waits on the child next. A tracee left in ptrace-stop
		// would hold that wait forever, and a half-traced build is no
		// record to keep running for.
		pctx.killTracees()
		return nil, err
	}

	r.ExitCode = pctx.exitCode
	r.ptraceDescendantsKilled = pctx.killSurvivors(time.Now().Add(tracerDrainBound))
	r.ptraceDescendantsUnconfirmed = pctx.survivorsUnconfirmed
	// After the survivors are reaped: every clone no exit stop or event
	// resolved is counted, the root's included (drainClonesInFlight).
	pctx.drainClonesInFlight()
	// Likewise every passing call no exit stop resolved, before the count
	// is read: a survivor reaped above may have been inside one.
	pctx.drainPassesInFlight()
	// And every process_vm_readv or writev no exit stop resolved.
	pctx.drainVMAccessInFlight()
	pctx.flushHashFailedReads()
	pctx.finishLookups()
	r.ptraceLookupsLost, r.ptraceLookupsObserved = pctx.lookups.lost, lookupSyscallsSupported
	r.ptraceLookupsInheritedSeccomp = pctx.lookups.inheritedSeccomp
	r.ptraceFilesReceived = pctx.filesReceived
	r.ptraceMemoryCrossProcess = pctx.memoryCrossProcess
	r.ptraceClonesUntraced = pctx.clonesUntraced
	r.ptraceSetIDBrokered = pctx.setIDBrokered

	if pctx.exitCode != 0 {
		return pctx.procInfoArray(), &exitStatusError{Code: pctx.exitCode}
	}

	return pctx.procInfoArray(), nil
}

// ptraceBaseOptions are the options every tracee runs under. The seccomp
// filter's install adds PTRACE_O_TRACESECCOMP to them, and only once the
// filter is on the root (seccompInstaller).
const ptraceBaseOptions = unix.PTRACE_O_TRACESYSGOOD | unix.PTRACE_O_TRACEEXEC | unix.PTRACE_O_TRACEEXIT |
	unix.PTRACE_O_TRACEVFORK | unix.PTRACE_O_TRACEFORK | unix.PTRACE_O_TRACECLONE | unix.PTRACE_O_EXITKILL

func (p *ptraceContext) runTrace() error { //nolint:gocognit // ptrace event loop has many distinct event branches that read clearer inline
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	status := unix.WaitStatus(0)
	_, err := unix.Wait4(p.parentPid, &status, 0, nil)
	if err != nil {
		return err
	}
	// From here the root is stopped on the tracer until it is resumed.
	p.busy.start = time.Now()
	defer func() { p.busy.end = time.Now() }()
	// A child started with PTRACE_TRACEME stops with SIGTRAP after its
	// execve. Anything else means it was never under ptrace and has already
	// run (and been reaped) untraced: say so, instead of letting
	// PtraceSetOptions surface a bare ESRCH for the reaped pid.
	if !status.Stopped() {
		return fmt.Errorf("ptrace: traced command (pid %d) was not stopped under ptrace at start (wait status %#x): "+
			"it ran untraced, so there is no trace to attest", p.parentPid, uint32(status))
	}
	if p.pendingExec == nil {
		p.pendingExec = make(map[int]string)
	}
	// Only the thread that forked the tracee may send it requests. Say so
	// by name rather than let the first request fail with a bare ESRCH.
	if tracer, self := tracerPidOf(p.parentPid), unix.Gettid(); tracer != self {
		return fmt.Errorf("ptrace: tracer thread %d is not the tracee's tracer (TracerPid %d); "+
			"the command was started from another thread", self, tracer)
	}

	// EXITKILL: if cilock dies mid-trace (SIGKILL, OOM), killTracees and
	// killSurvivors never run, and without it the kernel detaches every
	// tracee and the build runs on untraced and unrecorded. With it the
	// kernel SIGKILLs them. Auto-attached tracees inherit it through
	// TRACEFORK/TRACEVFORK/TRACECLONE (#13208).
	if err := unix.PtraceSetOptions(p.parentPid, ptraceBaseOptions); err != nil {
		return err
	}

	// The root's execve happened before tracing began, so no syscall stop
	// will ever report it. The tracee is held at its post-exec stop right
	// now with the new image loaded, which is exactly the state recordExec
	// needs to bind the image it measures to this process.
	p.recordExec(p.parentPid, p.mainProgram)
	// Descriptors it inherited open were opened before the trace, so no open
	// stop will report them either: what it can read through them is a
	// material from this stop, hashed before its first instruction (#15628).
	p.recordInheritedReads(p.parentPid)
	p.countInheritedRings(p.parentPid)
	// Resumes the root: under the seccomp filter when it was asked for and
	// could be installed, and on the per-syscall path otherwise.
	if rootDone, err := p.startRoot(); err != nil || rootDone {
		return err
	}
	if p.stats = statsFromEnv(); p.stats != nil {
		defer func() {
			p.stats.finish()
			writeStats(os.Getenv(EnvVarPtraceStats), []*traceStats{p.stats})
		}()
	}
	p.initPark()
	defer p.settleLostStops()
	defer p.closePendingWrites()
	// Before the stats: every parked hash is applied first.
	defer p.waitParked()

	for {
		tWait := time.Now()
		pid, err := p.nextStop(&status)
		tHandle := time.Now()
		p.busy.waited += tHandle.Sub(tWait)
		p.busy.stops++
		p.stats.addWait(tHandle.Sub(tWait))
		if err != nil {
			return err
		}
		stopKind := "other"
		p.resolveLostStop(pid, status)
		p.markSeen(pid)
		p.noteThreadGroup(pid)
		if ptraceLoopFault != nil {
			if err := ptraceLoopFault(pid, p.tracedPids()); err != nil {
				return err
			}
		}
		// Record per-process exit code on the matching ProcessInfo so
		// downstream policy can see which traced child exited with what.
		// Issue #47: previously only the parent's exit was captured at
		// the CommandRun-struct level; per-child exits were silently
		// dropped along with the subsequent (failing) PtraceSyscall.
		if status.Exited() {
			if p.isThreadGroupLeader(pid) {
				p.getProcInfo(pid).ExitCode = status.ExitStatus()
			}
			if pid == p.parentPid {
				p.exitCode = status.ExitStatus()
				return nil
			}
			p.markReaped(pid)
			p.unpark(pid)
			p.stats.add("exit", time.Since(tHandle))
			continue
		}
		if status.Signaled() {
			if p.isThreadGroupLeader(pid) {
				// shell convention: 128 + signal number for signal-killed
				p.getProcInfo(pid).ExitCode = 128 + int(status.Signal())
			}
			if pid == p.parentPid {
				p.exitCode = 128 + int(status.Signal())
				return nil
			}
			p.markReaped(pid)
			p.unpark(pid)
			p.stats.add("exit", time.Since(tHandle))
			continue
		}

		sig := status.StopSignal()
		// The signal the stop is resumed with: the program's own signal at a
		// signal-delivery-stop, and none otherwise (resumeSignal).
		injectedSig := p.resumeSignal(pid, status)
		// since we set PTRACE_O_TRACESYSGOOD any traps triggered by ptrace will have its signal set to SIGTRAP|0x80.
		isPtraceTrap := (unix.SIGTRAP | unix.PTRACE_EVENT_STOP) == sig
		if status.Stopped() && isPtraceTrap {
			p.handleSyscallStop(pid)
			// Under the filter a tid that stopped at an entry is resumed
			// with PTRACE_SYSCALL once more, for that syscall's exit.
			p.awaitExit(pid, p.stopWasEntry)
			stopKind = "syscall"
		}
		// PTRACE_EVENT_SECCOMP: the tracer's filter trapped a syscall. The
		// tracee is at its entry, with its arguments in the registers.
		if status.Stopped() && sig == unix.SIGTRAP && status.TrapCause() == unix.PTRACE_EVENT_SECCOMP {
			p.awaitExit(pid, p.onSeccompStop(pid))
			stopKind = "seccomp"
		}
		// PTRACE_EVENT_EXEC: the exec SUCCEEDED and the new image is mapped;
		// the tracee is stopped, so /proc/<pid>/{exe,comm,cmdline} now
		// describe the new program and cannot change under the measurement.
		// Recording at execve ENTRY instead read the OLD image: the shell's
		// digest was signed as cat's, labelled mapped-image.
		if status.Stopped() && sig == unix.SIGTRAP && status.TrapCause() == unix.PTRACE_EVENT_EXEC {
			p.handleExecEvent(pid)
			stopKind = "exec"
		}

		// A new child or thread is a tracee from this moment, before its own
		// first stop is reported: if the command exits first, killSurvivors
		// still has to find it.
		if status.Stopped() && sig == unix.SIGTRAP {
			switch status.TrapCause() {
			case unix.PTRACE_EVENT_EXIT:
				p.noteHeldAtStop(pid)
			case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE:
				delete(p.clonesInFlight, pid)
				if msg, err := unix.PtraceGetEventMsg(pid); err == nil && msg != 0 {
					child := int(msg) //nolint:gosec // G115: a tid fits in int
					p.markSeen(child)
					p.noteThreadGroup(child)
					p.noteForkSharing(pid, child, status.TrapCause())
				}
			}
		}

		var tResume time.Time
		if p.stats != nil {
			if stopKind == "other" && sig != unix.SIGTRAP && !isPtraceTrap {
				stopKind = "signal"
			}
			tResume = time.Now()
			p.stats.add(stopKind, tResume.Sub(tHandle))
		}
		if p.parkedNow(pid, injectedSig) {
			// A hash for this tracee is running; drainParked resumes it.
			continue
		}
		if p.holdForParkedSibling(pid, injectedSig) {
			// An exec that would take a parked sibling's tid; released when
			// the sibling is back.
			continue
		}
		if err := p.resume(pid, injectedSig); err != nil {
			log.Debugf("(tracing) got error from ptrace syscall: %v", err)
		} else {
			p.noteResumed(pid)
		}
		if p.stats != nil {
			p.stats.addResume(time.Since(tResume))
		}
	}
}

// stopReport is one wait4 report, held until its turn.
type stopReport struct {
	pid    int
	status unix.WaitStatus
	// fence is the close record's fence read before the wait that took the
	// report (wait4).
	fence uint64
}

// waitBlocking is the blocking wait for the next report. With a close
// record it peeks first (waitid with WNOWAIT, which takes nothing) and then
// takes the report it saw with wait4, so an exit is taken only after the
// fence is read with the task already a zombie: every close-write its exit
// queued is at or below that fence. A wait4 that blocked would read the fence
// before the task died, and its exit's closes would land above it.
func (p *ptraceContext) waitBlocking(status *unix.WaitStatus) (int, error) {
	if p.closeRecord == nil {
		pid, err := unix.Wait4(-1, status, unix.WALL, nil)
		p.reportFence = 0
		return pid, err
	}
	for {
		var info unix.Siginfo
		if err := unix.Waitid(unix.P_ALL, 0, &info, unix.WEXITED|unix.WSTOPPED|unix.WALL|unix.WNOWAIT, nil); err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return 0, err
		}
		pid := siginfoPid(&info)
		var got int
		var err error
		if info.Code == cldTrapped || info.Code == cldStopped {
			// A stop frees nothing, so it needs no fence. Should the task be
			// killed before it is taken, its exit is recorded with fence 0.
			got, err = unix.Wait4(pid, status, unix.WALL|unix.WNOHANG, nil)
			p.reportFence = 0
		} else {
			got, err = p.wait4(pid, status, unix.WALL|unix.WNOHANG)
			p.reportFence = p.lastWaitFence
		}
		if err == nil && got == 0 {
			continue // the report changed under the peek (a kill): look again
		}
		if errors.Is(err, unix.ECHILD) {
			// Another waiter in this process took the child between the
			// peek and the take: a child that is not a tracee, with its
			// own waiter (an exec.Cmd's Wait). It was never the loop's to
			// report, so look again; with no children left the peek ends
			// the loop with ECHILD.
			continue
		}
		return got, err
	}
}

// SIGCHLD si_code values (CLD_TRAPPED, CLD_STOPPED): a ptrace stop and a
// group stop.
const (
	cldTrapped = 4
	cldStopped = 5
)

// siginfoPid is a SIGCHLD siginfo's si_pid: the first field of the union,
// which starts after three ints, padded to 8 bytes on a 64-bit kernel.
func siginfoPid(info *unix.Siginfo) int {
	off := 12
	if unsafe.Sizeof(uintptr(0)) == 8 {
		off = 16
	}
	return int(*(*int32)(unsafe.Add(unsafe.Pointer(info), off)))
}

// wait4 is unix.Wait4 for every wait of the trace that can reap a tracee. It
// reads the close record's fence first (ptraceCloseRecord.waitFence), so a
// number the call frees is recorded as freed after it.
func (p *ptraceContext) wait4(pid int, status *unix.WaitStatus, options int) (int, error) {
	p.lastWaitFence = p.closeRecord.waitFence(p.tgidOf(pid))
	return unix.Wait4(pid, status, options, nil)
}

// maxStopBatch bounds one drain so a runaway producer cannot grow the queue
// without limit. It is far above any real thread count; a round that hits it
// still serves everything it holds before the next drain.
const maxStopBatch = 1 << 14

// stopWaitSlept is how long a blocking wait4 takes when it had to sleep for a
// report; one that found a report already pending returns in about a
// microsecond. A wait4 that took at least this long is taken to have slept.
const stopWaitSlept = 10 * time.Microsecond

// drainAfterInstantWaits is how many waits in a row must find a report pending
// before nextStop starts draining. A saturated tracer sees one on every wait.
const drainAfterInstantWaits = 4

// nextStop returns the next tracee report, status through the pointer.
//
// wait4(-1) hands back the FIRST tracee with a report pending in the kernel's
// per-tracer list, and the kernel adds each new tracee at the HEAD of that list
// (ptrace_link). A tracer that resumes a thread and calls wait4 again therefore
// sees the thread it just resumed again, if it has stopped again meanwhile,
// before any thread behind it in the list. With enough threads that stop faster
// than one tracer serves them (a 64-CPU JVM runs 43 GC workers, each in a loop
// of 1 ms timed futex waits, about 85,000 stops a second against a tracer that
// serves about the same), the newest threads monopolise the tracer and the
// oldest are never served. The JVM's VM thread, mid-way through waking those
// workers, sat in ptrace-stop for good and the build never finished.
//
// So the tracer takes every report that is pending now, resuming none of them,
// and serves them all before it waits again. A thread appears at most once in
// a round, because it cannot report again until it is resumed; so every
// thread that had a report pending when the round began is served within it.
func (p *ptraceContext) nextStop(status *unix.WaitStatus) (int, error) {
	if p.stopHead < len(p.stopQueue) {
		r := p.stopQueue[p.stopHead]
		p.stopHead++
		*status = r.status
		p.reportFence = r.fence
		return r.pid, nil
	}
	p.stopQueue, p.stopHead = p.stopQueue[:0], 0
	begun := time.Now()
	// waitStopOrParked is wait4 unless a tracee is parked for a hash, in
	// which case it polls so the finished hash can resume it.
	pid, err := p.waitStopOrParked(status)
	if err != nil {
		return 0, err
	}
	if time.Since(begun) >= stopWaitSlept {
		// The tracer slept, so nothing was waiting behind this report.
		p.instantWaits = 0
		return pid, nil
	}
	// A wait4 that finds a report already pending returns at once. One such
	// wait is common and harmless; starvation needs them back to back, the
	// tracer never catching up. Draining costs a wait4 that usually finds
	// nothing, so it starts only once the tracer has been behind for a run
	// of waits, not on every stop.
	if p.instantWaits++; p.instantWaits < drainAfterInstantWaits {
		return pid, nil
	}
	// One fence for the batch, read before its first wait: a number any of
	// them frees is freed after it.
	fence := p.closeRecord.waitFence(-1)
	for len(p.stopQueue) < maxStopBatch {
		var st unix.WaitStatus
		next, err := unix.Wait4(-1, &st, unix.WALL|unix.WNOHANG, nil)
		if err != nil || next == 0 {
			// Nothing more pending. An error here (ECHILD) is not lost: the
			// next blocking wait reports it.
			break
		}
		p.markSeen(next)
		p.stopQueue = append(p.stopQueue, stopReport{next, st, fence})
	}
	return pid, nil
}

// handleSyscallStop processes one syscall stop. A stop whose registers or
// arguments cannot be read (ESRCH: the thread was killed while stopped;
// EFAULT: an argument pointer the kernel will reject anyway) is COUNTED as a
// lost event and the trace continues. One vanished process must never fail
// the attestor, and must never vanish silently either.
//
// Every syscall stop first drops this thread's pending exec path. An exec's
// stops run entry (path kept) -> PTRACE_EVENT_EXEC (path consumed) -> exit on
// success, and entry -> exit on failure, so ANY later syscall stop from the
// thread means the exec that kept the path is over. Dropping it here, before
// the registers are read, holds even when this stop is itself lost: a failed
// exec's path can never survive to name the thread's next exec.
func (p *ptraceContext) handleSyscallStop(pid int) {
	p.stopWasEntry = false
	delete(p.pendingExec, pid)
	if p.brokeredExit[pid] {
		p.killContinuedBrokered(pid)
		return
	}
	records, inSyscall := p.syscallExitRecords[pid]
	if err := p.nextSyscall(pid); err != nil {
		log.Debugf("(tracing) syscall stop for pid %d not recorded: %v", pid, err)
		p.lostStop(pid, records, inSyscall)
	}
}

// lostStop decides what a syscall stop the tracer could not read cost.
// inSyscall says the thread was inside a syscall since its entry stop, and
// records whether that syscall's exit records anything (exitRecords).
//
// A thread inside a syscall is at that syscall's exit stop. The call has run;
// what is lost is whatever handleSyscallExit records for it, and for a call
// it records nothing for (futex, nanosleep, read) nothing is. Any other stop
// is an entry, or a thread's first stop: the call has not run, and whether it
// will depends on why the stop could not be read. A thread leaves a ptrace
// stop without the tracer resuming it only by SIGKILL (a sibling's
// exit_group, a kill), and a killed thread never runs the syscall it stopped
// at the entry of (syscall_trace_enter skips it on a fatal signal). So the
// stop is held until the thread's next report: its exit means the call never
// ran and nothing was lost; anything else means it may have, and it is
// counted lost. Under a Go or JVM build, exit_group takes threads out of
// their stops all the time, and every one used to count.
func (p *ptraceContext) lostStop(pid int, records, inSyscall bool) {
	if inSyscall {
		delete(p.syscallExitRecords, pid)
		_, skipped := p.ioUringSkipped[pid]
		skippedOpenat2 := p.openat2Skipped[pid]
		// The exit of a refused openat2 is consumed here: left pending, it
		// would turn the task's next syscall into an ENOSYS refusal.
		delete(p.openat2Skipped, pid)
		if !records && !skipped && !skippedOpenat2 {
			p.syscallStopsUnneeded++
			return
		}
		p.syscallStopsLost++
		return
	}
	if p.heldLostStops[pid] {
		// A second unread stop: the thread came back to a stop alive, so
		// the first one may have run its call.
		p.syscallStopsLost++
	}
	if p.heldLostStops == nil {
		p.heldLostStops = make(map[int]bool)
	}
	p.heldLostStops[pid] = true
}

// resolveLostStop settles pid's held lost stop at its next report: a thread
// that died there never ran the syscall; one that stopped anywhere else may
// have.
func (p *ptraceContext) resolveLostStop(pid int, status unix.WaitStatus) {
	if !p.heldLostStops[pid] {
		return
	}
	delete(p.heldLostStops, pid)
	died := status.Exited() || status.Signaled() ||
		(status.Stopped() && status.StopSignal() == unix.SIGTRAP && status.TrapCause() == unix.PTRACE_EVENT_EXIT)
	if died {
		p.syscallStopsUnneeded++
		return
	}
	p.syscallStopsLost++
}

// settleLostStops settles every lost stop still held when the loop returns:
// by the thread's report if one is already queued, and otherwise as lost,
// since nothing then shows the call did not run.
func (p *ptraceContext) settleLostStops() {
	for _, r := range p.stopQueue[p.stopHead:] {
		p.resolveLostStop(r.pid, r.status)
	}
	p.syscallStopsLost += uint64(len(p.heldLostStops))
	p.heldLostStops = nil
}

// handleExecEvent records a successful exec at its PTRACE_EVENT_EXEC stop.
// The event message is the tid that called execve (it differs from pid when
// a non-leader thread exec'd), which is where the entry-time path was kept.
// Only the CALLER's path may name this exec. Any other thread's entry belongs
// to a different exec attempt, so with no path from the caller the program is
// recorded as unknown ("") rather than borrowed.
func (p *ptraceContext) handleExecEvent(pid int) {
	p.noteHeldAtStop(pid)
	caller := pid
	if msg, err := unix.PtraceGetEventMsg(pid); err == nil && msg != 0 {
		caller = int(msg) //nolint:gosec // G115: a tid fits in int
	}
	program := p.pendingExec[caller]
	delete(p.pendingExec, caller)
	delete(p.pendingExec, pid)
	if caller != pid {
		// A non-leader thread exec'd: the kernel moved it to the leader's
		// id, and its old tid is gone with no exit report. Forget it, so a
		// later task that reuses the id is not filed under this process.
		// The caller's number was freed inside the exec, before any wait
		// of this tracer: no close in its name is known to be its own.
		p.closeRecord.noteFreed(caller, 0)
		p.markReaped(caller)
		// The old leader died in the exec with no exit report. A clone it
		// was inside is resolved now, before the exec'ing thread takes its
		// id and the entry reads as that thread's.
		p.resolveCloneInFlight(pid)
		p.resolvePassInFlight(pid)
		// A non-leader exec takes the leader's tid: the old leader task is gone
		// without an exit report, and a hash parked under its tid must not
		// resume whoever holds the tid now.
		p.unpark(pid)
	}
	p.noteExecLookups(pid)
	p.noteExecStop(pid)
	p.recordExec(pid, program)
}

// recordExec reads the new program's kernel facts and measures its image.
// Callers guarantee the tracee is STOPPED after a successful exec (its
// initial post-exec stop, or PTRACE_EVENT_EXEC), which is what binds the
// /proc reads and the mapped-image measurement to this exec.
func (p *ptraceContext) recordExec(pid int, program string) {
	procInfo := p.recordForExec(pid)

	exeLocation := fmt.Sprintf("/proc/%d/exe", pid)
	commLocation := fmt.Sprintf("/proc/%d/comm", pid)
	envinLocation := fmt.Sprintf("/proc/%d/environ", pid)
	cmdlineLocation := fmt.Sprintf("/proc/%d/cmdline", pid)
	status := fmt.Sprintf("/proc/%d/status", pid)

	// read status file and set attributes on success
	statusFile, err := os.ReadFile(status) //nolint:gosec
	if err == nil {
		procInfo.SpecBypassIsVuln = getSpecBypassIsVulnFromStatus(statusFile)
		ppid, err := getPPIDFromStatus(statusFile)
		if err == nil {
			procInfo.ParentPID = ppid
		}
	}

	// Reset, then read: a value that cannot be read for THIS exec must not
	// be the previous program's.
	procInfo.Comm = ""
	comm, err := os.ReadFile(commLocation) //nolint:gosec
	if err == nil {
		procInfo.Comm = cleanString(string(comm))
	}

	environ, err := os.ReadFile(envinLocation) //nolint:gosec
	if err == nil && p.environmentCapturer != nil {
		allVars := strings.Split(string(environ), "\x00")

		capturedEnv := p.environmentCapturer.Capture(allVars)
		env := make([]string, 0, len(capturedEnv))
		for k, v := range capturedEnv {
			env = append(env, fmt.Sprintf("%s=%s", k, v))
		}

		procInfo.Environ = strings.Join(env, " ")
	}

	procInfo.Cmdline, procInfo.Argv = "", nil
	cmdline, err := os.ReadFile(cmdlineLocation) //nolint:gosec // G304: reading /proc/<pid>/cmdline
	if err == nil {
		procInfo.setCmdline(string(cmdline), true)
	}

	p.beginImageMeasurement(procInfo, program)
	// An image a userspace filesystem serves (a container rootfs under
	// fuse-overlayfs) is not read on the tracer thread (#15610): no digest,
	// counted, rather than a hung build.
	exePin, ok, served, why := pinKernelServedReason(pid, exeLocation)
	if served {
		p.recordUserspaceImage(procInfo, exeLocation, why)
		return
	}
	// Pin the image NOW, with the tracee held at its exec stop, so the bytes
	// measured are this exec's whatever happens to the pid afterwards
	// (measureImage checks the name still points at them). It is opened
	// through the object the guard checked.
	var pin *os.File
	err = unix.ENOENT
	if ok {
		pin, err = openForHashing(pinnedLink(exePin))
		_ = unix.Close(exePin)
	}
	if err != nil {
		p.applyImageMeasurement(procInfo, program, p.measureImage(nil, exeLocation, program))
		return
	}
	if p.tryParkOwned(pid, func() func() {
		defer func() { _ = pin.Close() }()
		m := p.measureImage(pin, exeLocation, program)
		return func() { p.applyImageMeasurement(procInfo, program, m) }
	}) {
		return
	}
	m := p.measureImage(pin, exeLocation, program)
	_ = pin.Close()
	p.applyImageMeasurement(procInfo, program, m)
}

// recordForExec returns the record a successful exec on pid fills.
//
// A record describes ONE image. When the pid's record already describes an
// earlier exec, that image ran, so its record is kept (with the opens,
// network and file activity it made) and the new image gets a fresh record
// under the same pid. Resetting the one record in place used to drop the
// earlier image from the evidence entirely and file its activity under its
// successor: `sh -c 'x; exec y'` was signed as a run in which sh never
// executed. Only the ptrace backend calls this, and only at a stop the kernel
// raises for an exec that SUCCEEDED, so a failed attempt never splits a
// record.
//
// The kept record carries no exit code: that image did not exit, it was
// replaced. The pid's exit is recorded on the image that was running.
func (p *ptraceContext) recordForExec(pid int) *ProcessInfo {
	if p.execRecorded == nil {
		p.execRecorded = make(map[int]bool)
	}
	cur := p.getProcInfo(pid)
	if !p.execRecorded[pid] {
		p.execRecorded[pid] = true
		return cur
	}
	p.replaced = append(p.replaced, cur)
	next := &ProcessInfo{
		ProcessID:   pid,
		ParentPID:   cur.ParentPID,
		OpenedFiles: make(map[string]cryptoutil.DigestSet),
	}
	p.processes[pid] = next
	return next
}

// pendingTLS is a port-443 connection awaiting its ClientHello: the record
// the connection is filed under and its index in that record's Connections.
type pendingTLS struct {
	rec  *ProcessInfo
	conn int
}

// keepExecPath holds the path an exec entry named until that exec's
// PTRACE_EVENT_EXEC stop consumes it, or the thread's next syscall stop drops
// it (handleSyscallStop).
func (p *ptraceContext) keepExecPath(tid int, program string) {
	if p.pendingExec == nil {
		p.pendingExec = make(map[int]string)
	}
	p.pendingExec[tid] = program
}

func (p *ptraceContext) nextSyscall(pid int) error {
	// Classify first: a tracked stop must flip its thread's state even when
	// the registers below cannot be read.
	entry, err := p.syscallStopIsEntry(pid)
	if err != nil {
		return err
	}

	regs := unix.PtraceRegs{}
	if err := unix.PtraceGetRegs(pid, &regs); err != nil {
		return err
	}

	switch {
	case entry:
		p.stopWasEntry = true
		p.syscallEntry(pid, regs)
	default:
		delete(p.syscallExitRecords, pid)
		if p.foreignInSyscall[pid] {
			delete(p.foreignInSyscall, pid)
			p.handleForeignExit(pid, regs)
			return nil
		}
		p.handleSyscallExit(pid, regs)
	}

	return nil
}

// syscallEntry handles a syscall at its entry, with p.stopInfo the kernel's
// report of it when there is one: at a syscall-entry stop, and at the seccomp
// stop the tracer's filter raises in its place (onSeccompStop).
func (p *ptraceContext) syscallEntry(pid int, regs unix.PtraceRegs) {
	if p.syscallExitRecords == nil {
		p.syscallExitRecords = make(map[int]bool)
	}
	p.syscallExitRecords[pid] = exitRecords(regs)
	if p.foreignSyscallEntry() {
		// The kernel says this call went through another ABI. Its
		// number and arguments are that ABI's, so no handler below
		// may read it (handleForeignEntry).
		p.handleForeignEntry(pid, regs)
		return
	}
	delete(p.foreignInSyscall, pid)
	if !nativeSyscallABI(regs) {
		// A kernel that does not report the ABI (before Linux 5.3)
		// leaves only the registers, which show a 32-bit task. A call
		// through another ABI is numbered by another table: the
		// handlers below read it as an amd64 (or AArch64) call, and a lookup
		// in it reaches the wrong handler or none. The task's lookups are
		// unrecorded, and the trace says so (ptrace_lookups_linux.go).
		p.lookups.loseCompat(pid)
	}
	if err := p.handleSyscall(pid, regs); err != nil {
		// The arguments could not be read: the call will run
		// unrecorded. Counted here, not held: the thread is not dying.
		p.syscallStopsLost++
	}
}

// syscallStopSource is how syscall stops are classified (ptraceContext.syscallStops).
type syscallStopSource int

const (
	syscallStopsUnknown  syscallStopSource = iota // before the first syscall stop
	syscallStopsReported                          // the kernel reports entry/exit (Linux 5.3 and later)
	syscallStopsTracked                           // the tracer alternates per thread (older kernels)
)

// syscallStopIsEntry reports whether pid's current syscall stop is an entry.
// After the first stop decides the source, a kernel that reports must keep
// reporting: a stop it does not classify is an error, counted as a lost
// event, not skipped in silence.
func (p *ptraceContext) syscallStopIsEntry(pid int) (bool, error) {
	p.stopInfoOK = false
	if p.syscallStops == syscallStopsUnknown {
		entry, err := p.decideSyscallStops(pid)
		if err == nil && p.syscallStops == syscallStopsReported {
			// The probe read only the op. The ABI of this first stop is
			// read too: a build's first syscall can be a foreign one, and
			// a stop whose ABI cannot be read is lost, as any later one is.
			info, err := p.readSyscallInfo(pid)
			if err != nil {
				return false, err
			}
			p.stopInfo, p.stopInfoOK = info, true
		}
		return entry, err
	}
	if p.syscallStops == syscallStopsTracked {
		entry := p.trackedSyscallStop(pid)
		if syscallStopAudit != nil {
			syscallStopAudit(pid, entry)
		}
		return entry, nil
	}
	// One request answers both questions: entry or exit, and, at an entry,
	// the ABI the kernel dispatched and the number in that ABI's table.
	info, err := p.readSyscallInfo(pid)
	if err != nil {
		return false, err
	}
	switch info.op {
	case unix.PTRACE_SYSCALL_INFO_ENTRY:
		p.stopInfo, p.stopInfoOK = info, true
		return true, nil
	case unix.PTRACE_SYSCALL_INFO_EXIT:
		return false, nil
	}
	return false, fmt.Errorf("syscall stop with PTRACE_GET_SYSCALL_INFO op %d is neither an entry nor an exit", info.op)
}

// readSyscallInfo reads PTRACE_GET_SYSCALL_INFO for a stopped tracee through
// the test hook when one is set.
func (p *ptraceContext) readSyscallInfo(pid int) (syscallStopInfo, error) {
	if p.syscallInfo != nil {
		return p.syscallInfo(pid)
	}
	return ptraceSyscallInfo(pid)
}

// decideSyscallStops classifies the first syscall stop and, from it, every
// later one. It asks the kernel with PTRACE_GET_SYSCALL_INFO, which exists
// exactly from Linux 5.3, the release that also began reporting entry and
// exit in the event message. The message itself cannot decide: before 5.3 it
// holds whatever the last ptrace event left there, and a new task inherits its
// creator's, so a traced cilock (or one in a small PID namespace) can find a
// 1 or 2 there and take an old kernel for one that reports. EIO, the answer
// to a request the kernel does not know, means it does not report; any other
// failure loses this stop and leaves the decision to the next one.
func (p *ptraceContext) decideSyscallStops(pid int) (bool, error) {
	probe := p.syscallInfoOp
	if probe == nil {
		probe = ptraceSyscallInfoOp
	}
	op, err := probe(pid)
	switch {
	case errors.Is(err, unix.EIO) || syscallStopAudit != nil && err == nil:
		p.syscallStops = syscallStopsTracked
		if err != nil {
			log.Infof("(tracing) this kernel does not report syscall entry or exit at ptrace stops (Linux before 5.3); tracking them per thread")
		}
		entry := p.trackedSyscallStop(pid)
		if syscallStopAudit != nil {
			syscallStopAudit(pid, entry)
		}
		return entry, nil
	case err != nil:
		return false, fmt.Errorf("PTRACE_GET_SYSCALL_INFO: %w", err)
	case op == unix.PTRACE_SYSCALL_INFO_ENTRY || op == unix.PTRACE_SYSCALL_INFO_EXIT:
		p.syscallStops = syscallStopsReported
		return op == unix.PTRACE_SYSCALL_INFO_ENTRY, nil
	}
	return false, fmt.Errorf("PTRACE_GET_SYSCALL_INFO at a syscall stop reported op %d, neither an entry nor an exit", op)
}

// ptraceSyscallInfoOp returns the op of PTRACE_GET_SYSCALL_INFO for a stopped
// tracee, the first byte of struct ptrace_syscall_info.
func ptraceSyscallInfoOp(pid int) (uint8, error) {
	var info [128]byte
	_, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(pid),
		uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0) //nolint:gosec // G103: the kernel writes at most len(info) bytes
	if errno != 0 {
		return 0, errno
	}
	return info[0], nil
}

// syscallStopInfo is the part of struct ptrace_syscall_info the tracer reads:
// the stop's op, the syscall ABI the kernel dispatched (an AUDIT_ARCH_ value),
// and, at an entry stop, the syscall number in that ABI's table.
type syscallStopInfo struct {
	op   uint8
	arch uint32
	nr   uint64
}

// ptraceSyscallInfo reads PTRACE_GET_SYSCALL_INFO for a stopped tracee. A
// kernel before 5.3 (RHEL and Rocky Linux 8's 4.18 among them) answers EIO.
func ptraceSyscallInfo(pid int) (syscallStopInfo, error) {
	var info [128]byte
	n, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GET_SYSCALL_INFO, uintptr(pid),
		uintptr(len(info)), uintptr(unsafe.Pointer(&info[0])), 0, 0) //nolint:gosec // G103: the kernel writes at most len(info) bytes
	if errno != 0 {
		return syscallStopInfo{}, errno
	}
	return decodeSyscallInfo(info[:min(int(n), len(info))]) //nolint:gosec // G115: n is the kernel's byte count, at most a few hundred
}

// decodeSyscallInfo reads struct ptrace_syscall_info (include/uapi/linux/ptrace.h):
// u8 op, 3 bytes of padding, u32 arch, u64 instruction_pointer, u64
// stack_pointer, then for an entry stop u64 nr. A record too short for the
// fields its op carries is an error, never a zero arch or number.
func decodeSyscallInfo(b []byte) (syscallStopInfo, error) {
	if len(b) < 8 {
		return syscallStopInfo{}, fmt.Errorf("PTRACE_GET_SYSCALL_INFO returned %d bytes, too few for op and arch", len(b))
	}
	info := syscallStopInfo{op: b[0], arch: binary.NativeEndian.Uint32(b[4:8])}
	// An entry stop and a seccomp stop carry the number at the same offset.
	if info.op == unix.PTRACE_SYSCALL_INFO_ENTRY || info.op == unix.PTRACE_SYSCALL_INFO_SECCOMP {
		if len(b) < 32 {
			return syscallStopInfo{}, fmt.Errorf("PTRACE_GET_SYSCALL_INFO returned %d bytes for an entry stop, too few for its number", len(b))
		}
		info.nr = binary.NativeEndian.Uint64(b[24:32])
	}
	return info, nil
}

// syscallStopAudit, when set (tests only), makes the tracer track entry and
// exit itself on any kernel and is called with every tracked verdict, so a
// test can hold the alternation against the kernel's own report.
var syscallStopAudit func(pid int, trackedEntry bool)

// trackedSyscallStop flips pid's in-syscall state and reports whether this
// stop is the entry.
func (p *ptraceContext) trackedSyscallStop(pid int) bool {
	if p.inSyscall == nil {
		p.inSyscall = make(map[int]bool)
	}
	if p.inSyscall[pid] {
		delete(p.inSyscall, pid)
		return false
	}
	p.inSyscall[pid] = true
	return true
}

// noteExecStop records, for tracked syscall stops, that pid's next syscall
// stop is the execve's exit. It comes after PTRACE_EVENT_EXEC and is reported
// under pid, the leader's tid, also when a non-leader thread called execve.
func (p *ptraceContext) noteExecStop(pid int) {
	if p.syscallStops != syscallStopsTracked {
		return
	}
	if p.inSyscall == nil {
		p.inSyscall = make(map[int]bool)
	}
	p.inSyscall[pid] = true
}

// handleSyscallExit handles a syscall-exit stop.
// exitRecords reports whether handleSyscallExit, or ioUringExit before it,
// does anything at the exit stop of the syscall regs entered: every call in
// their switches. Kept beside them so a case added there is added here.
func exitRecords(regs unix.PtraceRegs) bool {
	switch getSyscallId(regs) {
	case unix.SYS_OPENAT, sysOpen, sysCreat, unix.SYS_OPENAT2, unix.SYS_OPEN_BY_HANDLE_AT,
		unix.SYS_RENAMEAT2, unix.SYS_RENAMEAT, sysRename, unix.SYS_UNLINKAT, sysUnlink, sysRmdir, sysLink, unix.SYS_LINKAT, sysMkdir, unix.SYS_MKDIRAT,
		unix.SYS_DUP3, sysDup2, unix.SYS_CLOSE, unix.SYS_CLOSE_RANGE, unix.SYS_DUP, unix.SYS_FCNTL, unix.SYS_SECCOMP, unix.SYS_PRCTL,
		unix.SYS_WRITE, unix.SYS_PWRITE64, unix.SYS_WRITEV, unix.SYS_PWRITEV, unix.SYS_PWRITEV2,
		unix.SYS_SENDFILE, unix.SYS_SPLICE, unix.SYS_COPY_FILE_RANGE,
		sysMmap, unix.SYS_CLONE, unix.SYS_CLONE3,
		unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER,
		unix.SYS_RECVMSG, unix.SYS_RECVMMSG, unix.SYS_PIDFD_GETFD, sysSocketcall,
		unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV,
		sysStat, sysLstat, sysAccess, sysReadlink, sysNewfstatat, sysStatx, sysFaccessat, sysFaccessat2, sysReadlinkat,
		sysGetdents, sysGetdents64, unix.SYS_EXECVE, unix.SYS_EXECVEAT:
		return true
	}
	return false
}

// fdMutationTookEffect reports whether a dup2, dup3, close or close_range
// that returned ret released or replaced the descriptors it named. close
// frees the descriptor before it reports a deferred write error (EIO, EDQUOT,
// ENOSPC, EINTR), so every result but EBADF is a release; the others change
// nothing when they fail.
func fdMutationTookEffect(isClose bool, ret int64) bool {
	if isClose {
		return ret != -int64(unix.EBADF)
	}
	return ret >= 0
}

func (p *ptraceContext) handleSyscallExit(pid int, regs unix.PtraceRegs) {
	if p.openat2Exit(pid, regs) || p.ioUringExit(pid, regs) {
		return
	}
	switch getSyscallId(regs) {
	case unix.SYS_OPENAT, sysOpen, sysCreat, unix.SYS_OPENAT2, unix.SYS_OPEN_BY_HANDLE_AT:
		p.handleOpenatExit(pid, regs)
	case unix.SYS_RENAMEAT2, unix.SYS_RENAMEAT, sysRename, unix.SYS_UNLINKAT, sysUnlink, sysRmdir, sysLink, unix.SYS_LINKAT, sysMkdir, unix.SYS_MKDIRAT:
		p.handlePathOpExit(pid, regs)
	case unix.SYS_DUP3, sysDup2, unix.SYS_CLOSE, unix.SYS_CLOSE_RANGE:
		if r, ok := p.fdMutations[pid]; ok && fdMutationTookEffect(getSyscallId(regs) == unix.SYS_CLOSE, getSyscallReturn(regs)) {
			// The descriptors are closed or replaced now, not when the call was
			// entered: a failed dup2(-1, fd) leaves fd and its scan as they were,
			// and a close that reports EIO has still released its descriptor.
			p.forgetDirReads(pid, r)
		}
		delete(p.fdMutations, pid)
		delete(p.fdMutationsResumed, pid)
		p.noteDupExit(pid, getSyscallReturn(regs))
	case unix.SYS_DUP, unix.SYS_FCNTL:
		p.noteDupExit(pid, getSyscallReturn(regs))
	case unix.SYS_SECCOMP, unix.SYS_PRCTL:
		p.noteSeccompInstallExit(pid, getSyscallReturn(regs))
	case unix.SYS_WRITE, unix.SYS_PWRITE64, unix.SYS_WRITEV, unix.SYS_PWRITEV, unix.SYS_PWRITEV2,
		unix.SYS_SENDFILE, unix.SYS_SPLICE, unix.SYS_COPY_FILE_RANGE:
		p.handleWriteExit(pid, regs)
	case sysMmap:
		p.handleMapExit(pid, regs)
	case unix.SYS_CLONE, unix.SYS_CLONE3:
		p.dropCloneFlags(pid)
		p.noteCloneExit(pid, regs)
	case unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV:
		p.vmAccessExit(pid, getSyscallReturn(regs))
	case sysStat, sysLstat, sysAccess, sysReadlink, sysNewfstatat, sysStatx, sysFaccessat, sysFaccessat2, sysReadlinkat:
		p.handleProbeExit(pid, regs)
	case sysGetdents, sysGetdents64:
		p.handleDirReadExit(pid, regs)
	case unix.SYS_EXECVE, unix.SYS_EXECVEAT:
		p.handleExecNameExit(pid, regs)
	}
}

// pendingOpen is an open's arguments (openat or any other open-family call), read at its entry stop.
type pendingOpen struct {
	path  string
	dirfd int32
	flags int
	// churn: descriptors another task sharing this descriptor table could
	// replace or free between this open's entry and exit (fdChurned).
	churn []fdRange
	// addr is where the path was read in the tracee, for the exit stop's second read,
	// and abs the name placed against its base at entry (the exit stop places it again).
	addr uintptr
	abs  string
	// pathless: the call named no path the tracer can resolve
	// (open_by_handle_at, openat2 with RESOLVE_IN_ROOT); the file is named
	// from the returned descriptor.
	pathless bool
	// flagsFromFD: flags came from tracee memory (openat2's open_how), so the
	// access mode is re-read from the returned descriptor at exit.
	flagsFromFD bool
}

// fdOpenFlags returns entry with its access mode and O_PATH replaced by the
// ones the kernel recorded for the open file, read from fdinfo (the "flags:"
// line, octal). Unreadable, it is taken as O_RDWR without O_PATH, so the open
// is recorded as both a read and a write. The other bits (O_CREAT, O_TRUNC)
// are not kept on the open file and stay as read at entry, from tracee
// memory a racing thread can rewrite: a truncation or creation by a
// read-only openat2 cannot be proven either way, and the open-mode-unproven
// gap counts it (resolveOpenat2Mode).
func fdOpenFlags(fdinfo string, entry int) int {
	f, _ := fdinfoMode(fdinfo, entry)
	return f
}

// fdinfoMode is fdOpenFlags, also reporting whether fdinfo was read (false:
// the mode was taken as O_RDWR).
func fdinfoMode(fdinfo string, entry int) (int, bool) {
	const mode = unix.O_ACCMODE | unix.O_PATH
	rest := entry &^ mode
	f, ok := fdinfoFlags(fdinfo)
	if !ok {
		return rest | unix.O_RDWR, false
	}
	return rest | f&mode, true
}

// fdinfoFlags reads the open file's flags from fdinfo (the "flags:" line,
// octal). ok is false when the entry or its flags line cannot be read.
func fdinfoFlags(fdinfo string) (int, bool) {
	b, err := procReadFdinfo(fdinfo)
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		v, ok := strings.CutPrefix(line, "flags:")
		if !ok {
			continue
		}
		f, err := strconv.ParseUint(strings.TrimSpace(v), 8, 32)
		if err != nil {
			return 0, false
		}
		return int(f), true //nolint:gosec // parsed with a 32-bit bound
	}
	return 0, false
}

// rememberOpen keeps an open's arguments from its entry stop. pathAddr is
// the path's address in the tracee.
func (p *ptraceContext) rememberOpen(pid int, dirfd int32, pathAddr uintptr, flags int) error {
	file, err := p.readSyscallReg(pid, pathAddr, MAX_PATH_LEN)
	if err != nil {
		return err
	}
	abs, _ := lexicalAtPath(pid, dirfd, file, false)
	p.keepPendingOpen(pid, pendingOpen{path: file, dirfd: dirfd, flags: flags, addr: pathAddr, abs: abs})
	return nil
}

// rememberPathlessOpen keeps an open whose file only its descriptor names.
func (p *ptraceContext) rememberPathlessOpen(pid, flags int) {
	p.keepPendingOpen(pid, pendingOpen{dirfd: unix.AT_FDCWD, flags: flags, pathless: true})
}

func (p *ptraceContext) keepPendingOpen(pid int, po pendingOpen) {
	if p.pendingOpens == nil {
		p.pendingOpens = make(map[int]pendingOpen)
	}
	po.churn = p.fdMutationsInFlight(pid)
	p.pendingOpens[pid] = po
}

// readOpenHow reads openat2's struct open_how (flags, mode, resolve; three
// u64 fields, 24 bytes in every version) from the tracee. A struct it cannot
// read is taken as O_RDWR: the open is then recorded both as a write and as
// a read, never as neither.
func (p *ptraceContext) readOpenHow(pid int, addr, size uintptr) (flags int, inRoot bool) {
	const openHowSize = 24
	if size < openHowSize {
		return unix.O_RDWR, false // the kernel fails it with EINVAL
	}
	var how [openHowSize]byte
	local := []unix.Iovec{{Base: &how[0], Len: getNativeUint(openHowSize)}}
	remote := []unix.RemoteIovec{{Base: addr, Len: openHowSize}}
	if n, err := unix.ProcessVMReadv(pid, local, remote, 0); err != nil || n != openHowSize {
		return unix.O_RDWR, false
	}
	flags = int(binary.LittleEndian.Uint64(how[0:8])) //nolint:gosec // open flags fit an int
	resolve := binary.LittleEndian.Uint64(how[16:24])
	return flags, resolve&unix.RESOLVE_IN_ROOT != 0
}

// handleOpenatExit records an openat at its exit stop. The tracee is stopped,
// so /proc/<pid>/fd/<ret> is the descriptor the kernel just returned: its
// content is the file the build opened, after any O_TRUNC, and a failed open
// records nothing (the eBPF backend's contract too). The path is the one the
// build named, made absolute against the tracee's own cwd or the openat dirfd.
//
// This used to happen at ENTRY by reopening the path string from cilock's
// side: the dirfd was ignored and a relative path resolved against cilock's
// cwd, so `cd sub && cat x.h` was signed with the workdir's x.h (found from
// the tracer-parity model, 2026-10-13).
func (p *ptraceContext) handleOpenatExit(pid int, regs unix.PtraceRegs) {
	po, ok := p.pendingOpens[pid]
	if !ok {
		return
	}
	delete(p.pendingOpens, pid)
	ret := getSyscallReturn(regs)
	if ret < 0 && !po.pathless {
		// A name that did not open is a lookup of it (ptrace_lookups_linux.go).
		p.failedName(pid, "open", po.path, po.dirfd, po.addr, po.abs, po.flags, ret, openErrnos)
	} else if ret < 0 {
		// A failed open the tracer cannot name (openat2 with RESOLVE_IN_ROOT,
		// open_by_handle_at) was a lookup it has no name for.
		p.lookups.lose()
	}
	if ret < 0 {
		// A failed allowed openat2 stays counted (openat2Allowed): it can
		// fail after it created its file (an O_CREAT|O_DIRECT open the
		// filesystem rejects returns EINVAL and leaves the new entry).
		return
	}
	if po.flagsFromFD {
		po = p.resolveOpenat2Mode(pid, po, ret)
	}
	p.noteOwnFD(pid, ret)
	p.recordOpenAt(pid, po, ret)
}

// recordInheritedReads records, for the tracee pid held at its post-exec
// stop, every file it inherited open for reading as an open of it: a material
// with the digest taken now (seedInheritedReads). One that cannot be seeded
// stays in the files-inherited gap, counted and named.
func (p *ptraceContext) recordInheritedReads(pid int) {
	p.inheritedSeeded = seedInheritedReads(pid, p.digestFileWithIdentity)
	procInfo := p.getProcInfo(pid)
	for _, s := range p.inheritedSeeded {
		p.openSeq++
		p.finishOpen(procInfo, s.path, p.openSeq, openResult{d: s.d, id: s.id, idOK: s.idOK, ok: true})
	}
}

// recordOpenAt records a successful openat whose descriptor ret the stopped
// tracee pid now holds.
func (p *ptraceContext) recordOpenAt(pid int, po pendingOpen, ret int64) {
	fdLink := fmt.Sprintf("/proc/%d/fd/%d", pid, ret)
	// Nothing below may touch a file a tracee may be serving: not its name,
	// not its stat, not its bytes (#15610). The check pins the object it
	// checked, and every access below goes through the pin: a sibling
	// sharing the descriptor table can put another file, a FUSE one, on the
	// tracee's number at any moment.
	pin, ok, served, why := pinKernelServedReason(pid, fdLink)
	if served {
		p.recordUserspaceOpen(pid, po, fdLink, why)
		return
	}
	if !ok {
		p.namesUnproven++
		p.noteNameEvent(pid, "open", fmt.Sprintf("unproven open: descriptor %d was gone before it could be read; nothing could be recorded for it", ret))
		return
	}
	defer func() { _ = unix.Close(pin) }()
	obj := pinnedLink(pin)
	var file string
	if po.pathless {
		target, err := procReadlink(fdLink)
		if err != nil || !filepath.IsAbs(target) {
			p.namesUnproven++
			p.noteNameEvent(pid, "open", fmt.Sprintf("unproven open: an open by file handle or under RESOLVE_IN_ROOT returned descriptor %d, which names no path (%q); nothing could be recorded for it", ret, target))
			return
		}
		if po.fdChurned(ret) {
			// The descriptor is the only name this open has, and a task
			// sharing the table may have put another file on it: recording
			// that file would attribute the open to it. Counted, not recorded.
			p.namesUnproven++
			p.noteNameEvent(pid, "open", fmt.Sprintf("unproven open: a task sharing the descriptor table replaced or freed descriptor %d while an open by file handle or under RESOLVE_IN_ROOT ran; nothing could be recorded for it", ret))
			return
		}
		file = target
	} else {
		file = p.openName(pid, po, ret, fdLink)
		if file == "" {
			return // churned: counted unproven, and nothing names it
		}
	}
	// An openat2's mode was read from its descriptor once, at this exit
	// stop, by resolveOpenat2Mode. Not churned here: openName names no
	// churned open, so the descriptor is still this open's and its mode is
	// the one the kernel set.
	procInfo := p.getProcInfo(pid)
	// One number per open stop, shared by its write record and read event:
	// a replacing write and a read of the same open are not "after" each other.
	p.openSeq++
	seq := p.openSeq
	// An open that grants a write is recorded as a write, whatever the
	// process does with the descriptor afterwards: the shell and dd move it
	// onto fd 1, cp copies into it with copy_file_range, ld writes through
	// an mmap of it, and O_TRUNC destroys the content with no write at all.
	// Recorded before the per-process short-circuit below, so a file the
	// process read and then reopened to overwrite is still a write (#13336).
	regular := isRegularFile(obj)
	// What the open leaves of earlier content: nothing after O_TRUNC or an
	// O_CREAT|O_EXCL creation, and nothing to read in a file that is empty
	// as the open returns (the copy pattern of MSBuild and .NET's File.Copy:
	// O_RDWR|O_CREAT, then copy_file_range into it). Hashing such an open
	// as a read made the command's own output a material of itself, its
	// empty or half-written state.
	//
	// This is an approximation of "the command read bytes from it": ptrace
	// has no read tap, so an O_RDWR open of a non-empty file is still taken
	// as a read whether or not a byte was read (a store through a mapping
	// reads nothing the tracer can see). It decides only that an open with
	// nothing to read is not one.
	noPriorContent := regular && (opensNoPriorContent(uint32(po.flags)) || //nolint:gosec // open flags fit 32 bits
		po.flags&unix.O_ACCMODE == unix.O_RDWR && po.flags&unix.O_PATH == 0 && emptyFile(pin))
	if openGrantsWrite(po.flags) && regular {
		procInfo.noteWriteOpen(file)
		p.noteHeldToWrite(pid, pin)
		p.ensureFileOps(procInfo)
		// An openat2 open's O_TRUNC and O_CREAT|O_EXCL come from tracee
		// memory a racing thread can rewrite (fdOpenFlags), so they do not
		// prove the open emptied the file.
		recordOpenWrite(procInfo.FileOps, file, pinID(pin), seq, !po.flagsFromFD && opensNoPriorContent(uint32(po.flags))) //nolint:gosec // open flags fit 32 bits
		if po.flags&(unix.O_CREAT|unix.O_EXCL) == unix.O_CREAT|unix.O_EXCL {
			// The kernel succeeds an O_CREAT|O_EXCL open only if this open
			// made the file: it is the command's, empty or not. Nothing
			// weaker counts. An O_CREAT open without O_EXCL may have found
			// a file a process outside the trace made a moment before (its
			// birth time in the trace too), and an O_TRUNC one may have
			// found it empty already: those files stand on the writes the
			// trace saw into them, or are admitted as unproven. What is
			// recorded is the file made, not its name: one renamed over
			// the name later is not it.
			if id, birth, ok := pinnedFileID(pin); ok {
				procInfo.noteWritten(id, birth)
			}
		}
	}
	// Per-process short-circuit: if this process has already recorded a
	// digest for this exact path, and the file still has the identity it had
	// then, skip the hash. `go build`'s compile and link processes each
	// re-open the same stdlib files dozens of times. A nil entry (an earlier
	// O_PATH, write-only or unreadable open) is not skipped: a later open
	// that reads the file must still record what it read.
	prev, seen := procInfo.OpenedFiles[file]
	if po.flags&unix.O_ACCMODE == unix.O_WRONLY || po.flags&unix.O_PATH != 0 || noPriorContent {
		// The build's own write, a reference with no read, or an open with
		// nothing before it to read: there is no content the build read.
		// Recorded as opened, without a digest; a digest an earlier read took
		// stands. Such an open is never a second read to compare with the
		// first: hashing it would call a file the build read and then
		// rewrote (O_WRONLY|O_TRUNC) a mutation.
		if !seen {
			procInfo.OpenedFiles[file] = nil
		}
		return
	}
	// Write only for a mode read from the registers: an openat2 mode that
	// could not be read from the descriptor is taken as O_RDWR, which proves
	// no write access.
	noteReadEvent(procInfo, file, seq, pin, regular && !po.flagsFromFD && po.flags&unix.O_ACCMODE == unix.O_RDWR)
	if prev != nil {
		p.recheckReopen(procInfo, file, obj, prev)
		return
	}
	// Pin the descriptor the open returned NOW, on this thread, with the
	// tracee held: a sibling thread shares the fd table and can close and
	// reuse the number, so a later open of the link could name another file.
	// The hash is of the pinned descriptor whenever and wherever it runs.
	f, err := openForHashing(obj)
	if err != nil {
		p.finishOpen(procInfo, file, seq, openResult{err: err, regular: regular})
		return
	}
	// The tracee is held for all of the hash; whether the tracer thread waits
	// too is parking's business (tracing_park_linux.go).
	measure := func() func() {
		defer func() { _ = f.Close() }()
		if g := ptraceHashGate; g != nil {
			g("open", file)
		}
		var t0 time.Time
		if p.stats != nil {
			t0 = time.Now()
		}
		r := openResult{regular: regular}
		r.d, r.id, r.idOK, r.err = p.digestFileWithIdentity(f)
		r.ok = r.err == nil
		if p.stats != nil {
			p.stats.addHash(time.Since(t0), 0)
		}
		return func() { p.finishOpen(procInfo, file, seq, r) }
	}
	if p.tryPark(pid, measure) {
		return
	}
	measure()()
}

// recordUserspaceOpen records an open of a file a userspace filesystem
// serves without reading anything of it: its name from the fd link (procfs,
// which asks the filesystem nothing), a write if the flags grant one, and an
// unhashed open with why (reasonUserspaceFS, or reasonUndecidedFS when the
// mount could not be decided).
func (p *ptraceContext) recordUserspaceOpen(pid int, po pendingOpen, fdLink, why string) {
	file, err := procReadlink(fdLink)
	if err != nil || !filepath.IsAbs(file) {
		file = po.path
	}
	if file == "" {
		p.namesUnproven++
		return
	}
	procInfo := p.getProcInfo(pid)
	if openGrantsWrite(po.flags) {
		p.ensureFileOps(procInfo)
		recordWriteOnce(procInfo.FileOps, file, fileID{})
	}
	if _, seen := procInfo.OpenedFiles[file]; !seen {
		procInfo.OpenedFiles[file] = nil
	}
	if p.userspaceServed == nil {
		p.userspaceServed = make(map[*ProcessInfo]map[userspaceOpen]bool)
	}
	if p.userspaceServed[procInfo] == nil {
		p.userspaceServed[procInfo] = make(map[userspaceOpen]bool)
	}
	if key := (userspaceOpen{path: file, why: why}); !p.userspaceServed[procInfo][key] {
		p.userspaceServed[procInfo][key] = true
		procInfo.UnhashedOpens = append(procInfo.UnhashedOpens, UnhashedOpen{Path: file, Reason: why})
	}
}

// userspaceOpen is a file recorded unhashed by recordUserspaceOpen and the
// reason it was recorded under.
type userspaceOpen struct{ path, why string }

// openResult is the outcome of hashing one open: the digest and the
// identity the bracket validated for it (digestFileWithIdentity). ok is
// false when no digest was taken; err says why, and is nil when the open
// could not even be pinned.
type openResult struct {
	d    cryptoutil.DigestSet
	id   fileIdentity
	idOK bool
	ok   bool
	err  error
	// regular: the open named a regular file, so a hash that failed left
	// bytes the build read unrecorded (flushHashFailedReads).
	regular bool
}

// finishOpen records the outcome of hashing the open numbered seq. Hashes of
// the same path by threads of one process may finish in any order; the record
// keeps the digest of the earliest open, which is what inline hashing recorded
// (the first successful open's digest stood). A digest from a later open is
// replaced when an earlier open's arrives, and is kept when the earlier open
// produced none.
//
// Two opens hashed concurrently are the same two reads recheckReopen
// compares one after the other, so they are judged the same way: digests
// that disagree are a TOCTOU-mutation event, whichever finished first, and
// a later open that could not be hashed while an earlier open's digest
// stands is a TOCTOU-suspect event. Keeping the earliest digest silently
// would drop the evidence that the second read saw other bytes (#13339).
func (p *ptraceContext) finishOpen(procInfo *ProcessInfo, file string, seq uint64, r openResult) {
	prev := procInfo.OpenedFiles[file]
	prevSeq, known := p.openDigestSeq[procInfo][file]
	if !r.ok {
		// Not a regular file, unreadable, or changed across the read: opened,
		// no digest (digestForPath's contract). Never displaces a digest.
		if _, seen := procInfo.OpenedFiles[file]; !seen {
			procInfo.OpenedFiles[file] = nil
		}
		if r.regular {
			p.noteHashFailedRead(procInfo, file, r.err)
		}
		if prev != nil && known && prevSeq < seq {
			p.recordReopenUnhashed(procInfo, file, r.err)
			return
		}
		// No earlier digest yet. One may still arrive from an open hashed
		// concurrently, and then this failed open was a second read.
		p.keepFailedOpen(procInfo, file, openFailure{seq: seq, err: r.err})
		return
	}
	if prev != nil {
		if !digestSetsEqual(prev, r.d) {
			p.recordReopenMutation(procInfo, file)
		}
		if known && prevSeq < seq {
			p.reconcileFailedOpen(procInfo, file, prevSeq)
			return // an earlier open's digest already stands
		}
	}
	p.reconcileFailedOpen(procInfo, file, seq)
	procInfo.OpenedFiles[file] = r.d
	p.rememberIdentity(procInfo, file, r.id, r.idOK)
	if p.openDigestSeq == nil {
		p.openDigestSeq = make(map[*ProcessInfo]map[string]uint64)
	}
	if p.openDigestSeq[procInfo] == nil {
		p.openDigestSeq[procInfo] = make(map[string]uint64)
	}
	p.openDigestSeq[procInfo][file] = seq
}

// noteHashFailedRead remembers that a read open of the regular file path
// could not be hashed.
func (p *ptraceContext) noteHashFailedRead(procInfo *ProcessInfo, path string, err error) {
	if err == nil {
		err = errors.New("the file could not be opened for hashing")
	}
	if p.hashFailed == nil {
		p.hashFailed = make(map[*ProcessInfo]map[string]error)
	}
	if p.hashFailed[procInfo] == nil {
		p.hashFailed[procInfo] = make(map[string]error)
	}
	p.hashFailed[procInfo][path] = err
}

// flushHashFailedReads makes every regular file a process read whose hash
// failed, and for which no digest stands, an unhashed open: the build read
// bytes the trace holds no digest of (opens-unhashed). A /proc/<pid>/mem read
// of another process's file mapping is one (EIO at offset 0), and so is a
// file another process kept changing across the hash. Kept as a nil digest
// alone, such an open made no gap (the out-of-band fuzzer, kernel-matrix run
// 43549230357). Runs once, after every hash has finished.
func (p *ptraceContext) flushHashFailedReads() {
	for procInfo, paths := range p.hashFailed {
		for path, err := range paths {
			if procInfo.OpenedFiles[path] != nil {
				continue
			}
			procInfo.UnhashedOpens = append(procInfo.UnhashedOpens, UnhashedOpen{Path: path, Reason: reasonHashFailed + ": " + err.Error()})
		}
	}
	p.hashFailed = nil
}

// reasonHashFailed begins the reason of a read of a regular file whose hash
// failed.
const reasonHashFailed = "hash failed"

// openFailure is an open whose hash produced no digest: its event number
// and why.
type openFailure struct {
	seq uint64
	err error
}

// keepFailedOpen remembers the latest failed open of path not yet reported.
func (p *ptraceContext) keepFailedOpen(procInfo *ProcessInfo, path string, f openFailure) {
	if p.openFailed == nil {
		p.openFailed = make(map[*ProcessInfo]map[string]openFailure)
	}
	fails := p.openFailed[procInfo]
	if fails == nil {
		fails = make(map[string]openFailure)
		p.openFailed[procInfo] = fails
	}
	if was, ok := fails[path]; ok && was.seq > f.seq {
		return
	}
	fails[path] = f
}

// reconcileFailedOpen reports a remembered failed open of path that came
// after the open whose digest now stands (stand): it was a second read that
// could not be hashed, finished before the earlier open's hash did. A
// failed open before stand is a first read the later one recorded, as
// sequential hashing has it, and stays remembered in case an even earlier
// open's digest arrives.
func (p *ptraceContext) reconcileFailedOpen(procInfo *ProcessInfo, path string, stand uint64) {
	f, ok := p.openFailed[procInfo][path]
	if !ok || f.seq < stand {
		return
	}
	delete(p.openFailed[procInfo], path)
	p.recordReopenUnhashed(procInfo, path, f.err)
}

// rememberIdentity keeps the identity (device, inode, size, ctime) of the
// file a process's digest for path was taken from. id must be the identity
// digestFileWithIdentity validated for that digest, never a fresh stat.
// Without one (idOK false) any cached identity is dropped, so the next
// re-open rehashes instead of trusting an identity that belongs to other
// bytes.
func (p *ptraceContext) rememberIdentity(procInfo *ProcessInfo, path string, id fileIdentity, idOK bool) {
	if !idOK {
		delete(p.digestIdentity[procInfo], path)
		return
	}
	if p.digestIdentity == nil {
		p.digestIdentity = make(map[*ProcessInfo]map[string]fileIdentity)
	}
	ids := p.digestIdentity[procInfo]
	if ids == nil {
		ids = make(map[string]fileIdentity)
		p.digestIdentity[procInfo] = ids
	}
	ids[path] = id
}

// recheckReopen handles a process re-opening a path it already has a digest
// for. While the file keeps the identity the digest was taken under, the
// digest stands and nothing is hashed. When it changed (another process
// rewrote or replaced it between the opens), the file is hashed again, and a
// different content is recorded as a TOCTOU-mutation event, as the eBPF
// backend does; the first digest is kept. Skipping the rehash outright left
// the second content without any trace (#13339).
//
// A rehash that yields no digest (the file changed again during the read,
// went unreadable, or is no longer a regular file) is recorded as a
// TOCTOU-suspect event, the eBPF backend's name for a read it could not
// vouch for: the file was not what the digest describes, and what the
// second open read is unknown. Returning silently there kept the first
// digest as if nothing had happened.
//
// The rehash runs inline, with the tracee held at this stop. It is rare (the
// identity has to have changed), so it does not take a park slot.
func (p *ptraceContext) recheckReopen(procInfo *ProcessInfo, path, fdLink string, prev cryptoutil.DigestSet) {
	id, ok := fdIdentity(fdLink)
	if was, known := p.digestIdentity[procInfo][path]; ok && known && id == was {
		return
	}
	d, newID, newIDOK, err := p.digestWithIdentity(fdLink)
	if err != nil {
		p.recordReopenUnhashed(procInfo, path, err)
		return
	}
	p.rememberIdentity(procInfo, path, newID, newIDOK)
	if digestSetsEqual(prev, d) {
		return
	}
	p.recordReopenMutation(procInfo, path)
}

// recordReopenMutation records that a second read of path saw different
// bytes from the digest the record carries.
func (p *ptraceContext) recordReopenMutation(procInfo *ProcessInfo, path string) {
	procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
		Syscall:   "openat",
		Detail:    fmt.Sprintf("TOCTOU-mutation: same path, different digest on second open (path=%s)", path),
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// recordReopenUnhashed records that a second read of path, not proven to
// be of the bytes the record's digest describes, could not be hashed.
func (p *ptraceContext) recordReopenUnhashed(procInfo *ProcessInfo, path string, err error) {
	if err == nil {
		err = errors.New("descriptor could not be pinned")
	}
	procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
		Syscall:   "openat",
		Detail:    fmt.Sprintf("TOCTOU-suspect: re-open of a file not proven unchanged could not be hashed: %v (path=%s)", err, path),
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// fdIdentity is the identity of the file a /proc/<pid>/fd/<n> link refers
// to; stat follows the link to the open file itself. It is for comparing
// against a cached identity only: it is taken outside any hash bracket, so
// it never vouches for a digest and is never what rememberIdentity stores.
func fdIdentity(fdLink string) (fileIdentity, bool) {
	st, err := os.Stat(fdLink)
	if err != nil {
		return fileIdentity{}, false
	}
	return identityFromInfo(st)
}

// openGrantsWrite reports whether openat flags let the opener change the
// file: write access (O_WRONLY or O_RDWR), or O_CREAT or O_TRUNC in any
// access mode (Linux truncates on O_RDONLY|O_TRUNC). O_PATH opens nothing.
// O_RDWR alone counts: a shared writable mapping of the descriptor changes
// the file with no write syscall, so the open is the only trace of it. The
// eBPF backend uses the same rule (isWriteIntentFlags).
func openGrantsWrite(flags int) bool {
	if flags&unix.O_PATH != 0 {
		return false
	}
	return flags&unix.O_ACCMODE != unix.O_RDONLY || flags&(unix.O_CREAT|unix.O_TRUNC) != 0
}

// isRegularFile reports whether path (a /proc/<pid>/fd/<n> link, which stat
// follows to the open file) is a regular file. A terminal, /dev/null or a
// FIFO opened for writing is not a file the build wrote.
func isRegularFile(path string) bool {
	fi, err := procOSStat(path)
	return err == nil && fi.Mode().IsRegular()
}

// emptyFile reports whether the open file fd refers to is empty. One that
// cannot be stat'ed is not taken as empty: its open is hashed as a read.
func emptyFile(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Size == 0
}

// recordWriteOnce records a write to path with no byte count unless the
// process already has a write to that path and file, as the eBPF backend's
// write-intent record does. id is the file opened, zero when it was not
// stat'ed: a path unlinked and made again is a new file and a new record.
func recordWriteOnce(fo *FileActivity, path string, id fileID) {
	if hasWrite(fo, path, id) {
		return
	}
	fo.Writes = append(fo.Writes, FileWrite{
		Path:      path,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		dev:       id.dev,
		ino:       id.ino,
	})
}

// recordOpenWrite records an open that grants a write, like recordWriteOnce,
// with the order and identity evidence FileWrite.Seq documents. A later open
// of the same path and file adds no record, but upgrades the first when it is
// the first to replace the content: a reader needs the earliest replacing
// open's Seq, and a non-replacing open before it must not hide it.
func recordOpenWrite(fo *FileActivity, path string, id fileID, seq uint64, replaces bool) {
	k := writeRecordKey{path: path, dev: id.dev, ino: id.ino}
	if i, ok := fo.openRec[k]; ok {
		if w := &fo.Writes[i]; replaces && !w.Replaces {
			w.Seq, w.Replaces = seq, true
		}
		return
	}
	if fo.openRec == nil {
		fo.openRec = make(map[writeRecordKey]int)
	}
	fo.openRec[k] = len(fo.Writes)
	fo.Writes = append(fo.Writes, FileWrite{
		Path:      path,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		dev:       id.dev,
		ino:       id.ino,
		Seq:       seq,
		Replaces:  replaces,
		Dev:       id.dev,
		Ino:       id.ino,
	})
}

// noteReadEvent records one open that reads: its trace-wide number and the
// object the pinned descriptor holds (dev, ino, and whether it is a
// directory), zero and false when the pin cannot be stat'ed.
func noteReadEvent(procInfo *ProcessInfo, file string, seq uint64, pin int, write bool) {
	ev := ReadEvent{Seq: seq, Path: file, Write: write}
	var st unix.Stat_t
	if pin >= 0 && unix.Fstat(pin, &st) == nil {
		ev.Dev, ev.Ino = uint64(st.Dev), st.Ino //nolint:unconvert // Dev's width differs across GOARCH
		ev.Dir = st.Mode&unix.S_IFMT == unix.S_IFDIR
	}
	procInfo.ReadEvents = append(procInfo.ReadEvents, ev)
}

// pinID is the dev and ino of a pinned descriptor, zero when there is none
// or it cannot be stat'ed.
func pinID(pin int) fileID {
	var st unix.Stat_t
	if pin < 0 || unix.Fstat(pin, &st) != nil {
		return fileID{}
	}
	return fileID{dev: uint64(st.Dev), ino: st.Ino} //nolint:unconvert // Dev's width differs across GOARCH
}

// resolveTraceePath makes an openat path absolute the way the kernel resolved
// it for the tracee: against its cwd for AT_FDCWD, against the directory the
// dirfd refers to otherwise. When either link cannot be read, the returned
// descriptor's own link names the file.
//
// A path with a `..` component is never resolved lexically: after a symlink,
// `..` climbs out of the link's TARGET, so filepath.Clean or Join would name
// a different file than the one opened (link/../input is other/input, not
// ./input, when link points into other/). The descriptor names it instead.
func resolveTraceePath(pid int, dirfd int32, path, fdLink string) string {
	if hasDotDot(path) {
		if real, err := os.Readlink(fdLink); err == nil && filepath.IsAbs(real) {
			return real
		}
		// Unresolvable: keep the name the build gave, never a lexical guess.
		return path
	}
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	base := fmt.Sprintf("/proc/%d/cwd", pid)
	if dirfd != unix.AT_FDCWD {
		base = fmt.Sprintf("/proc/%d/fd/%d", pid, dirfd)
	}
	if dir, err := os.Readlink(base); err == nil && filepath.IsAbs(dir) {
		return filepath.Join(dir, path)
	}
	if real, err := os.Readlink(fdLink); err == nil && filepath.IsAbs(real) {
		return real
	}
	return path
}

// hasDotDot reports whether any component of path is "..".
func hasDotDot(path string) bool {
	for _, c := range strings.Split(path, "/") {
		if c == ".." {
			return true
		}
	}
	return false
}

func (p *ptraceContext) handleSyscall(pid int, regs unix.PtraceRegs) error { //nolint:gocognit,gocyclo,funlen
	p.noteInheritedSeccomp(pid)
	argArray := getSyscallArgs(regs)
	syscallId := getSyscallId(regs)

	switch syscallId {
	case unix.SYS_EXECVE:
		// Entry only: the path argument lives in the tracee's memory now and
		// is gone after the exec. Everything that describes the NEW program
		// is read at the PTRACE_EVENT_EXEC stop (handleExecEvent); at entry
		// /proc/<pid> still describes the image being replaced, and an exec
		// that fails never produces that stop, so it records nothing. A read
		// that fails is remembered as "" (argv[0] unknown for this exec).
		program, err := p.readSyscallReg(pid, argArray[0], MAX_PATH_LEN)
		if err != nil {
			program = ""
		}
		p.keepExecPath(pid, program)
		// A set-id uid/gid map helper the kernel would run unprivileged
		// under this trace: run by the tracer, the task's call turned
		// into exit_group (#17182).
		p.brokerSetIDHelper(pid, regs, program, argArray[1])

	case unix.SYS_EXECVEAT:
		// execveat(dirfd, pathname, argv, envp, flags). Handled for the same
		// reason as execve: an exec with no entry record would otherwise be
		// named by nothing, or by a path some earlier attempt left behind. An
		// ABSOLUTE pathname names the program regardless of dirfd. A relative
		// one resolves against a descriptor, and an empty one (AT_EMPTY_PATH,
		// fexecve) names no path at all; both are kept as "" (program
		// unknown) rather than as a guess at what the kernel resolved.
		program := ""
		if path, err := p.readSyscallReg(pid, argArray[1], MAX_PATH_LEN); err == nil && strings.HasPrefix(path, "/") {
			program = path
		}
		p.keepExecPath(pid, program)

	// Every syscall that opens a file (#14042). Entry only remembers the
	// arguments; the open is recorded at its exit stop, through the
	// descriptor the kernel returned (handleOpenatExit). openat alone used to
	// be handled, so a raw open(2) (musl's open() on x86_64), creat, openat2
	// or open_by_handle_at read was missing from the materials.
	case unix.SYS_OPENAT:
		return p.rememberOpen(pid, int32(argArray[0]), argArray[1], int(argArray[2])) //nolint:gosec // syscall argument registers: an int dirfd and int flags
	case sysOpen:
		return p.rememberOpen(pid, unix.AT_FDCWD, argArray[0], int(argArray[1])) //nolint:gosec // an int flags register
	case sysCreat:
		return p.rememberOpen(pid, unix.AT_FDCWD, argArray[0], unix.O_CREAT|unix.O_WRONLY|unix.O_TRUNC)
	case unix.SYS_OPENAT2:
		// Refused by default: its flags are tracee memory a racing thread
		// can rewrite (#14151, EnvVarPtraceOpenat2).
		if p.openat2Entry(pid, regs) {
			return nil
		}
		p.openat2Allowed()
		flags, inRoot := p.readOpenHow(pid, argArray[2], argArray[3])
		var err error
		if inRoot {
			// RESOLVE_IN_ROOT resolves even an absolute path under dirfd, so
			// the path string names nothing on its own: name the file from
			// the returned descriptor instead.
			p.rememberPathlessOpen(pid, flags)
		} else {
			err = p.rememberOpen(pid, int32(argArray[0]), argArray[1], flags) //nolint:gosec // an int dirfd register
		}
		// open_how is tracee memory another thread can rewrite after this
		// read and before the kernel copies it, so its access mode is taken
		// from the descriptor at exit (fdOpenFlags), never from this read.
		if po, ok := p.pendingOpens[pid]; ok && err == nil {
			po.flagsFromFD = true
			p.pendingOpens[pid] = po
		}
		return err
	case unix.SYS_OPEN_BY_HANDLE_AT:
		// A file handle, not a path: the file is named from the descriptor.
		p.rememberPathlessOpen(pid, int(argArray[2])) //nolint:gosec // an int flags register

	// Lookups: the names a build asks about without opening, and the
	// directories it reads. Recorded at the exit stop, with the kernel's
	// answer (ptrace_lookups_linux.go).
	case sysStat, sysLstat, sysAccess, sysReadlink, sysNewfstatat, sysStatx, sysFaccessat, sysFaccessat2, sysReadlinkat:
		if !nativeSyscallABI(regs) {
			p.lookups.loseCompat(pid)
			break
		}
		p.keepProbe(pid, syscallId, argArray)
	case sysGetdents, sysGetdents64:
		if !nativeSyscallABI(regs) {
			p.lookups.loseCompat(pid)
			break
		}
		p.keepDirRead(pid, syscallId, argArray)
	case sysVfork:
		if !nativeSyscallABI(regs) {
			break
		}
		p.noteVfork(pid)
	case sysFork:
		if !nativeSyscallABI(regs) {
			break
		}
		p.keepCloneFlags(pid, uint64(unix.SIGCHLD))

	case unix.SYS_CLOSE:
		p.noteFDMutation(pid, fdRange{lo: fdArg(argArray[0]), hi: fdArg(argArray[0])})
	case unix.SYS_CLOSE_RANGE:
		p.noteFDMutation(pid, fdRange{lo: fdArg(argArray[0]), hi: fdArg(argArray[1])})

	case unix.SYS_SOCKET:
		procInfo := p.getProcInfo(pid)
		p.ensureNetwork(procInfo)

		domain := int(argArray[0])
		sockType := int(argArray[1])
		protocol := int(argArray[2])

		procInfo.Network.Sockets = append(procInfo.Network.Sockets, SocketInfo{
			Family:   socketFamilyName(domain),
			Type:     socketTypeName(sockType),
			Protocol: protocol,
			FD:       -1, // fd not available at syscall entry
		})

	case unix.SYS_CONNECT:
		procInfo := p.getProcInfo(pid)
		p.ensureNetwork(procInfo)

		conn, err := p.parseSockaddr(pid, argArray[1], argArray[2], "connect")
		if err != nil {
			// The connect() HAPPENED. Dropping it here is the one loss this
			// backend cannot afford: cilock reads an empty connection list as
			// `Hermetic = true`, so a sockaddr this tracer could not read —
			// an addrlen outside the accepted range, a ProcessVMReadv that
			// failed — would publish "reached nothing" over a build that
			// reached something. Recorded as unobservable, it reaches the
			// consumer as egress nobody can name.
			//
			// bind() below may drop an unreadable sockaddr because cilock
			// never counts bind as egress. The send handlers record an
			// unreadable destination the way connect() does here.
			log.Debugf("(tracing) failed to parse connect sockaddr: %v", err)
			procInfo.Network.Connections = append(procInfo.Network.Connections,
				UnobservedConnection("connect", int(argArray[0])))
			return nil // non-fatal
		}
		conn.FD = int(argArray[0])
		procInfo.Network.Connections = append(procInfo.Network.Connections, *conn)
		p.noteConnectDest(procInfo, conn)

		// Track TLS connections for SNI extraction on next write
		if conn.Port == 443 && (conn.Family == FamilyIPv4 || conn.Family == FamilyIPv6) {
			key := fmt.Sprintf("%d:%d", pid, conn.FD)
			p.tlsPendingFDs[key] = pendingTLS{rec: procInfo, conn: len(procInfo.Network.Connections) - 1}
		}

		// Heuristic: connect to port 53 is likely DNS
		if conn.Port == 53 {
			procInfo.Network.DNSLookups = append(procInfo.Network.DNSLookups, DNSLookup{
				ServerAddress: conn.Address,
				ServerPort:    conn.Port,
			})
		}

	case unix.SYS_BIND:
		procInfo := p.getProcInfo(pid)
		p.ensureNetwork(procInfo)

		conn, err := p.parseSockaddr(pid, argArray[1], argArray[2], "bind")
		if err != nil {
			log.Debugf("(tracing) failed to parse bind sockaddr: %v", err)
			return nil
		}
		conn.FD = int(argArray[0])
		procInfo.Network.Connections = append(procInfo.Network.Connections, *conn)

	// Sends (#14848, tracing_send_linux.go): every destination a send
	// names is recorded, and one the tracer cannot read is unobservable.
	case unix.SYS_SENDTO:
		p.handleSendto(pid, int(argArray[0]), argArray[4], argArray[5])
	case unix.SYS_SENDMSG:
		p.noteSentFDs(pid, argArray[1], 1)
		p.handleSendmsg(pid, int(argArray[0]), argArray[1])
	case unix.SYS_SENDMMSG:
		p.noteSentFDs(pid, argArray[1], int(argArray[2]))
		p.handleSendmmsg(pid, int(argArray[0]), argArray[1], argArray[2])

	// --- File mutation syscalls ---

	case unix.SYS_WRITE, unix.SYS_PWRITE64:
		fd := int(argArray[0])
		byteCount := int(argArray[2]) //nolint:gosec // syscall count register

		// TLS SNI extraction: if this fd has a pending TLS connect, peek at
		// the write buffer for a ClientHello and extract the SNI hostname.
		//nolint:nestif // three-level nesting is the shape of the SNI lookup
		if byteCount > 11 && byteCount < 16384 {
			key := fmt.Sprintf("%d:%d", pid, fd)
			if pend, ok := p.tlsPendingFDs[key]; ok {
				delete(p.tlsPendingFDs, key) // only try once per fd
				if hostname := p.extractTLSSNI(pid, argArray[1], byteCount); hostname != "" {
					procInfo, connIdx := pend.rec, pend.conn
					if procInfo.Network != nil && connIdx < len(procInfo.Network.Connections) {
						procInfo.Network.Connections[connIdx].Hostname = hostname
						log.Debugf("(tracing) TLS SNI: pid %d fd %d → %s", pid, fd, hostname)
					}
				}
			}
		}
		if byteCount > 0 {
			p.keepFDWrite(pid, fd)
		}

	// Every write is recorded at its exit stop with the bytes the kernel
	// says it wrote (handleWriteExit): a write the kernel completed is the
	// evidence a product rests on, whatever mtime the file is left with.
	case unix.SYS_WRITEV, unix.SYS_PWRITEV, unix.SYS_PWRITEV2:
		p.keepFDWrite(pid, int(argArray[0]))

	case unix.SYS_SENDFILE:
		// sendfile(out_fd, in_fd, offset, count)
		p.keepFDWrite(pid, int(argArray[0]))

	case unix.SYS_SPLICE, unix.SYS_COPY_FILE_RANGE:
		// splice(fd_in, off_in, fd_out, off_out, len, flags) and
		// copy_file_range with the same layout: the bytes never pass
		// through a write(2). coreutils cp and .NET's File.Copy copy this way.
		p.keepFDWrite(pid, int(argArray[2]))

	case sysRename:
		// rename(oldpath, newpath): what glibc's rename() calls on amd64,
		// and so what `sed -i` uses to put its temp file over the target.
		p.recordRename(pid, unix.AT_FDCWD, argArray[0], unix.AT_FDCWD, argArray[1])

	case unix.SYS_RENAMEAT:
		// renameat(olddirfd, oldpath, newdirfd, newpath)
		p.recordRename(pid, int32(argArray[0]), argArray[1], int32(argArray[2]), argArray[3]) //nolint:gosec // dirfd registers hold an int

	case unix.SYS_RENAMEAT2:
		// renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
		p.recordRename(pid, int32(argArray[0]), argArray[1], int32(argArray[2]), argArray[3]) //nolint:gosec // dirfd registers hold an int

	case sysLink:
		// link(oldpath, newpath): a write-then-link build (and `ln`) puts
		// its output in place under the new name, as a rename does (#15629).
		p.recordLink(pid, unix.AT_FDCWD, argArray[1])

	case unix.SYS_LINKAT:
		// linkat(olddirfd, oldpath, newdirfd, newpath, flags); with
		// AT_EMPTY_PATH the source is a descriptor, often an O_TMPFILE the
		// build wrote. Only the new name matters: it is the product.
		p.recordLink(pid, int32(argArray[2]), argArray[3]) //nolint:gosec // a dirfd register holds an int

	case sysUnlink, sysRmdir:
		p.recordDelete(pid, unix.AT_FDCWD, argArray[0])

	case sysMkdir:
		// mkdir(pathname, mode): recorded at the exit stop, if it worked.
		p.recordMkdir(pid, unix.AT_FDCWD, argArray[0])

	case unix.SYS_MKDIRAT:
		// mkdirat(dirfd, pathname, mode)
		p.recordMkdir(pid, int32(argArray[0]), argArray[1]) //nolint:gosec // a dirfd register holds an int

	case unix.SYS_UNLINKAT:
		// unlinkat(dirfd, pathname, flags)
		p.recordDelete(pid, int32(argArray[0]), argArray[1])

	// chmod, fchmod, fchmodat and fchmodat2 name the object the kernel's own
	// walk reaches for the tracee, the last link followed (chmodTarget,
	// #13608): a user-space model of that walk could not be made to name it
	// reliably (nine review rounds on #13474, eight of them chmod).
	case sysChmod:
		// chmod(pathname, mode)
		if path, ok := p.readAtPath(pid, unix.AT_FDCWD, argArray[0], false, p.chmodResolver(true)); ok {
			p.recordPermChange(pid, path, uint32(argArray[1]))
		}

	case unix.SYS_FCHMOD:
		// fchmod(fd, mode): the file is the one the descriptor refers to.
		if path, ok := p.atPathResolved(pid, int32(argArray[0]), "", true, p.chmodResolver(true)); ok {
			p.recordPermChange(pid, path, uint32(argArray[1]))
		}

	case unix.SYS_FCHMODAT:
		// fchmodat(dirfd, pathname, mode): the syscall takes no flags.
		if path, ok := p.readAtPath(pid, int32(argArray[0]), argArray[1], false, p.chmodResolver(true)); ok {
			p.recordPermChange(pid, path, uint32(argArray[2]))
		}

	case unix.SYS_FCHMODAT2:
		// fchmodat2(dirfd, pathname, mode, flags): with AT_EMPTY_PATH and an
		// empty pathname it changes the file dirfd refers to (what glibc's
		// fchmodat(fd, "", mode, AT_EMPTY_PATH) issues), and with
		// AT_SYMLINK_NOFOLLOW it does not follow a last-component link.
		emptyPath := argArray[3]&unix.AT_EMPTY_PATH != 0
		follow := argArray[3]&unix.AT_SYMLINK_NOFOLLOW == 0
		if path, ok := p.readAtPath(pid, int32(argArray[0]), argArray[1], emptyPath, p.chmodResolver(follow)); ok {
			p.recordPermChange(pid, path, uint32(argArray[2]))
		}

	// --- Security-sensitive syscalls ---

	case unix.SYS_IO_URING_SETUP, unix.SYS_IO_URING_ENTER, unix.SYS_IO_URING_REGISTER:
		// io_uring's I/O never makes a syscall this tracer sees (#15627).
		p.ioUringEntry(pid, regs, unix.ENOSYS)
	case unix.SYS_RECVMSG, unix.SYS_RECVMMSG, unix.SYS_PIDFD_GETFD, sysSocketcall:
		p.notePassEntry(pid)
	case unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV:
		// process_vm_readv(pid, ...): bytes copied from another address
		// space, with no open and no read of any file (#18055).
		p.vmAccessEntry(pid, int(int32(argArray[0]))) //nolint:gosec // a pid_t register
	case sysMmap:
		// Mapping a ring's queues is the one step every use of a ring takes,
		// SQPOLL included, however the descriptor arrived (#15627).
		if p.isIOUringFD(pid, int(argArray[4])) { //nolint:gosec // an fd register
			p.ioUringEntry(pid, regs, unix.EACCES)
		}
		p.keepFDMap(pid, argArray[3], int(argArray[4])) //nolint:gosec // an fd register

	case unix.SYS_MEMFD_CREATE:
		// memfd_create(name, flags) — fileless execution: creates anonymous executable memory
		name, _ := p.readSyscallReg(pid, argArray[0], 256)
		procInfo := p.getProcInfo(pid)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "memfd_create",
			Detail:    fmt.Sprintf("anonymous memory file: %s (flags: %d) — used for fileless code execution", name, int(argArray[1])),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})

	case unix.SYS_PTRACE:
		// If the traced process itself calls ptrace — anti-debugging or process injection
		request := int(argArray[0])
		targetPid := int(argArray[1])
		procInfo := p.getProcInfo(pid)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "ptrace",
			Detail:    fmt.Sprintf("ptrace request=%d target_pid=%d — anti-debugging or process injection", request, targetPid),
			Args:      []int{request, targetPid},
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})

	case unix.SYS_MOUNT:
		p.lookups.rootCache = nil
		// mount(source, target, filesystemtype, mountflags, data)
		source, _ := p.readSyscallReg(pid, argArray[0], MAX_PATH_LEN)
		target, _ := p.readSyscallReg(pid, argArray[1], MAX_PATH_LEN)
		fstype, _ := p.readSyscallReg(pid, argArray[2], 256)
		procInfo := p.getProcInfo(pid)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "mount",
			Detail:    fmt.Sprintf("mount %s on %s (type: %s) — potential container escape", source, target, fstype),
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})

	case unix.SYS_CLONE, unix.SYS_CLONE3:
		if p.refuseUntracedClone(pid, syscallId, regs, argArray) {
			// Refused: no clone is in flight.
			break
		}
		p.noteCloneEntry(pid)
		p.noteCloneSharing(pid, syscallId, argArray)
		// Track clone flags for namespace manipulation detection. clone3's
		// are in its struct, not its first argument (cloneFlagsAtEntry).
		cloneFlags, known := p.cloneFlagsAtEntry(pid, syscallId, argArray)
		if !known {
			procInfo := p.getProcInfo(pid)
			procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
				Syscall:   "clone",
				Detail:    "clone3 whose arguments the tracer could not read: whether it asked for a new namespace is not known",
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			})
			break
		}
		flags := int(cloneFlags) //nolint:gosec // G115: a bit mask
		suspicious := false
		var flagNames []string
		if flags&unix.CLONE_NEWNS != 0 {
			flagNames = append(flagNames, "CLONE_NEWNS")
			suspicious = true
		}
		if flags&unix.CLONE_NEWPID != 0 {
			flagNames = append(flagNames, "CLONE_NEWPID")
			suspicious = true
		}
		if flags&unix.CLONE_NEWNET != 0 {
			flagNames = append(flagNames, "CLONE_NEWNET")
			suspicious = true
		}
		if flags&unix.CLONE_NEWUSER != 0 {
			flagNames = append(flagNames, "CLONE_NEWUSER")
			suspicious = true
		}
		if suspicious {
			procInfo := p.getProcInfo(pid)
			procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
				Syscall:   "clone",
				Detail:    fmt.Sprintf("clone with namespace flags: %s — potential container escape or sandbox evasion", strings.Join(flagNames, "|")),
				Args:      []int{flags},
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			})
		}

	// --- Tier 1 additions from security research ---

	case unix.SYS_DUP3, sysDup2:
		// newfd is replaced: an open whose descriptor it is cannot be named
		// from that descriptor (noteFDMutation).
		// dup2(fd, fd) is a successful no-op: nothing is replaced, so nothing
		// about the descriptor changes.
		if !(syscallId == uint64(sysDup2) && argArray[0] == argArray[1]) {
			p.noteFDMutation(pid, fdRange{lo: fdArg(argArray[1]), hi: fdArg(argArray[1])})
		}
		p.noteDupEntry(pid, int(fdArg(argArray[0])))
		// dup2(oldfd, newfd) — critical for reverse shell detection
		// Pattern: socket→connect→dup2(sockfd,0)→dup2(sockfd,1)→dup2(sockfd,2)→execve("/bin/sh")
		oldFD := int(argArray[0])
		newFD := int(argArray[1])
		// Only record when redirecting a SOCKET to stdin/stdout/stderr
		// Pipe redirects (pip subprocess I/O) are normal and noisy
		if newFD <= 2 {
			oldPath := p.resolveFD(pid, oldFD)
			if strings.HasPrefix(oldPath, "socket:") {
				procInfo := p.getProcInfo(pid)
				target := []string{"stdin", "stdout", "stderr"}[newFD]
				procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
					Syscall:   "dup2",
					Detail:    fmt.Sprintf("redirected SOCKET fd %d (%s) to %s — reverse shell pattern", oldFD, oldPath, target),
					Args:      []int{oldFD, newFD},
					Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				})
			}
		}

	case unix.SYS_MPROTECT:
		// mprotect(addr, len, prot) — making memory executable
		// Pattern: mmap(RW)→write(shellcode)→mprotect(RX) = fileless payload
		prot := int(argArray[2])
		if prot&unix.PROT_EXEC != 0 {
			procInfo := p.getProcInfo(pid)
			procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
				Syscall:   "mprotect",
				Detail:    fmt.Sprintf("made memory executable (addr=%#x len=%d prot=%d) — fileless payload indicator", argArray[0], int(argArray[1]), prot),
				Args:      []int{int(argArray[0]), int(argArray[1]), prot},
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			})
		}

	case unix.SYS_DUP:
		p.noteDupEntry(pid, int(fdArg(argArray[0])))
	case unix.SYS_FCNTL:
		if cmd := int(int32(argArray[1])); cmd == unix.F_DUPFD || cmd == unix.F_DUPFD_CLOEXEC { //nolint:gosec // the kernel takes an unsigned int cmd
			p.noteDupEntry(pid, int(fdArg(argArray[0])))
		}
	case unix.SYS_IO_SUBMIT:
		// Native AIO: a read in flight can write a result buffer while the only
		// thread is stopped, as an io_uring read can.
		p.lookups.aio = true
	case unix.SYS_SECCOMP:
		// A filter the tracee installs can answer its own stat, access or getdents
		// with success or an errno without the kernel running it
		// (SECCOMP_RET_ERRNO): a record of that call is the filter's answer.
		// Only the calls that install one (SECCOMP_SET_MODE_STRICT 0 and
		// SECCOMP_SET_MODE_FILTER 1) count; a query (SECCOMP_GET_ACTION_AVAIL)
		// installs nothing.
		if op := uint32(argArray[0]); op == 0 || op == 1 { //nolint:gosec // the kernel takes an unsigned int: the low 32 bits
			// A positive return is a failed TSYNC's thread id, unless the call
			// asked for a listener (NEW_LISTENER), which returns its descriptor.
			flags := uint32(argArray[1]) //nolint:gosec // an unsigned int: the low 32 bits
			p.noteSeccompInstall(pid, flags&seccompFilterFlagTSYNC != 0 && flags&seccompFilterFlagNewListener == 0)
			p.refuseTraceeSeccomp(pid, regs, fmt.Sprintf("seccomp(op=%d, flags=%#x)", op, flags))
		}
	case unix.SYS_PRCTL:
		// prctl(option, ...) — process self-modification
		option := int(int32(argArray[0])) //nolint:gosec // the kernel takes an int: the low 32 bits, signed
		if option == 22 {                 // PR_SET_SECCOMP: the same filter, installed the old way
			p.noteSeccompInstall(pid, false)
			p.refuseTraceeSeccomp(pid, regs, fmt.Sprintf("prctl(PR_SET_SECCOMP, %d)", uint64(argArray[1])))
		}
		procInfo := p.getProcInfo(pid)
		var detail string
		switch option {
		case 15: // PR_SET_NAME
			name, _ := p.readSyscallReg(pid, argArray[1], 16)
			detail = fmt.Sprintf("PR_SET_NAME: renamed process to '%s' — hiding malicious process identity", name)
		case 4: // PR_SET_DUMPABLE
			detail = fmt.Sprintf("PR_SET_DUMPABLE=%d — may prevent forensic core dumps", int(argArray[1]))
		case 38: // PR_SET_NO_NEW_PRIVS
			detail = fmt.Sprintf("PR_SET_NO_NEW_PRIVS=%d — seccomp setup", int(argArray[1]))
		default:
			// Only log notable prctl options
			return nil
		}
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "prctl",
			Detail:    detail,
			Args:      []int{option, int(argArray[1])},
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})

	case unix.SYS_SETSID:
		// setsid() — create new session, detach from terminal
		// Used to daemonize malicious processes
		procInfo := p.getProcInfo(pid)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "setsid",
			Detail:    "created new session — daemonizing to detach from install process tree",
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})

	case unix.SYS_CHROOT, unix.SYS_PIVOT_ROOT, unix.SYS_UNSHARE:
		// A root or a mount namespace that changes under a trace: the lookups
		// recorded under the old one are named in it (ptrace_lookups_linux.go).
		p.lookups.rootCache = nil

	case unix.SYS_SETNS:
		p.lookups.rootCache = nil
		// setns(fd, nstype) — join existing namespace
		nstype := int(argArray[1])
		procInfo := p.getProcInfo(pid)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "setns",
			Detail:    fmt.Sprintf("joined namespace (fd=%d type=%d) — container escape or sandbox evasion", int(argArray[0]), nstype),
			Args:      []int{int(argArray[0]), nstype},
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})

	case unix.SYS_INIT_MODULE, unix.SYS_FINIT_MODULE:
		// Kernel module loading — rootkit installation
		procInfo := p.getProcInfo(pid)
		procInfo.SyscallEvents = append(procInfo.SyscallEvents, SyscallEvent{
			Syscall:   "init_module",
			Detail:    "attempted to load kernel module — rootkit installation",
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		})
	}

	return nil
}

// ensureNetwork initializes the NetworkActivity struct if nil.
// measureExecutedImage runs the whole executed-image lifecycle for ONE execve
// on the ptrace backend: drop the previous exec's answer, measure the new
// image, pair the named path with its own digest, and downgrade with a reason
// when the mapped image could not be proven.
//
// It is one function because the four steps are only correct in this order and
// only as a set. Spread across the syscall handler they were not: the reset
// was missing entirely, so a second exec that failed its proof kept the FIRST
// exec's digest -- the guarded write did not fire, and the downgrade below it
// is conditional on ExeDigest being nil, so it did not fire either. The record
// for exec 2 was signed carrying exec 1's bytes under the mapped-image label.
// Having it in one testable place is what lets a test drive two execs in a row
// (see TestMeasureExecutedImage_ASecondExecNeverInheritsTheFirstsDigest);
// the handler itself needs a live traced process and a real ptrace stop, so
// nothing was able to cover the sequence while it lived inline.
//
// SYS_EXECVE hashes the new program's bytes both via /proc/<pid>/exe
// (post-execve) and via the literal argv[0] path (the file the user named).
// For 99% of execve calls these are the same file, so this hashes the same
// bytes twice. That duplication is deliberate: the two are separate
// resolutions of separate names, and a memo that collapsed them would be
// keyed on stat fields a tracee can hold still through a writable mapping.
// See the no-memo note above digestForPath.
//
// This backend HAS the BOUND property: it reads /proc/<pid>/exe while the
// tracee is stopped at the execve return, so the pid cannot exec again
// underneath the measurement. That is a kernel-enforced stop, not a fact
// re-derived from a mutable pathname, which is exactly what the eBPF backend
// lacks.
//
// PROTECTED still has to be proven rather than assumed. A stopped tracee can
// still be killed by an unrelated process, and once the last executing
// reference is gone ETXTBSY lapses and the same inode can be rewritten in
// place under our descriptor. So measure through one descriptor and require
// the image to still be mapped on both sides of the read.
func (p *ptraceContext) measureExecutedImage(procInfo *ProcessInfo, exeLocation, program string) {
	p.beginImageMeasurement(procInfo, program)
	// A tracee's image is reached through the object its guard checked; a
	// name that is no tracee's magic link is opened as before.
	open := exeLocation
	if pid, ok := procPidOf(exeLocation); ok {
		exePin, ok, served, why := pinKernelServedReason(pid, exeLocation)
		if served {
			p.recordUserspaceImage(procInfo, exeLocation, why)
			return
		}
		if !ok {
			p.applyImageMeasurement(procInfo, program, p.measureImage(nil, exeLocation, program))
			return
		}
		defer func() { _ = unix.Close(exePin) }()
		open = pinnedLink(exePin)
	}
	var pin *os.File
	if f, err := openForHashing(open); err == nil {
		pin = f
		defer func() { _ = f.Close() }()
	}
	p.applyImageMeasurement(procInfo, program, p.measureImage(pin, exeLocation, program))
}

// recordUserspaceImage records an exec'd image a userspace filesystem serves:
// no digest, and an unhashed open naming the image with why
// (reasonUserspaceFS or reasonUndecidedFS).
func (p *ptraceContext) recordUserspaceImage(procInfo *ProcessInfo, exeLocation, why string) {
	name, err := os.Readlink(exeLocation)
	if err != nil {
		name = exeLocation
	}
	procInfo.UnhashedOpens = append(procInfo.UnhashedOpens, UnhashedOpen{Path: name, Reason: why})
}

// procPidOf returns the pid of a /proc/<pid>/... path.
func procPidOf(path string) (int, bool) {
	rest, ok := strings.CutPrefix(path, "/proc/")
	if !ok {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.SplitN(rest, "/", 2)[0])
	return pid, err == nil
}

// beginImageMeasurement drops the previous exec's answer. It runs at the exec
// stop whether the measurement that follows runs inline or parked, so a record
// never carries the old image's digest past the exec that replaced it.
func (p *ptraceContext) beginImageMeasurement(procInfo *ProcessInfo, program string) {
	// Every execve replaces the pid's image, so a digest an earlier exec on
	// this pid recorded describes an image that is gone. Drop it WITH its
	// label before measuring the new one. The eBPF backend has always done
	// this; the ptrace backend did not.
	procInfo.setExeDigest(nil, "", "", execImage{})

	// The program pair belongs to the previous exec for exactly the same
	// reason, and it is reset UNCONDITIONALLY -- including when program is
	// "" because argv[0] could not be read out of the tracee.
	//
	// Resetting only when a new path is known was the same omission one field
	// over. With program == "" the pair kept the previous exec's path and
	// digest; the mapped-image proof then failed, and the downgrade below --
	// which reads ProgramDigest, not program -- copied the PREVIOUS program's
	// digest into THIS exec's ExeDigest and signed it. An empty Program is an
	// honest "argv[0] could not be read"; the previous exec's path is a false
	// statement about this one.
	procInfo.setProgram(program, nil)
}

// imageMeasurement is what hashing an exec'd image produced, before it is
// written to a record.
type imageMeasurement struct {
	exe      cryptoutil.DigestSet // the mapped image, nil unless proven
	exeImage execImage            // the descriptor exe was hashed through: its fstat and its path
	program  cryptoutil.DigestSet // the program path's bytes, nil if unreadable
}

// measureImage hashes the exec'd image and the program path. It reads no
// tracer state and touches no record, so it may run on a goroutine while the
// tracee is held at the exec stop.
//
// pin is the image's descriptor, opened at the exec stop; the bytes hashed are
// its, and the write-protection proof requires exeLocation to still name that
// very inode on both sides of the read (stillMappingPinned), so a pid reused
// by another program after the pin cannot have its image labelled as this
// exec's. A nil pin (the open failed at the stop) is measured by name as
// before.
//
// When the mapped image was proven (written-protected for the whole read) and
// argv[0] names the very inode that was hashed, the program path's bytes ARE
// that digest and the second hash is skipped. Anything else is hashed on its
// own: a failed proof, a relative argv[0] that resolves from cilock's cwd to
// another file or to none, a path replaced since. This keeps nothing past the
// exec, so it is not the memo the note above digestForPath rules out.
func (p *ptraceContext) measureImage(pin *os.File, exeLocation, program string) imageMeasurement {
	if g := ptraceHashGate; g != nil {
		g("exec", program)
	}
	var m imageMeasurement
	var exeInfo os.FileInfo
	if pin != nil {
		if d, info, ok := p.provenMappedImageFile(pin, stillMappingPinned(exeLocation, pin)); ok {
			m.exe, exeInfo = d, info
		}
	} else if d, info, ok := p.provenMappedImageInfo(exeLocation, stillMapping(exeLocation)); ok {
		m.exe, exeInfo = d, info
	}
	if m.exe != nil {
		if id, ok := identityFromInfo(exeInfo); ok {
			m.exeImage.id = id
		}
		if pin != nil {
			m.exeImage.path = descriptorPath(pin)
		}
	}
	if program == "" {
		return m
	}
	// The name the build exec'd is stat'ed and may be read below. A script
	// on a userspace-served mount run by an interpreter that is not passes
	// the image guard, so the name is checked on its own (#15610).
	// It is stat'ed and read through the object its walk resolved and
	// checked, never by a name walked again.
	name := program
	if pid, ok := procPidOf(exeLocation); ok {
		pin, served := programServed(pid, program)
		if served {
			return m
		}
		defer func() { _ = unix.Close(pin) }()
		name = pinnedLink(pin)
	}
	if m.exe != nil && namesSameFile(exeInfo, name) {
		m.program = copyDigestSet(m.exe)
		return m
	}
	// Re-pairs the same path with the digest of that path.
	m.program, _ = p.digestForPath(name)
	return m
}

// applyImageMeasurement writes a measurement to the record, with the labels.
func (p *ptraceContext) applyImageMeasurement(procInfo *ProcessInfo, program string, m imageMeasurement) {
	if m.exe != nil {
		procInfo.setExeDigest(m.exe, ExeDigestSourceMappedImage, "", m.exeImage)
	}
	if program != "" {
		procInfo.setProgram(program, m.program)
	}

	// When the measurement could not be proven, fall back to the named path's
	// bytes, LABELLED and with the reason recorded, rather than leaving
	// ExeDigest empty. An empty field and a downgraded one are both honest,
	// but the downgrade carries more: it tells a verifier the producer looked,
	// could not prove the claim, and said so.
	if procInfo.ExeDigest == nil && procInfo.ProgramDigest != nil {
		procInfo.setExeDigest(procInfo.ProgramDigest, ExeDigestSourcePathHash, ExeDigestDowngradeUnprotected, execImage{})
	}
}

// namesSameFile reports whether path currently names the file info describes.
func namesSameFile(info os.FileInfo, path string) bool {
	if info == nil {
		return false
	}
	named, err := os.Stat(path)
	return err == nil && os.SameFile(info, named)
}

func copyDigestSet(d cryptoutil.DigestSet) cryptoutil.DigestSet {
	out := make(cryptoutil.DigestSet, len(d))
	for k, v := range d {
		out[k] = v
	}
	return out
}

func (p *ptraceContext) ensureNetwork(procInfo *ProcessInfo) {
	if procInfo.Network == nil {
		procInfo.Network = &NetworkActivity{}
	}
}

// ensureFileOps initializes the FileActivity struct if nil.
func (p *ptraceContext) ensureFileOps(procInfo *ProcessInfo) {
	if procInfo.FileOps == nil {
		procInfo.FileOps = &FileActivity{}
	}
}

// keepFDWrite names the file a write by pid through fd goes to, at its entry
// stop, and keeps it until the exit stop says how many bytes the kernel wrote.
//
// The kernel looks the descriptor up after the entry stop, so the name read
// now is a claim about the write, as an open's path is (#13423). It is bound
// to the file: the descriptor is pinned here (an O_PATH open of the magic
// link, which asks no filesystem anything) and its dev and ino read, and at
// the exit stop the descriptor must still be that file, with at most one
// descriptor mutation of its number by a task sharing the table in flight in
// between (handleWriteExit, pendingWrite.writeChurned). A file a userspace filesystem serves is not stat'ed
// (#15610); its write stands on the mutation check alone.
func (p *ptraceContext) keepFDWrite(pid, fd int) {
	path, ok := p.writeTarget(pid, fd)
	if !ok {
		return
	}
	churn, by := p.fdMutationsOf(pid, fd)
	w := pendingWrite{fd: fd, path: path, pin: -1, churn: churn, churnBy: by}
	if pin, ok, served := pinKernelServed(pid, fmt.Sprintf("/proc/%d/fd/%d", pid, fd)); ok && !served {
		var st unix.Stat_t
		if unix.Fstat(pin, &st) != nil {
			_ = unix.Close(pin)
			return
		}
		w.pin, w.id = pin, fileID{dev: uint64(st.Dev), ino: st.Ino} //nolint:unconvert // Dev's width differs across GOARCH
	} else if !ok {
		return
	}
	if p.pendingWrites == nil {
		p.pendingWrites = make(map[int]pendingWrite)
	}
	p.dropPendingWrite(pid)
	p.pendingWrites[pid] = w
}

// pendingWrite is a write-family call's target, kept from entry to exit. pin
// is -1 for a file a userspace filesystem serves.
type pendingWrite struct {
	fd    int
	path  string
	pin   int
	id    fileID // dev and ino of pin, generation not read
	churn []fdRange
	// churnBy names who made each mutation in churn, for the note.
	churnBy []string
	// mapping: an mmap of the file, MAP_SHARED, kept for handleMapExit; no
	// byte reaches the file by the call itself.
	mapping bool
}

// dropPendingWrite forgets tid's pending write and closes its pin.
func (p *ptraceContext) dropPendingWrite(tid int) (pendingWrite, bool) {
	w, ok := p.pendingWrites[tid]
	if !ok {
		return w, false
	}
	delete(p.pendingWrites, tid)
	if w.pin >= 0 {
		_ = unix.Close(w.pin)
	}
	return w, true
}

// closePendingWrites closes the pins of writes whose exit stop never came.
func (p *ptraceContext) closePendingWrites() {
	for tid := range p.pendingWrites {
		p.dropPendingWrite(tid)
	}
}

// handleWriteExit records the write kept at entry with the byte count the
// kernel returned, if the descriptor provably still named the file it named
// at entry. One that wrote nothing, or failed, records nothing. One whose
// descriptor tasks sharing the table could have replaced and put back (two
// mutations of its number in flight, pendingWrite.writeChurned), or that
// names another file now (a replacement, or one no syscall stop saw:
// io_uring), records nothing and is counted unproven: the bytes went to a
// file the trace cannot name.
func (p *ptraceContext) handleWriteExit(pid int, regs unix.PtraceRegs) {
	w, ok := p.pendingWrites[pid]
	if !ok {
		return
	}
	defer p.dropPendingWrite(pid)
	n := getSyscallReturn(regs)
	if n <= 0 {
		return
	}
	// io_uring can replace a descriptor and put it back with no syscall
	// stop at all (a linked close and open), so once a ring has run in the
	// trace no write's target can be proven (GapIOUringUntraced names it).
	if why := p.writeUnproven(pid, w); why != "" {
		p.namesUnproven++
		p.noteNameEvent(pid, "write", fmt.Sprintf("unproven write: descriptor %d named %q when the write began, and a task sharing the descriptor table replaced it, or could have, before the write returned (%s); the %d bytes are recorded against no file", w.fd, w.path, why, n))
		return
	}
	p.recordFDWrite(pid, w.path, w.id, int(n)) //nolint:gosec // a write returns at most MAX_RW_COUNT bytes
	if w.pin >= 0 {
		p.noteWrittenFile(pid, w)
	}
}

// writeUnproven is why a write kept at entry cannot be proven the pinned
// file's at its exit stop, or "" when it can. The reason goes into the
// note, so a refused trace says which check failed.
func (p *ptraceContext) writeUnproven(pid int, w pendingWrite) string {
	switch {
	case w.writeChurned():
		return fmt.Sprintf("%d mutations of the number in flight, pinned %v: %s", churnCount(w.churn, int64(w.fd)), w.pin >= 0, strings.Join(w.churnBy, "; "))
	case p.ioUringUntraced > 0:
		return "an io_uring ran in the trace"
	case !p.sameFileAtExit(pid, w):
		return "the number named another file at the exit stop"
	}
	return ""
}

// keepFDMap keeps, at an mmap's entry stop, the file a MAP_SHARED mapping of
// descriptor fd would map, as keepFDWrite keeps a write's (#15832). A store
// through a shared mapping is no syscall, so the mapping is the only trace of
// it a ptrace tracer gets.
func (p *ptraceContext) keepFDMap(pid int, flags uintptr, fd int) {
	if flags&mapSharedFlag == 0 || flags&unix.MAP_ANONYMOUS != 0 || fd < 0 {
		return
	}
	p.keepFDWrite(pid, fd)
	if w, ok := p.pendingWrites[pid]; ok {
		w.mapping = true
		p.pendingWrites[pid] = w
	}
}

// handleMapExit records, for a MAP_SHARED mmap that succeeded on a descriptor
// open for writing, the file it mapped as one the process may have stored
// into (ProcessInfo.mappedInodes), as the eBPF backend does from its mmap
// hook. Any prot counts: mprotect can add PROT_WRITE to a shared mapping of a
// file opened for writing with no further mmap. It is an attempt, never a
// counted write: a mapping that stored nothing leaves the same record. So a
// file written only through one is judged against the coarse start (it is
// stamped by the coarse clock in the write fault, and was dropped as
// pre-existing when that stamp fell in the tick before the fine start), and is
// named unproven (GapProductsUnproven). Before this the ptrace backend kept
// no record of the mapping at all. One whose descriptor a task sharing the
// table could have replaced is counted unproven and records nothing.
func (p *ptraceContext) handleMapExit(pid int, regs unix.PtraceRegs) {
	w, ok := p.pendingWrites[pid]
	if !ok || !w.mapping {
		return
	}
	defer p.dropPendingWrite(pid)
	if r := getSyscallReturn(regs); r < 0 && r >= -4095 {
		return
	}
	if w.pin < 0 {
		// A file a userspace filesystem serves is never stat'ed (#15610):
		// nothing names the inode, and its name already stands as a write
		// attempt from the open that granted the write.
		return
	}
	if w.writeChurned() || p.ioUringUntraced > 0 || !p.sameFileAtExit(pid, w) {
		p.namesUnproven++
		p.noteNameEvent(pid, "mmap", fmt.Sprintf("unproven mapping: descriptor %d named %q when a shared mmap of it began, and a task sharing the descriptor table replaced it, or could have, before the mmap returned; the mapping is recorded against no file", w.fd, w.path))
		return
	}
	// mmap needs a readable descriptor, so a writable one is O_RDWR. An
	// fdinfo that cannot be read is taken as O_RDWR: an attempt proves
	// nothing, and missing one drops a product.
	if fdOpenFlags(fmt.Sprintf("/proc/%d/fdinfo/%d", pid, w.fd), 0)&unix.O_ACCMODE != unix.O_RDWR {
		return
	}
	rec := p.getProcInfo(pid)
	if rec.mappedInodes == nil {
		rec.mappedInodes = make(map[fileID]struct{})
	}
	rec.mappedInodes[w.id] = struct{}{}
}

// sameFileAtExit reports whether pid's descriptor w.fd is, at the exit stop,
// the file pinned at entry. A served file was not pinned: nothing more is
// known of it than the name, and the mutation check decides.
func (p *ptraceContext) sameFileAtExit(pid int, w pendingWrite) bool {
	if w.pin < 0 {
		return true
	}
	pin, ok, served := pinKernelServed(pid, fmt.Sprintf("/proc/%d/fd/%d", pid, w.fd))
	if !ok || served {
		return false
	}
	defer func() { _ = unix.Close(pin) }()
	var st unix.Stat_t
	return unix.Fstat(pin, &st) == nil && uint64(st.Dev) == w.id.dev && st.Ino == w.id.ino //nolint:unconvert // Dev's width differs across GOARCH
}

// noteWrittenFile records the file the kernel just wrote (st_dev, st_ino,
// i_generation), from the pin taken at the write's entry and checked at its
// exit, as the eBPF backend's write hooks do. A product is then the file that
// was written, at whatever name it has at exit: a build that writes a
// temporary and renames it into place (go build, cargo, gcc -o) has its
// output counted at the destination, with no inference from names.
func (p *ptraceContext) noteWrittenFile(pid int, w pendingWrite) {
	// Read for every write, not cached per descriptor: a file unlinked and
	// made again can come back on the same descriptor number with the same
	// inode number, and only its generation and birth time are new.
	id, birth, ok := pinnedFileID(w.pin)
	if !ok || id.dev != w.id.dev || id.ino != w.id.ino {
		return
	}
	p.getProcInfo(pid).noteWritten(id, birth)
}

// pinnedFileID is the fileID of the regular file pin refers to, generation
// included where the filesystem reports one, and its birth time (zero where
// the filesystem reports none).
func pinnedFileID(pin int) (fileID, time.Time, bool) {
	f, err := os.OpenFile(pinnedLink(pin), os.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return fileID{}, time.Time{}, false
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fileID{}, time.Time{}, false
	}
	id, ok := fileIDOf(info)
	if !ok {
		return fileID{}, time.Time{}, false
	}
	birth := fdBirth(int(f.Fd())) //nolint:gosec // a descriptor fits an int
	// The generation the harvest reads (fileGeneration: the ioctl, or the
	// file handle on tmpfs), so both sides name the incarnation alike.
	got, err := fileGeneration(f)
	switch {
	case err == nil && got.dev == id.dev && got.ino == id.ino:
		id.gen = got.gen
	case errors.Is(err, errNoGeneration):
		// No generation of its own on this filesystem; counted matches dev
		// and ino.
	default:
		return fileID{}, time.Time{}, false
	}
	return id, birth, true
}

// fdBirth is the birth time of the file fd refers to (statx STATX_BTIME,
// which user space cannot set), or zero where the filesystem reports none.
func fdBirth(fd int) time.Time {
	var stx unix.Statx_t
	if unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &stx) != nil || stx.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}
	}
	return time.Unix(stx.Btime.Sec, int64(stx.Btime.Nsec))
}

// noteWritten files id as a file this process wrote, with its birth time
// where the filesystem reports one.
// noteWriteOpen records that this process opened path with write intent
// (ProcessInfo.writeOpens).
func (rec *ProcessInfo) noteWriteOpen(path string) {
	if rec.writeOpens == nil {
		rec.writeOpens = make(map[string]struct{})
	}
	rec.writeOpens[path] = struct{}{}
}

// noteListenerPID records the process's number in cilock's pid namespace
// (ProcessInfo.listenerPID). 0, or the number ProcessID already holds,
// records nothing.
func (rec *ProcessInfo) noteListenerPID(ns uint32) {
	if ns != 0 && int(ns) != rec.ProcessID {
		rec.listenerPID = int(ns)
	}
}

// fanotifyPID is the number fanotify reports for this process: its number in
// cilock's pid namespace where the tracer saw one that differs from
// ProcessID, else ProcessID.
func (rec *ProcessInfo) fanotifyPID() int {
	if rec.listenerPID != 0 {
		return rec.listenerPID
	}
	return rec.ProcessID
}

// noteOpenOrder records one open of path (ProcessInfo.openOrder).
func (rec *ProcessInfo) noteOpenOrder(path string, o openOrder) {
	if rec.openOrder == nil {
		rec.openOrder = make(map[string][]openOrder)
	}
	rec.openOrder[path] = append(rec.openOrder[path], o)
}

// wroteOpen reports whether this process opened path with write intent.
func (rec *ProcessInfo) wroteOpen(path string) bool {
	_, ok := rec.writeOpens[path]
	return ok
}

func (rec *ProcessInfo) noteWritten(id fileID, birth time.Time) {
	if rec.writtenInodes == nil {
		rec.writtenInodes = make(map[fileID]struct{})
	}
	rec.writtenInodes[id] = struct{}{}
	if birth.IsZero() {
		return
	}
	if rec.writtenBirths == nil {
		rec.writtenBirths = make(map[fileID]map[time.Time]struct{})
	}
	if rec.writtenBirths[id] == nil {
		rec.writtenBirths[id] = make(map[time.Time]struct{})
	}
	rec.writtenBirths[id][birth] = struct{}{}
}

// flushPendingWrite records, for a task gone before its write's exit stop,
// the write as one of unknown size: bytes may have reached the file, and
// nothing counts them. It records no identity either: the check that the
// descriptor still named the pinned file (handleWriteExit) never ran, and a
// task sharing the table may have replaced it.
func (p *ptraceContext) flushPendingWrite(tid int) {
	if w, ok := p.dropPendingWrite(tid); ok && !w.mapping {
		p.recordFDWrite(tid, w.path, fileID{}, 0)
	}
}

// recordFDWrite records a write of n bytes (0: unknown) to path, the file id
// (dev and ino of the descriptor pinned at the write's entry, zero when none
// was pinned).
func (p *ptraceContext) recordFDWrite(pid int, path string, id fileID, n int) {
	procInfo := p.getProcInfo(pid)
	p.ensureFileOps(procInfo)
	procInfo.FileOps.Writes = append(procInfo.FileOps.Writes, FileWrite{
		Path:      path,
		Bytes:     n,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		dev:       id.dev,
		ino:       id.ino,
	})
}

// writeTarget is the file a write by pid through fd goes to. A pipe, socket
// or anonymous inode is not a file. fd 0-2 count when they are a regular
// file: `cmd > f` and dd put the file there, and a child inherits it; a
// terminal or /dev/null there is not a file the build wrote. Other fds keep
// the earlier rule, which records device files too.
func (p *ptraceContext) writeTarget(pid, fd int) (string, bool) {
	if fd < 0 {
		return "", false
	}
	path := p.resolveFD(pid, fd)
	if path == "" || strings.HasPrefix(path, "pipe:") || strings.HasPrefix(path, "socket:") || strings.HasPrefix(path, "anon_inode:") {
		return "", false
	}
	// A stdio redirect to a file a userspace filesystem serves is not
	// stat'ed on the tracer thread (#15610); it is taken as a file.
	if fd <= 2 {
		pin, ok, served := pinKernelServed(pid, fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
		regular := served // taken as a file, never stat'ed (#15610)
		if ok && !served {
			regular = isRegularFile(pinnedLink(pin))
			_ = unix.Close(pin)
		}
		if !regular {
			return "", false
		}
	}
	// The link reads raw bytes; the write is recorded beside the open's,
	// which readSyscallReg sanitized.
	return recordedPath(path), true
}

// resolveAtPath makes a path argument of an *at syscall absolute the way the
// kernel will resolve it for the stopped tracee: against the directory dirfd
// refers to, or its cwd for AT_FDCWD (#13337: `cd src && mv a b` was
// recorded as a -> b, and a path rule on src/ could not see it). With
// emptyPath (AT_EMPTY_PATH, or fchmod) an empty path names the file dirfd
// itself refers to.
//
// rename and unlink act on the last component itself, so only the parent is
// resolved, through the filesystem as the kernel walks it for the tracee
// (resolveForTracee): every symlink and `..` in it, with alias -> src making
// alias/a name src/a, and the last component kept (a symlink named last stays
// the link). When the parent cannot be walked (it does not exist, so the syscall fails) the path is
// joined lexically, and one with `..` is joined but never cleaned: after a
// symlink, `..` climbs out of the link's target.
//
// Every lookup goes through the tracee's own mounts (traceeView). ok is false
// when the base could not be read, the tracee's view cannot be reproduced
// (another root or pid namespace), or the walk reached a procfs link whose
// target cannot be named; the returned path is then the one the build gave, which
// may be relative or empty.
//
// path is in the recorded form readSyscallReg returns, and so is the result;
// the walk itself runs on the raw bytes (resolveAtPathRaw).
func resolveAtPath(pid int, dirfd int32, path string, emptyPath bool) (string, bool) {
	r, ok := resolveAtPathRaw(pid, dirfd, osPath(path), emptyPath)
	return recordedPath(r), ok
}

// resolveAtPathRaw is resolveAtPath on the tracee's raw bytes.
func resolveAtPathRaw(pid int, dirfd int32, path string, emptyPath bool) (string, bool) {
	view, ok := traceeView(pid)
	if !ok {
		return path, false
	}
	dir := ""
	if !filepath.IsAbs(path) {
		// The base is read, not walked as a link, so reaching it does not
		// spend the pathname's 40-link budget: the kernel starts the walk AT
		// that directory.
		d, ok := readMagicLink(pid, view, traceeBase(pid, dirfd))
		if !ok {
			return path, false
		}
		dir = d
	}
	if path == "" && emptyPath {
		return dir, true
	}
	return resolveName(pid, view, dir, path)
}

// lexicalAtPath is a path made absolute with no walk at all: joined with the
// tracee's cwd or dirfd as the /proc link reads, the last component and
// every symlink kept as named, and a path with `..` joined but never
// cleaned. It claims no more than that: the name the build gave, placed.
// ok is false when the base could not be read.
//
// Like resolveAtPath it takes and returns the recorded form, and joins the
// raw bytes.
func lexicalAtPath(pid int, dirfd int32, path string, emptyPath bool) (string, bool) {
	r, ok := lexicalAtPathRaw(pid, dirfd, osPath(path), emptyPath)
	return recordedPath(r), ok
}

// lexicalAtPathRaw is lexicalAtPath on the tracee's raw bytes.
func lexicalAtPathRaw(pid int, dirfd int32, path string, emptyPath bool) (string, bool) {
	if filepath.IsAbs(path) {
		if hasDotDot(path) {
			return path, true
		}
		return filepath.Clean(path), true
	}
	dir, err := os.Readlink(traceeBase(pid, dirfd))
	if err != nil || !filepath.IsAbs(dir) {
		return path, false
	}
	switch {
	case path == "" && emptyPath:
		return dir, true
	case hasDotDot(path):
		return strings.TrimSuffix(dir, "/") + "/" + path, true
	default:
		return filepath.Join(dir, path), true
	}
}

// walkAtPath is resolveAtPath for a rename or unlink, counting the name in
// pathsResolvedAtEntry when the walk placed it somewhere the lexical join
// does not. Such a name is the filesystem as the entry stop saw it: another
// process can swap a symlink in the parent before the kernel walks it (review
// round 10 on #13474), so the trace says it holds names bound to that state.
func (p *ptraceContext) walkAtPath(pid int, dirfd int32, path string, emptyPath bool) (string, bool) {
	resolved, ok := resolveAtPath(pid, dirfd, path, emptyPath)
	if ok {
		if lex, lok := lexicalAtPath(pid, dirfd, path, emptyPath); !lok || filepath.Clean(lex) != resolved {
			p.pathsResolvedAtEntry++
		}
	}
	return resolved, ok
}

// atResolver makes an *at path argument absolute: walkAtPath for rename
// and unlink, chmodResolver for chmod.
type atResolver func(pid int, dirfd int32, path string, emptyPath bool) (string, bool)

// traceeView is the prefix through which this walker sees the filesystem the
// kernel walks for the tracee: "" when the tracee shares cilock's mount
// namespace, else /proc/<pid>/root, the tracee's root in its own mount
// namespace, so every lookup through it crosses the tracee's mounts, not
// cilock's (a build in its own namespace, as the fanotify gate runs it, can
// bind-mount over a directory cilock sees unchanged). Names stay the tracee's.
//
// ok is false, and nothing is placed, when the tracee's root is not cilock's
// (chroot, pivot_root: the tracee's "/tmp" is not the record's /tmp), when a
// userspace filesystem serves it, when its
// pid namespace differs (its /proc/self is not the number cilock knows it
// by), or when any of it cannot be read.
//
// The shortcut "" needs the tracee's root to be cilock's root directory ON
// cilock's root mount, not only the same directory: a tracee in cilock's
// mount namespace can chroot into a non-recursive bind mount of "/", whose
// root is that very directory without the mounts under it. Such a tracee's
// names are cilock's, but its lookups are walked through its own root.
func traceeView(pid int) (string, bool) {
	same := func(a, b string) bool {
		x, err := os.Stat(a)
		if err != nil {
			return false
		}
		y, err := os.Stat(b)
		return err == nil && os.SameFile(x, y)
	}
	proc := fmt.Sprintf("/proc/%d", pid)
	// A root a userspace filesystem serves (a container rootfs on
	// fuse-overlayfs) is not stat'ed on the stop thread: the stat would ask
	// its server, which may be a tracee waiting for this thread (#15610).
	// Nor is it landed on there: pinKernelServed lands off the stop thread
	// (#24828).
	rootPin, ok, served := pinKernelServed(pid, proc+"/root")
	if !ok || served {
		return "", false
	}
	root, ok := statxMountByFD(rootPin, "", unix.AT_EMPTY_PATH)
	_ = unix.Close(rootPin)
	if !ok {
		return "", false
	}
	ours, ok := statMount("/")
	if !ok || root.dev != ours.dev || root.ino != ours.ino || !same(proc+"/ns/pid", "/proc/self/ns/pid") {
		return "", false
	}
	if root.mnt == ours.mnt && same(proc+"/ns/mnt", "/proc/self/ns/mnt") {
		return "", true
	}
	return proc + "/root", true
}

// walkResult is how a resolveForTracee walk ended.
type walkResult int

const (
	walkResolved   walkResult = iota
	walkFailed                // a component does not exist: the syscall fails too
	walkUnnameable            // a procfs magic link whose target has no reliable name
)

// readMagicLink reads a procfs magic link and returns its target only when
// that text still names the object the link refers to. The text is display
// only: an unlinked file reads "/tmp/a (deleted)", and a different file can
// be created at exactly that name, so the name is checked against the object
// itself (stat follows the magic link to it) before it is believed. The text
// is a name in the tracee's view (traceeView), so it is looked up there.
//
// The object must also sit on the same mount the name reaches. A magic link
// carries its object's mount, and the kernel walks whatever follows it
// through that mount's namespace: /proc/<pid>/root of a process in another
// mount namespace, or a descriptor opened there, stats to the very directory
// the tracee's name does, yet the mounts under it are another namespace's.
// A mount belongs to one namespace, so an equal mount id means the rest of
// the walk crosses the mounts the tracee sees. A kernel that cannot report
// the mount id (before 5.8) places nothing through a magic link.
func readMagicLink(pid int, view, link string) (string, bool) {
	target, err := os.Readlink(link)
	if err != nil {
		return "", false
	}
	// Pinned once decided kernel-served: opening the link lands on the
	// object, which for a dirfd on a FUSE mount asks its server (#24814);
	// a cwd is landed on off the stop thread (#24828).
	obj, ok, served := pinKernelServed(pid, link)
	if !ok || served {
		return "", false
	}
	defer func() { _ = unix.Close(obj) }()
	return magicLinkNames(pid, view, target, obj)
}

// magicLinkNames reports whether target, the text of a magic link, still
// names obj, an O_PATH descriptor of the object the link jumps to (opening a
// magic link O_PATH jumps without a lookup). Neither side is stat'ed until
// its mount is known kernel-served, and target is walked one checked
// component at a time (traceeWalk), so nothing here asks a filesystem a
// tracee may serve (#15610).
func magicLinkNames(pid int, view, target string, obj int) (string, bool) {
	w, res := openTraceeWalk(pid, view)
	if res != walkResolved {
		return "", false
	}
	defer w.close()
	if !magicLinkNamesInto(pid, w, target, obj) {
		return "", false
	}
	return target, true
}

// magicLinkNamesInto is magicLinkNames walking target into w, from w's root:
// on true, w stands on the object obj is, checked by identity, so a walk
// that carries on from it continues from that very object and never walks
// the name a second time (a rename in between could make it another).
func magicLinkNamesInto(pid int, w *traceeWalk, target string, obj int) bool {
	if !filepath.IsAbs(target) || fdServed(pid, obj) {
		return false
	}
	have, ok := fdObject(obj)
	if !ok {
		return false
	}
	w.toRoot()
	for _, c := range strings.Split(target, "/") {
		if c == "" {
			continue
		}
		fd, res := w.step(pid, c)
		if res != walkResolved {
			return false
		}
		w.push(fd)
	}
	named, ok := fdObject(w.top())
	return ok && named == have
}

// fdObject is the identity of the kernel-served object fd refers to. Only
// for a descriptor whose mount was checked: fstat on a FUSE file asks its
// server.
func fdObject(fd int) (mountedObject, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil {
		return mountedObject{}, false
	}
	mnt, ok := mountIDOf(os.Getpid(), fd)
	if !ok {
		return mountedObject{}, false
	}
	return mountedObject{dev: st.Dev, ino: st.Ino, mnt: uint64(mnt)}, true //nolint:gosec // G115: a mount id is not negative
}

// traceeWalk is a walk of the tracee's tree by descriptor: dirs[0] is its
// root, each later one a directory the walk entered. Every step looks a
// name up only in a directory this walk already found kernel-served, so a
// mount made on a path the walk has passed changes nothing it looks up.
type traceeWalk struct {
	dirs []int
}

// openTraceeWalk starts a walk at the root of view (cilock's root for "").
// A tracee's root link is pinned by pinKernelServed, which lands on it off
// the stop thread: the root may be a FUSE mount's (#24828).
func openTraceeWalk(pid int, view string) (*traceeWalk, walkResult) {
	if view != "" {
		// served first: an open that failed for want of a descriptor or a
		// landing slot (EMFILE, the thread bound) is no answer about the
		// root, and is never read as a name that does not exist.
		fd, ok, served := pinKernelServed(pid, view)
		switch {
		case served:
			return nil, walkUnnameable
		case !ok:
			return nil, walkFailed
		}
		return &traceeWalk{dirs: []int{fd}}, walkResolved
	}
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, walkFailed
	}
	if fdServed(pid, fd) {
		_ = unix.Close(fd)
		return nil, walkUnnameable
	}
	return &traceeWalk{dirs: []int{fd}}, walkResolved
}

func (w *traceeWalk) top() int { return w.dirs[len(w.dirs)-1] }

func (w *traceeWalk) push(fd int) { w.dirs = append(w.dirs, fd) }

// up is "..": back to the directory entered before this one (the root's
// parent is the root).
func (w *traceeWalk) up() {
	if len(w.dirs) > 1 {
		_ = unix.Close(w.top())
		w.dirs = w.dirs[:len(w.dirs)-1]
	}
}

// toRoot is an absolute symlink's restart.
func (w *traceeWalk) toRoot() {
	for len(w.dirs) > 1 {
		w.up()
	}
}

func (w *traceeWalk) close() {
	for _, fd := range w.dirs {
		_ = unix.Close(fd)
	}
	w.dirs = nil
}

// step opens name c in the current directory, O_PATH and without following
// a final link: the lookup is in the current directory's filesystem, which
// the walk found kernel-served. A mount at c is not landed on until the
// mount table says it is kernel-served: landing asks the mounted filesystem
// for the inode's security.capability when syscall auditing is on (#24676).
// A userspace-served mount ends the walk unnameable before anything looks
// at or below it (#15610).
func (w *traceeWalk) step(pid int, c string) (int, walkResult) {
	fd, err := openatNoXDev(w.top(), c)
	if crossing := errors.Is(err, unix.EXDEV); crossing || errors.Is(err, errNoOpenat2) {
		// A crossing the table cannot explain is served. Without openat2
		// c may be no mount at all, so only a mount the table puts there
		// stops the walk.
		if served, known := mountAt(pid, w.top(), c, crossing); served || (crossing && !known) {
			return -1, walkUnnameable
		}
		landing(c)
		fd, err = unix.Openat(w.top(), c, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) {
			return -1, walkFailed
		}
		return -1, walkUnnameable
	}
	if fdServed(pid, fd) {
		_ = unix.Close(fd)
		return -1, walkUnnameable
	}
	return fd, walkResolved
}

// fdServed reports whether fd's mount is userspace-served (or unknown), from
// this process's fdinfo and pid's mount table.
func fdServed(pid, fd int) bool {
	id, ok := mountIDOf(os.Getpid(), fd)
	return !ok || servedByMountID(pid, id)
}

// mountedObject is a file's identity together with the mount it was reached on.
type mountedObject struct {
	dev, ino, mnt uint64
}

// statMount stats path, following every link, and reports the object and its
// mount id; false when the kernel does not report the mount id.
func statMount(path string) (mountedObject, bool) {
	return statxMount(unix.AT_FDCWD, path, 0)
}

// statxMount is statMount of statx(dirfd, path, flags). statx reports the
// mount id only from Linux 5.8; before that (RHEL and Rocky Linux 8 run 4.18)
// the answer comes from statxMountByFD.
func statxMount(dirfd int, path string, flags int) (mountedObject, bool) {
	var st unix.Statx_t
	if err := unix.Statx(dirfd, path, flags, unix.STATX_INO|unix.STATX_MNT_ID, &st); err != nil ||
		st.Mask&unix.STATX_INO == 0 {
		return mountedObject{}, false
	}
	if st.Mask&unix.STATX_MNT_ID == 0 {
		return statxMountByFD(dirfd, path, flags)
	}
	return mountedObject{dev: unix.Mkdev(st.Dev_major, st.Dev_minor), ino: st.Ino, mnt: st.Mnt_id}, true
}

// statxMountByFD answers as statxMount does, from one O_PATH descriptor: the
// object from fstatx on it and the mount id from mountIDOfFD (the same
// mnt_id statx reports). Both come from the one open, so they describe the
// same object even if the name is replaced in between.
func statxMountByFD(dirfd int, path string, flags int) (mountedObject, bool) {
	fd := dirfd
	if path != "" || flags&unix.AT_EMPTY_PATH == 0 {
		oflags := unix.O_PATH | unix.O_CLOEXEC
		if flags&unix.AT_SYMLINK_NOFOLLOW != 0 {
			oflags |= unix.O_NOFOLLOW
		}
		var err error
		if fd, err = unix.Openat(dirfd, path, oflags, 0); err != nil {
			return mountedObject{}, false
		}
		defer func() { _ = unix.Close(fd) }()
	}
	var st unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, unix.STATX_INO, &st); err != nil || st.Mask&unix.STATX_INO == 0 {
		return mountedObject{}, false
	}
	mnt, ok := mountIDOfFD(fd)
	if !ok {
		return mountedObject{}, false
	}
	return mountedObject{dev: unix.Mkdev(st.Dev_major, st.Dev_minor), ino: st.Ino, mnt: mnt}, true
}

// mountIDOfFD is the mount id of the object fd refers to. name_to_handle_at
// reports it without /proc, but only on filesystems that export file handles
// (procfs does not). /proc/self/fdinfo has it for every fd, but once cilock
// marks itself non-dumpable (the key guard) its own /proc entries belong to
// root, so a non-root cilock cannot read them. Each covers the other's gap.
func mountIDOfFD(fd int) (uint64, bool) {
	if _, id, err := unix.NameToHandleAt(fd, "", unix.AT_EMPTY_PATH); err == nil && id >= 0 {
		return uint64(id), true
	}
	return fdinfoMountID(fd)
}

// fdinfoMountID reads the mnt_id line of /proc/self/fdinfo/<fd>.
func fdinfoMountID(fd int) (uint64, bool) {
	b, err := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "mnt_id:"); ok {
			id, err := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return id, err == nil
		}
	}
	return 0, false
}

// resolveName resolves path's parent for the tracee and keeps its last
// component; dir is the base for a relative path ("" for an absolute one).
// false means the parent runs through a procfs link whose target cannot be
// reliably named, and the returned path is the one the build gave.
func resolveName(pid int, view, dir, path string) (string, bool) {
	// A trailing slash ("dir/") names the same last component; without
	// trimming, Split would see no name and skip the walk.
	trimmed := strings.TrimRight(path, "/")
	if trimmed == "" && filepath.IsAbs(path) {
		return "/", true
	}
	parent, name := filepath.Split(trimmed)
	if name == "." || name == ".." {
		// A last "." or ".." is walked, never acted on by name: chmod of
		// "alias/." changes the directory alias resolves to, even with
		// AT_SYMLINK_NOFOLLOW, and a rename or unlink of it fails.
		switch real, w := resolveForTracee(pid, view, joinBase(dir, trimmed)); w {
		case walkResolved:
			return real, true
		case walkUnnameable:
			return path, false
		}
	} else if name != "" {
		switch real, w := resolveForTracee(pid, view, joinBase(dir, parent)); w {
		case walkResolved:
			return filepath.Join(real, name), true
		case walkUnnameable:
			return path, false
		}
	}
	switch {
	case dir == "" && hasDotDot(path):
		return path, true
	case dir == "":
		return filepath.Clean(path), true
	case hasDotDot(path):
		return strings.TrimSuffix(dir, "/") + "/" + path, true
	default:
		return filepath.Join(dir, path), true
	}
}

func joinBase(dir, p string) string {
	if dir == "" {
		return p
	}
	return dir + "/" + p
}

// traceeBase is the /proc link naming the directory a relative path is
// resolved against: the tracee's cwd for AT_FDCWD, else its dirfd.
func traceeBase(pid int, dirfd int32) string {
	if dirfd == unix.AT_FDCWD {
		return fmt.Sprintf("/proc/%d/cwd", pid)
	}
	return fmt.Sprintf("/proc/%d/fd/%d", pid, dirfd)
}

// maxTraceeLinks bounds the symlinks one resolution follows (the kernel's
// MAXSYMLINKS is 40).
const maxTraceeLinks = 40

// procfsKind is what procfsAt found a directory to be.
type procfsKind int

const (
	notProcfs   procfsKind = iota
	procfsOurs             // the procfs instance cilock's /proc is, wherever it is mounted
	procfsOther            // another procfs instance (its pids may be another namespace's), or unreadable
)

// procfsAt says whether dir is on procfs, by filesystem type rather than by
// path (the tracee can mount procfs anywhere), whether it is the instance
// cilock's /proc is (same device), and whether dir is that procfs's root
// (inode 1), the only directory with self and thread-self in it. A directory
// that cannot be inspected is procfsOther, so nothing is placed through it.
func procfsAt(dir int) (procfsKind, bool) {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(dir, &fs); err != nil {
		return procfsOther, false
	}
	if fs.Type != unix.PROC_SUPER_MAGIC {
		return notProcfs, false
	}
	var st, ours unix.Stat_t
	if unix.Fstat(dir, &st) != nil || unix.Stat("/proc", &ours) != nil || st.Dev != ours.Dev {
		return procfsOther, false
	}
	return procfsOurs, st.Ino == 1
}

// resolveForTracee resolves every symlink and `..` in the absolute path p as
// the kernel would for the tracee pid (a tid at a ptrace stop), and reports
// false when it cannot. It is filepath.EvalSymlinks with one difference that
// matters: the tracer reading /proc/self (or /proc/thread-self, or /dev/fd,
// which links to it) gets ITS OWN entry, so those components are resolved as
// the tracee's: /proc/self is its process (tgid), /proc/thread-self its
// thread. EvalSymlinks would sign /proc/self/cwd/a under cilock's cwd.
func resolveForTracee(pid int, view, p string) (string, walkResult) {
	dest, pin, w := walkTraceeName(pid, view, p, false)
	_ = pin // -1: not kept
	return dest, w
}

// walkTraceeName is resolveForTracee, and with keep it also returns an
// O_PATH descriptor of the object the walk resolved (the caller closes it):
// the walk checked that object's mount, and a name walked again afterwards
// may cross a mount made since.
func walkTraceeName(pid int, view, p string, keep bool) (string, int, walkResult) {
	dest, pin, w, _ := walkTraceeNameGone(pid, view, p, keep)
	return dest, pin, w
}

// walkTraceeNameGone is walkTraceeName, and gone tells a walkFailed that
// came from a component's lookup (ENOENT or ENOTDIR: the name is not there)
// from every other one (a relative name, a link loop, a link that cannot be
// read).
func walkTraceeNameGone(pid int, view, p string, keep bool) (dest string, pin int, res walkResult, gone bool) {
	if !filepath.IsAbs(p) {
		return "", -1, walkFailed, false
	}
	tid := strconv.Itoa(pid)
	self := ""
	selfID := func() string {
		if self == "" {
			self = tid
			if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil { //nolint:gosec // G304: a tracee's /proc status
				if tgid, err := getTgidFromStatus(status); err == nil && tgid > 0 {
					self = strconv.Itoa(tgid)
				}
			}
		}
		return self
	}
	w, res := openTraceeWalk(pid, view)
	if res != walkResolved {
		return "", -1, res, false
	}
	defer w.close()
	dest = "/"
	links := 0
	rest := p
	for rest != "" {
		var c string
		c, rest, _ = strings.Cut(rest, "/")
		switch c {
		case "", ".":
			continue
		case "..":
			dest = filepath.Dir(dest)
			w.up()
			continue
		}
		if c == "self" || c == "thread-self" {
			// Known by what the directory is, not by its name: procfs
			// mounted at /altproc has a self too.
			switch kind, root := procfsAt(w.top()); {
			case kind == procfsOther:
				return "", -1, walkUnnameable, false
			case kind == procfsOurs && root && c == "self":
				c = selfID()
			case kind == procfsOurs && root:
				c, rest = selfID(), "task/"+tid+"/"+rest
			}
		}
		next := filepath.Join(dest, c)
		// A lookup on a userspace-served mount is a request to its server,
		// which may be a tracee waiting for this thread (#15610): step stops
		// on it, and nothing below it is looked up.
		fd, res := w.step(pid, c)
		if res != walkResolved {
			return "", -1, res, res == walkFailed
		}
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil {
			_ = unix.Close(fd)
			return "", -1, walkFailed, false
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			w.push(fd)
			dest = next
			continue
		}
		if links++; links > maxTraceeLinks {
			_ = unix.Close(fd)
			return "", -1, walkFailed, false
		}
		target, err := readlinkFd(fd)
		_ = unix.Close(fd)
		if err != nil {
			return "", -1, walkFailed, false
		}
		switch kind, atRoot := procfsAt(w.top()); {
		case kind == procfsOther:
			return "", -1, walkUnnameable, false
		case kind == procfsOurs && filepath.IsAbs(target):
			// A procfs link with an absolute target is a magic link
			// (fd/N, cwd, root, exe, map_files/<range>, ...): the kernel
			// jumps to the object itself and the text is only a display
			// name. Believe it only when it still names that object, or
			// the op cannot be placed. Opening the link lands on the
			// object, so a descriptor's link is decided first, from the
			// fdinfo entry beside it in this very directory (#24814).
			// A cwd, root, exe or map_files link has no mount to read
			// before the landing, so every link here lands off the stop
			// thread (landOffThread, #24828). Residual, as
			// pinKernelServedIno names it: a sibling's dup2 onto the
			// number between the entry's read and the landing (one
			// syscall wide; the object is still decided by
			// magicLinkNamesInto before it is stat'ed).
			if fdLinkServedAt(pid, w.top(), c) {
				return "", -1, walkUnnameable, false
			}
			obj, err := landOffThread(pid, w.top(), c, landingKey(w.top(), c, target))
			if err != nil {
				return "", -1, walkUnnameable, false
			}
			// The walk is rebuilt on the object itself, checked by
			// identity, and carries on from there.
			ok := magicLinkNamesInto(pid, w, target, obj)
			_ = unix.Close(obj)
			if !ok {
				return "", -1, walkUnnameable, false
			}
			dest = filepath.Clean(target)
			continue
		case kind == procfsOurs && !atRoot:
			// Every symlink below procfs's root is a magic link, and one
			// whose object has no path reads as relative text: "pipe:[123]",
			// "socket:[...]", "anon_inode:[eventfd]", "net:[...]". Walked as
			// a name it fails, and the op would fall back to the lexical
			// /proc/<pid>/fd/N with nothing marking it unplaced (review
			// round 8 on #13474). Only the links at procfs's root (mounts ->
			// self/mounts, net -> self/net) are ordinary ones.
			return "", -1, walkUnnameable, false
		}
		if filepath.IsAbs(target) {
			dest = "/"
			w.toRoot()
		}
		rest = target + "/" + rest
	}
	if !keep {
		return dest, -1, walkResolved, false
	}
	pin, err := unix.FcntlInt(uintptr(w.top()), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return "", -1, walkUnnameable, false
	}
	return dest, pin, walkResolved, false
}

// readlinkFd reads the target of the symlink an O_PATH, no-follow descriptor
// refers to (readlinkat with an empty name).
func readlinkFd(fd int) (string, error) {
	for n := 256; ; n *= 2 {
		buf := make([]byte, n)
		m, err := unix.Readlinkat(fd, "", buf)
		if err != nil {
			return "", err
		}
		if m < n {
			return string(buf[:m]), nil
		}
	}
}

// readAtPath reads a path argument from the tracee and resolves it. ok is
// false only when there is nothing to record: the argument could not be read
// (counted as a lost stop), or it is empty without AT_EMPTY_PATH, which the
// kernel refuses with ENOENT.
func (p *ptraceContext) readAtPath(pid int, dirfd int32, addr uintptr, emptyPath bool, resolve atResolver) (string, bool) {
	path, err := p.readSyscallReg(pid, addr, MAX_PATH_LEN)
	if err != nil {
		p.syscallStopsLost++
		return "", false
	}
	if path == "" && !emptyPath {
		return "", false
	}
	return p.atPathResolved(pid, dirfd, path, emptyPath, resolve)
}

// atPathResolved resolves path and records the op under the name the build
// gave when the tracee's cwd or dirfd could not be read. That record cannot
// be placed, so it is counted as a lost stop: the trace's coverage then says
// it is incomplete instead of a relative path passing for a resolved one.
func (p *ptraceContext) atPathResolved(pid int, dirfd int32, path string, emptyPath bool, resolve atResolver) (string, bool) {
	resolved, ok := resolve(pid, dirfd, path, emptyPath)
	if !ok {
		p.syscallStopsLost++
		if resolved == "" {
			return "", false
		}
	}
	return resolved, true
}

func (p *ptraceContext) recordRename(pid int, oldDirfd int32, oldAddr uintptr, newDirfd int32, newAddr uintptr) {
	oldPath, ok1 := p.readAtPath(pid, oldDirfd, oldAddr, false, p.walkAtPath)
	rawNew, err := p.readSyscallReg(pid, newAddr, MAX_PATH_LEN)
	if err != nil || rawNew == "" {
		p.syscallStopsLost++
		return
	}
	newPath, ok2 := p.atPathResolved(pid, newDirfd, rawNew, false, p.walkAtPath)
	if !ok1 || !ok2 {
		return
	}
	// Recorded at the exit stop (handlePathOpExit), once the kernel has said
	// whether it happened and the destination can be checked against the
	// source (#13423).
	p.keepRename(pid, oldPath, newDirfd, rawNew, newPath)
}

// recordLink keeps a hard link's new name until its exit stop, where a link
// the kernel made becomes a write of that name: the build put content there,
// and the product is hashed from what survives, as a rename destination's is.
func (p *ptraceContext) recordLink(pid int, newDirfd int32, newAddr uintptr) {
	rawNew, err := p.readSyscallReg(pid, newAddr, MAX_PATH_LEN)
	if err != nil || rawNew == "" {
		p.syscallStopsLost++
		return
	}
	newPath, ok := p.atPathResolved(pid, newDirfd, rawNew, false, p.walkAtPath)
	if !ok {
		return
	}
	p.keepPathOp(pid, pendingPathOp{syscall: "link", absNew: newPath, rawNew: rawNew, newDirFD: newDirfd})
}

func (p *ptraceContext) recordDelete(pid int, dirfd int32, addr uintptr) {
	path, ok := p.readAtPath(pid, dirfd, addr, false, p.walkAtPath)
	if !ok {
		return
	}
	// Recorded at the exit stop (handlePathOpExit), once the kernel has said
	// whether it happened (#13423).
	p.keepDelete(pid, path)
}

// recordMkdir keeps a mkdir or mkdirat's name until its exit stop, where
// recordDirCreate files the directory it made.
func (p *ptraceContext) recordMkdir(pid int, dirfd int32, addr uintptr) {
	path, ok := p.readAtPath(pid, dirfd, addr, false, p.walkAtPath)
	if !ok {
		return
	}
	p.keepPathOp(pid, pendingPathOp{syscall: "mkdir", absOld: path})
}

func (p *ptraceContext) recordPermChange(pid int, path string, mode uint32) {
	procInfo := p.getProcInfo(pid)
	p.ensureFileOps(procInfo)
	procInfo.FileOps.PermChanges = append(procInfo.FileOps.PermChanges, FilePermChange{
		Path:      path,
		Mode:      mode,
		SetExec:   mode&0o111 != 0, // any execute bit set
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	})
}

// resolveFD resolves a file descriptor to a path via /proc/pid/fd/N.
func (p *ptraceContext) resolveFD(pid, fd int) string {
	link := fmt.Sprintf("/proc/%d/fd/%d", pid, fd)
	target, err := procReadlink(link)
	if err != nil {
		return ""
	}
	return target
}

// parseSockaddr reads a sockaddr struct from the traced process memory and
// extracts the address family, IP/path, and port.
func (p *ptraceContext) parseSockaddr(pid int, addrPtr uintptr, addrLen uintptr, syscallName string) (*NetworkConnection, error) {
	size := int(addrLen) //nolint:gosec // kernel sockaddr length, bounded by the check below
	if size < 2 || size > 128 {
		return nil, fmt.Errorf("sockaddr size %d out of range", size)
	}

	data := make([]byte, size)
	localIov := unix.Iovec{
		Base: &data[0],
		Len:  getNativeUint(size),
	}
	remoteIov := unix.RemoteIovec{
		Base: addrPtr,
		Len:  size,
	}

	_, err := unix.ProcessVMReadv(pid, []unix.Iovec{localIov}, []unix.RemoteIovec{remoteIov}, 0)
	if err != nil {
		return nil, fmt.Errorf("ProcessVMReadv for sockaddr: %w", err)
	}

	family := binary.LittleEndian.Uint16(data[0:2])

	conn := &NetworkConnection{
		Syscall:   syscallName,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}

	switch family {
	case unix.AF_INET:
		if size < 8 {
			return nil, fmt.Errorf("AF_INET sockaddr too short: %d", size)
		}
		port := binary.BigEndian.Uint16(data[2:4])
		ip := net.IPv4(data[4], data[5], data[6], data[7])
		conn.Family = FamilyIPv4
		conn.Address = ip.String()
		conn.Port = int(port)

	case unix.AF_INET6:
		if size < 28 {
			return nil, fmt.Errorf("AF_INET6 sockaddr too short: %d", size)
		}
		port := binary.BigEndian.Uint16(data[2:4])
		ip := net.IP(data[8:24])
		conn.Family = FamilyIPv6
		conn.Address = ip.String()
		conn.Port = int(port)

	case unix.AF_UNIX:
		// Path starts at offset 2, null-terminated
		pathEnd := bytes.IndexByte(data[2:], 0)
		if pathEnd < 0 {
			pathEnd = len(data) - 2
		}
		conn.Family = FamilyUnix
		conn.Address = string(data[2 : 2+pathEnd])

	default:
		// socketFamilyName, not a bare "AF_%d": a domain the kernel names and
		// this vocabulary classifies (AF_NETLINK, AF_VSOCK) must arrive at the
		// consumer under that name. A numeric fallback is unclassifiable, and
		// an unclassifiable family conservatively breaks hermeticity — correct
		// for a domain nobody can vouch for, but wrong for AF_NETLINK, which
		// appears on every Linux build and reaches only the local kernel.
		conn.Family = socketFamilyName(int(family))
		conn.Address = fmt.Sprintf("raw:%x", data)
	}

	return conn, nil
}

func socketFamilyName(family int) string {
	switch family {
	case unix.AF_INET:
		return FamilyIPv4
	case unix.AF_INET6:
		return FamilyIPv6
	case unix.AF_UNIX:
		return FamilyUnix
	case unix.AF_UNSPEC:
		// connect() with an AF_UNSPEC sockaddr is the DISCONNECT idiom — it
		// dissolves a connected UDP socket's association, and glibc's resolver
		// uses it. It reaches nothing, so it maps to FamilyUnspecified
		// (classed non-remote) rather than to the numeric fallback. Left as
		// "AF_0" it would be unclassified, a consumer would conservatively
		// count it, and every build that resolves a hostname would go
		// non-hermetic.
		//
		// The contract this name rests on is that the CALLER read the domain.
		// ptrace honours it: parseSockaddr takes sa_family out of the tracee's
		// own memory and errors when it cannot, and that error path records
		// FamilyNotObservable instead. The eBPF connect decoder cannot yet —
		// see parseSockaddrEBPF, which documents the gap and why it is not
		// closable from Go.
		return FamilyUnspecified
	case unix.AF_NETLINK:
		return FamilyNetlink
	case unix.AF_PACKET:
		return FamilyPacket
	case unix.AF_VSOCK:
		// Remote-capable: a guest reaches its hypervisor host over AF_VSOCK.
		// Naming it keeps it out of the numeric fallback, where it was
		// unclassifiable and cilock's egress filter dropped it.
		return FamilyVSock
	default:
		// A domain this vocabulary has no name for. It stays numeric ON
		// PURPOSE: the predicate reports what the kernel said, and a consumer
		// reading a family it cannot classify must treat it as possible egress
		// rather than invent a classification here.
		return fmt.Sprintf("AF_%d", family)
	}
}

func socketTypeName(sockType int) string {
	// Mask off SOCK_NONBLOCK and SOCK_CLOEXEC flags
	base := sockType & 0xf
	switch base {
	case unix.SOCK_STREAM:
		return "SOCK_STREAM"
	case unix.SOCK_DGRAM:
		return "SOCK_DGRAM"
	case unix.SOCK_RAW:
		return "SOCK_RAW"
	case unix.SOCK_SEQPACKET:
		return "SOCK_SEQPACKET"
	default:
		return fmt.Sprintf("SOCK_%d", base)
	}
}

// getProcInfo returns the record of the process pid belongs to: a thread's
// activity is its thread group's.
func (ctx *ptraceContext) getProcInfo(pid int) *ProcessInfo {
	if tgid, ok := ctx.threadGroup[pid]; ok {
		pid = tgid
	}
	procInfo, ok := ctx.processes[pid]
	if !ok {
		procInfo = &ProcessInfo{
			ProcessID:   pid,
			OpenedFiles: make(map[string]cryptoutil.DigestSet),
		}

		ctx.processes[pid] = procInfo
	}

	return procInfo
}

func (ctx *ptraceContext) procInfoArray() []ProcessInfo {
	processes := make([]ProcessInfo, 0, len(ctx.processes)+len(ctx.replaced))
	for _, procInfo := range ctx.processes {
		processes = append(processes, *procInfo)
	}
	for _, procInfo := range ctx.replaced {
		processes = append(processes, *procInfo)
	}

	return processes
}

func (ctx *ptraceContext) readSyscallReg(pid int, addr uintptr, n int) (string, error) {
	data := make([]byte, n)
	localIov := unix.Iovec{
		Base: &data[0],
		Len:  getNativeUint(n),
	}

	removeIov := unix.RemoteIovec{
		Base: addr,
		Len:  n,
	}

	// ProcessVMReadv is much faster than PtracePeekData since it doesn't route the data through kernel space,
	// but there may be times where this doesn't work.  We may want to fall back to PtracePeekData if this fails
	numBytes, err := unix.ProcessVMReadv(pid, []unix.Iovec{localIov}, []unix.RemoteIovec{removeIov}, 0)
	if err != nil {
		return "", err
	}

	if numBytes == 0 {
		return "", nil
	}

	// don't want to use cgo... look for the first 0 byte for the end of the c string
	size := bytes.IndexByte(data, 0)
	if size < 0 {
		// No null terminator found; use the full buffer.
		size = numBytes
	}
	// sanitizePath ensures the returned string round-trips losslessly
	// through JSON even when the kernel handed us non-UTF-8 path bytes.
	// Valid-UTF-8 paths (the 99.99% case) are returned unchanged, so the
	// wire format is unchanged for normal builds. See path_encoding.go
	// and issue #164.
	return sanitizePath(data[:size]), nil
}

func cleanString(s string) string {
	return strings.TrimSpace(strings.ReplaceAll(s, "\x00", " "))
}

// recordExitStatus files a reaped tid's terminal status on its process record
// the way the trace loop does: the leader's exit code, 128 + signal for a
// signal death (a survivor killed at the command's exit records 137).
func (p *ptraceContext) recordExitStatus(tid int, status unix.WaitStatus) {
	if p.processes == nil || !p.isThreadGroupLeader(tid) {
		return // no records to file it on (a bare context in a unit test)
	}
	switch {
	case status.Exited():
		p.getProcInfo(tid).ExitCode = status.ExitStatus()
	case status.Signaled():
		p.getProcInfo(tid).ExitCode = 128 + int(status.Signal())
	}
}

func (p *ptraceContext) markReaped(tid int) {
	delete(p.awaitingExit, tid)
	delete(p.brokeredExit, tid)
	// The number is free from here: a close in its name read past the fence
	// of the wait that took this report may be a later holder's.
	p.closeRecord.noteFreed(tid, p.reportFence)
	// Before the id is forgotten: a task gone inside a clone is counted.
	p.resolveCloneInFlight(tid)
	if p.reaped == nil {
		p.reaped = make(map[int]bool)
	}
	p.reaped[tid] = true
	p.flushPendingWrite(tid)
	if p.isThreadGroupLeader(tid) {
		p.releaseProcessLookups(tid)
	}
	// The id is free for reuse; a new task under it is looked up afresh.
	delete(p.threadGroup, tid)
	delete(p.inSyscall, tid)
	delete(p.syscallExitRecords, tid)
	delete(p.foreignInSyscall, tid)
	delete(p.fdMutations, tid)
	delete(p.fdMutationsResumed, tid)
	delete(p.pendingPathOps, tid)
	p.dropPendingLookups(tid)
	delete(p.attachStopTaken, tid)
	delete(p.ioUringSkipped, tid)
	delete(p.openat2Skipped, tid)
	p.resolvePassInFlight(tid)
	p.vmTargetReaped(tid)
}

// resumeSignal is the signal a stopped tracee is resumed with. Only a
// signal-delivery-stop carries a signal of the program's, and it is passed on
// unchanged: swallowing it would change what the program does. Every other
// stop is resumed with none:
//
//   - a syscall-stop (SIGTRAP|0x80 under PTRACE_O_TRACESYSGOOD): the kernel
//     sends a nonzero resume signal to the tracee (ptrace_report_syscall), so
//     anything but 0 would be a signal the tracer invented;
//   - a PTRACE_EVENT stop (fork, vfork, clone, exec, exit): the kernel drops
//     the resume signal (ptrace_event ignores ptrace_notify's result), so 0
//     says what happens;
//   - the attach SIGSTOP of an auto-attached tid (attachStop): the kernel's,
//     queued for the tracer, never the program's (#15606).
func (p *ptraceContext) resumeSignal(tid int, status unix.WaitStatus) int {
	if !status.Stopped() {
		return 0
	}
	sig := status.StopSignal()
	switch {
	case sig == unix.SIGTRAP|unix.PTRACE_EVENT_STOP:
		return 0
	case sig == unix.SIGTRAP && status.TrapCause() > 0:
		return 0
	case sig == unix.SIGSTOP && p.attachStop(tid):
		return 0
	}
	return int(sig)
}

// attachStop reports whether a SIGSTOP stop of tid is the SIGSTOP the kernel
// queued when it auto-attached tid (PTRACE_O_TRACEFORK, TRACEVFORK,
// TRACECLONE without PTRACE_SEIZE: ptrace_init_task adds SIGSTOP to the new
// task's pending set, with no siginfo). That signal is the tracer's, never the
// program's, and must not be delivered: delivered, it stops the tid's whole
// thread group and tells its real parent so (CLD_STOPPED, waitpid
// WUNTRACED), for a child nobody stopped (#15606).
//
// The stop is the attach SIGSTOP when it is a signal-delivery-stop (a
// group-stop has no siginfo: PTRACE_GETSIGINFO fails) whose siginfo names no
// sender (SI_USER from pid 0: a signal with no queued siginfo), and tid has not
// had one swallowed already. A SIGSTOP the program sent carries its sender's
// pid. One the program sent while the attach SIGSTOP was still pending merged
// with it (standard signals do not queue) and cannot be told apart.
func (p *ptraceContext) attachStop(tid int) bool {
	if tid == p.parentPid || p.attachStopTaken[tid] {
		return false
	}
	info := p.stopSiginfo
	if info == nil {
		info = ptraceStopSiginfo
	}
	code, sender, ok := info(tid)
	if !ok || code != siUser || sender != 0 {
		return false
	}
	if p.attachStopTaken == nil {
		p.attachStopTaken = make(map[int]bool)
	}
	p.attachStopTaken[tid] = true
	return true
}

// siUser is SI_USER, the si_code of a signal sent by kill(2) or with no
// queued siginfo.
const siUser = 0

// ptraceStopSiginfo reads the siginfo of tid's signal-delivery-stop: its
// si_code and, for SI_USER and SI_TKILL, the sender's pid. ok is false when
// there is none (a group-stop, or the tid is gone).
func ptraceStopSiginfo(tid int) (code, sender int32, ok bool) {
	var raw [128]byte
	if _, _, errno := unix.Syscall6(unix.SYS_PTRACE, unix.PTRACE_GETSIGINFO, uintptr(tid), 0,
		uintptr(unsafe.Pointer(&raw[0])), 0, 0); errno != 0 {
		return 0, 0, false
	}
	code = int32(binary.NativeEndian.Uint32(raw[8:])) //nolint:gosec // G115: si_code is an int
	// The union after si_signo, si_errno and si_code is pointer-aligned.
	off := 12
	if unsafe.Sizeof(uintptr(0)) == 8 {
		off = 16
	}
	sender = int32(binary.NativeEndian.Uint32(raw[off:])) //nolint:gosec // G115: si_pid is a pid_t
	return code, sender, true
}

// noteThreadGroup records, at a tid's first report, the thread group it
// belongs to. The tid is stopped or exiting, so /proc/<tid>/status is still
// there. A tid whose group cannot be read is taken as its own process, which
// is what every record was before threads were folded in.
func (p *ptraceContext) noteThreadGroup(tid int) {
	if _, ok := p.threadGroup[tid]; ok {
		return
	}
	if p.threadGroup == nil {
		p.threadGroup = make(map[int]int)
	}
	tgid := tid
	if status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid)); err == nil { //nolint:gosec // G304: a tracee's /proc status
		if v, err := getTgidFromStatus(status); err == nil && v > 0 {
			tgid = v
		}
	}
	p.threadGroup[tid] = tgid
}

// isThreadGroupLeader reports whether tid is its process's leader, so its
// exit is the process's. A non-leader thread's exit is not.
func (p *ptraceContext) isThreadGroupLeader(tid int) bool {
	tgid, ok := p.threadGroup[tid]
	return !ok || tgid == tid
}

// ptraceLoopFault, when set, runs after every wait in runTrace's loop with the
// pid that wait reported and the pids the trace has recorded, and an error it
// returns ends the trace there, leaving the reported pid in its stop. It is nil
// in production; tests use it to fail a trace after its options are installed
// and its tracees are running.
var ptraceLoopFault func(reported int, known []int) error

// tracedPids returns the root and every pid the trace has a record for.
func (p *ptraceContext) tracedPids() []int {
	pids := []int{p.parentPid}
	for pid := range p.processes {
		if pid != p.parentPid {
			pids = append(pids, pid)
		}
	}
	return pids
}

// killTracees SIGKILLs everything the trace still holds, so no tracee is left
// in ptrace-stop when runTrace fails: the root's process group (runCmd makes
// the root a group leader), the root itself, and every tid the trace recorded
// and has not reaped. An unreaped tracee's id cannot have been reused, so this
// never signals a stranger. Kill errors are ignored: ESRCH means the target is
// already gone.
//
// Killing is not the end of it. With PTRACE_O_TRACEEXIT a killed tracee stops
// at PTRACE_EVENT_EXIT, which do_exit reaches BEFORE it closes the task's
// files, so it keeps the command's stdout pipe open until the tracer resumes
// it; and a dead tracee that is not cilock's own child stays a zombie until the
// tracer reaps it. So the kill is followed by a drain (drainTracees).
func (p *ptraceContext) killTracees() {
	_ = unix.Kill(-p.parentPid, unix.SIGKILL)
	_ = unix.Kill(p.parentPid, unix.SIGKILL)
	// Recorded tids, and every tid the loop saw even if it never recorded
	// it: a descendant in another session escapes the group kill, and one
	// left at a consumed stop is never reported again.
	for _, tids := range []map[int]bool{p.seen, p.processTids()} {
		for tid := range tids {
			if !p.reaped[tid] {
				_ = unix.Kill(tid, unix.SIGKILL)
			}
		}
	}
	p.drainTracees(time.Now().Add(tracerDrainBound))
}

// killSurvivors kills every tracee still running after the command exited,
// waits for each to die, and returns how many processes that was.
//
// A survivor (a backgrounded child, a setsid daemon, a Gradle daemon) would
// otherwise sit in its next ptrace stop until cilock exits and then run on
// untraced, acting after the evidence was signed. Everything it did up to now
// is in the trace. (A seccomp filter would make it worse, since a filtered
// syscall fails with ENOSYS once no tracer is attached; the ptrace backend
// installs none today, and the wire value TraceBackendPtrace keeps its
// "+seccomp" spelling only for compatibility.)
//
// The survivors are the tracees the loop has seen and not reaped, and then
// every task the kernel still lists as traced by this thread. The kernel's
// list is the authority: SIGKILL takes a tracee out of its ptrace stop, so a
// fork event pending when the kill lands is never reported, and the child
// (attached at fork, before that event) would be named nowhere else. So once
// every known tid is dead, /proc is asked again, until it names none. No id
// here can have been reused: an unreaped tracee keeps its id, and a task
// traced by this thread is by definition one of the command's. It waits on
// those tids only, never on any child, so a child another attestor is running
// is not reaped from under it. It runs on the tracer thread (pinTracerThread).
func (p *ptraceContext) killSurvivors(deadline time.Time) uint64 {
	// The loop returned at the root's exit report, possibly with reports it
	// had already taken from the kernel still queued. An exit among them is
	// a tid already reaped: a wait would answer ECHILD, which is not a sign
	// of life.
	for _, r := range p.stopQueue[p.stopHead:] {
		if r.status.Exited() || r.status.Signaled() {
			p.recordExitStatus(r.pid, r.status)
			p.reportFence = r.fence
			p.markReaped(r.pid)
		}
	}
	p.stopQueue, p.stopHead = p.stopQueue[:0], 0

	tracer := unix.Gettid()
	pending := map[int]bool{} // killed, death not yet observed
	groupOf := map[int]int{}  // every tid killed here -> its process
	procs := map[int]bool{}   // every process killed here
	var names []string
	adopt := func(tid int) {
		if pending[tid] {
			return
		}
		pending[tid] = true
		p.noteThreadGroup(tid)
		tg := p.threadGroupOf(tid)
		groupOf[tid] = tg
		if !procs[tg] {
			procs[tg] = true
			// Named before the kill, while /proc still describes it.
			names = append(names, describeSurvivor(tg))
		}
		_ = unix.Kill(tid, unix.SIGKILL)
	}
	for tid := range p.seen {
		if !p.reaped[tid] && tid != p.parentPid {
			adopt(tid)
		}
	}
	unconfirmed := map[int]bool{} // tids whose death was never observed
	settled := false              // the kernel named no tracee left
	for time.Now().Before(deadline) {
		if len(pending) == 0 {
			found, err := traceesOf(tracer)
			if err != nil {
				log.Debugf("(tracing) listing this thread's tracees: %v", err)
				break
			}
			fresh := 0
			for _, tid := range found {
				if !pending[tid] {
					adopt(tid)
					fresh++
				}
			}
			if fresh == 0 {
				settled = true
				break
			}
		}
		progressed := false
		for tid := range pending {
			var status unix.WaitStatus
			got, err := p.wait4(tid, &status, unix.WALL|unix.WNOHANG)
			p.reportFence = p.lastWaitFence
			switch {
			case errors.Is(err, unix.EINTR), err == nil && got == 0:
				continue
			case err != nil:
				// ECHILD: no longer ours to wait for, so its death is
				// not confirmed.
				unconfirmed[tid] = true
				delete(pending, tid)
				continue
			}
			progressed = true
			if !status.Stopped() {
				p.recordExitStatus(tid, status)
				p.markReaped(tid)
				delete(pending, tid)
				continue
			}
			switch status.TrapCause() {
			case unix.PTRACE_EVENT_FORK, unix.PTRACE_EVENT_VFORK, unix.PTRACE_EVENT_CLONE:
				// The fast path; a child whose event is lost (or whose
				// message cannot be read) is found by the next listing.
				if msg, err := unix.PtraceGetEventMsg(tid); err == nil && msg != 0 {
					adopt(int(msg)) //nolint:gosec // G115: a tid fits in int
				}
			}
			_ = unix.Kill(tid, unix.SIGKILL)
			_ = unix.PtraceCont(tid, 0)
		}
		if !progressed {
			time.Sleep(time.Millisecond)
		}
	}
	for tid := range pending { // the deadline passed with these still waited for
		unconfirmed[tid] = true
	}
	// Every unconfirmed tid was adopted, so its process is in procs, and
	// killed + alive is exactly the processes this kill named.
	alive := map[int]bool{}
	for tid := range unconfirmed {
		alive[groupOf[tid]] = true
	}
	var killed uint64
	for pid := range procs {
		if !alive[pid] {
			killed++
		}
	}
	// The kernel was never seen to name no tracee (the listing failed, or
	// the deadline came first): there may be one this kill never reached.
	var unlisted uint64
	if !settled {
		unlisted = 1
	}
	if len(procs) == 0 && unlisted == 0 {
		return 0
	}
	sort.Strings(names)
	fmt.Fprintf(os.Stderr, "cilock-trace: killed %d process(es) the traced command left running, so none acts after "+
		"the trace (diagnostics.ptraceDescendantsKilled): %s\n", killed, strings.Join(names, "; "))
	if len(alive) > 0 {
		pids := make([]int, 0, len(alive))
		for pid := range alive {
			pids = append(pids, pid)
		}
		sort.Ints(pids)
		fmt.Fprintf(os.Stderr, "cilock-trace: %d process(es) could not be confirmed dead after the kill (pids %v); "+
			"recorded as coverage gap %q\n", len(alive), pids, GapDescendantsUnconfirmed)
	}
	if unlisted > 0 {
		fmt.Fprintf(os.Stderr, "cilock-trace: could not confirm that no process the command left running remains traced; "+
			"recorded as coverage gap %q\n", GapDescendantsUnconfirmed)
	}
	p.survivorsUnconfirmed = uint64(len(alive)) + unlisted
	return killed
}

// traceesOf lists every task /proc shows whose tracer is the thread tracer.
// It reads each process's leader first and lists the threads of only those
// it traces: every thread a tracee starts is traced from its clone, and a
// leader stays traced until the tracer reaps it, after its threads. That is
// one read per process, not per thread (1,202 against 7,015 on a loaded
// 64-CPU worker). A process that exits mid-listing is skipped: it is no
// longer a tracee.
func traceesOf(tracer int) ([]int, error) {
	procs, err := os.ReadDir(procRoot)
	if err != nil {
		return nil, err
	}
	var tids []int
	for _, pe := range procs {
		if _, err := strconv.Atoi(pe.Name()); err != nil {
			continue
		}
		dir := filepath.Join(procRoot, pe.Name())
		t, err := statusTracer(filepath.Join(dir, "status"))
		switch {
		case procGone(err):
			continue
		case err != nil:
			return nil, err
		case t != tracer:
			continue
		}
		tasks, err := os.ReadDir(filepath.Join(dir, "task"))
		switch {
		case procGone(err):
			continue
		case err != nil:
			return nil, err
		}
		for _, te := range tasks {
			tid, err := strconv.Atoi(te.Name())
			if err != nil {
				continue
			}
			t, err := statusTracer(filepath.Join(dir, "task", te.Name(), "status"))
			switch {
			case procGone(err):
			case err != nil:
				return nil, err
			case t == tracer:
				tids = append(tids, tid)
			}
		}
	}
	return tids, nil
}

// procRoot is the process table traceesOf reads; tests point it elsewhere.
var procRoot = "/proc"

// procGone reports whether err, from reading a /proc entry, means only that
// the process or thread has exited. Any other error leaves the entry unread.
func procGone(err error) bool {
	return err != nil && (errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ESRCH))
}

// statusTracer is the TracerPid in a /proc status file, 0 when untraced.
func statusTracer(path string) (int, error) {
	status, err := os.ReadFile(path) //nolint:gosec // G304: a /proc status file
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "TracerPid:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, fmt.Errorf("%s: no TracerPid line", path)
}

// describeSurvivor names a process for the kill notice: pid, comm, and its
// command line cut to 80 bytes.
func describeSurvivor(pid int) string {
	comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))       //nolint:gosec // G304: a tracee's /proc entry
	cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid)) //nolint:gosec // G304: a tracee's /proc entry
	cl := procCmdline(string(cmdline))
	if len(cl) > 80 {
		cl = cl[:80] + "..."
	}
	return fmt.Sprintf("pid %d %s (%s)", pid, cleanString(string(comm)), cl)
}

// threadGroupOf is the process tid belongs to, or tid itself when unknown.
func (p *ptraceContext) threadGroupOf(tid int) int {
	if tg, ok := p.threadGroup[tid]; ok {
		return tg
	}
	return tid
}

func (p *ptraceContext) markSeen(tid int) {
	if p.seen == nil {
		p.seen = make(map[int]bool)
	}
	if !p.seen[tid] {
		// The task exists, so every close a previous holder of its number
		// queued is at or below the fence read now.
		p.closeRecord.noteSeen(tid)
	}
	p.seen[tid] = true
}

func (p *ptraceContext) processTids() map[int]bool {
	tids := make(map[int]bool, len(p.processes))
	for tid := range p.processes {
		tids[tid] = true
	}
	return tids
}

// tracerDrainBound caps drainTracees. A killed tracee reports within
// milliseconds; the bound exists so the cleanup of a failed trace can never
// itself become a hang.
const tracerDrainBound = 5 * time.Second

// drainTracees reaps the tracees killTracees killed, resuming any that reports
// a stop (its PTRACE_EVENT_EXIT stop, or the first stop of a tid forked during
// the kill, which is killed too) so it can finish dying. It runs until there
// is nothing left to wait for (ECHILD) or the deadline, never merely until the
// tids it knows are gone: a tid forked while the kill was in flight is known
// to no one until it reports. Reaping the root here leaves runCmd's c.Wait()
// to find it gone, exactly as after a normal trace, whose loop reaps the root
// too. Like that loop it waits on any child: the only children cilock has
// during a trace are the command and, through ptrace, its descendants.
func (p *ptraceContext) drainTracees(deadline time.Time) {
	for time.Now().Before(deadline) {
		var status unix.WaitStatus
		pid, err := p.wait4(-1, &status, unix.WALL|unix.WNOHANG)
		p.reportFence = p.lastWaitFence
		switch {
		case errors.Is(err, unix.EINTR):
			continue
		case err != nil:
			return // ECHILD: nothing traced or unreaped remains
		case pid == 0:
			time.Sleep(time.Millisecond)
			continue
		}
		if status.Stopped() {
			// A stop reported after the kill: EVENT_EXIT, or a tid that
			// was forked while the kill was in flight. Kill it (a no-op
			// for one already dying) and let it run to its death.
			_ = unix.Kill(pid, unix.SIGKILL)
			_ = unix.PtraceCont(pid, 0)
			continue
		}
		// Exited or signalled: reaped.
		p.markReaped(pid)
	}
}

// tracerPidOf returns the TracerPid in /proc/<pid>/status, or -1 when it
// cannot be read, which never equals a tid.
func tracerPidOf(pid int) int {
	status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)) //nolint:gosec // G304: reading /proc/<pid>/status
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "TracerPid:"); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
				return n
			}
		}
	}
	return -1
}

// getTgidFromStatus reads the "Tgid:" line of a /proc/<tid>/status file.
func getTgidFromStatus(status []byte) (int, error) {
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "Tgid:"); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, fmt.Errorf("no Tgid line in status")
}

func getPPIDFromStatus(status []byte) (int, error) {
	statusStr := string(status)
	lines := strings.Split(statusStr, "\n")
	for _, line := range lines {
		if strings.Contains(line, "PPid:") {
			parts := strings.Split(line, ":")
			if len(parts) < 2 {
				continue
			}
			ppid := strings.TrimSpace(parts[1])
			return strconv.Atoi(ppid)
		}
	}

	return 0, fmt.Errorf("PPid not found in status")
}

func getSpecBypassIsVulnFromStatus(status []byte) bool {
	statusStr := string(status)
	lines := strings.Split(statusStr, "\n")
	for _, line := range lines {
		if strings.Contains(line, "Speculation_Store_Bypass:") {
			parts := strings.Split(line, ":")
			if len(parts) < 2 {
				continue
			}
			isVuln := strings.TrimSpace(parts[1])
			if strings.Contains(isVuln, "vulnerable") {
				return true
			}
		}
	}

	return false
}

// extractTLSSNI reads the write buffer from the traced process and parses
// the TLS ClientHello to extract the Server Name Indication (SNI) hostname.
// The SNI is plaintext in the ClientHello — no decryption needed.
//
// TLS record layout:
//
//	[0]     ContentType (0x16 = Handshake)
//	[1:3]   Version
//	[3:5]   Length
//	[5]     HandshakeType (0x01 = ClientHello)
//	[6:9]   Handshake length
//	[9:11]  ClientHello version
//	[11:43] Random (32 bytes)
//	[43]    SessionID length → skip SessionID
//	...     CipherSuites length → skip
//	...     Compression length → skip
//	...     Extensions length
//	...     Extensions: look for type 0x0000 (SNI)
//
//nolint:gocognit,gocyclo,funlen // byte-level TLS ClientHello parse with bounds checks at every step
func (p *ptraceContext) extractTLSSNI(pid int, bufPtr uintptr, bufLen int) string {
	// Read up to 512 bytes — SNI is always in the first few hundred bytes
	readLen := bufLen
	if readLen > 512 {
		readLen = 512
	}
	if readLen < 43 {
		return "" // too short for a ClientHello
	}

	data := make([]byte, readLen)
	localIov := unix.Iovec{Base: &data[0], Len: getNativeUint(readLen)}
	remoteIov := unix.RemoteIovec{Base: bufPtr, Len: readLen}

	_, err := unix.ProcessVMReadv(pid, []unix.Iovec{localIov}, []unix.RemoteIovec{remoteIov}, 0)
	if err != nil {
		return ""
	}

	// Verify TLS record header
	if data[0] != 0x16 { // not a Handshake record
		return ""
	}
	// recordLen := int(binary.BigEndian.Uint16(data[3:5]))

	// Verify ClientHello
	if len(data) < 6 || data[5] != 0x01 {
		return ""
	}

	// Skip: handshake header (4 bytes) + client version (2) + random (32) = offset 43
	pos := 43
	if pos >= readLen {
		return ""
	}

	// Session ID
	sessionIDLen := int(data[pos])
	pos += 1 + sessionIDLen
	if pos+2 > readLen {
		return ""
	}

	// Cipher suites
	cipherSuitesLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2 + cipherSuitesLen
	if pos+1 > readLen {
		return ""
	}

	// Compression methods
	compressionLen := int(data[pos])
	pos += 1 + compressionLen
	if pos+2 > readLen {
		return ""
	}

	// Extensions
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	extensionsEnd := pos + extensionsLen
	if extensionsEnd > readLen {
		extensionsEnd = readLen
	}

	// Walk extensions looking for SNI (type 0x0000)
	for pos+4 <= extensionsEnd {
		extType := binary.BigEndian.Uint16(data[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4

		//nolint:nestif // SNI-in-extensions parse — bounds checks dominate nesting
		if extType == 0x0000 && extLen > 5 && pos+extLen <= extensionsEnd {
			// SNI extension: list length (2) + type (1) + name length (2) + name
			sniListLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			if sniListLen > extLen-2 {
				break
			}
			nameType := data[pos+2]
			if nameType != 0 { // 0 = host_name
				break
			}
			nameLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
			nameStart := pos + 5
			nameEnd := nameStart + nameLen
			if nameEnd > extensionsEnd || nameLen == 0 || nameLen > 255 {
				break
			}
			hostname := string(data[nameStart:nameEnd])
			// Basic validation: hostname should be printable ASCII
			for _, c := range hostname {
				if c < 0x20 || c > 0x7e {
					return ""
				}
			}
			return hostname
		}

		pos += extLen
	}

	return ""
}

// descriptorPath is the path the kernel gives the file f holds open (its
// /proc/self/fd link, every symlink resolved), "" when it has none: a read
// error, a relative answer, or a file unlinked since.
func descriptorPath(f *os.File) string {
	p, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil || !strings.HasPrefix(p, "/") || strings.HasSuffix(p, " (deleted)") {
		return ""
	}
	return p
}
