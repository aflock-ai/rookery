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

package commandrun

import (
	"crypto"
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Trace coverage: one place in the signed predicate that says what the tracer
// that ran could NOT see, with the same field and meaning on every platform.
// Design: docs/design/trace-coverage.md (monorepo root).
//
// Every backend is partial in some way. Before this, the evidence of that
// was spread across summary.diagnostics, and part of it could not be read at
// all: fanotifyAvailable is omitempty, so an absent value meant disabled,
// unavailable, or idle. A policy that wants a complete trace now reads
// summary.coverage.complete. A policy that accepts known limits allows a
// named set of gap kinds and denies every other kind.

// Backend names as recorded in summary.traceModeDetail / _meta.traceBackend.
const (
	TraceBackendEBPF          = "ebpf"
	TraceBackendPtrace        = "ptrace+seccomp"
	TraceBackendDarwinSandbox = "sandbox-exec+oslog"
	// TraceBackendEndpointSecurity is the macOS Endpoint Security
	// descendants client (es_coverage.go).
	TraceBackendEndpointSecurity = "endpoint-security"
)

// setIDHelperBrokered names a set-id uid/gid map helper exec the ptrace
// tracer ran on a task's behalf (#17182): the note on the task's execve
// event and on its descendants-unobserved count.
const setIDHelperBrokered = "setid-helper-brokered"

// setIDHelperLaunchFailed names a brokered exec whose helper the tracer could
// not start: the task exited without any exec having run.
const setIDHelperLaunchFailed = "setid-helper-launch-failed"

// Gap kinds. Stable vocabulary: a policy matches on these strings.
const (
	GapTracerUnknown = "tracer-unknown"

	// Linux (eBPF and ptrace).
	GapFanotifyDisabled     = "fanotify-disabled"
	GapFanotifyUnavailable  = "fanotify-unavailable"
	GapFanotifyStateUnknown = "fanotify-state-unknown"
	GapEventsDropped        = "events-dropped"
	GapFanotifyEventsLost   = "fanotify-events-lost"
	// GapFanotifyRewriteWindow: files outside the workspace and scratch
	// directories that the fanotify handler had stopped watching after
	// hashing them (hash-once ignore mark) and that were then written: by a
	// close-write it handled, or a writable shared mapping the eBPF tracer
	// saw. A store through a mapping does not wake the kernel, so a read
	// between it and the handler seeing the write was not delivered and may
	// be missing from the materials (#15568). Workspace and scratch files,
	// and files the build's uid or gid may write, never get the mark, so
	// ordinary builds do not hit it.
	GapFanotifyRewriteWindow = "fanotify-rewrite-window"
	// GapFanotifyReaderFailed: the fanotify reader ended in an error during
	// the build. It closed the group fd, so the kernel let the build's opens
	// through from then on, and none of them was observed (#15605).
	GapFanotifyReaderFailed = "fanotify-reader-failed"
	// GapFanotifyKernelDenied: the kernel could not create an event's fd in
	// cilock's fd table and answered that open FAN_DENY itself, so the build
	// saw EPERM there. The tracer changed what the build did (#15605).
	GapFanotifyKernelDenied = "fanotify-kernel-denied"
	// GapFanotifyPgidLeaderUnbound: events whose sender was in the build's
	// process group by number, but cilock held no pidfd for the build's
	// group leader (pidfd_open needs Linux 5.3; RHEL 8's 4.18 lacks it) and
	// the sender was not its ptrace tracee, so it could not rule out a later
	// group that reused the number (#15879). They were treated as foreign:
	// their files were not hashed for the build.
	GapFanotifyPgidLeaderUnbound = "fanotify-pgid-leader-unbound"
	// GapFanotifyLineageUndecided: events the fanotify gate could not tie
	// to the build's fork lineage or rule out of it: a live sender outside
	// the build's process group with no lineage to read (possibly a build
	// process that called setsid), a sender in the group the lineage
	// disowned, or senders the eBPF lineage disowned on a run where it
	// reported forks it could not mark. Treated as foreign: their files were
	// not hashed for the build.
	GapFanotifyLineageUndecided = "fanotify-lineage-undecided"
	// GapFanotifyPreStart: events read before the build's process group was
	// known whose sender's group leader could not be read, so they were
	// taken as foreign rather than guessed to be the build's (#15892).
	GapFanotifyPreStart = "fanotify-pre-start"
	// GapFanotifyClosersUnattributed: close-writes fanotify read after their
	// closer had exited that the close record did not show to be the build's
	// alone: no record (the ptrace tracer, a kernel where fentry/__fput would
	// not attach, a record that overflowed), or one that did not answer for
	// the close, or that marked a closer with no lineage mark (no proof it
	// was outside the build: a build task can lose its mark). Each was taken
	// as a foreign close, never guessed to be the build's; a product among
	// them has no close-write digest from the trace.
	GapFanotifyClosersUnattributed = "fanotify-closers-unattributed"
	GapOpensUnhashed               = "opens-unhashed"
	// GapWritersUnproven: unhashed reads of files the build created itself
	// that the born ledger would have credited as build-written, but the
	// ledger was off or unhealthy (a hook not attached, a missed hook, an
	// overflow, a miss count the kernel does not report), so they stay
	// counted in opens-unhashed (diagnostics.capture.writers).
	GapWritersUnproven  = "writers-unproven"
	GapSyscallsUntraced = "syscalls-untraced"
	GapSyscallStopsLost = "syscall-stops-lost"
	// GapIOUringUntraced: io_uring rings the build set up or used under the
	// ptrace tracer, whose reads, writes and opens it cannot record (#15627),
	// and, under eBPF, the opens the witness saw run on an io-wq worker.
	GapIOUringUntraced = "io-uring-untraced"
	// GapOpenModeUnproven: openat2 calls the ptrace tracer let run
	// (CILOCK_PTRACE_OPENAT2=allow) that opened read-only or failed: their O_CREAT and
	// O_TRUNC came from tracee memory a racing thread can rewrite, so a file
	// one of them created or truncated may be missing from the writes (#14151).
	GapOpenModeUnproven = "open-mode-unproven"
	// GapPathResolvedAtEntry: rename and unlink names the ptrace tracer
	// resolved through a symlink or `..` at the entry stop, bound to the
	// filesystem as it was then.
	GapPathResolvedAtEntry = "path-resolved-at-entry"
	// GapDescendantsUnconfirmed: processes the ptrace or eBPF backend killed
	// after the command exited but could not confirm dead (eBPF: or could not
	// check for).
	GapDescendantsUnconfirmed = "descendants-unconfirmed-dead"
	// GapPathNameRace: the tracee rewrote a path between the tracer's read
	// and the kernel's, so the string it first held named another file. The
	// record carries the name from the kernel's side; the count is how many
	// times it happened (#13423).
	GapPathNameRace = "path-name-race"
	// GapPathNameUnproven: a recorded path could not be checked against the
	// file the kernel acted on.
	GapPathNameUnproven   = "path-name-unproven"
	GapExecCmdlinesUnread = "exec-cmdlines-unread"
	// GapEventsRejected: events the kernel emitted that the trace stopped
	// before recording. Each one is evidence the trace does not contain.
	GapEventsRejected = "events-rejected-by-userspace"
	// GapOpensUnrecorded: opens of the build the tracer did not record. Either
	// the tracer recorded no open at all while fanotify, which does not go
	// through the tracer's process filter, hashed files the build's process
	// group opened (#15543), or the eBPF open witness saw the kernel complete
	// opens outside every hooked open syscall (open, creat, compat).
	GapOpensUnrecorded = "opens-unrecorded"
	// GapOpensUnwitnessed: the eBPF open witness (fentry/security_file_open)
	// did not run, so opens outside the hooked syscalls are not counted.
	GapOpensUnwitnessed = "opens-unwitnessed"
	// GapFilesInherited: regular files the build inherited open from before
	// the trace. A read or write through such a descriptor makes no open, so
	// neither the tracer nor fanotify records the file (#15638).
	GapFilesInherited = "files-inherited"
	// GapFilesReceived: regular files a build process received a descriptor
	// of from another process (SCM_RIGHTS, pidfd_getfd, seccomp addfd). Its
	// reads through that descriptor make no open, so the trace records
	// neither the file nor its bytes; and where receipts were not observed at
	// all, any may have happened (count 0).
	GapFilesReceived = "files-received"
	// GapMemoryCrossProcess: process_vm_readv or process_vm_writev calls a
	// build process made on a process outside the traced tree. They move
	// bytes between the two address spaces (a file the other process has
	// mapped included) with no open and no read of any file, so the trace
	// records neither the bytes nor where they came from; and where those
	// calls were not observed at all, any may have happened (count 0).
	GapMemoryCrossProcess = "memory-cross-process"
	// GapClockSteppedBack: the wall clock fell behind the monotonic clock
	// during the run (a step by NTP, chrony or settimeofday). A product is a
	// file whose mtime is not before the start, so one written after a
	// backward step can look older than the start and be missing (#15639).
	GapClockSteppedBack = "clock-stepped-back"
	// GapProbeEventsMissed: probe hits the kernel did not run the eBPF
	// program for, so their events were never emitted. GapProbeMissesUnmeasured:
	// probes whose missed count the kernel does not report.
	GapProbeEventsMissed     = "probe-events-missed"
	GapProbeMissesUnmeasured = "probe-misses-unmeasured"
	// GapOpenProbeMissed: probe-events-missed where the kernel named every
	// missed probe and each one is an open-family syscall's (openat, openat2,
	// open, creat). The probe's name says what was lost, so the loss is of
	// opens alone and only the files dimension is incomplete
	// (openProbeMissesOnly).
	GapOpenProbeMissed       = "open-probe-missed"
	GapExecCmdlinesTruncated = "exec-cmdlines-truncated"
	// GapNetworkPathsUnobserved: coverage.network is not complete, so an
	// empty connection list does not show the build reached no network.
	GapNetworkPathsUnobserved = "network-paths-unobserved"
	// GapWriteHooksMissing: eBPF write-path probes (fexit on vfs_write,
	// vfs_writev, vfs_copy_file_range, do_splice_direct, do_splice,
	// vfs_fallocate, and the channels do_truncate and vfs_clone_file_range)
	// this kernel did not take. A missing byte-counting probe has written
	// files judged by name, not by the file each write reached; a missing
	// channel leaves only the files changed through it unbound
	// (diagnostics.ebpfWriteHooksMissing, #15678).
	GapWriteHooksMissing = "write-hooks-missing"
	// GapProductsUnproven: products admitted on their times alone (mtime and
	// ctime in the trace) that no write the trace saw accounts for
	// (diagnostics.productsUnproven, productsUnprovenPaths).
	GapProductsUnproven = "products-unproven"
	// GapProductsUnverified: the eBPF backend's products admitted with no
	// written file bound to them by identity: the hooks do not yet capture
	// a generation or birth time on every filesystem (overlayfs has no
	// generation), so they are admitted by their times, as before
	// (diagnostics.productsUnverified, productsUnverifiedPaths).
	GapProductsUnverified = "products-unverified"
	// GapProductsBirthBound: products bound to a written file by dev, ino
	// and birth time alone, on a filesystem without inode generations:
	// admitted, unproven (diagnostics.productsBirthBound).
	GapProductsBirthBound = "products-birth-bound"
	// GapProductsOutsiderUnguarded: products proven by the identity of the
	// file the trace saw written and nothing else. Nothing in the trace
	// excludes a process outside it writing the same inode after the build's
	// last write (diagnostics.productsIdentityOnly).
	GapProductsOutsiderUnguarded = "products-outsider-unguarded"
	// GapProductsDropped: files the command opened for write, changed during
	// the trace by their ctime, and left out of the products because no
	// write the trace saw reached them and their times do not place the
	// change after the start (diagnostics.productsDropped,
	// productsDroppedPaths).
	GapProductsDropped = "products-dropped"
	// GapProductsExcludedByCachePattern: the product attestor's cache
	// patterns removed every traced write and no product survived, so the
	// run wrote files and signs none (diagnostics.productsExcludedAsCache,
	// productsExcludedByPattern, productsAllExcludedAsCache). Exclusions
	// that leave a product are the normal shape of a build and are not a
	// gap (#15864).
	GapProductsExcludedByCachePattern = "products-excluded-by-cache-pattern"

	// macOS sandbox-report backend.
	GapDiagnosticsMissing       = "diagnostics-missing"
	GapExecSuccessUnconfirmed   = "exec-success-unconfirmed"
	GapExecDigestUnbound        = "exec-digest-unbound"
	GapFileReadsUnobserved      = "file-reads-unobserved"
	GapFileReadsScoped          = "file-reads-scoped"
	GapFileReadsUnproven        = "file-reads-unproven"
	GapFileReadsLost            = "file-reads-lost"
	GapFileReadsRateExceeded    = "file-reads-rate-exceeded"
	GapNetworkUnobserved        = "network-unobserved"
	GapNetworkHostsUnobservable = "network-hosts-unobservable"
	GapProcessesUnproven        = "processes-unproven"
	GapUnprovenExecsOmitted     = "unproven-execs-omitted"
	GapAncestryUnresolved       = "ancestry-unresolved"
	GapDescendantsUnobserved    = "descendants-unobserved"
	GapProcessesReparented      = "processes-reparented"
	GapProcessesGroupOnly       = "processes-group-only"
	GapReportsUnattributed      = "reports-unattributed"
	GapReportsUnreadable        = "reports-unreadable"
	GapImagesUnhashed           = "images-unhashed"
	GapExecsUndigested          = "execs-undigested"
	GapNetworkReportsUnproven   = "network-reports-unproven"
	GapPIDReuse                 = "pid-reuse"
	GapReportsCoalesced         = "reports-coalesced"
	GapForkReportsUnmatched     = "fork-reports-unmatched"

	// macOS Endpoint Security backend (es_coverage.go).
	GapNetworkInetUnobserved = "network-inet-unobserved"
	GapXPCServicesUnobserved = "xpc-services-unobserved"
	GapXPCServicesUnlisted   = "xpc-services-unlisted"
	GapUnixPeersUnobserved   = "unix-socket-peers-unobserved"
	GapDescendantsOutlived   = "descendants-outlived"
)

// TraceCoverage states which tracer produced the trace and every known way
// the trace is incomplete. Complete is true only when Gaps is empty, and is
// always serialized (no omitempty), so a false can never read as absent.
// A predicate with no coverage at all (an older producer) must be treated
// as incomplete by any policy that requires completeness.
type TraceCoverage struct {
	Tracer   string     `json:"tracer"`
	Complete bool       `json:"complete"`
	Gaps     []TraceGap `json:"gaps,omitempty"`
	// Network says which ways a build can reach the network this trace
	// records every occurrence of. Absent (an older producer, or the macOS
	// backend) means unknown: a policy must never read it as "none".
	// docs/design/planned/trace-network-coverage.md.
	Network *NetworkCoverage `json:"network,omitempty"`
	// Lookups says which lookups (stat, access, readlink probes and directory
	// listings) this trace records every occurrence of (lookups.go). It is not
	// a gap and not part of Complete. Absent means unknown, never "none".
	Lookups *LookupCoverage `json:"lookups,omitempty"`
	// Dimensions splits Gaps into files, exec and network, each with its own
	// complete bit (trace_coverage_dimensions.go). Complete stays the
	// conjunction of all three.
	Dimensions *CoverageDimensions `json:"dimensions,omitempty"`
}

// NetworkCoverageModel versions the network path vocabulary. A model that
// requires another path is a new number; a policy pins the one it knows.
const NetworkCoverageModel = 1

// Network paths, coverage.network.observed. Stable vocabulary. Each one is
// claimed only when the trace records EVERY occurrence, on every kernel entry
// path (native syscall, 32-bit compat, socketcall, io_uring), with its peer
// or an explicit unobservable marker.
const (
	NetworkPathConnect = "connect" // connect(2) and its equivalents
	NetworkPathAccept  = "accept"  // an accepted inbound connection
	NetworkPathSend    = "send"    // every send: named, unreadable or connected destination
	NetworkPathReceive = "receive" // every receive, a datagram on an unconnected socket included
)

// NetworkCoveragePaths is every path model NetworkCoverageModel requires.
func NetworkCoveragePaths() []string {
	return []string{NetworkPathConnect, NetworkPathAccept, NetworkPathSend, NetworkPathReceive}
}

// NetworkCoverage is coverage.network. Complete is true only when Model is
// NetworkCoverageModel, Observed holds every path it requires and Lost is
// zero; it has no omitempty, so a false is always written.
type NetworkCoverage struct {
	Model    int      `json:"model"`
	Observed []string `json:"observed"`
	// Lost counts events that could have carried a network record and never
	// reached the trace: eBPF ring-buffer drops in the bucket network events
	// share, events userspace rejected, ptrace syscall stops it could not read.
	Lost     uint64 `json:"lost"`
	Complete bool   `json:"complete"`
}

// Credited reports whether n lets a verifier read an empty connection list
// as "no network". It re-checks every field rather than trusting Complete,
// and a nil n (an older producer) is never credited.
func (n *NetworkCoverage) Credited() bool {
	if n == nil || !n.Complete || n.Model != NetworkCoverageModel || n.Lost != 0 {
		return false
	}
	return len(n.missing()) == 0
}

func (n *NetworkCoverage) missing() []string {
	have := map[string]bool{}
	for _, p := range n.Observed {
		have[p] = true
	}
	var out []string
	for _, p := range NetworkCoveragePaths() {
		if !have[p] {
			out = append(out, p)
		}
	}
	return out
}

// deriveNetworkCoverage states what a Linux backend records. The eBPF send
// probe (security_socket_sendmsg) sees every send on every entry path. Its
// connect probe is a kprobe on the native syscall entry, so a connect through
// io_uring or the 32-bit compat table is missed, and it has no accept or
// receive probe. ptrace sees only the native syscalls the tracee makes, never
// io_uring, so it claims no path.
func deriveNetworkCoverage(backend string, d TraceDiagnostics) *NetworkCoverage {
	n := &NetworkCoverage{Model: NetworkCoverageModel, Observed: []string{}}
	var unmeasured uint64
	switch backend {
	case TraceBackendEBPF:
		if d.EBPFSendHookAttached {
			n.Observed = append(n.Observed, NetworkPathSend)
		}
		n.Lost = d.RingbufOpenatDrops + d.EventsRejectedByUserspace
		// A miss the kernel attributes to open-family probes alone lost no
		// network event; any other miss may have been a connect or a send.
		if !openProbeMissesOnly(d.ProbeEventsMissedBy, d.ProbeEventsMissed) {
			n.Lost += d.ProbeEventsMissed
		}
		// A probe whose missed count could not be read may have skipped a
		// network event, entry probes included (connect, socket, bind): the
		// network claim cannot be complete over them.
		unmeasured = d.ProbesMissedUnmeasured + d.EntryProbesMissedUnmeasured
	case TraceBackendPtrace:
		n.Lost = d.PtraceSyscallStopsLost + d.EventsRejectedByUserspace
	}
	n.settle(unmeasured)
	return n
}

// settle sets Complete: nothing lost, no probe left unmeasured, and every
// network path observed.
func (n *NetworkCoverage) settle(unmeasuredProbes uint64) {
	n.Complete = n.Lost == 0 && unmeasuredProbes == 0 && len(n.missing()) == 0
}

// TraceGap is one known blind spot. Count is set when the gap is a number of
// lost or unproven events; Detail says what was not seen, in words.
type TraceGap struct {
	Kind   string `json:"kind"`
	Count  uint64 `json:"count,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type traceCoverageInput struct {
	Backend     string
	Diagnostics TraceDiagnostics
	Fanotify    fanotifyOutcome
}

// ptraceUntracedSyscalls names what the ptrace handler set does not observe
// (tracing_linux.go handleSyscall). The text is generated from
// ptrace_syscall_table.go, which a test holds equal to the handler set.
var ptraceUntracedSyscalls = ptraceUntracedDetail()

// ebpfOpenWitness is ebpf.OpenWitness: what the eBPF consumer's open witness
// counted (TraceDiagnostics.OpenWitness*).
type ebpfOpenWitness struct {
	Attached                                              bool
	InWindow, Exec, IOWorker, Unrecorded, Pidfs, Internal uint64
}

// opensUnrecordedDetail names each non-zero part of the opens-unrecorded
// count (opensUnrecordedCount, then the witness's).
func opensUnrecordedDetail(fanotifyOnly, witnessed, x32 uint64) string {
	var parts []string
	if fanotifyOnly > 0 {
		parts = append(parts, fmt.Sprintf("%d files fanotify hashed for the build's processes while the tracer recorded no open "+
			"(summary.fanotifyOnlyDigests): the trace lost the build's opens; those files are materials only from fanotify's "+
			"open-time digest (source fanotify-open), with no record of which process read them", fanotifyOnly))
	}
	if witnessed > 0 {
		parts = append(parts, fmt.Sprintf("%d opens the kernel's security_file_open witnessed for the build's tasks outside any hooked "+
			"open syscall (open(2), creat(2), a compat call, or io_uring run inline by its submitter), which the tracer did not record: "+
			"the files they read are not in the materials", witnessed))
	}
	if x32 > 0 {
		parts = append(parts, fmt.Sprintf("%d x32-tagged opens the raw tracepoint rank saw (diagnostics.capture.open.x32Opens), "+
			"whose capture is unverified", x32))
	}
	return strings.Join(parts, "; ")
}

// ebpfProbeMisses is ebpf.ProbeMisses: what the eBPF consumer read of its
// probes' missed counts at the end of the trace.
type ebpfProbeMisses struct {
	Missed, ReturnsUnmeasured, EntriesUnmeasured uint64
	By                                           map[string]uint64
	// EntryMissesByProgram: fentry and sys_enter misses of the open capture
	// (ranks 1 and 2). They are not in Missed: an exit with no entry window
	// still emits from the registers.
	EntryMissesByProgram map[string]uint64
	// KprobeSkipsUncounted: no kprobe-family probe is measured on this kernel
	// (ebpf.ProbeMisses.KprobeSkipsUncounted).
	KprobeSkipsUncounted bool
}

// openFamilySyscalls are the syscalls whose only event is an open. A miss of
// one of their probes lost an open and nothing else.
var openFamilySyscalls = map[string]bool{"openat": true, "openat2": true, "open": true, "creat": true}

// openProbeMissesOnly reports whether every missed probe hit is known to be an
// open-family syscall's, so the loss is files only. by is
// ProbeEventsMissedBy: keys entry:<symbol>, return:<symbol> (kprobes) or
// exit:<symbol> (fexit, raw tracepoint). A symbol names its syscall after
// "_sys_" (__x64_sys_openat, __arm64_sys_openat2), as the loader's
// syscallOfSymbol reads it. exit:sys_exit, rank 2's raw tracepoint, fires for
// every syscall and has no "_sys_", so it never qualifies.
//
// The sum check is what keeps a mixed set from being misfiled: a miss read
// from tracefs's kprobe_profile is in total but not in by, so when by does not
// add up to total some miss is of unknown type and the caller must keep
// probe-events-missed over every dimension.
func openProbeMissesOnly(by map[string]uint64, total uint64) bool {
	if total == 0 || len(by) == 0 {
		return false
	}
	var sum uint64
	for key, n := range by {
		kind, sym, ok := strings.Cut(key, ":")
		if !ok || (kind != "entry" && kind != "return" && kind != "exit") {
			return false
		}
		i := strings.Index(sym, "_sys_")
		if i < 0 || !openFamilySyscalls[sym[i+len("_sys_"):]] {
			return false
		}
		if sum+n < sum {
			return false
		}
		sum += n
	}
	return sum == total
}

// dropCausesDetail names each drop cause and its count (diagnostics
// ringbufDropsBy), sorted, or "" when the split was not read.
func dropCausesDetail(by map[string]uint64) string {
	if len(by) == 0 {
		return ""
	}
	return " (by cause: " + probeMissesDetail(by) + ")"
}

// probeMissesDetail names each missed probe and its count, sorted, for a gap's
// detail text.
func probeMissesDetail(by map[string]uint64) string {
	keys := make([]string, 0, len(by))
	for k := range by {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s=%d", k, by[k])
	}
	return strings.Join(parts, ", ")
}

// opensUnrecordedCount is the opens-unrecorded gap's count: the files fanotify
// hashed for the build that no process recorded, when the trace recorded no
// open at all, and 0 otherwise. Beside recorded opens a fanotify-only file is
// not by itself a loss: under fanotify the eBPF hasher drops, by design, an
// open whose file is already gone when it reaches it (a compiler's temporary),
// so only the total loss is a gap; the count stays in diagnostics either way.
func opensUnrecordedCount(d TraceDiagnostics) uint64 {
	n := x32OpensUnverified(d)
	if d.OpensRecorded != 0 {
		return n
	}
	return n + d.FanotifyOnlyOpens
}

// fanotifyEventsLost is the fanotify-events-lost gap's count, which the
// zero-drops gate refuses on too.
func fanotifyEventsLost(d TraceDiagnostics) uint64 {
	return d.FanotifyTimeouts + d.FanotifyQueueOverflows + d.FanotifyDigestsCapHit +
		d.FanotifyIgnoreMarkRemoveErrors + d.FanotifyCloseWritesNoFd
}

// x32OpensUnverified is the x32-tagged opens the raw tracepoint rank saw. That
// rank records an open by its syscall number, and no kernel in the test
// matrix has the x32 ABI to show the tagged numbers are handled, so they are
// counted as unrecorded rather than claimed captured. The fexit rank hooks
// the wrapper the x32 table shares with x64 and compares no number.
func x32OpensUnverified(d TraceDiagnostics) uint64 {
	if d.Capture == nil || d.Capture.Open == nil || d.Capture.Open.Rank != 2 {
		return 0
	}
	return d.Capture.Open.X32Opens
}

// x32CountUnread is why rank 2's x32 count is unknown, or "" when it was read
// (or the rank is not 2). An unknown count is an uncounted opens-unrecorded
// gap: reading it as zero would let a failed counter read claim the files
// complete.
func x32CountUnread(d TraceDiagnostics) string {
	if d.Capture == nil || d.Capture.Open == nil || d.Capture.Open.Rank != 2 {
		return ""
	}
	return d.Capture.Open.CountersUnread
}

// countOpens returns the opens the trace recorded across processes, and the
// fanotify-only files (path -> hex SHA-256) that are not an exec image: the
// kernel opens a program, and its ELF interpreter, to exec it; fanotify sees
// those opens and no tracer records them as opens. A file is an exec image
// only under a name the exec opened AND with the digest recorded for it
// (execNames): a byte-identical copy the build read is an open. Interpreters
// are looked up (loaders, which reads files) only when the trace recorded no
// open, the one case where the count decides a gap.
func countOpens(processes []ProcessInfo, fanotifyOnly map[string]string, loaders func([]ProcessInfo) execNames) (recorded, unrecorded uint64) {
	images := recordedImageNames(processes)
	for i := range processes {
		recorded += uint64(len(processes[i].OpenedFiles)) + uint64(len(processes[i].UnhashedOpens))
	}
	if recorded == 0 && len(fanotifyOnly) > 0 && loaders != nil {
		images.merge(loaders(processes))
	}
	for p, h := range fanotifyOnly {
		if !images.has(p, h) {
			unrecorded++
		}
	}
	return recorded, unrecorded
}

// execNames maps each name under which the kernel opened a file to exec a
// recorded process to the SHA-256 digests (hex) that file was recorded or
// verified to hold. A fanotify-only file is an exec image only when both its
// name and its digest are here: the digest alone names no file, since the
// build can read a copy of a program it ran (Codex review of #15644).
type execNames map[string]map[string]bool

func (n execNames) add(name, h string) {
	if name == "" || h == "" {
		return
	}
	if n[name] == nil {
		n[name] = map[string]bool{}
	}
	n[name][h] = true
}

func (n execNames) has(name, h string) bool { return n[name][h] }

func (n execNames) merge(o execNames) {
	for name, hs := range o {
		for h := range hs {
			n.add(name, h)
		}
	}
}

// recordedImageNames returns, for each recorded process, the names its
// program was opened under (programNames) paired with the program digest the
// trace recorded for that name. The image digest (ExeDigest) is not paired
// with them: for a #! script it is the interpreter's, and the script's name
// can be repointed at a copy of the interpreter the build then reads (Codex
// review of #15644). An interpreter is an image only under the name the #!
// line gives, read and verified by execLoaderNames. A record with no program
// digest names no image: its file stays counted, which errs toward reporting
// a read.
func recordedImageNames(processes []ProcessInfo) execNames {
	out := execNames{}
	sha := cryptoutil.DigestValue{Hash: crypto.SHA256}
	for i := range processes {
		h := processes[i].ProgramDigest[sha]
		for _, name := range programNames(processes[i].Program) {
			out.add(name, h)
		}
	}
	return out
}

// unmeasuredProbes splits the probes whose missed count could not be read into
// the ones that are a coverage gap and the ones only listed. An unread return
// probe is always a gap: returns are what a busy build skips. An unread entry
// probe (before Linux 6.7 nothing reports its count) misses only on BPF
// recursion, so it is listed without a gap, unless the run asked for
// --hardening strict, which promises no unproven completeness claim, or the
// kernel skips kprobe programs uncounted beyond recursion
// (KprobeSkipsUncounted: before 6.7 on a kernel that preempts kernel code).
// Neither fails --require-zero-drops: that gate fails on measured misses.
func unmeasuredProbes(m ebpfProbeMisses, strict bool) (gap, listed uint64) {
	if strict || m.KprobeSkipsUncounted {
		return m.ReturnsUnmeasured + m.EntriesUnmeasured, 0
	}
	return m.ReturnsUnmeasured, m.EntriesUnmeasured
}

// deriveTraceCoverage computes coverage from facts already in the predicate
// (the backend and diagnostics) plus the fanotify outcome. It is pure so a
// verifier can recompute it, and it fails closed: an unknown backend, a
// missing diagnostics block, or an unrecorded fanotify state is a gap.
func deriveTraceCoverage(in traceCoverageInput) *TraceCoverage {
	c := &TraceCoverage{Tracer: in.Backend}
	add := func(kind string, count uint64, detail string) {
		c.Gaps = append(c.Gaps, TraceGap{Kind: kind, Count: count, Detail: detail})
	}
	addCount := func(kind string, count uint64, detail string) {
		if count > 0 {
			add(kind, count, detail)
		}
	}
	d := in.Diagnostics

	switch in.Backend {
	case TraceBackendEBPF, TraceBackendPtrace:
		switch in.Fanotify.State {
		case fanotifyActive:
		case fanotifyDisabled:
			add(GapFanotifyDisabled, 0, fmt.Sprintf("fanotify integrity gate disabled (%s); file digests are hashed "+
				"from the path at open time, not kernel-synchronous", orUnstated(in.Fanotify.Reason)))
		case fanotifyUnavailable:
			add(GapFanotifyUnavailable, 0, fmt.Sprintf("fanotify integrity gate unavailable: %s; file digests are "+
				"hashed from the path at open time, not kernel-synchronous", orUnstated(in.Fanotify.Reason)))
		default:
			add(GapFanotifyStateUnknown, 0, "no record of whether the fanotify integrity gate ran")
		}
		addCount(GapEventsDropped, d.RingbufOpenatDrops+d.RingbufReadTapDrops,
			"eBPF events lost before userspace read them; what they carried is not in the trace"+dropCausesDetail(d.RingbufDropsBy))
		addCount(GapFanotifyRewriteWindow, d.FanotifySharedWritesWhileIgnored+d.FanotifyUnobservedRewriteWindows,
			"files outside the workspace and scratch directories that were written while the fanotify handler had stopped watching them (hash-once); a read between a store through a shared mapping and the handler seeing the write was not delivered")
		addCount(GapFanotifyEventsLost, fanotifyEventsLost(d),
			"fanotify events timed out, overflowed the kernel queue, exceeded the digest cap, stayed suppressed after a write (an ignore mark the kernel would not remove), or were close-writes delivered with no file descriptor")
		addCount(GapFanotifyPreStart, d.FanotifyPreStartUndecided,
			"events read before the build's process group was known whose sender could not be placed inside or outside cilock's process tree; each was taken as another process's, never as the build's")
		addCount(GapFanotifyReaderFailed, d.FanotifyReaderFailures,
			"the fanotify reader ended in an error during the build; it closed the group fd so the build was never left waiting, and the build's opens after that point were not observed")
		addCount(GapFanotifyKernelDenied, d.FanotifyKernelDenials,
			"the kernel could not give cilock a file descriptor for a fanotify event and denied that open itself; the build saw EPERM there")
		if n := closersUnattributedGapCount(d); n > 0 {
			addCount(GapFanotifyClosersUnattributed, n,
				fmt.Sprintf("close-writes read after their closer had exited that could not be shown to be the build's "+
					"(no record of who closed the file: %d, %q; held past the digest cap: %d); "+
					"each was taken as another process's close, never as the build's",
					d.FanotifyExitedClosesUnread, d.FanotifyExitedCloserAttributionOff, d.FanotifyExitedClosesUnrecorded))
		}
		addCount(GapFanotifyPgidLeaderUnbound, d.FanotifyPgidLeaderUnbound,
			"fanotify events from the build's process group that cilock could not tie to the build: the kernel gave it no pidfd for the build's group leader (pidfd_open, Linux 5.3) and the sender was not its ptrace tracee; they were treated as foreign and their files were not hashed for the build")
		addCount(GapFanotifyLineageUndecided, fanotifyLineageGapCount(d),
			fmt.Sprintf("fanotify events whose sender could not be tied to the build's fork lineage or ruled out of it "+
				"(outside the build's group with no lineage to read: %d; in the group but disowned by the lineage: %d; "+
				"disowned by an eBPF lineage that reported unmarked forks, the disputed ones included: %d); they were treated as foreign and their files were not hashed for the build",
				d.FanotifyLineageUndecided, d.FanotifyLineageDisputed, fanotifyLineageRejectedSuspect(d)))
		addCount(GapOpensUnhashed, d.UnhashedOpensTotal,
			"opens recorded without a content digest (see processes[].unhashedOpens for reasons)")
		if d.Capture != nil && d.Capture.Writers != nil {
			addCount(GapWritersUnproven, d.Capture.Writers.Voided,
				fmt.Sprintf("reads of files the build created that could not be shown free of outside writers: the born "+
					"ledger was %s (%s); they stay counted in opens-unhashed", orUnstated(d.Capture.Writers.Mode), orUnstated(d.Capture.Writers.Reason)))
		}
		addCount(GapExecCmdlinesUnread, d.ExecCmdlinesUnread,
			"execs whose argv the kernel did not deliver; any cmdline recorded for them was read from /proc afterwards and may be absent or the previous image's")
		addCount(GapExecCmdlinesTruncated, d.ExecCmdlinesTruncated,
			"execs whose argv exceeded the kernel-side buffer (MAX_ARG_STRLEN, 128 KiB); the recorded cmdline is the prefix that fit")
		x32 := x32OpensUnverified(d)
		fanotifyOnly, witnessed := opensUnrecordedCount(d)-x32, uint64(0)
		if in.Backend == TraceBackendEBPF {
			witnessed = d.OpenWitnessUnrecorded
		}
		if why := x32CountUnread(d); why != "" {
			// The x32 count is unknown, not zero: one uncounted gap, naming
			// whatever else was counted beside it.
			detail := "the raw tracepoint rank's open-capture counters could not be read (" + why +
				"), so how many x32-tagged opens it saw, whose capture is unverified, is unknown"
			if known := opensUnrecordedDetail(fanotifyOnly, witnessed, 0); known != "" {
				detail += "; also " + known
			}
			add(GapOpensUnrecorded, 0, detail)
		} else {
			addCount(GapOpensUnrecorded, fanotifyOnly+witnessed+x32, opensUnrecordedDetail(fanotifyOnly, witnessed, x32))
		}
		addCount(GapEventsRejected, d.EventsRejectedByUserspace,
			fmt.Sprintf("events the kernel delivered that the trace stopped before recording "+
				"(%d of them execs); they are not in the trace", d.ExecsRejectedByUserspace))
		if openProbeMissesOnly(d.ProbeEventsMissedBy, d.ProbeEventsMissed) {
			addCount(GapOpenProbeMissed, d.ProbeEventsMissed, fmt.Sprintf("open-syscall probe hits the kernel did "+
				"not run the tracer's program for (%s); the opens they would have recorded were never emitted and are "+
				"not in the trace, so materials may be missing", probeMissesDetail(d.ProbeEventsMissedBy)))
		} else {
			addCount(GapProbeEventsMissed, d.ProbeEventsMissed, fmt.Sprintf(
				"probe hits the kernel did not run the tracer's program for (%s: a syscall return past the kretprobe's "+
					"maxactive, a probe that fired while another BPF program held the CPU, or a trampoline or tracepoint "+
					"program a preempted task was still inside); their events were never emitted and are not in the trace",
				probeMissesDetail(d.ProbeEventsMissedBy)))
		}
		unmeasuredWhy := "probes whose missed count could not be read (neither link info, Linux 6.7 on, nor tracefs's kprobe_profile); events they skipped are counted nowhere"
		if d.KprobeSkipsUncounted {
			unmeasuredWhy = "kprobe-family probes on a kernel before 6.7 that preempts kernel code: a bpf() syscall preempted while it " +
				"holds bpf_prog_active makes every kprobe program on that CPU skip, and before 6.7 nothing counts those skips " +
				"(42-51% of events lost under map traffic on 6.1 preempt=full); events they skipped are counted nowhere"
		}
		addCount(GapProbeMissesUnmeasured, d.ProbesMissedUnmeasured, unmeasuredWhy)
		addCount(GapFilesInherited, uint64(len(d.InheritedFiles)), inheritedFilesDetail(d.InheritedFiles))
		filesReceivedGap(in.Backend, d, add, addCount)
		memoryCrossProcessGap(in.Backend, d, add, addCount)
		if d.ClockSteppedBackMs > 0 {
			add(GapClockSteppedBack, 1, fmt.Sprintf("the wall clock fell %d ms behind the monotonic clock during the run (a step); "+
				"products are decided by file mtime against the start time, so files written after the step may look older than "+
				"the start and be missing from the products", d.ClockSteppedBackMs))
		}
		c.Network = deriveNetworkCoverage(in.Backend, d)
		if len(d.LookupsObserved) > 0 {
			c.Lookups = deriveLookupCoverage(d.LookupsObserved, d.LookupsLost)
			c.Lookups.InheritedSeccomp = d.LookupsInheritedSeccomp
		}
		if !c.Network.Complete {
			add(GapNetworkPathsUnobserved, c.Network.Lost, fmt.Sprintf("network paths this trace does not record every "+
				"occurrence of: %v; %d network-capable events lost. An empty connection list does not show the build "+
				"reached no network", c.Network.missing(), c.Network.Lost))
		}
		if in.Backend == TraceBackendEBPF {
			addCount(GapWriteHooksMissing, uint64(len(d.EBPFWriteHooksMissing)), fmt.Sprintf("write-path probes this kernel "+
				"did not take: %v; a file changed only through a missing channel (truncate, reflink) is not "+
				"bound to the file the kernel changed, and with a byte-counting path missing (write, writev, "+
				"copy_file_range, sendfile, splice, fallocate) every written file was judged by the name each write was recorded "+
				"under, so a file renamed over a written name can stand in for it", d.EBPFWriteHooksMissing))
			addCount(GapExecsUndigested, d.ExecsUndigested,
				"execs with no image digest: a program the collector could not hash, an unlinked image (a memfd) whose "+
					"/proc/<pid>/exe was gone or another inode, or an execveat on a descriptor whose image the kernel did not "+
					"name, recorded with no program; what those processes ran is not identified")
			addCount(GapDescendantsUnconfirmed, d.EBPFDescendantsUnconfirmed,
				"processes of the build's fork lineage still running when the command exited that were not confirmed dead "+
					"after the kill, or that could not be checked; one may act after the trace")
			addCount(GapProcessesGroupOnly, d.ProcessesGroupOnly,
				"processes the kernel admitted by pid-number heuristics (watched_pids or the ancestor walk) whose descent "+
					"from the build userspace could not prove; their events are in the trace and flagged")
			addCount(GapPathNameUnproven, d.EBPFNamesUnverified,
				"renames, unlinks and chmods the kernel did not name (the fentry/security_path_* hooks did not attach, their stash was full, or their walk of the name was too deep, reached an unlinked object, raced a rename or mount change, or crossed a mount with mount_lock unreadable); not recorded")
			addCount(GapIOUringUntraced, d.OpenWitnessIOWorker,
				"opens the kernel's security_file_open witnessed on an io-wq worker for the build's io_uring rings: the eBPF tracer "+
					"does not record io_uring, so the files opened, read and written through them are not in the materials or products")
			if !d.OpenWitnessAttached {
				add(GapOpensUnwitnessed, 0, "the open witness (fentry/security_file_open) did not attach or its counters could not be "+
					"read, so opens outside the hooked syscalls (open, creat, compat, io_uring) are not counted: such opens by the build "+
					"may be missing from the trace with no gap counting them")
			}
		}
		if in.Backend == TraceBackendPtrace {
			add(GapSyscallsUntraced, 0, ptraceUntracedSyscalls)
			addCount(GapPathNameRace, d.PtraceNameRaces,
				"opens whose path, as read from the tracee's memory, named a different file than the kernel opened: the tracee rewrote it in between. The record carries the name from the kernel's side; each one is a tamper attempt")
			addCount(GapPathNameUnproven, d.PtraceNamesUnproven,
				"recorded path names that could not be proven to be the kernel's: an open whose file was gone, or whose descriptor a task sharing the table could replace; and every rename and unlink, recorded under the name read at entry, which ptrace cannot prove the kernel used")
			addCount(GapIOUringUntraced, d.PtraceIOUringUntraced,
				"io_uring rings set up, mapped or inherited open, and io_uring_enter and io_uring_register calls that ran: the files read and written "+
					"through them are not in the materials or products (CILOCK_PTRACE_IOURING=deny refuses io_uring instead). I/O a process "+
					"outside the trace performs for the build is beyond any tracer: docs/design/planned/io-channel-matrix.md, the untraced-collaborator limit")
			addCount(GapOpenModeUnproven, d.PtraceOpenat2Unproven,
				"openat2 calls that ran (CILOCK_PTRACE_OPENAT2=allow) and opened read-only, whose mode could not be read, or that "+
					"failed or never returned (either can still have created its file): their "+
					"O_CREAT and O_TRUNC were read from tracee memory a racing thread can rewrite, so a file one of them created or "+
					"truncated may be missing from the writes and the products (the default, deny, refuses openat2 instead)")
			addCount(GapSyscallStopsLost, d.PtraceSyscallStopsLost,
				"syscall stops whose registers or arguments could not be read (process killed while stopped)")
			addCount(GapPathResolvedAtEntry, d.PtracePathsResolvedAtEntry,
				"rename, unlink and chmod names resolved through a symlink or `..` when the call began; another process can change that path before the kernel walks it, so they name what it reached then")
			addCount(GapDescendantsUnconfirmed, d.PtraceDescendantsUnconfirmed,
				"processes the command left running were killed but not confirmed dead; one may act after the trace")
			addCount(GapDescendantsUnobserved, d.PtraceClonesUntraced,
				"clone or clone3 calls that made a child with CLONE_UNTRACED, which the kernel attaches no tracer to: "+
					"that child and its descendants ran outside the trace")
			addCount(GapDescendantsUnobserved, d.PtraceSetIDBrokered,
				setIDHelperBrokered+": execs of a set-id uid/gid map helper (newuidmap, newgidmap) the tracer ran itself so the "+
					"kernel would honour the set-id bit: the helper's path, argv, file digest and status are recorded, what it did is not")
		}
	case TraceBackendDarwinSandbox:
		deriveDarwinCoverage(d.Darwin, add, addCount)
	case TraceBackendEndpointSecurity:
		deriveESCoverage(d.ES, d, add, addCount)
	default:
		add(GapTracerUnknown, 0, fmt.Sprintf("tracer %q has no known coverage model", in.Backend))
	}
	addCount(GapProductsUnverified, d.ProductsUnverified,
		"eBPF backend: products admitted by their times with no written file bound to them by identity. The eBPF write "+
			"hooks report dev, ino and the inode generation but no birth time, and a filesystem with no generation (overlayfs, "+
			"tmpfs) leaves an inode number that the next file made after an unlink can reuse; such a product may be a file the "+
			"build wrote, one renamed over a written name, or one only touched. diagnostics.productsUnverifiedPaths names them")
	addCount(GapProductsOutsiderUnguarded, d.ProductsIdentityOnly,
		"products bound to a write by inode identity only: nothing in this trace excludes an untraced process writing "+
			"the same inode after the build's last write (append, truncate, shared-mapping store, hardlink alias), so a "+
			"product's bytes may not be the build's")
	addCount(GapProductsBirthBound, d.ProductsBirthBound,
		"products bound to the file the trace saw written by dev, ino and birth time alone, on a filesystem that keeps no "+
			"inode generation (overlayfs, tmpfs): admitted whatever their mtime, and unproven (they are in productsUnproven "+
			"too). Birth times come from the coarse clock, so a file freed and another made in its inode number within one "+
			"tick is not told apart")
	addCount(GapProductsDropped, d.ProductsDropped,
		"files the command opened for write and that changed during the trace (ctime at or after the coarse start), "+
			"left out of the products: no write the trace saw reached them (FICLONE into an existing file, a lost event) "+
			"and their times do not place the change after the fine start, so they may be the build's output or a file "+
			"it only opened. diagnostics.productsDroppedPaths names them; a product the next step expects may be missing")
	if d.ProductsAllExcludedAsCache {
		add(GapProductsExcludedByCachePattern, d.ProductsExcludedAsCache,
			"the product attestor's cache patterns removed every traced write and no product survived: the run wrote "+
				"files and signs none. diagnostics.productsExcludedByPattern names the patterns that fired; keep the "+
				"outputs with --cache-allow-pattern, or drop the built-ins with --cache-disable-defaults. A build that "+
				"writes only to caches reads the same, so a policy that expects a product refuses it")
	}
	addCount(GapProductsUnproven, d.ProductsUnproven,
		"products admitted on their times alone (mtime and ctime at or after the start) that no write the trace saw "+
			"accounts for: a process outside the trace wrote them, a write event was lost, or only their metadata changed "+
			"(touch -d, chmod), which the times cannot tell apart. diagnostics.productsUnprovenPaths names them; a policy "+
			"that accepts only products the trace saw written refuses them")

	c.Complete = len(c.Gaps) == 0
	c.Dimensions = coverageDimensions(c.Gaps)
	return c
}

func deriveDarwinCoverage(dd *DarwinTraceDiagnostics, add, addCount func(string, uint64, string)) {
	if dd == nil {
		add(GapDiagnosticsMissing, 0, "macOS trace carries no diagnostics.darwin block")
		return
	}
	add(GapExecSuccessUnconfirmed, 0, "the sandbox report channel reports permitted execs; it cannot confirm execve succeeded")
	add(GapExecDigestUnbound, 0, "exec digests are read from the path when the collector opens it ("+
		orUnstated(dd.ExecDigestBinding)+"), not from the image the kernel loaded")
	if dd.FileReadsObserved {
		add(GapFileReadsScoped, 0, "file reads are observed only under "+orUnstated(dd.FileContentScope)+
			scopeSuffix(dd.FileReadDependencyScopes)+
			" (digests by default; --trace-file-content adds the retained text)")
	} else {
		add(GapFileReadsUnobserved, 0, "workspace file-read delivery was not proven, so reads are recorded "+
			"best-effort and not claimed as complete")
	}
	addCount(GapFileReadsUnproven, dd.UnprovenFileReadReports, "file-read reports whose ownership could not be proven")
	addCount(GapFileReadsLost, dd.FileReadHeartbeatsLost, "read heartbeats whose reports never arrived: the report "+
		"channel dropped reports during this run, so read events are incomplete by an unknown amount")
	if dd.FileReadsObserved && dd.FileReadHeartbeatMonitor != "" {
		add(GapFileReadsLost, 0, "the read-loss monitor did not measure the whole run ("+dd.FileReadHeartbeatMonitor+
			"), so report loss during it is unmeasured and read events are not claimed complete")
	}
	addCount(GapFileReadsRateExceeded, dd.FileReadRateExceeded, "100 ms process-windows whose read reports passed the rate above "+
		"which the report channel drops a process's reports without a record; read events may be incomplete")
	if !dd.NetworkObserved {
		add(GapNetworkUnobserved, 0, "the network report channel was not proven to deliver")
	}
	if !dd.NetworkHostsObservable {
		add(GapNetworkHostsUnobservable, 0, "network endpoints carry ports only; hosts are not observable")
	}
	addCount(GapProcessesUnproven, dd.UnprovenPIDs, "processes whose kernel facts vanished before they could be read")
	addCount(GapUnprovenExecsOmitted, dd.UnprovenExecsOmitted, "unproven exec reports beyond the listed cap")
	addCount(GapAncestryUnresolved, dd.UnresolvedAncestry, "processes whose parent chain could not be resolved")
	addCount(GapDescendantsUnobserved, dd.UnobservedDescendants, "descendants seen at exit that produced no report")
	addCount(GapProcessesReparented, dd.ReparentedAfterRoot, "processes reparented to launchd after the root started")
	addCount(GapProcessesGroupOnly, dd.GroupOnlyPIDs, "processes in the root's process group whose descent was not proven")
	addCount(GapReportsUnattributed, dd.UnattributedReports, "exec/fork reports dropped because ownership could not be proven")
	addCount(GapReportsUnreadable, dd.CollectorRecordsUnreadable+dd.UnparseableOwnReports, "reports that could not be read")
	addCount(GapImagesUnhashed, dd.ImagesUnhashed, "exec'd images whose bytes could not be digested")
	addCount(GapExecsUndigested, dd.AttributedExecsUndigested, "in-tree execs without an image digest")
	addCount(GapNetworkReportsUnproven, dd.NetworkReportsUnprovenOwnership, "network reports whose ownership could not be decided")
	addCount(GapPIDReuse, dd.PidReuseDetected, "pids that changed incarnation during the run")
	addCount(GapReportsCoalesced, dd.CoalescedDuplicates, "identical kernel reports the logging layer folded into one; "+
		"when they span distinct pids (a fork or exec storm of the same image) the folded occurrences' individual "+
		"process identity (pid, parent, per-exec digest) is not recoverable, so those processes are not in the tree")
	if dd.ForkReports > dd.ObservedChildren {
		add(GapForkReportsUnmatched, dd.ForkReports-dd.ObservedChildren,
			"fork reports exceed the children observed; some children left no other trace")
	}
}

func orUnstated(s string) string {
	if s == "" {
		return "reason not stated"
	}
	return s
}

// closersUnattributedGapCount is how many close-writes read after their
// closer exited were never shown to be the build's: every one the close
// record did not attribute (unread), and those held past the digest cap.
func closersUnattributedGapCount(d TraceDiagnostics) uint64 {
	return d.FanotifyExitedClosesUnread + d.FanotifyExitedClosesUnrecorded
}

// reasonPseudoFS begins the reason of an open of a file on a filesystem the
// kernel generates (proc, sysfs, cgroup). No package can install a file
// there, so it is not one of the reads H4 is about (formal/vuln-verdict):
// recorded, and counted apart from opens-unhashed (countUnhashedOpens).
const reasonPseudoFS = "pseudo-filesystem"

// countExecsUndigested counts the execs a trace holds no image digest for: a
// recorded program without a ProgramDigest, plus the execs whose program was
// withheld (unnamed). Each one is coverage gap execs-undigested.
func countExecsUndigested(processes []ProcessInfo, unnamed uint64) uint64 {
	n := unnamed
	for i := range processes {
		if processes[i].Program != "" && processes[i].ProgramDigest == nil {
			n++
		}
	}
	return n
}

// countUnhashedOpens returns the unhashed opens that may have read package
// bytes (opens-unhashed) and, apart, those on a kernel-generated filesystem
// and those the born ledger proved build-written (writer_verdict.go).
func countUnhashedOpens(processes []ProcessInfo) (total, pseudo, buildWritten uint64) {
	for i := range processes {
		for _, u := range processes[i].UnhashedOpens {
			switch {
			case strings.HasPrefix(u.Reason, reasonPseudoFS):
				pseudo++
			case strings.HasPrefix(u.Reason, reasonBuildWritten):
				buildWritten++
			default:
				total++
			}
		}
	}
	return total, pseudo, buildWritten
}

// fanotifyLineageRejectedSuspect is the fanotify events the eBPF lineage
// disowned when that lineage cannot be trusted to be complete: the tracer
// counted forks of the build it could not mark (LineageFail), forks admitted
// by pid number only (ForksHeuristic), or its counters were not read. A
// task with no lineage entry then may be the build's. Zero otherwise, and
// under ptrace (no Admission report), whose lineage is TracerPid.
func fanotifyLineageRejectedSuspect(d TraceDiagnostics) uint64 {
	a := d.Capture.admission()
	if a == nil || d.FanotifyLineageRejected == 0 {
		return 0
	}
	if a.LineageFail > 0 || a.ForksHeuristic > 0 || a.CountersUnread != "" {
		return d.FanotifyLineageRejected
	}
	return 0
}

// fanotifyLineageGapCount is the fanotify-lineage-undecided count: the
// undecided events plus the disowned ones in doubt. A disputed event is also
// a rejected one (senderNotBuild counts it in both), so when every rejection
// is suspect the disputes are already among them and are not added again.
// Undecided events are never rejected ones: they had no lineage answer.
func fanotifyLineageGapCount(d TraceDiagnostics) uint64 {
	if suspect := fanotifyLineageRejectedSuspect(d); suspect > 0 {
		return d.FanotifyLineageUndecided + max(suspect, d.FanotifyLineageDisputed)
	}
	return d.FanotifyLineageUndecided + d.FanotifyLineageDisputed
}

// scopeSuffix names the dependency read scopes after the workspace, if any.
func scopeSuffix(deps []string) string {
	if len(deps) == 0 {
		return ""
	}
	return " and the dependency roots " + strings.Join(deps, ", ")
}

// filesReceivedGap adds the files-received gap: each regular file a build
// process received a descriptor of (its reads make no open), or, on eBPF
// where the receive hook did not run on every receipt, one uncounted gap.
func filesReceivedGap(backend string, d TraceDiagnostics, add, addCount func(kind string, count uint64, detail string)) {
	const why = "regular files a build process received a descriptor of from another process (SCM_RIGHTS, pidfd_getfd, " +
		"seccomp addfd): reads through a received descriptor make no open, so neither the file nor the bytes read are in the trace"
	switch backend {
	case TraceBackendPtrace:
		addCount(GapFilesReceived, d.PtraceFilesReceived, why)
	case TraceBackendEBPF:
		var w *WritersDiagnostics
		if d.Capture != nil {
			w = d.Capture.Writers
		}
		if w == nil || !w.ReceiptsObserved {
			add(GapFilesReceived, 0, "the eBPF receive hook (fentry/security_file_receive) did not run on every descriptor a process "+
				"received, so a build process may have read a file another process handed it, which no open records")
			return
		}
		addCount(GapFilesReceived, w.FilesReceived, why)
	}
}

// memoryCrossProcessGap adds the memory-cross-process gap: each
// process_vm_readv or process_vm_writev a build process made on a process
// outside the trace, or, on eBPF where those calls were not observed, one
// uncounted gap.
func memoryCrossProcessGap(backend string, d TraceDiagnostics, add, addCount func(kind string, count uint64, detail string)) {
	const why = "process_vm_readv or process_vm_writev calls a build process made on a process outside the trace: " +
		"they copy bytes to or from another address space, a file it has mapped included, with no open and no read, " +
		"so neither the bytes nor their source are in the trace"
	switch backend {
	case TraceBackendPtrace:
		addCount(GapMemoryCrossProcess, d.PtraceMemoryCrossProcess, why)
	case TraceBackendEBPF:
		var w *WritersDiagnostics
		if d.Capture != nil {
			w = d.Capture.Writers
		}
		if w == nil || !w.MemoryAccessObserved {
			add(GapMemoryCrossProcess, 0, "the eBPF hook on mm_access did not run on every cross-process memory access, so a build "+
				"process may have read another process's memory (process_vm_readv), which no open records")
			return
		}
		addCount(GapMemoryCrossProcess, w.MemoryCrossProcess, why)
	}
}
