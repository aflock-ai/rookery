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

import "fmt"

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
)

// Gap kinds. Stable vocabulary: a policy matches on these strings.
const (
	GapTracerUnknown = "tracer-unknown"

	// Linux (eBPF and ptrace).
	GapFanotifyDisabled     = "fanotify-disabled"
	GapFanotifyUnavailable  = "fanotify-unavailable"
	GapFanotifyStateUnknown = "fanotify-state-unknown"
	GapEventsDropped        = "events-dropped"
	GapFanotifyEventsLost   = "fanotify-events-lost"
	GapOpensUnhashed        = "opens-unhashed"
	GapSyscallsUntraced     = "syscalls-untraced"
	GapSyscallStopsLost     = "syscall-stops-lost"
	// GapPathResolvedAtEntry: rename and unlink names the ptrace tracer
	// resolved through a symlink or `..` at the entry stop, bound to the
	// filesystem as it was then.
	GapPathResolvedAtEntry = "path-resolved-at-entry"
	// GapDescendantsUnconfirmed: processes the ptrace backend killed after
	// the command exited but could not confirm dead.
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
	// GapEventsRejected: events the kernel emitted that the userspace watched
	// set discarded (their parent pid had not been seen yet). Each one is
	// evidence the trace does not contain.
	GapEventsRejected        = "events-rejected-by-userspace"
	GapExecCmdlinesTruncated = "exec-cmdlines-truncated"

	// macOS sandbox-report backend.
	GapDiagnosticsMissing       = "diagnostics-missing"
	GapExecSuccessUnconfirmed   = "exec-success-unconfirmed"
	GapExecDigestUnbound        = "exec-digest-unbound"
	GapFileReadsUnobserved      = "file-reads-unobserved"
	GapFileReadsScoped          = "file-reads-scoped"
	GapFileReadsUnproven        = "file-reads-unproven"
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
// (tracing_linux.go handleSyscall). Kept next to the gap so the claim and the
// code it describes are reviewed together.
const ptraceUntracedSyscalls = "the ptrace backend records execve, execveat, open, creat, openat, openat2, " +
	"open_by_handle_at and the network/file-op syscalls it has handlers for; io_uring file access is not recorded, and an " +
	"execveat through a descriptor or relative path is recorded without its program path; openat2's O_CREAT and O_TRUNC " +
	"are read from tracee memory, so a creation or truncation by a read-only openat2 may be missing from the writes"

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
			"eBPF ring-buffer events dropped under pressure; the opens they carried are not in the trace")
		addCount(GapFanotifyEventsLost, d.FanotifyTimeouts+d.FanotifyQueueOverflows+d.FanotifyDigestsCapHit,
			"fanotify events timed out, overflowed the kernel queue, or exceeded the digest cap")
		addCount(GapOpensUnhashed, d.UnhashedOpensTotal,
			"opens recorded without a content digest (see processes[].unhashedOpens for reasons)")
		addCount(GapExecCmdlinesUnread, d.ExecCmdlinesUnread,
			"execs whose argv the kernel did not deliver; any cmdline recorded for them was read from /proc afterwards and may be absent or the previous image's")
		addCount(GapExecCmdlinesTruncated, d.ExecCmdlinesTruncated,
			"execs whose argv exceeded the kernel-side buffer (MAX_ARG_STRLEN, 128 KiB); the recorded cmdline is the prefix that fit")
		addCount(GapEventsRejected, d.EventsRejectedByUserspace,
			fmt.Sprintf("events the kernel delivered that userspace discarded because their parent was not yet known "+
				"(%d of them execs); they are not in the trace", d.ExecsRejectedByUserspace))
		if in.Backend == TraceBackendEBPF {
			addCount(GapPathNameUnproven, d.EBPFNamesUnverified+d.EBPFNamesMismatched+d.EBPFNamesCheckedLate,
				fmt.Sprintf("renames, unlinks and chmods whose name is not proven (eBPF names are proven only once #13623 binds them in the kernel): %d with no kernel identity to check against (the fentry/security_path_* hooks did not attach, or their stash was full), not recorded; %d whose name did not match the kernel's identity as checked by a stat after the call (a rewrite, or a directory replaced since), not recorded; %d recorded after that check passed", d.EBPFNamesUnverified, d.EBPFNamesMismatched, d.EBPFNamesCheckedLate))
		}
		if in.Backend == TraceBackendPtrace {
			add(GapSyscallsUntraced, 0, ptraceUntracedSyscalls)
			addCount(GapPathNameRace, d.PtraceNameRaces,
				"opens whose path, as read from the tracee's memory, named a different file than the kernel opened: the tracee rewrote it in between. The record carries the name from the kernel's side; each one is a tamper attempt")
			addCount(GapPathNameUnproven, d.PtraceNamesUnproven,
				"recorded path names that could not be proven to be the kernel's: an open whose file was gone, or whose descriptor a task sharing the table could replace; and every rename and unlink, recorded under the name read at entry, which ptrace cannot prove the kernel used")
			addCount(GapSyscallStopsLost, d.PtraceSyscallStopsLost,
				"syscall stops whose registers or arguments could not be read (process killed while stopped)")
			addCount(GapPathResolvedAtEntry, d.PtracePathsResolvedAtEntry,
				"rename, unlink and chmod names resolved through a symlink or `..` when the call began; another process can change that path before the kernel walks it, so they name what it reached then")
			addCount(GapDescendantsUnconfirmed, d.PtraceDescendantsUnconfirmed,
				"processes the command left running were killed but not confirmed dead; one may act after the trace")
		}
	case TraceBackendDarwinSandbox:
		deriveDarwinCoverage(d.Darwin, add, addCount)
	default:
		add(GapTracerUnknown, 0, fmt.Sprintf("tracer %q has no known coverage model", in.Backend))
	}

	c.Complete = len(c.Gaps) == 0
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
			" (digests by default; --trace-file-content adds the retained text)")
	} else {
		add(GapFileReadsUnobserved, 0, "workspace file-read delivery was not proven, so reads are recorded "+
			"best-effort and not claimed as complete")
	}
	addCount(GapFileReadsUnproven, dd.UnprovenFileReadReports, "file-read reports whose ownership could not be proven")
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
