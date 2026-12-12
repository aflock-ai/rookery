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

// The coverage model of the Windows ETW backend (#25390 lane W3;
// docs/design/planned/cilock-windows-etw-tracer.md). Platform-neutral, so a
// verifier on any host recomputes the gaps from the diagnostics block.

// TraceBackendWindowsETW is the Windows Event Tracing backend: the classic
// kernel process class, Microsoft-Windows-Kernel-Process and
// Microsoft-Windows-Kernel-File in one real-time session.
const TraceBackendWindowsETW = "windows-etw"

// Gap kinds only this backend emits. They are declared here, not among trace_coverage.go's
// Gap* constants, and have no row in gapDimensionTable or in the vuln-verdict Lean model:
// which hypotheses a kind breaks is a decision about verdict soundness, made in the model and
// proved there, and a Windows trace is not credited by any verdict until that is done. A kind
// the model does not name fails closed (it breaks every hypothesis, and makes every dimension
// incomplete), which is the right answer for a backend nothing has modeled yet. Decided
// addendum in docs/design/planned/cilock-windows-etw-tracer.md; the model rows are a follow-up.
const (
	// WindowsGapAccessIntentUnknown: Kernel-File's create event has no DesiredAccess and no file type, so an open that only
	// wanted attributes is recorded as a read, a directory opened without the directory option as a file, and a write is
	// judged from the disposition.
	WindowsGapAccessIntentUnknown = "etw-access-intent-unknown"
	// WindowsGapMappedIOUnobserved: a file mapped into memory is read or written with no read or write event, so only
	// its open shows.
	WindowsGapMappedIOUnobserved = "etw-mapped-io-unobserved"
	// WindowsGapContentUnbound: ETW has no file handle, so a digest is of the bytes at the path after the build
	// ended, not of what the build read or ran; a file the build changed is digested as it ended up.
	WindowsGapContentUnbound = "etw-content-unbound"
	// WindowsGapReadEvidenceDisabled: the Windows tracer opens no file, so it signs no read and no digest; the
	// process tree and the exec image paths are what a trace carries. Returns with #25413.
	WindowsGapReadEvidenceDisabled = "etw-read-evidence-disabled"
	// WindowsGapBuildSharesSignerIdentity: the build ran as the identity that signs the attestation (the caller's own
	// restricted token, or the tracer's own token, under CILOCK_TRACE_SHARED_IDENTITY=1), so it could read the signing
	// key. The default refuses such a trace; a SYSTEM caller's build runs as LocalService and does not declare it.
	WindowsGapBuildSharesSignerIdentity = "etw-build-shares-signer-identity"
	// WindowsGapLaunchImageRace: the command's path is walked without following a link before the launch, and the
	// launch's own open of the image is checked after the fact; a component swapped for a link between the two can
	// make that one open reach a share before the suspended image check ends the child.
	WindowsGapLaunchImageRace = "etw-launch-image-race"
	// WindowsGapOutputTruncated: after the root exited and the job was ended, the build's stdout/stderr pipes were
	// still held open past the bounded drain and were closed, so the end of the captured output may be missing.
	WindowsGapOutputTruncated = "etw-output-truncated"
	// WindowsGapWritesUnrecorded: writes are classified and counted but not recorded as product evidence.
	WindowsGapWritesUnrecorded = "etw-writes-unrecorded"
	// WindowsGapTraceeCanControlSession: the build ran with the tracer's own token (the
	// CILOCK_TRACE_PRIVILEGED_BUILD opt-in). Under an Administrators or SYSTEM token its code can
	// stop the session or disable a provider after its root is recorded, or write the collector.
	// Not declared when the build ran under the restricted token (the default).
	WindowsGapTraceeCanControlSession = "etw-tracee-can-control-session"
	// WindowsGapOutOfTreeServers: a compiler or build server (VBCSCompiler, mspdbsrv, the MSBuild node) outside
	// the traced tree does work for the build that no event of the tree carries.
	WindowsGapOutOfTreeServers = "etw-out-of-tree-servers"
	// WindowsGapWorkdirSharedWithOtherBuilds: a SYSTEM caller's build runs as LocalService with its user SID
	// deny-only, so the only way it can use a working directory is a grant to a group every such build is in
	// (Users, Authenticated Users or Everyone). Any other build on the host that runs under that token can then
	// modify the same directory, and so this build's inputs and outputs before they are signed. Declared on every
	// such trace, and only after the operator asserted one trust domain on the host (CILOCK_TRACE_SHARED_WORKDIR=1);
	// closed by a private per-run workspace (#25530).
	WindowsGapWorkdirSharedWithOtherBuilds = "etw-workdir-shared-with-other-builds"
	// WindowsGapEventsUnattributed: events of a pid the tracer never linked to the build before its watermark, held
	// events dropped for a full buffer, file operations on an object whose open it never
	// saw, and opens whose completion it never saw.
	WindowsGapEventsUnattributed = "etw-events-unattributed"
)

// WindowsETWDiagnostics is the Windows ETW backend's record of what its
// session delivered (summary.diagnostics.windowsEtw). Nil on every other
// backend.
type WindowsETWDiagnostics struct {
	// Session is the session's fixed name; Providers the provider ids
	// enabled, as lowercase GUIDs.
	Session   string   `json:"session"`
	Providers []string `json:"providers"`
	// ClassicProcess: the classic kernel process class was enabled, the only
	// source of command lines.
	ClassicProcess bool `json:"classicProcess"`
	// Events is every event decoded; Processes the tree's size.
	Events    uint64 `json:"events"`
	Processes uint64 `json:"processes"`
	// EventsLost is the session's lost events, from its final counters and
	// the in-stream records, whichever is larger; BuffersLost the same for
	// real-time and log buffers together.
	EventsLost  uint64 `json:"eventsLost,omitempty"`
	BuffersLost uint64 `json:"buffersLost,omitempty"`
	// Undecodable: events of a known provider the decoder could not read.
	Undecodable uint64 `json:"undecodable,omitempty"`
	// Unlinked, UnlinkedPIDs, HeldEvicted and OrphanFileOps are etw.Stats.
	Unlinked      uint64 `json:"unlinked,omitempty"`
	UnlinkedPIDs  uint64 `json:"unlinkedPids,omitempty"`
	HeldEvicted   uint64 `json:"heldEvicted,omitempty"`
	OrphanFileOps uint64 `json:"orphanFileOps,omitempty"`
	// CmdlinesUnread: tree processes with no command line.
	CmdlinesUnread uint64 `json:"cmdlinesUnread,omitempty"`
	// WritesObserved is a LOWER BOUND: files a confirmed create made or truncated. A file that was opened and then
	// written to is counted in WritesUnconfirmed, because the write request's own completion is not settled.
	// Opens is the distinct (process, path) opens a completion confirmed; ReadsUnhashed the confirmed
	// read-capable opens (not for writing, not opened with the directory option) with no digest: a name
	// that stays "reads" in the JSON, but ETW cannot tell a file from a directory opened without the
	// directory option, so those count; ImagesUnhashed the exec images with none. Opens no completion settled are
	// under the gap etw-events-unattributed (orphanFileOps), in neither count.
	Opens          uint64 `json:"opens"`
	WritesObserved uint64 `json:"writesObserved,omitempty"`
	// WritesUnconfirmed: opens with a write, set-information, rename or delete event, or a write disposition whose
	// completion was never seen, so the write may not have happened (CREATE_NEW on a file that exists fails; a
	// write to a full volume fails). Not in WritesObserved.
	WritesUnconfirmed uint64 `json:"writesUnconfirmed,omitempty"`
	ReadsUnhashed     uint64 `json:"readsUnhashed,omitempty"`
	ImagesUnhashed    uint64 `json:"imagesUnhashed,omitempty"`
	// NonDiskOpens: create events whose name is a pipe or a device, not recorded (attempts: no outcome is matched for them). Not a gap.
	NonDiskOpens uint64 `json:"nonDiskOpens,omitempty"`
	// JobUnavailable: the root could not be put in a job object, so
	// processes that outlive it cannot be counted.
	JobUnavailable bool `json:"jobUnavailable,omitempty"`
	// TraceeToken says what the build ran with: "restricted-medium" (another
	// caller's own token, LUA-filtered) or "restricted-medium-localservice+user-deny-only"
	// (a SYSTEM caller's build: LocalService with its user SID deny-only), both
	// medium-integrity, non-administrator tokens that cannot control the tracer's
	// session or open the tracer for write; or "inherited" (the tracer's own token, by
	// CILOCK_TRACE_PRIVILEGED_BUILD=1). PrivilegedBuild is true for the opt-in.
	// Empty is an older producer: read as inherited.
	TraceeToken     string `json:"traceeToken,omitempty"`
	PrivilegedBuild bool   `json:"privilegedBuild,omitempty"`
	// SharedIdentity: the build ran as the signer's identity (the opt-in CILOCK_TRACE_SHARED_IDENTITY=1).
	SharedIdentity bool `json:"sharedIdentity,omitempty"`
	// OutlivedUnconfirmed: descendants started before the root exited that no stop event was seen for; they are
	// not counted in Outlived, and may have ended before it.
	OutlivedUnconfirmed uint64 `json:"outlivedUnconfirmed,omitempty"`
	// SessionControlDenied is the tracer's own finding, made before the build
	// started: ControlTrace(QUERY) and a no-op UPDATE on the session, tried as
	// the build's token, were both refused with access denied. ControlProbe
	// holds the two errors. It is false when not proven, whatever the token's
	// shape, and the gap etw-tracee-can-control-session follows it.
	SessionControlDenied bool   `json:"sessionControlDenied"`
	ControlProbe         string `json:"controlProbe,omitempty"`
	// Outlived: processes of the build's job still running when the root exited.
	Outlived uint64 `json:"outlived,omitempty"`
	// OutputTruncated: after the root exited and the job was ended, the build's stdout/stderr pipes were still held
	// open past the bounded drain and were closed: the end of the captured output may be missing.
	OutputTruncated bool `json:"outputTruncated,omitempty"`
	// JobNotEmpty: the job was ended and read again, and it still held a process: the signer's key hold was
	// kept until cilock exits, and what that process did is not in the trace.
	JobNotEmpty bool `json:"jobNotEmpty,omitempty"`
	// OutlivedJobExcess: processes the job held at its first reading beyond the ones the tree accounts for (a
	// dropped start event hides them). Not a survivor count: it is under descendants-unconfirmed-dead.
	OutlivedJobExcess uint64 `json:"outlivedJobExcess,omitempty"`
	// ImagesUnmapped: images whose kernel name was not a path a process can open; no path is signed for them.
	ImagesUnmapped uint64 `json:"imagesUnmapped,omitempty"`
	// JobActiveAtFirstPoll: the job's process count at its first reading after the root exited (a zero
	// reading is confirmed by a second one 25 ms later, so this is the first non-zero of the two; runs
	// 54 and 56 read a wrong 0 from the job's counter). A later
	// descendant (a grandchild launched in the grace period) can be in it, so it is Outlived only when the
	// root's stop was not seen.
	JobActiveAtFirstPoll uint64 `json:"jobActiveAtFirstPoll,omitempty"`
}

// deriveWindowsETWCoverage adds the Windows ETW backend's gaps. The always-on
// ones say what no ETW-only tracer sees; the counted ones, what this run lost.
func deriveWindowsETWCoverage(dd *WindowsETWDiagnostics, add, addCount func(string, uint64, string)) {
	if dd == nil {
		add(GapDiagnosticsMissing, 0, "Windows ETW trace carries no diagnostics.windowsEtw block")
		return
	}
	add(WindowsGapAccessIntentUnknown, 0, "Kernel-File's create event carries no DesiredAccess and no file type: an open that only "+
		"wanted attributes is recorded as a read, a directory opened without the directory option is recorded as a file, "+
		"and a write is judged from the disposition")
	add(WindowsGapMappedIOUnobserved, 0, "memory-mapped reads and writes make no read or write event, so a mapped file "+
		"shows as its open alone")
	add(WindowsGapReadEvidenceDisabled, 0, "the Windows tracer opens no file: no read is signed as evidence and no file or "+
		"image has a digest. The trace carries the process tree and the exec image paths, and counts every open as unhashed "+
		"(windows-read-evidence-disabled)")
	add(WindowsGapLaunchImageRace, 0, "the command's path is walked without following links, then launched: a component swapped for a link "+
		"in between can make the launch's own open of the image reach a share once, before the suspended image check ends the child")
	add(WindowsGapContentUnbound, 0, "ETW has no file handle: a digest is of the bytes at the path after the build ended, "+
		"not of the bytes the build read or ran. A file the build changed or replaced is digested as it ended up, and the "+
		"trace does not show that it changed")
	if !dd.SessionControlDenied {
		add(WindowsGapTraceeCanControlSession, 0, "the tracer did not prove that the build's token cannot control the ETW session "+
			"(token "+orUnstated(dd.TraceeToken)+", probe "+orUnstated(dd.ControlProbe)+"; CILOCK_TRACE_PRIVILEGED_BUILD runs the "+
			"build with the tracer's own token): its code could disable a provider mid-run or alter the collector's evidence")
	}
	if dd.TraceeToken == etwBuildSystemCallerToken {
		add(WindowsGapWorkdirSharedWithOtherBuilds, 0, "the build's working directory was usable only through a grant to a group every "+
			"LocalService build on this host is in (Users, Authenticated Users or Everyone): another build on the host could have "+
			"modified its inputs and outputs before they were signed. The operator asserted, with "+sharedWorkdirEnv+"=1, that this host runs "+
			"one trust domain; the private per-run workspace (#25530) removes the need")
	}
	if dd.SharedIdentity {
		add(WindowsGapBuildSharesSignerIdentity, 0, "the build ran as the identity that signs the attestation (opt-in "+sharedIdentityEnv+
			"=1): it could read the signing key and forge attestations that carry no gap")
	}
	add(WindowsGapWritesUnrecorded, 0, "writes are classified and counted (diagnostics.windowsEtw.writesObserved: confirmed "+
		"ones; writesUnconfirmed: attempts no completion confirmed) but not recorded as product evidence")
	add(WindowsGapOutOfTreeServers, 0, "a compiler or build server outside the traced tree (VBCSCompiler, mspdbsrv, a "+
		"reused MSBuild node) does work for the build that no event of the tree carries")
	add(GapNetworkUnobserved, 0, "no network provider is enabled: the trace lists no connection")
	addCount(GapEventsDropped, dd.EventsLost+dd.BuffersLost, fmt.Sprintf("the ETW session lost %d events and %d buffers; "+
		"what they carried is not in the trace", dd.EventsLost, dd.BuffersLost))
	addCount(GapEventsRejected, dd.Undecodable, "ETW events of a known provider the decoder could not read")
	addCount(WindowsGapEventsUnattributed, dd.Unlinked+dd.HeldEvicted+dd.OrphanFileOps,
		fmt.Sprintf("events never linked to the build's process tree before the watermark (%d, of %d pids), held events dropped "+
			"for a full buffer (%d), and file operations on an object whose open was never seen or opens whose completion was "+
			"never seen, so they may have failed (%d)",
			dd.Unlinked, dd.UnlinkedPIDs, dd.HeldEvicted, dd.OrphanFileOps))
	addCount(GapExecCmdlinesUnread, dd.CmdlinesUnread, "processes of the tree with no command line: the classic kernel "+
		"process provider was not enabled or its start event was not delivered")
	addCount(GapOpensUnhashed, dd.ReadsUnhashed, "read-capable opens recorded without a content digest: opens a completion confirmed "+
		"that were not for writing (ETW's create event has no file type, so a directory opened without the directory option is "+
		"not told from a file)")
	addCount(GapImagesUnhashed, dd.ImagesUnhashed, "exec'd images with no digest")
	if dd.JobUnavailable {
		add(GapDescendantsUnconfirmed, 0, "the root could not be put in a job object: processes that outlived it were not looked for")
	}
	addCount(GapDescendantsUnconfirmed, dd.OutlivedUnconfirmed, "descendants of the root with no stop event: counted as outlived, and "+
		"they may have ended before the root did")
	addCount(GapDescendantsUnconfirmed, dd.OutlivedJobExcess, "the build's job object held processes at its first reading that the "+
		"trace cannot account for (a start event was dropped, or the root's stop was not seen): they may be survivors, and the "+
		"count is not signed as one")
	if dd.OutputTruncated {
		add(WindowsGapOutputTruncated, 0, "the build's output pipes were still held open after the root exited and its job was "+
			"ended, past the bounded drain, and were closed: the end of the captured stdout and stderr may be missing")
	}
	if dd.JobNotEmpty {
		add(GapDescendantsUnconfirmed, 0, "the build's job object still held a process after it was ended: it could not be confirmed empty, so "+
			"the signer's key stayed held until cilock exited, and what that process did is not in the trace")
	}
	addCount(GapDescendantsOutlived, dd.Outlived,
		"processes of the build's job object were still running when the command exited; what they did after is not in the trace")
}
