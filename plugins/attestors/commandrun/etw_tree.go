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
	"cmp"
	"path/filepath"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// etwReasonReadEvidenceDisabled is the unhashed reason of every open on this
// backend. The collector opens no file on Windows: the end-of-build read went
// through three review rounds that each found a way for a build's leftover helper
// to make it follow a link or sign a digest of the wrong thing (reparse points,
// competing completions, directory outcomes). Until a file-id and per-open design
// replaces it (#25413), a trace carries the process tree and the exec image
// paths, and every open is counted and named as unhashed. Gap
// etw-read-evidence-disabled says so in every predicate.
const etwReasonReadEvidenceDisabled = "windows-read-evidence-disabled: the Windows tracer opens no file, so no read is signed as evidence"

// etwReasonUnconfirmedOpen is the unhashed reason of an open no completion settled:
// it may have failed, so it is listed but not counted as a read.
const etwReasonUnconfirmedOpen = "completion-unconfirmed: the open may have failed; no read is signed for it"

// etwBuildInput is everything buildETWTree needs from a finished session.
type etwBuildInput struct {
	Result etw.Result
	// MapPath turns a kernel name into a path (etw.DriveMapper on Windows).
	MapPath   func(string) (string, bool)
	Session   string
	Providers []string
	Classic   bool
	// EventsLost, BuffersLost and CallbackDropped are the session's final
	// counters; Outlived the processes the job still held at the root's exit.
	EventsLost, BuffersLost, CallbackDropped uint64
	Outlived                                 uint64
	JobUnavailable                           bool
	// OutputTruncated: the build's output pipes were still open after the job was
	// ended and the bounded drain, so they were closed.
	OutputTruncated bool
	// TraceeToken is what the build ran with; Privileged the opt-in.
	TraceeToken string
	Privileged  bool
	// SharedIdentity: the build ran as the signer's identity (opt-in).
	SharedIdentity bool
	// ControlDenied is the probe's finding that the build token cannot query
	// or update the session; ControlProbe its errors.
	ControlDenied bool
	ControlProbe  string
	// Clock anchors the tree's monotonic ticks to wall time, for display only.
	Clock etw.Anchor
	// JobNotEmpty: the job was read after it was ended and still held a process, so the signer's key
	// hold was kept until the process exits.
	JobNotEmpty bool
}

// buildETWTree turns a finished ETW tree into the process list and the
// diagnostics the coverage is derived from. It is pure given its input, so it
// is tested on every host from recorded events.
func buildETWTree(in etwBuildInput) ([]ProcessInfo, *WindowsETWDiagnostics) {
	st := in.Result.Stats
	dd := &WindowsETWDiagnostics{
		Session: in.Session, Providers: in.Providers, ClassicProcess: in.Classic,
		Events: st.Events, Processes: st.Processes,
		EventsLost:           max(st.LostEvents, in.EventsLost) + in.CallbackDropped,
		BuffersLost:          max(st.LostBuffers, in.BuffersLost),
		Undecodable:          st.Undecodable,
		Unlinked:             st.UnlinkedEvents,
		UnlinkedPIDs:         st.UnlinkedPIDs,
		HeldEvicted:          st.HeldEvicted + st.BoundsEvicted,
		OrphanFileOps:        st.OrphanFileOps + st.OpensUnconfirmed,
		CmdlinesUnread:       st.CmdlinesUnread,
		NonDiskOpens:         st.NonDiskOpens,
		JobActiveAtFirstPoll: in.Outlived, // Outlived is the tree's count, below
		JobUnavailable:       in.JobUnavailable, OutputTruncated: in.OutputTruncated,
		TraceeToken: in.TraceeToken, PrivilegedBuild: in.Privileged, SharedIdentity: in.SharedIdentity,
		SessionControlDenied: in.ControlDenied, ControlProbe: in.ControlProbe,
	}
	lost := dd.EventsLost > 0 || dd.BuffersLost > 0 || dd.Undecodable > 0
	dd.JobNotEmpty = in.JobNotEmpty
	// After a loss, a process's parent link is a claim the records that told two processes of one pid
	// apart may have lost: a classic start record names only the parent's pid, and the worker that held
	// it may be gone while an unrelated process reuses it. A descendant's image and command line are
	// emitted only with independent proof of ancestry, its parent's sequence number matching a process
	// of the tree (review round 54); otherwise they are withheld and counted as unattributed.
	// The proof is a chain: each link's parent sequence number names a process that is itself proven,
	// back to the root. A child of a withheld process names a real sequence number, and is no more
	// proven than its parent (review round 1 of the core).
	bySeq := map[uint64]uint32{}
	proven := map[uint64]bool{}
	for _, p := range in.Result.Procs {
		if p.Seq != 0 {
			bySeq[p.Seq] = p.PID
			if p.Root {
				proven[p.Seq] = true
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, p := range in.Result.Procs {
			if !p.Root && p.Seq != 0 && !proven[p.Seq] && p.ParentSeq != 0 && proven[p.ParentSeq] && bySeq[p.ParentSeq] == p.ParentPID {
				proven[p.Seq] = true
				changed = true
			}
		}
	}
	kept := make([]etw.Proc, 0, len(in.Result.Procs))
	withheldPIDs := map[int]struct{}{}
	for _, p := range in.Result.Procs {
		if lost && !p.Root && (p.ParentSeq == 0 || !proven[p.ParentSeq] || bySeq[p.ParentSeq] != p.ParentPID) {
			// No proof the process is the tree's: it is not listed (its pid and its parent's would be
			// a claim of ancestry), not counted in the tree's processes or in any survivor count, and
			// counted with the events never linked. Filtered once, before anything reads the list
			// (review round 3 of the core).
			dd.Unlinked++
			withheldPIDs[int(p.PID)] = struct{}{}
			if dd.Processes > 0 {
				dd.Processes--
			}
			continue
		}
		kept = append(kept, p)
	}
	// The withheld processes' pids are unlinked pids too (issue 25634); one the tree already counted is
	// counted once (review 15, item 6).
	for _, pid := range in.Result.UnlinkedPIDSet {
		delete(withheldPIDs, int(pid))
	}
	dd.UnlinkedPIDs += uint64(len(withheldPIDs))
	// Loss that only the session's final counters report came after the tree settled its opens: what it
	// settled as confirmed is not signed as confirmed (issue 25634). A tree that knew of the loss settled with it.
	treeKnewLoss := st.LossKnown || st.LostEvents > 0 || st.LostBuffers > 0 || st.Undecodable > 0
	demote := lost && !treeKnewLoss
	// A descendant that outlived the root is read from the trace's own process
	// lifetimes, so a job that was empty by the first poll does not hide it.
	var root *etw.Proc
	for i := range kept {
		if kept[i].Root {
			root = &kept[i]
		}
	}
	if root != nil && root.Exited {
		// A process outlived the root only if it was alive at the root's exit: it
		// started before it and stopped after it (an observed survivor). One with no
		// stop event is unconfirmed, not counted. One that started after
		// the root exited (a grandchild launched in the grace period) is not.
		var n, unconfirmed, late uint64
		for _, p := range kept {
			if p.Root {
				continue
			}
			if p.Start > root.Stop {
				late++ // started after the root exited: the job may hold it, and it is not an outlived one
				continue
			}
			if p.Start == root.Stop || (p.Exited && p.Stop == root.Stop) {
				// Recorded at the very time of the root's stop: which came first cannot be
				// told, so it is not an observed survivor.
				unconfirmed++
				continue
			}
			if !p.Exited {
				// No stop event: it may have ended before the root did (a dropped event),
				// so it is not an observed survivor. It is an unconfirmed one, under the
				// descendants-unconfirmed-dead gap.
				unconfirmed++
			} else if p.Stop > root.Stop {
				if lost {
					// After a loss a stop is not tied to its incarnation: the worker's own stop and
					// the start of an unrelated process that reused its pid may be the lost records,
					// and the unrelated process's later stop would read as the worker's. The stop may
					// belong to another process, so this is no observed survivor (review round 53).
					unconfirmed++
				} else {
					n++
				}
			}
		}
		dd.OutlivedUnconfirmed = unconfirmed
		// The job saw more processes than the tree can account for (the ones the tree
		// counted and the ones it saw start after the root exited): a start event was
		// dropped. The tree's count is the lower bound; the excess is a survivor of
		// unknown count, and the gap is declared for it.
		// A known child with no stop event could still be alive: it accounts for
		// one of the job's processes, so it is not an unexplained one.
		if in.Outlived > n+late+unconfirmed {
			dd.OutlivedJobExcess = in.Outlived - (n + late + unconfirmed)
		}
		dd.Outlived = n // the tree knows when the root stopped: its count, not the job poll's
	} else {
		// The root's stop was not seen: nothing can be said to have outlived it, and
		// every process of the tree with no stop event of its own may or may not have.
		// Each is unconfirmed; what the job held beyond them is unaccounted for.
		var linked uint64
		for _, p := range kept {
			if !p.Root {
				linked++ // none can be ordered against a root stop that was not seen
			}
		}
		var excess uint64
		if in.Outlived > linked {
			excess = in.Outlived - linked
		}
		dd.OutlivedUnconfirmed = linked // the processes the tree has, each once
		dd.OutlivedJobExcess = excess   // the job's processes the tree does not have, each once
	}
	mapPath := in.MapPath
	if mapPath == nil {
		mapPath = func(s string) (string, bool) { return s, true }
	}
	procs := make([]ProcessInfo, 0, len(kept))
	for _, p := range kept {
		// An exec path is signed only for an image the mapper resolved to an
		// absolute path. A bare name (the classic provider's, when the Kernel-Process
		// start was lost), a device name or a share form that is not confidently a
		// server and a share keeps its name in Comm and signs no path: it would claim
		// an execution path the tracer never saw.
		program, ok := mapPath(p.Image)
		if !ok || !etwAbsPath(program) {
			program = ""
			dd.ImagesUnmapped++
		}
		pi := ProcessInfo{ProcessID: int(p.PID), ParentPID: int(p.ParentPID), Cmdline: p.Cmdline,
			Comm: filepath.Base(strings.ReplaceAll(cmp.Or(program, p.Image), `\`, "/"))}
		dd.ImagesUnhashed++ // no file is opened: the image path is recorded, never a digest
		if program != "" {
			pi.setProgram(program, nil)
			pi.SyscallEvents = append(pi.SyscallEvents, SyscallEvent{Syscall: "execve", Path: program, Timestamp: etwTime(in.Clock.FiletimeOf(p.Start))})
		}
		for _, o := range p.Opens {
			// The signed counts are of what a completion confirmed. An open no
			// completion settled may have failed: it is listed (a read) or counted apart
			// (a write attempt), and is under the gap for opens whose completion was
			// never seen, never in these counts.
			if demote && (o.Confirmed || o.Wrote || o.ConfirmedRead) {
				o.Confirmed, o.ConfirmedRead = false, false
				if o.Wrote {
					o.Wrote, o.WriteAttempted = false, true
				}
				dd.OrphanFileOps++ // settled before the loss was known: counted with the opens no completion settled
			}
			if o.Confirmed {
				dd.Opens++
			}
			if o.Wrote {
				dd.WritesObserved++
			} else if o.WriteAttempted {
				dd.WritesUnconfirmed++
			}
			if !o.Read {
				continue
			}
			// Every open that may have read is named, never signed as a read and never
			// opened. A directory-only open is not a read.
			reason := etwReasonReadEvidenceDisabled
			if o.ConfirmedRead {
				dd.ReadsUnhashed++
			} else {
				reason = etwReasonUnconfirmedOpen
			}
			pi.UnhashedOpens = append(pi.UnhashedOpens, UnhashedOpen{Path: o.Path, Reason: reason})
		}
		procs = append(procs, pi)
	}
	return procs, dd
}

// etwTime renders a FILETIME (100 ns ticks since 1601) as RFC 3339.
func etwTime(ft uint64) string {
	const epochDiff = 116444736000000000 // 1601 to 1970, in ticks
	if ft < epochDiff {
		return ""
	}
	return time.Unix(0, int64(ft-epochDiff)*100).UTC().Format(time.RFC3339Nano)
}

// etwAbsPath reports whether p is an absolute Windows path: a drive path, a UNC
// path or an extended-length path.
func etwAbsPath(p string) bool {
	switch {
	case strings.HasPrefix(p, `\\`):
		return len(p) > 2
	case len(p) >= 3 && p[1] == ':' && p[2] == '\\' && (p[0]|0x20 >= 'a' && p[0]|0x20 <= 'z'):
		return true
	}
	return false
}
