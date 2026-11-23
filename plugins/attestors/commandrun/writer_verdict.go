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

import "strings"

// Writer identity for reads the build made of files it created itself
// (ebpf/born_ledger_linux.go). An open of such a file that was never hashed
// is an UnhashedOpen like any other; what the ledger adds is a verdict on
// whose bytes it read. When every writer of the inode since its birth was a
// traced task, and a traced task was seen writing it (an inode only born under
// the build, with no write observed, is not credited), the bytes are the
// build's own derived data and the inputs
// behind them are already in the read set: the open keeps its record, its
// reason gains the build-written prefix, and it is counted apart from
// opens-unhashed (countUnhashedOpens), as pseudo-filesystem opens are.

// reasonBuildWritten begins the reason of an unhashed open the born ledger
// proved to have read only bytes the build's own tasks wrote.
const reasonBuildWritten = "build-written"

// writerSnapshot is the ledger's view of an open when it ran, kept on the
// UnhashedOpen so the verdict can be taken after the trace, once the ledger's
// final state is known. Not attested: the verdict is.
type writerSnapshot struct {
	// state is the open event's WriterState (ebpf.WriterState*).
	state uint8
	// id is the opened inode under the ledger's key: its gen is the open's
	// BornGen (0 for an inode the ledger keys without a generation), not Gen.
	id fileID
	// gen is the open's own i_generation (OpenatEvent.Gen; 0 unknown). The
	// ledger keys ext4 without it (an owner can set it there, and the ledger's
	// taint hooks see that), but it still names which lifetime of a reused
	// inode number this open read, which is what an observed write must
	// match (lifetime, writeIndex.covers).
	gen uint32
	// credited is the verdict (applyWriterVerdicts): every writer of the
	// inode was the build's. markBuildWrittenOpens writes it into Reason
	// once the fanotify merge has promoted what it could. voided: the ledger
	// could not decide a creditable open; it is a gap only while the open
	// stays unhashed after the merge.
	credited, voided bool
	// byNumber: the credit's observed write matched by dev and ino alone, a
	// generation unknown on one side (writeIndex.covers), so a reuse of the
	// number voids it (voidAmbiguousWriterCredits).
	byNumber bool
}

// markBuildWrittenOpens gives every credited open still unhashed after the
// fanotify merge the build-written prefix, and returns how many, with how
// many voided opens are still unhashed (the writers-unproven gap: a voided
// open fanotify promoted to a digest is evidence, not a gap). It runs after
// the merge so an open fanotify hashed keeps the digest (the better
// evidence) rather than the verdict.
func markBuildWrittenOpens(processes []ProcessInfo) (built, voided uint64) {
	for i := range processes {
		for j := range processes[i].UnhashedOpens {
			u := &processes[i].UnhashedOpens[j]
			if u.writer.voided {
				voided++
			}
			if u.writer.credited && !strings.HasPrefix(u.Reason, reasonBuildWritten) {
				u.Reason = reasonBuildWritten + ": " + u.Reason
				u.WriterCredit = writerCreditOf(u.writer)
				built++
			}
		}
	}
	return built, voided
}

// WriterCredit values (UnhashedOpen.WriterCredit).
const (
	writerCreditGeneration = "generation"
	writerCreditNumber     = "number"
)

// writerCreditOf is how w's credit was decided: by generation, or by inode
// number alone (byNumber, or a lifetime with no generation).
func writerCreditOf(w writerSnapshot) string {
	if w.byNumber || w.lifetime().gen == 0 {
		return writerCreditNumber
	}
	return writerCreditGeneration
}

// Writer states a verdict can credit (ebpf.WriterStateCreatedNow and
// WriterStateCleanAtOpen); mirrored here so the merge needs no eBPF import
// (the ebpf package builds on Linux only). writer_verdict_linux_test.go holds
// them equal.
const (
	writerStateCreatedNow  uint8 = 2
	writerStateCleanAtOpen uint8 = 3
	writerStateAbsent      uint8 = 1
)

func (w writerSnapshot) creditable() bool {
	return w.state == writerStateCreatedNow || w.state == writerStateCleanAtOpen
}

// lifetime is the file the open read: the ledger's key with the open's own
// generation where the key has none. Its gen is 0 only when the open's
// generation is unknown too.
func (w writerSnapshot) lifetime() fileID {
	if w.id.gen == 0 {
		return fileID{dev: w.id.dev, ino: w.id.ino, gen: w.gen}
	}
	return w.id
}

// apart reports whether w and o are creditable views of two files (another
// inode, or another lifetime of its number). merge would make them absent,
// though each may be credited on its own, so the recorder keeps them apart.
func (w writerSnapshot) apart(o writerSnapshot) bool {
	return w.creditable() && o.creditable() && (w.id != o.id || w.lifetime() != o.lifetime())
}

// merge is the view of an UnhashedOpen that stands for two opens of one path
// by one process: creditable only when both were, on the same inode. An
// outsider that renames its own file over the path the build created makes
// the next open read another inode; the entry must not keep the first open's
// CREATED_NOW. Two creditable views of different inodes are absent (writer
// unknown); otherwise the uncreditable view wins, the earlier one first.
func (w writerSnapshot) merge(o writerSnapshot) writerSnapshot {
	switch {
	case !w.creditable():
		return w
	case !o.creditable():
		return o
	case w.id != o.id || w.lifetime() != o.lifetime():
		return writerSnapshot{state: writerStateAbsent, id: w.id, gen: w.gen}
	default:
		return w
	}
}

// WritersDiagnostics is the born ledger's health and its verdicts
// (diagnostics.capture.writers). Mode "born-ledger" means every hook attached
// and stayed healthy, so each BuildWritten verdict holds; "off" means none
// does, and Reason names the first condition that failed. Voided counts the
// reads a healthy ledger would have credited; coverage carries them as the
// writers-unproven gap, and they stay in opens-unhashed too.
type WritersDiagnostics struct {
	Mode   string `json:"mode"`
	Reason string `json:"reason,omitempty"`
	// HookMisses is each ledger hook's recursion_misses; MissesMeasured says
	// the kernel reports that count at all. A missed hook is a missed taint,
	// so any nonzero value turns the mode off.
	HookMisses     map[string]uint64 `json:"hookMisses,omitempty"`
	MissesMeasured bool              `json:"missesMeasured,omitempty"`
	// Ledger counters: inserts refused at the cap (any turns the mode off),
	// inodes born clean, births whose key already existed (tainted), taints
	// by hook, births tainted by the post-insert re-read, and task-storage
	// lookups that failed (treated as outside the build).
	BornOverflow   uint64 `json:"bornOverflow,omitempty"`
	Births         uint64 `json:"births,omitempty"`
	ReusedKeys     uint64 `json:"reusedKeys,omitempty"`
	TaintOpens     uint64 `json:"taintOpens,omitempty"`
	TaintReceives  uint64 `json:"taintReceives,omitempty"`
	TaintTruncates uint64 `json:"taintTruncates,omitempty"`
	RaceTaints     uint64 `json:"raceTaints,omitempty"`
	LineageMisses  uint64 `json:"lineageMisses,omitempty"`
	// TaintPermissions counts taints by a non-lineage write permission check
	// (security_file_permission MAY_WRITE|MAY_APPEND): a write through any
	// descriptor, io_uring fixed files included.
	TaintPermissions uint64 `json:"taintPermissions,omitempty"`
	// TaintIoctls counts taints by an attempt, by any task, to change a born
	// inode's generation (FS_IOC_SETVERSION and its ext4/32-bit forms).
	TaintIoctls uint64 `json:"taintIoctls,omitempty"`
	// Verdicts over the unhashed opens: BuildWritten were credited; the rest
	// stay gaps, by what the ledger said. TaintedAtOpen: tainted before the
	// open. TaintedLater: clean at the open, tainted by the end. Absent: no
	// ledger entry (writer unknown), or no snapshot. UnsupportedFS: outside
	// the allowlisted filesystems (overlayfs among them). Multi: a stacked
	// open. Voided: creditable, but the ledger was off or could not be read,
	// or credited on a write of an inode number the name reused (no
	// generation to tell the files apart, voidAmbiguousWriterCredits), and
	// still unhashed after the fanotify merge (VoidedAtVerdict counts the
	// ledger's before it).
	BuildWritten    uint64 `json:"buildWritten,omitempty"`
	TaintedAtOpen   uint64 `json:"taintedAtOpen,omitempty"`
	TaintedLater    uint64 `json:"taintedLater,omitempty"`
	Absent          uint64 `json:"absent,omitempty"`
	UnsupportedFS   uint64 `json:"unsupportedFs,omitempty"`
	Multi           uint64 `json:"multi,omitempty"`
	Voided          uint64 `json:"voided,omitempty"`
	VoidedAtVerdict uint64 `json:"voidedAtVerdict,omitempty"`
	// WriteUnobserved counts reads of a born, clean inode no traced process
	// was seen writing: not credited, so they stay in opens-unhashed. The
	// credit stands on an observed write, never on the birth alone.
	WriteUnobserved uint64 `json:"writeUnobserved,omitempty"`
	// FilesReceived counts the regular files a build process received a
	// descriptor of (SCM_RIGHTS, pidfd_getfd, seccomp addfd), whatever the
	// ledger's mode; ReceiptsObserved says the receive hook ran on every
	// receipt, so the count is a measurement (the files-received gap).
	FilesReceived    uint64 `json:"filesReceived,omitempty"`
	ReceiptsObserved bool   `json:"receiptsObserved,omitempty"`
	// MemoryCrossProcess counts the process_vm_readv and process_vm_writev
	// calls a build process made on a process outside the build, whatever
	// the ledger's mode; MemoryAccessObserved says the mm_access hook ran on
	// every such call, so the count is a measurement (the
	// memory-cross-process gap).
	MemoryCrossProcess   uint64 `json:"memoryCrossProcess,omitempty"`
	MemoryAccessObserved bool   `json:"memoryAccessObserved,omitempty"`
	// RaceEvents says, for each birth the ledger tainted by the post-insert
	// re-read (RaceTaints counts them), whether every task that held write
	// access at the race was of the build: "build", or "outside" (some other task
	// touched the inode), or "unknown" (the tracer cannot say: a toucher note
	// was lost, or a hook that notes touchers before they take write access did
	// not attach or missed a run). RaceEventsObserved says the ledger was healthy
	// and the list is complete; without it RaceEvents is empty and a reader
	// places no race. RaceBuild, RaceOutside and RaceUnknown count the events by word.
	RaceEvents         []WriterRaceEvent `json:"raceEvents,omitempty"`
	RaceEventsObserved bool              `json:"raceEventsObserved,omitempty"`
	RaceBuild          uint64            `json:"raceBuild,omitempty"`
	RaceOutside        uint64            `json:"raceOutside,omitempty"`
	RaceUnknown        uint64            `json:"raceUnknown,omitempty"`
}

// WriterRaceEvent is one raced birth (WritersDiagnostics.RaceEvents): the
// inode under the ledger's key (Gen 0 where the key has no generation), dev in
// stat(2)'s encoding.
type WriterRaceEvent struct {
	Dev    uint64 `json:"dev"`
	Ino    uint64 `json:"ino"`
	Gen    uint32 `json:"gen"`
	Racers string `json:"racers"`
}

// maxWriterViewsPerPath bounds the UnhashedOpens one process keeps for one
// path, one per file it reached that the born ledger may credit: past it, the
// last entry stands for every further file, uncreditable. It bounds the files
// of a read path's readFileSet the same way.
const maxWriterViewsPerPath = 8
