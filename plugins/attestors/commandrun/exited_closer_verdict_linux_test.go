// jade:ring local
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

package commandrun

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
)

type closerKey struct {
	dev, ino uint64
	pid      int
}

type fakeCloseRecord struct {
	seen      map[closerKey]ebpf.CloserSeen
	overflow  uint64
	err       error
	lookupErr error // Lookup alone fails; Overflowed still succeeds
	failKeys  map[closerKey]bool
	closed    bool
}

func (f *fakeCloseRecord) Lookup(dev, ino uint64, pid int) (ebpf.CloserSeen, bool, error) {
	if f.err != nil {
		return ebpf.CloserSeen{}, false, f.err
	}
	if f.lookupErr != nil {
		return ebpf.CloserSeen{}, false, f.lookupErr
	}
	if f.failKeys[closerKey{dev, ino, pid}] {
		return ebpf.CloserSeen{}, false, errors.New("map lookup")
	}
	s, ok := f.seen[closerKey{dev, ino, pid}]
	return s, ok, nil
}
func (f *fakeCloseRecord) Overflowed() (uint64, error) { return f.overflow, f.err }
func (f *fakeCloseRecord) Close()                      { f.closed = true }

// The verdict reads only what the kernel recorded at each close, while the
// closer was current: whether a task of the build's fork lineage closed the
// file under that pid, and whether any other task did. How a pid number came
// to have two owners (an allocator wrap, a nearly full pid space, a number
// held by an exited group or session leader, clone3 set_tid, a /proc that
// hides or misnames processes) does not enter it: each of those is a second
// closer on the same (file, pid), which records other. These are the nine
// findings of #15845's pid-ledger rounds, all of that shape.
func TestExitedCloserVerdictTrustsOnlyTheCloseRecord(t *testing.T) {
	c := fanotify.ExitedClose{Path: "/ws/out.o", Pid: 4321, Dev: 8<<8 | 1, Ino: 77}
	key := closerKey{c.Dev, c.Ino, c.Pid}
	// A close the record holds no entry for was never shown to be anyone's:
	// it is not the build's, and the run names the record unread so the
	// signed coverage counts it (Codex, #15845 on 109ff73fc6). Other is no
	// proof the closer was outside the build: a build task whose task storage
	// the fork could not allocate carries no lineage mark either (Codex,
	// #15845 on 14862f008b), so it is unread too.
	for _, tc := range []struct {
		name string
		seen map[closerKey]ebpf.CloserSeen
		want bool
		off  string
	}{
		{"the build's lineage closed it, and no one else", map[closerKey]ebpf.CloserSeen{key: {Build: true}}, true, ""},
		{"a reused pid also closed it", map[closerKey]ebpf.CloserSeen{key: {Build: true, Other: true}}, false, closerRecordUnread},
		{"only a closer with no lineage mark", map[closerKey]ebpf.CloserSeen{key: {Other: true}}, false, closerRecordUnread},
		{"no record of this close", map[closerKey]ebpf.CloserSeen{}, false, closerRecordUnread},
		{"the build closed another file", map[closerKey]ebpf.CloserSeen{{c.Dev, c.Ino + 1, c.Pid}: {Build: true}}, false, closerRecordUnread},
		{"another pid of the build closed it", map[closerKey]ebpf.CloserSeen{{c.Dev, c.Ino, c.Pid + 1}: {Build: true}}, false, closerRecordUnread},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isBuild, tally := exitedCloserVerdict(&fakeCloseRecord{seen: tc.seen})
			if got := isBuild(c); got != tc.want {
				t.Fatalf("build = %v, want %v", got, tc.want)
			}
			unread, off := tally()
			if off != tc.off {
				t.Fatalf("off %q, want %q", off, tc.off)
			}
			if want := uint64(0); tc.off != "" && unread != 1 || tc.off == "" && unread != want {
				t.Fatalf("unread %d: every close the record does not show to be the build's alone is unread", unread)
			}
		})
	}
}

// No record, a record that overflowed, or one that cannot be read: no exited
// closer is the build's, every one is counted unread, and why is named.
func TestExitedCloserVerdictWithoutAWholeRecordAttributesNothing(t *testing.T) {
	c := fanotify.ExitedClose{Path: "/ws/out.o", Pid: 4321, Dev: 8<<8 | 1, Ino: 77}
	seen := map[closerKey]ebpf.CloserSeen{{c.Dev, c.Ino, c.Pid}: {Build: true}}
	for _, tc := range []struct {
		name string
		w    closeRecorder
		off  string
	}{
		{"no record (ptrace, or fentry/__fput would not attach)", nil, closerRecordAbsent},
		{"overflowed", &fakeCloseRecord{seen: seen, overflow: 1}, closerRecordOverflow},
		{"unreadable", &fakeCloseRecord{seen: seen, err: errors.New("map lookup")}, closerRecordUnread},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isBuild, tally := exitedCloserVerdict(tc.w)
			if isBuild(c) {
				t.Fatal("attributed with no whole record")
			}
			if unread, off := tally(); unread != 1 || off != tc.off {
				t.Fatalf("unread %d, off %q; want 1, %q", unread, off, tc.off)
			}
		})
	}
}

// One state per close, as the record can show it.
type closeState int

const (
	closeBuildOnly    closeState = iota // whole entry: the build's lineage only
	closeOtherShown                     // whole entry: a closer with no lineage mark (not proof of foreign)
	closeNoEntry                        // the record holds no entry
	closeNeitherMark                    // an entry with neither mark
	closeLookupFails                    // the lookup errs
	closeUnidentified                   // no (dev, ino) to look up
)

var allCloseStates = []closeState{closeBuildOnly, closeOtherShown, closeNoEntry, closeNeitherMark, closeLookupFails, closeUnidentified}

// stageCloses builds the closes and one record that shows each its state.
func stageCloses(states []closeState) ([]fanotify.ExitedClose, *fakeCloseRecord) {
	w := &fakeCloseRecord{seen: map[closerKey]ebpf.CloserSeen{}, failKeys: map[closerKey]bool{}}
	closes := make([]fanotify.ExitedClose, 0, len(states))
	for i, st := range states {
		c := fanotify.ExitedClose{Path: fmt.Sprintf("/ws/u%d.o", i), Pid: 4000 + i, Dev: 8<<8 | 1, Ino: uint64(100 + i)}
		k := closerKey{c.Dev, c.Ino, c.Pid}
		switch st {
		case closeBuildOnly:
			w.seen[k] = ebpf.CloserSeen{Build: true}
		case closeOtherShown:
			w.seen[k] = ebpf.CloserSeen{Other: true}
		case closeNeitherMark:
			w.seen[k] = ebpf.CloserSeen{}
		case closeLookupFails:
			w.failKeys[k] = true
		case closeUnidentified:
			c.Dev, c.Ino = 0, 0
		}
		closes = append(closes, c)
	}
	return closes, w
}

// gapFor runs the verdict over closes the way stop() does and returns the
// signed gap count, with capDropped closes the handler could not hold.
func gapFor(t *testing.T, states []closeState, capDropped uint64) (gap, attributed, foreign uint64) {
	t.Helper()
	closes, w := stageCloses(states)
	isBuild, tally := exitedCloserVerdict(w)
	for _, c := range closes {
		if isBuild(c) && c.Dev != 0 {
			attributed++
		} else {
			foreign++
		}
	}
	unread, off := tally()
	d := TraceDiagnostics{
		FanotifyExitedClosesAttributed:     attributed,
		FanotifyExitedClosesForeign:        foreign,
		FanotifyExitedClosesUnread:         unread,
		FanotifyExitedClosesUnrecorded:     capDropped,
		FanotifyExitedCloserAttributionOff: off,
	}
	return closersUnattributedGapCount(d), attributed, foreign
}

// The gap counts every close the record did not show to be the build's alone,
// each once (Codex, #15845 on 4e98c6b69d counted one close twice), plus those
// past the cap. A close marked other is in it: the mark is no proof the
// closer was outside the build (Codex, #15845 on 14862f008b).
func TestClosersUnattributedGapCountsEveryCloseNotShownTheBuilds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		states []closeState
		cap    uint64
		want   uint64
	}{
		{"all marked other", []closeState{closeOtherShown, closeOtherShown, closeOtherShown}, 0, 3},
		{"one marked other, one with no entry", []closeState{closeOtherShown, closeNoEntry}, 0, 2},
		{"one marked other, one failed lookup, 3 past the cap", []closeState{closeOtherShown, closeLookupFails}, 3, 5},
		{"the build's and one marked other", []closeState{closeBuildOnly, closeOtherShown}, 0, 1},
		{"only the build's", []closeState{closeBuildOnly, closeBuildOnly}, 0, 0},
		{"only past the cap", nil, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if gap, _, _ := gapFor(t, tc.states, tc.cap); gap != tc.want {
				t.Fatalf("gap %d, want %d", gap, tc.want)
			}
		})
	}
}

// Every pair of close states, each with and without closes past the cap: the
// gap is exactly the closes not shown to be the build's alone plus those past
// the cap.
func TestClosersUnattributedGapOverEveryPairOfCloses(t *testing.T) {
	answered := func(st closeState) bool { return st == closeBuildOnly }
	for _, a := range allCloseStates {
		for _, b := range allCloseStates {
			for _, capDropped := range []uint64{0, 2} {
				var want uint64 = capDropped
				for _, st := range []closeState{a, b} {
					if !answered(st) {
						want++
					}
				}
				gap, attributed, foreign := gapFor(t, []closeState{a, b}, capDropped)
				if gap != want {
					t.Errorf("states %d,%d cap %d: gap %d, want %d", a, b, capDropped, gap, want)
				}
				var wantAttr uint64
				for _, st := range []closeState{a, b} {
					if st == closeBuildOnly {
						wantAttr++
					}
				}
				if attributed != wantAttr || attributed+foreign != 2 {
					t.Errorf("states %d,%d: attributed %d foreign %d", a, b, attributed, foreign)
				}
			}
		}
	}
}

// With no record at all, every exited close is unread and in the gap.
func TestClosersUnattributedGapWithoutARecordIsEveryClose(t *testing.T) {
	closes, _ := stageCloses([]closeState{closeOtherShown, closeBuildOnly, closeNoEntry})
	isBuild, tally := exitedCloserVerdict(nil)
	for _, c := range closes {
		if isBuild(c) {
			t.Fatal("attributed with no record")
		}
	}
	unread, off := tally()
	d := TraceDiagnostics{FanotifyExitedClosesForeign: 3, FanotifyExitedClosesUnread: unread, FanotifyExitedCloserAttributionOff: off}
	if n := closersUnattributedGapCount(d); n != 3 || off != closerRecordAbsent {
		t.Fatalf("gap %d off %q, want 3 %q", n, off, closerRecordAbsent)
	}
}

// The record's overflow counter reads, but a lookup of one close fails: that
// close is not shown to be the build's, and the run names the record unread so
// the coverage gap counts it (Codex, #15845 on 277527448e). Before, the close
// went foreign with off empty, and the signed coverage named no gap.
func TestExitedCloserVerdictWithAFailedLookupNamesTheRecordUnread(t *testing.T) {
	c := fanotify.ExitedClose{Path: "/ws/out.o", Pid: 4321, Dev: 8<<8 | 1, Ino: 77}
	w := &fakeCloseRecord{
		seen:      map[closerKey]ebpf.CloserSeen{{c.Dev, c.Ino, c.Pid}: {Build: true}},
		lookupErr: errors.New("map lookup"),
	}
	isBuild, tally := exitedCloserVerdict(w)
	if isBuild(c) {
		t.Fatal("a close whose record could not be read was attributed")
	}
	unread, off := tally()
	if off != closerRecordUnread || unread != 1 {
		t.Fatalf("unread %d off %q after a failed lookup, want 1 %q", unread, off, closerRecordUnread)
	}
	d := TraceDiagnostics{FanotifyExitedClosesForeign: 1, FanotifyExitedClosesUnread: unread, FanotifyExitedCloserAttributionOff: off}
	if n := closersUnattributedGapCount(d); n != 1 {
		t.Fatalf("gap count %d, want 1: the unread close must be in the signed coverage", n)
	}
}

// The sibling of a failed lookup: a held close whose file could not be
// identified (fstat of the event fd failed) cannot be looked up at all, so it
// too names the record unread rather than passing as a foreign close the
// record vouched for.
func TestExitedCloserVerdictWithAnUnidentifiedFileNamesTheRecordUnread(t *testing.T) {
	isBuild, tally := exitedCloserVerdict(&fakeCloseRecord{seen: map[closerKey]ebpf.CloserSeen{}})
	if isBuild(fanotify.ExitedClose{Path: "/ws/out.o", Pid: 4321}) {
		t.Fatal("an unidentified close was attributed")
	}
	unread, off := tally()
	if off != closerRecordUnread || unread != 1 {
		t.Fatalf("unread %d off %q for an unidentified close, want 1 %q", unread, off, closerRecordUnread)
	}
	d := TraceDiagnostics{FanotifyExitedClosesForeign: 1, FanotifyExitedClosesUnread: unread, FanotifyExitedCloserAttributionOff: off}
	if n := closersUnattributedGapCount(d); n != 1 {
		t.Fatalf("gap count %d, want 1: the unread close must be in the signed coverage", n)
	}
}

// The gap is the unread closes plus those held past the cap; the foreign count
// alone does not enter it (every foreign close is also counted unread).
func TestClosersUnattributedGap(t *testing.T) {
	d := TraceDiagnostics{FanotifyExitedClosesForeign: 3, FanotifyExitedClosesUnread: 3, FanotifyExitedCloserAttributionOff: closerRecordAbsent}
	if n := closersUnattributedGapCount(d); n != 3 {
		t.Fatalf("gap count %d with no record, want 3", n)
	}
	d = TraceDiagnostics{FanotifyExitedClosesForeign: 3}
	if n := closersUnattributedGapCount(d); n != 0 {
		t.Fatalf("gap count %d with no unread close: the gap is unread plus unrecorded", n)
	}
	// An exited close the handler could not hold (the digest cap) was never
	// decided, record or not: it is a gap either way (Codex, #15845 round 6).
	d.FanotifyExitedClosesUnrecorded = 2
	if n := closersUnattributedGapCount(d); n != 2 {
		t.Fatalf("gap count %d with 2 unheld closes and a whole record, want 2", n)
	}
	d.FanotifyExitedClosesUnread, d.FanotifyExitedCloserAttributionOff = 3, closerRecordAbsent
	if n := closersUnattributedGapCount(d); n != 5 {
		t.Fatalf("gap count %d with 3 unread and 2 unheld closes, want 5", n)
	}
}

// Every combination the verdict can see for one close: identity known or not,
// lookup error or not, entry present or not, and each mark set or not. A
// close may leave off empty only when it is attributed: the record shows the
// build's lineage alone closed it. Every other combination, including any
// added later, must name the record unread, so the signed coverage counts it.
func TestExitedCloserVerdictLeavesNoGaplessCloseThatIsNotTheBuilds(t *testing.T) {
	for _, identified := range []bool{true, false} {
		for _, lookupFails := range []bool{false, true} {
			for _, present := range []bool{true, false} {
				for _, build := range []bool{false, true} {
					for _, other := range []bool{false, true} {
						c := fanotify.ExitedClose{Path: "/ws/out.o", Pid: 4321}
						if identified {
							c.Dev, c.Ino = 8<<8|1, 77
						}
						w := &fakeCloseRecord{seen: map[closerKey]ebpf.CloserSeen{}}
						if present {
							w.seen[closerKey{c.Dev, c.Ino, c.Pid}] = ebpf.CloserSeen{Build: build, Other: other}
						}
						if lookupFails {
							w.lookupErr = errors.New("map lookup")
						}
						isBuild, tally := exitedCloserVerdict(w)
						got := isBuild(c)
						unread, off := tally()
						whole := identified && !lookupFails && present
						wantBuild := whole && build && !other
						name := fmt.Sprintf("identified=%v lookupFails=%v present=%v build=%v other=%v", identified, lookupFails, present, build, other)
						if got != wantBuild {
							t.Errorf("%s: build = %v, want %v", name, got, wantBuild)
						}
						if !got && (off == "" || unread != 1) {
							t.Errorf("%s: not the build's with unread %d off %q: outside the gap", name, unread, off)
						}
						if wantBuild && (off != "" || unread != 0) {
							t.Errorf("%s: unread %d off %q though the record answered", name, unread, off)
						}
					}
				}
			}
		}
	}
}

// An exited close whose fd would not resolve is held with no path. Even when
// the record shows the build's lineage closed that (file, pid), there is no
// path to make a product of: it is unread and in the gap, never attributed
// (Codex, #15845 on 2e2a76f0d5).
func TestExitedCloseWithNoPathIsUnreadAndInTheGap(t *testing.T) {
	c := fanotify.ExitedClose{Pid: 4321, Dev: 8<<8 | 1, Ino: 77}
	isBuild, tally := exitedCloserVerdict(&fakeCloseRecord{seen: map[closerKey]ebpf.CloserSeen{{c.Dev, c.Ino, c.Pid}: {Build: true}}})
	if isBuild(c) {
		t.Fatal("a close with no path was attributed")
	}
	unread, off := tally()
	d := TraceDiagnostics{FanotifyExitedClosesForeign: 1, FanotifyExitedClosesUnread: unread, FanotifyExitedCloserAttributionOff: off}
	if n := closersUnattributedGapCount(d); n != 1 {
		t.Fatalf("gap %d, want 1 for an exited close whose path would not resolve", n)
	}
}
