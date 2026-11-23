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

package ebpf

import (
	"encoding/binary"
	"errors"
	"testing"
)

// raceBytes is a struct born_val: taint, dead, pending, the race bytes.
func raceBytes(raced, preLin, preOut, postLin, postOut, other byte) []byte {
	v := make([]byte, bornValSize)
	v[bornValRaced], v[bornValPreLin], v[bornValPreOut] = raced, preLin, preOut
	v[bornValPostLin], v[bornValPostOut], v[bornValOther] = postLin, postOut, other
	return v
}

func diedBytes(v []byte) []byte { v[bornValDied] = 1; return v }

// The verdict is "build" only for a raced birth with a build task seen and
// nothing else: any outside touch, a cause that is not a race, a lost note, or
// no toucher seen at all is not a claim. No clock decides anything.
func TestRaceVerdictOf(t *testing.T) {
	for _, c := range []struct {
		name string
		val  []byte
		lost bool
		want string
	}{
		{"not a raced birth", raceBytes(0, 1, 0, 1, 0, 0), false, ""},
		{"a short value", make([]byte, 8), false, ""},
		{"a build task before the birth", raceBytes(1, 1, 0, 0, 0, 0), false, RacersBuild},
		{"a build task after the birth", raceBytes(1, 0, 0, 1, 0, 0), false, RacersBuild},
		{"build tasks before and after", raceBytes(1, 1, 0, 1, 0, 0), false, RacersBuild},
		{"an outside task before the birth", raceBytes(1, 1, 1, 0, 0, 0), false, RacersOutside},
		{"an outside task after the birth", raceBytes(1, 1, 0, 0, 1, 0), false, RacersOutside},
		{"an outside task alone", raceBytes(1, 0, 1, 0, 0, 0), false, RacersOutside},
		{"no toucher seen", raceBytes(1, 0, 0, 0, 0, 0), false, RacersUnknown},
		{"a cause that is not a race", raceBytes(1, 1, 0, 0, 0, 1), false, RacersUnknown},
		{"a note may be lost", raceBytes(1, 1, 0, 0, 0, 0), true, RacersUnknown},
		{"a note may be lost, an outsider seen", raceBytes(1, 1, 1, 0, 0, 0), true, RacersOutside},
		{"a note may be lost, nobody seen", raceBytes(1, 0, 0, 0, 0, 0), true, RacersUnknown},
		{"not raced, notes lost", raceBytes(0, 0, 0, 0, 0, 0), true, ""},
		{"died number, an outsider noted", diedBytes(raceBytes(1, 1, 1, 0, 0, 0)), false, RacersUnknown},
		{"died number, build only", diedBytes(raceBytes(1, 1, 0, 0, 0, 0)), false, RacersUnknown},
		{"died number, an outsider noted, notes lost", diedBytes(raceBytes(1, 1, 1, 0, 0, 0)), true, RacersUnknown},
		{"died number, an outsider noted after the birth", diedBytes(raceBytes(1, 0, 0, 0, 1, 0)), false, RacersUnknown},
		{"died number, not raced", diedBytes(raceBytes(0, 1, 0, 0, 0, 0)), false, ""},
	} {
		if got := raceVerdictOf(c.val, c.lost); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// born_val's size and the offsets the verdict reads are the C struct's.
func TestBornValLayout(t *testing.T) {
	if bornValSize != 16 || bornValRaced != 8 || bornValOther != 13 {
		t.Fatalf("born_val layout: size %d raced at %d other at %d", bornValSize, bornValRaced, bornValOther)
	}
}

// RaceEvents needs a healthy ledger; the notes being untrustworthy never
// removes an event, it only takes away "build".
func TestRaceEventsNeedAHealthyLedger(t *testing.T) {
	for _, c := range []struct {
		w    WritersCapture
		want bool
	}{
		{WritersCapture{Mode: WritersModeBornLedger}, true},
		{WritersCapture{Mode: WritersModeOff}, false},
	} {
		if got := raceEventsTrusted(c.w); got != c.want {
			t.Errorf("%+v: trusted %v, want %v", c.w, got, c.want)
		}
	}
	var c *Consumer
	if ev, ok := c.RaceEvents(WritersCapture{Mode: WritersModeBornLedger}); ok || len(ev) != 0 {
		t.Errorf("a nil consumer: observed %v with %d events", ok, len(ev))
	}
}

// Notes are lost whenever any holder of write access could lack one: a touch
// hook that did not attach or missed a run, a refused insert, an object that
// does not count refusals.
func TestRaceNotesLost(t *testing.T) {
	ok := WritersCapture{Mode: WritersModeBornLedger, PreCounted: true, StackedCounted: true, TouchObserved: true}
	if raceNotesLost(ok) {
		t.Error("healthy notes reported lost")
	}
	for name, w := range map[string]WritersCapture{
		"a touch hook unobserved": {Mode: WritersModeBornLedger, PreCounted: true, StackedCounted: true},
		"a refused insert":        {Mode: WritersModeBornLedger, PreCounted: true, StackedCounted: true, TouchObserved: true, PreOverflow: 1},
		"refusals not counted":    {Mode: WritersModeBornLedger, TouchObserved: true},
		"a stacked write open":    {Mode: WritersModeBornLedger, PreCounted: true, StackedCounted: true, TouchObserved: true, StackedTouch: 1},
		"stacked opens uncounted": {Mode: WritersModeBornLedger, PreCounted: true, TouchObserved: true},
	} {
		if !raceNotesLost(w) {
			t.Errorf("%s: notes reported intact", name)
		}
	}
}

func raceKey(ino uint64, gen uint32) []byte {
	k := make([]byte, 16)
	binary.NativeEndian.PutUint64(k[0:], ino)
	binary.NativeEndian.PutUint32(k[12:], gen)
	return k
}

func iter(entries ...[][]byte) func() ([]byte, []byte, bool) {
	i := 0
	return func() ([]byte, []byte, bool) {
		if i >= len(entries) {
			return nil, nil, false
		}
		e := entries[i]
		i++
		return e[0], e[1], true
	}
}

// The list claims exactly the births the ledger counted: one event each, in
// order, and none when a race is unaccounted for or the map could not be read.
// With the notes lost an event is still there, and a build-only entry is
// unknown in it.
func TestRaceEventsAccountForEveryCountedBirth(t *testing.T) {
	ok := func() error { return nil }
	build := raceBytes(1, 1, 0, 0, 0, 0)
	intact := WritersCapture{Mode: WritersModeBornLedger, PreCounted: true, StackedCounted: true, TouchObserved: true}
	e := func(ino uint64, v []byte) [][]byte { return [][]byte{raceKey(ino, 7), v} }
	w2 := intact
	w2.RaceTaint = 2
	ev, observed := raceEventsFrom(w2, iter(e(9, build), e(2, raceBytes(0, 0, 0, 0, 0, 0)), e(3, raceBytes(1, 0, 1, 0, 0, 0))), ok)
	if !observed || len(ev) != 2 || ev[0].Ino != 3 || ev[0].Racers != RacersOutside || ev[1].Ino != 9 || ev[1].Racers != RacersBuild {
		t.Fatalf("events %+v observed %v", ev, observed)
	}
	lost := w2
	lost.TouchObserved = false
	ev, observed = raceEventsFrom(lost, iter(e(9, build), e(3, raceBytes(1, 0, 1, 0, 0, 0))), ok)
	if !observed || len(ev) != 2 || ev[0].Racers != RacersOutside || ev[1].Racers != RacersUnknown {
		t.Fatalf("with the touch hooks unobserved: events %+v observed %v, want outside and unknown", ev, observed)
	}
	// A number that came back is one key with two raced births: one event, both
	// births accounted for, unknown (the key died).
	wTwice := intact
	wTwice.RaceTaint = 3
	twice := diedBytes(raceBytes(2, 1, 0, 0, 0, 0))
	ev, observed = raceEventsFrom(wTwice, iter(e(9, build), e(4, twice)), ok)
	if !observed || len(ev) != 3 || ev[0].Ino != 4 || ev[1].Ino != 4 || ev[0].Racers != RacersUnknown || ev[1].Racers != RacersUnknown || ev[2].Racers != RacersBuild {
		t.Errorf("a key born twice raced: events %+v observed %v, want one event per birth", ev, observed)
	}
	// A byte at its ceiling stopped counting: the births are not accounted for.
	wCeil := intact
	wCeil.RaceTaint = 300
	if _, observed := raceEventsFrom(wCeil, iter(e(4, diedBytes(raceBytes(255, 1, 0, 0, 0, 0)))), ok); observed {
		t.Error("a saturated race count was reported as accounting for 300 births")
	}
	w3 := intact
	w3.RaceTaint = 3
	if _, observed := raceEventsFrom(w3, iter(e(9, build)), ok); observed {
		t.Error("a race the ledger counted but the map no longer holds was reported as observed")
	}
	w0 := intact
	if _, observed := raceEventsFrom(w0, iter(e(9, build)), ok); observed {
		t.Error("an event for a birth the ledger did not count was reported as observed")
	}
	w1 := intact
	w1.RaceTaint = 1
	if _, observed := raceEventsFrom(w1, iter(e(9, build)), func() error { return errors.New("read") }); observed {
		t.Error("a map read that failed was reported as observed")
	}
}

// do_dentry_open's inode argument is the stacked-open hazard: three parameters
// (before 6.8) or unknown count, two do not.
func TestBornStackedABI(t *testing.T) {
	for _, c := range []struct {
		n     int
		known bool
		want  uint32
	}{{3, true, 1}, {4, true, 1}, {2, true, 0}, {0, false, 1}} {
		if got := bornStackedABI(c.n, c.known); got != c.want {
			t.Errorf("bornStackedABI(%d, %v) = %d, want %d", c.n, c.known, got, c.want)
		}
	}
}

// The touch hooks are observed only when both are attached, the kernel
// reports recursion misses and neither missed a run.
func TestTouchVerdict(t *testing.T) {
	both := map[string]bool{BornHookTouchOpen: true, BornHookTouchTruncate: true}
	none := map[string]uint64{BornHookTouchOpen: 0, BornHookTouchTruncate: 0}
	for _, c := range []struct {
		name     string
		attached map[string]bool
		measured bool
		misses   map[string]uint64
		detail   map[string]string
		want     bool
		reason   string
	}{
		{"both attached, no misses", both, true, none, nil, true, ""},
		{"neither attached", map[string]bool{}, true, none, nil, false, BornHookTouchOpen + " not attached"},
		{"the open hook not attached, with its reason", map[string]bool{BornHookTouchTruncate: true}, true, none,
			map[string]string{BornHookTouchOpen: "kernel BTF has no function do_dentry_open"}, false, BornHookTouchOpen + " not attached: kernel BTF has no function do_dentry_open"},
		{"the truncate hook not attached", map[string]bool{BornHookTouchOpen: true}, true, none, nil, false, BornHookTouchTruncate + " not attached"},
		{"misses not measured", both, false, none, nil, false, "recursion_misses not reported by this kernel"},
		{"the open hook missed", both, true, map[string]uint64{BornHookTouchOpen: 3}, nil, false, BornHookTouchOpen + " missed 3 runs"},
		{"the truncate hook missed", both, true, map[string]uint64{BornHookTouchTruncate: 1}, nil, false, BornHookTouchTruncate + " missed 1 runs"},
	} {
		got, why := touchVerdict(c.attached, c.measured, c.misses, c.detail)
		if got != c.want || why != c.reason {
			t.Errorf("%s: %v %q, want %v %q", c.name, got, why, c.want, c.reason)
		}
	}
}

// A consumer with no touch program attached is not observed: the fail-closed
// default when neither the fentry nor the kprobe twin attaches.
func TestTouchNotObservedWithoutPrograms(t *testing.T) {
	c := &Consumer{}
	if ok, why := c.touchObserved(true); ok || why != BornHookTouchOpen+" not attached" {
		t.Errorf("no program attached: observed %v (%q)", ok, why)
	}
	c.bornWhy = map[string]string{BornHookTouchOpen: "attach: no such function"}
	if ok, why := c.touchObserved(true); ok || why != BornHookTouchOpen+" not attached: attach: no such function" {
		t.Errorf("attach failed: observed %v (%q)", ok, why)
	}
}
