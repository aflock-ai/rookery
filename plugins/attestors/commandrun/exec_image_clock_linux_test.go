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
	"io/fs"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The age check compares the image's ctime with the exec's wall-clock time,
// which userspace computes from the event's monotonic stamp. An estimate that
// lands later than the exec lets a file rewritten in the exec's own coarse
// tick pass the check, so every error in the conversion must make execAt
// earlier, never later (Codex critical finding on #19129).

// A pause between the two clock reads. Reading monotonic and then realtime,
// as before, adds the pause to the offset, so execAt lands later by the pause.
// A 3s pause makes a file stamped in the exec's own tick look 3s old, past the
// 2s margin. The offset is now bracketed by two monotonic reads and the later
// one is used, so a pause anywhere can only make execAt earlier.
func TestExecRealtime_APauseBetweenClockReadsNeverMovesTheExecLater(t *testing.T) {
	const s = int64(time.Second)
	exec := 100 * s                      // the event's monotonic stamp
	trueWall := int64(1_700_000_000) * s // CLOCK_REALTIME at that instant
	offset := trueWall - exec
	// Sampled 1s after the exec, with a 3s pause after the first monotonic read.
	mono1, wall, mono2 := exec+s, offset+exec+4*s, exec+4*s
	ctime := time.Unix(0, trueWall) // stamped in the exec's own tick: never bindable

	// The weakened conversion, monotonic then realtime, certifies it.
	naive := time.Unix(0, exec+(wall-mono1))
	if ctime.After(naive.Add(-execImageAgeMargin)) {
		t.Fatalf("weakened variant: expected the naive offset to overestimate execAt (got %v)", naive)
	}
	got := time.Unix(0, exec+realtimeOffset(mono1, wall, mono2))
	if got.UnixNano() > trueWall {
		t.Fatalf("bracketed offset puts execAt at %v, after the true exec time %v", got, time.Unix(0, trueWall))
	}
	if !ctime.After(got.Add(-execImageAgeMargin)) {
		t.Fatalf("a ctime in the exec's tick passes the age check at execAt %v", got)
	}
	// With no pause the bracket is the exact offset.
	if got := realtimeOffset(exec+s, offset+exec+s, exec+s); got != offset {
		t.Fatalf("no pause: offset %d, want %d", got, offset)
	}
}

// A time namespace shifts the monotonic clock cilock reads, not the one the
// kernel program stamps the event with (bpf_ktime_get_ns is the host's), so a
// negative offset moves execAt later by its size. Any shift refuses, as does
// an offsets file that cannot be read on a kernel that has one.
func TestExecRealtime_ATimeNamespaceOffsetRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		content string
		err     error
		want    bool
	}{
		"no shift":                 {content: "monotonic           0         0\nboottime            0         0\n", want: true},
		"monotonic -10s":           {content: "monotonic         -10         0\nboottime            0         0\n", want: false},
		"monotonic +1ns":           {content: "monotonic           0         1\nboottime            0         0\n", want: false},
		"boottime only":            {content: "monotonic           0         0\nboottime          -50         0\n", want: true},
		"no time namespaces":       {err: fs.ErrNotExist, want: true},
		"unreadable":               {err: errors.New("permission denied"), want: false},
		"no monotonic line":        {content: "boottime            0         0\n", want: false},
		"malformed monotonic line": {content: "monotonic  zero 0\n", want: false},
		"two monotonic lines":      {content: "monotonic 0 0\nmonotonic -10 0\n", want: false},
	} {
		if got := monotonicUnshifted([]byte(tc.content), tc.err); got != tc.want {
			t.Errorf("%s: monotonicUnshifted = %v, want %v", name, got, tc.want)
		}
	}
}

// execRealtime refuses, by returning the zero time, when the namespace check
// does.
func TestExecRealtime_RefusesInAShiftedNamespace(t *testing.T) {
	orig := readTimensOffsets
	t.Cleanup(func() { readTimensOffsets = orig })
	readTimensOffsets = func() ([]byte, error) { return []byte("monotonic -10 0\nboottime 0 0\n"), nil }
	if got := execRealtime(monoNow(t), sampleSuspend()); !got.IsZero() {
		t.Fatalf("execRealtime in a shifted namespace = %v, want the zero time", got)
	}
}

// timens_offsets describes time_for_children, which after
// unshare(CLONE_NEWTIME) differs from the namespace the caller reads its
// clocks in: the caller keeps a -10s monotonic offset while the file reads
// zero (Codex critical finding on #19129 at 863b691e). The offsets are trusted
// only when the two namespaces are one.
func TestSameTimeNamespace(t *testing.T) {
	for name, tc := range map[string]struct {
		cur, child       string
		curErr, childErr error
		want             bool
	}{
		"the same namespace":        {cur: "time:[4026531834]", child: "time:[4026531834]", want: true},
		"unshared, child differs":   {cur: "time:[4026531834]", child: "time:[4026532900]", want: false},
		"no time namespaces":        {curErr: fs.ErrNotExist, childErr: fs.ErrNotExist, want: true},
		"only the child unreadable": {cur: "time:[4026531834]", childErr: fs.ErrNotExist, want: false},
		"current unreadable":        {curErr: errors.New("permission denied"), child: "time:[4026531834]", want: false},
		"both unreadable":           {curErr: errors.New("permission denied"), childErr: errors.New("permission denied"), want: false},
		"empty links":               {want: false},
	} {
		if got := sameTimeNamespace(nsLink{tc.cur, tc.curErr}, nsLink{tc.child, tc.childErr}); got != tc.want {
			t.Errorf("%s: sameTimeNamespace = %v, want %v", name, got, tc.want)
		}
	}
}

func TestExecRealtime_RefusesWhenTheChildNamespaceDiffers(t *testing.T) {
	orig, origNS := readTimensOffsets, readTimeNamespaces
	t.Cleanup(func() { readTimensOffsets, readTimeNamespaces = orig, origNS })
	readTimensOffsets = func() ([]byte, error) { return []byte("monotonic 0 0\nboottime 0 0\n"), nil }
	readTimeNamespaces = func() (cur, child nsLink) {
		return nsLink{link: "time:[4026531834]"}, nsLink{link: "time:[4026532900]"}
	}
	if got := execRealtime(monoNow(t), sampleSuspend()); !got.IsZero() {
		t.Fatalf("execRealtime with an unshared current namespace = %v, want the zero time", got)
	}
}

// CLOCK_REALTIME advances through a suspend and CLOCK_MONOTONIC (the clock
// bpf_ktime_get_ns stamps events with) does not, so a suspend between the
// exec and the conversion adds its length to execAt (Codex critical finding
// on #19129 at 863b691e). The time suspended is CLOCK_BOOTTIME minus
// CLOCK_MONOTONIC; sampled before the child starts and again at conversion,
// any growth past the tolerance refuses.
func TestExecRealtime_ASuspendAfterTheExecNeverMovesItLater(t *testing.T) {
	const s = int64(time.Second)
	exec := 100 * s
	trueWall := int64(1_700_000_000) * s
	offset := trueWall - exec
	suspended := 3 * s              // after the exec, before the conversion
	ctime := time.Unix(0, trueWall) // stamped in the exec's own tick: never bindable
	// The weakened conversion samples the offset after the suspend and certifies it.
	naive := time.Unix(0, exec+offset+suspended)
	if ctime.After(naive.Add(-execImageAgeMargin)) {
		t.Fatalf("weakened variant: expected the post-suspend offset to overestimate execAt (got %v)", naive)
	}
	base := suspendSample{ns: 7 * s, valid: true}
	if noSuspendSince(base, suspendSample{ns: 7*s + suspended, valid: true}) {
		t.Fatal("a 3s suspend since the baseline was not detected")
	}
	for name, tc := range map[string]struct {
		base, now suspendSample
		want      bool
	}{
		"no suspend":               {base, suspendSample{ns: 7 * s, valid: true}, true},
		"read jitter":              {base, suspendSample{ns: 7*s + int64(time.Millisecond), valid: true}, true},
		"a suspend past tolerance": {base, suspendSample{ns: 7*s + int64(suspendTolerance) + 1, valid: true}, false},
		"no baseline":              {suspendSample{}, suspendSample{ns: 7 * s, valid: true}, false},
		"unreadable now":           {base, suspendSample{}, false},
	} {
		if got := noSuspendSince(tc.base, tc.now); got != tc.want {
			t.Errorf("%s: noSuspendSince = %v, want %v", name, got, tc.want)
		}
	}
	// execRealtime refuses with a baseline 3s behind the system's suspended time.
	old := sampleSuspend()
	old.ns -= suspended
	if got := execRealtime(monoNow(t), old); !got.IsZero() {
		t.Fatalf("execRealtime after a suspend = %v, want the zero time", got)
	}
}

// fakeClocks is a scripted CLOCK_MONOTONIC, CLOCK_BOOTTIME and CLOCK_REALTIME.
// before runs just before the n-th read (1-based) and can advance the clocks:
// run moves all three, suspend moves boottime and realtime only, as a real
// suspend does.
type fakeClocks struct {
	mono, boot, real int64
	n                int
	before           func(n int, id int32, f *fakeClocks)
}

func (f *fakeClocks) run(d int64)     { f.mono, f.boot, f.real = f.mono+d, f.boot+d, f.real+d }
func (f *fakeClocks) suspend(d int64) { f.boot, f.real = f.boot+d, f.real+d }

func (f *fakeClocks) get(id int32, ts *unix.Timespec) error {
	f.n++
	if f.before != nil {
		f.before(f.n, id, f)
	}
	v := map[int32]int64{unix.CLOCK_MONOTONIC: f.mono, unix.CLOCK_BOOTTIME: f.boot, unix.CLOCK_REALTIME: f.real}[id]
	*ts = unix.NsecToTimespec(v)
	return nil
}

// useFakeClocks swaps the clocks and a trusted time namespace in for the test.
func useFakeClocks(t *testing.T, f *fakeClocks) {
	t.Helper()
	origClock, origOff, origNS := clockGettime, readTimensOffsets, readTimeNamespaces
	t.Cleanup(func() { clockGettime, readTimensOffsets, readTimeNamespaces = origClock, origOff, origNS })
	clockGettime = f.get
	readTimensOffsets = func() ([]byte, error) { return []byte("monotonic 0 0\nboottime 0 0\n"), nil }
	readTimeNamespaces = func() (cur, child nsLink) {
		return nsLink{link: "time:[1]"}, nsLink{link: "time:[1]"}
	}
}

const (
	clockSec  = int64(time.Second)
	clockWall = int64(1_700_000_000) * clockSec
)

// A suspend that lands after the suspend check and before the conversion's
// realtime read moves execAt forward by its length (Codex critical finding on
// #19129 at 20852ab0, exec_image_binding_linux.go:106). The suspended time
// must be sampled after the conversion's clocks.
func TestExecRealtime_ASuspendBeforeTheRealtimeReadRefuses(t *testing.T) {
	f := &fakeClocks{mono: 100 * clockSec, boot: 100 * clockSec, real: clockWall}
	useFakeClocks(t, f)
	base := sampleSuspend()
	exec := uint64(f.mono) //nolint:gosec // a positive test stamp
	// Control: nothing happens, the exec converts to its own wall time.
	if got := execRealtime(exec, base); got.UnixNano() != clockWall {
		t.Fatalf("control: execRealtime = %v, want %v", got, time.Unix(0, clockWall))
	}
	f.before = func(_ int, id int32, f *fakeClocks) {
		if id == unix.CLOCK_REALTIME {
			f.suspend(3 * clockSec)
			f.before = nil
		}
	}
	if got := execRealtime(exec, base); !got.IsZero() {
		t.Fatalf("a 3s suspend before the realtime read gave execAt %v (%v after the exec), want refusal", got, got.Sub(time.Unix(0, clockWall)))
	}
}

// A pause between the baseline's two clock reads must not inflate the
// baseline: a later suspend of the same length would then show no growth and
// pass (Codex critical finding on #19129 at 20852ab0,
// exec_image_binding_linux.go:124). The baseline is a lower bound of the time
// suspended and the final sample an upper bound.
func TestExecRealtime_APauseInsideTheBaselineDoesNotHideASuspend(t *testing.T) {
	f := &fakeClocks{mono: 100 * clockSec, boot: 100 * clockSec, real: clockWall}
	useFakeClocks(t, f)
	f.before = func(n int, _ int32, f *fakeClocks) {
		if n == 2 { // between the baseline's two reads, whatever their order
			f.run(3 * clockSec)
			f.before = nil
		}
	}
	base := sampleSuspend()
	exec := uint64(f.mono) //nolint:gosec // a positive test stamp
	execWall := f.real
	f.suspend(3 * clockSec) // after the exec, before the conversion
	if got := execRealtime(exec, base); !got.IsZero() {
		t.Fatalf("a 3s suspend after a 3s pause in the baseline gave execAt %v (%v after the exec), want refusal", got, got.Sub(time.Unix(0, execWall)))
	}
}
