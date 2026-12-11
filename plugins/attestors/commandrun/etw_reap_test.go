// jade:ring local

package commandrun

import (
	"errors"
	"testing"
	"time"
)

type reapFake struct {
	reads   []uint32
	err     error // returned from the read after reads is exhausted
	i       int
	slept   []time.Duration
	killed  int
	termErr error // returned from terminate
}

func (f *reapFake) read() (uint32, error) {
	if f.i >= len(f.reads) {
		if f.err != nil {
			return 0, f.err
		}
		return f.reads[len(f.reads)-1], nil
	}
	n := f.reads[f.i]
	f.i++
	return n, nil
}
func (f *reapFake) sleep(d time.Duration) { f.slept = append(f.slept, d) }
func (f *reapFake) terminate() error      { f.killed++; return f.termErr }

// Runs 54 and 56: the first reading of the job was 0 while a descendant that was in the job was
// alive. The reading is confirmed, the descendant is counted, and the job is ended.
func TestReapCountDoesNotBelieveAFirstZeroReading(t *testing.T) {
	f := &reapFake{reads: []uint32{0, 1, 1, 0}}
	got, ok, _ := reapCount(f.read, f.sleep, f.terminate)
	if !ok || got != 1 {
		t.Fatalf("outlived=%d readable=%v, want 1 and true (the old code returned 0 on the first zero)", got, ok)
	}
	if f.killed != 1 {
		t.Errorf("the job was ended %d times, want once", f.killed)
	}
}

// Two zero readings are a job that is empty; it costs one short wait, and the job is ended anyway so
// a survivor the counters missed cannot hold the output pipes to the drain bound.
func TestReapCountOfAnEmptyJobCostsOneShortWaitAndEndsTheJob(t *testing.T) {
	f := &reapFake{reads: []uint32{0, 0}}
	got, ok, _ := reapCount(f.read, f.sleep, f.terminate)
	if !ok || got != 0 {
		t.Fatalf("outlived=%d readable=%v, want 0 and true", got, ok)
	}
	if len(f.slept) != 1 || f.slept[0] != 25*time.Millisecond {
		t.Errorf("slept %v, want exactly one 25ms wait", f.slept)
	}
	if f.killed != 1 {
		t.Errorf("the job was ended %d times, want once", f.killed)
	}
}

// A survivor that exits by itself within the grace period is counted and not waited on past it; one
// that does not is ended after the grace period.
func TestReapCountGivesSurvivorsAGracePeriodThenEndsThem(t *testing.T) {
	f := &reapFake{reads: []uint32{2, 1, 0}}
	if got, ok, _ := reapCount(f.read, f.sleep, f.terminate); !ok || got != 2 {
		t.Fatalf("outlived=%d readable=%v, want 2 (the first reading)", got, ok)
	}
	g := &reapFake{reads: []uint32{1}}
	if got, ok, _ := reapCount(g.read, g.sleep, g.terminate); !ok || got != 1 {
		t.Fatalf("outlived=%d readable=%v, want 1", got, ok)
	}
	// ten waits of the grace period, then twenty more watching for the ended job to empty
	if len(g.slept) != 30 || g.killed != 1 {
		t.Errorf("a survivor that never exits: slept %d times, ended %d times, want 30 and 1", len(g.slept), g.killed)
	}
}

// A job that cannot be read is unconfirmed, and is ended.
func TestReapCountOfAnUnreadableJobIsUnconfirmedAndEndsTheJob(t *testing.T) {
	f := &reapFake{}
	// read fails on the first call
	got, ok, _ := reapCount(func() (uint32, error) { return 0, errors.New("query failed") }, f.sleep, f.terminate)
	if ok || got != 0 || f.killed != 1 {
		t.Fatalf("outlived=%d readable=%v ended=%d, want 0, false and once", got, ok, f.killed)
	}
	// a read that fails after the first one keeps what was counted
	h := &reapFake{reads: []uint32{3}, err: errors.New("query failed")}
	got, ok, _ = reapCount(h.read, h.sleep, h.terminate)
	if ok || got != 3 || h.killed != 1 {
		t.Fatalf("outlived=%d readable=%v ended=%d, want 3, false and once", got, ok, h.killed)
	}
}

// A job that could not be ended is not known to be empty, whatever the counts said: it is reported
// unreadable (review round 51).
func TestReapCountReportsAFailedTermination(t *testing.T) {
	f := &reapFake{reads: []uint32{0, 0}, termErr: errors.New("access denied")}
	if _, ok, _ := reapCount(f.read, f.sleep, f.terminate); ok {
		t.Error("a job whose termination failed was reported readable")
	}
	g := &reapFake{reads: []uint32{1, 0}, termErr: errors.New("access denied")}
	if got, ok, _ := reapCount(g.read, g.sleep, g.terminate); ok || got != 1 {
		t.Errorf("outlived=%d readable=%v, want the count kept and readable=false", got, ok)
	}
}

// The signer's key hold is released only when the job was ended and then read as empty: a survivor
// that can still run could read or move the key the moment the hold goes (round 51).
func TestReapCountSaysWhetherTheJobIsEmptyAfterItWasEnded(t *testing.T) {
	// ended, and the job reads empty: the hold may go
	f := &reapFake{reads: []uint32{1, 0, 0}}
	if _, ok, empty := reapCount(f.read, f.sleep, f.terminate); !ok || !empty {
		t.Errorf("ended and empty: readable=%v empty=%v, want both true", ok, empty)
	}
	// termination failed: not known to be empty
	g := &reapFake{reads: []uint32{0, 0}, termErr: errors.New("access denied")}
	if _, _, empty := reapCount(g.read, g.sleep, g.terminate); empty {
		t.Error("termination failed, yet the job was reported empty")
	}
	// termination reported success but a process is still in the job after every wait
	h := &reapFake{reads: []uint32{2}}
	if _, _, empty := reapCount(h.read, h.sleep, h.terminate); empty {
		t.Error("a process was still in the job after it was ended, yet the job was reported empty")
	}
	// the job cannot be read after it was ended
	k := &reapFake{reads: []uint32{0, 0}, err: errors.New("query failed")}
	k.reads = []uint32{0, 0}
	if _, _, empty := reapCount(k.read, k.sleep, k.terminate); empty {
		t.Error("the job could not be read after it was ended, yet it was reported empty")
	}
}

// A failed first reading does not keep the signer's key held when the job was ended and then read as
// empty; and a job that could not be read even after it was ended stays held (review round 52).
func TestReapCountAJobReadAsEmptyAfterAFailedFirstReadingIsEmpty(t *testing.T) {
	for _, tc := range []struct {
		name      string
		failAt    int
		wantEmpty bool
	}{{"first read fails", 0, true}, {"second read fails", 1, true}, {"a survivor read then a failure", 2, true}} {
		calls := 0
		read := func() (uint32, error) {
			calls++
			switch {
			case calls-1 == tc.failAt:
				return 0, errors.New("query failed")
			case tc.failAt == 2 && calls <= 2:
				return 1, nil
			}
			return 0, nil
		}
		f := &reapFake{}
		_, readable, empty := reapCount(read, f.sleep, f.terminate)
		if readable {
			t.Errorf("%s: a failed reading was reported readable", tc.name)
		}
		if empty != tc.wantEmpty {
			t.Errorf("%s: empty=%v, want %v: a job ended and then read as empty is empty", tc.name, empty, tc.wantEmpty)
		}
	}
	// ended, but every later reading fails: not known empty, the hold stays
	f := &reapFake{}
	if _, _, empty := reapCount(func() (uint32, error) { return 0, errors.New("query failed") }, f.sleep, f.terminate); empty {
		t.Error("a job that could never be read was reported empty")
	}
}
