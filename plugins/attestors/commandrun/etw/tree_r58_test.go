// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// A worker reads and closes a shared file and exits. Another process reuses its pid and recreates the
// same path on the recycled file object address, and its CreateNewFile record can reach the tree before
// the worker's stop: it is the worker's provisional owner until every process event is known. In every
// order, the worker's read is never credited with the other process's write (review round 9 of the core).
func TestTreeAReusedPidsNoteIsNotTheExitedWorkersWrite(t *testing.T) {
	read := createIrp(101, 0x10, 0xa1, 20, `C:\shared`)
	read.CreateOptions = 1 << 24
	other := createIrp(101, 0x10, 0xb1, 60, `C:\shared`)
	other.CreateOptions = 2 << 24
	units := []dUnit{
		{"workerStart", []Event{start(101, 100, 6, "worker.exe", "worker", true)}},
		{"workerRead", []Event{read, opEnd(0xa1, 0, 21)}},
		{"workerClose", []Event{fileOp(KindFileClose, 101, 0x10, 30)}},
		{"workerStop", []Event{{Kind: KindProcStop, PID: 101, Time: 40}}},
		{"otherCreate", []Event{other, opEnd(0xb1, 0, 61)}},
		{"otherNote", []Event{{Kind: KindFileCreate, PID: 101, Time: 62, FileObject: 0x10, Path: `C:\shared`, New: true}}},
	}
	orders, bad := 0, 0
	first := ""
	permutations(units, func(order []dUnit) {
		orders++
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		names := make([]string, len(order))
		for i, u := range order {
			names[i] = u.name
			for _, e := range u.events {
				tr.Ingest(e)
			}
		}
		for _, p := range tr.Finish().Procs {
			if o, ok := openOf(p, `C:\shared`); ok && (o.Wrote || o.WriteAttempted) {
				bad++
				if first == "" {
					first = fmt.Sprintf("[%s]: the worker's read is signed as a write: %+v", strings.Join(names, " "), o)
				}
			}
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders credit the exited worker with the other process's write: %s", bad, orders, first)
	}
}

// A CreateNewFile record of a foreign pid that was evicted or expired before a worker took the pid over
// is declared when the worker starts at or before it, and the open-if create it would have answered is no
// confirmed read; a worker that starts after it lost nothing of its own (review round 9 of the core).
func TestTreeADiscardedForeignNoteIsDeclaredOnlyForAWorkerItCouldBelongTo(t *testing.T) {
	for _, tc := range []struct {
		name       string
		workerAt   uint64 // the worker's start
		wantLoss   bool
		wantNoRead bool
	}{
		{"the worker starts before the discarded record", 50, true, true},
		{"the worker starts after it", 500, false, false},
	} {
		tr := NewTree(Options{Window: sweepWindow, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		tr.Ingest(Event{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "svc.exe"})
		tr.Ingest(Event{Kind: KindFileCreate, PID: 101, Time: 90, FileObject: 0x10, Path: `C:\made`, New: true}) // retained as the service's
		tr.Ingest(fileOp(KindFileRead, 100, 0x30, 400))                                                          // time moves on
		tr.mu.Lock()
		tr.sweep(false) // the retained record is older than the window: it expires
		tr.mu.Unlock()
		tr.Ingest(start(101, 100, tc.workerAt, "worker.exe", "worker", true))
		c := createIrp(101, 0x10, 0xa1, tc.workerAt+30, `C:\made`)
		c.CreateOptions = 3 << 24
		tr.Ingest(c)
		tr.Ingest(opEnd(0xa1, 0, tc.workerAt+31))
		tr.Ingest(fileOp(KindFileClose, 101, 0x10, tc.workerAt+70))
		r := tr.Finish()
		lost := r.Stats.HeldEvicted > 0
		if lost != tc.wantLoss {
			t.Errorf("%s: loss declared = %v, want %v", tc.name, lost, tc.wantLoss)
		}
		o, ok := openOf(find(t, r, 101), `C:\made`)
		if tc.wantNoRead && ok && o.ConfirmedRead {
			t.Errorf("%s: a file the worker may have made is a confirmed read: %+v", tc.name, o)
		}
	}
}
