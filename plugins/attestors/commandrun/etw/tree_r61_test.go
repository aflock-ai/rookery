// jade:ring local

package etw

import "testing"

// The arrival queue of the retained foreign events is bounded by what is live: a sweep that expires events
// compacts the stale entries a join or the sweep left, so a long trace holds no queue entry for an event that
// is gone (review round 12 of the core).
func TestTreeTheForeignQueueIsCompactedAtTheSweep(t *testing.T) {
	tr := NewTree(Options{Window: sweepWindow, HeldCap: 1000})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(Event{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "svc.exe"})
	for i := uint64(0); i < 50; i++ {
		c := createIrp(101, 0x100+i, 0x900+i, 10+i, `C:\svc`)
		tr.Ingest(c)
	}
	if len(tr.fgnQ) == 0 {
		t.Fatal("nothing was retained")
	}
	tr.Ingest(fileOp(KindFileRead, 100, 0x30, 100000)) // time moves far past the window
	tr.mu.Lock()
	tr.sweep(false)
	tr.mu.Unlock()
	if n := len(tr.fgnQ); n != 0 {
		t.Errorf("%d queue entries are left for events that expired", n)
	}
}
