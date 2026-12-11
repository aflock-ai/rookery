// jade:ring local

package etw

import "testing"

// Windows reuses pids. A file create by an unrelated, earlier process that had the pid of a build
// worker, delivered after the worker's start, must not be attributed to the worker: no incarnation of
// the pid was running at the create's time, so it is held and counted unlinked (review round 48).
func TestTreeCreateBeforeTheWorkersStartIsNotTheWorkers(t *testing.T) {
	for _, createFirst := range []bool{false, true} {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		c := createIrp(101, 0x10, 0xa1, 100, `C:\unrelated`)
		c.CreateOptions = 1 << 24
		first, second := Event{}, c
		first = start(101, 100, 120, "worker.exe", "worker", true)
		if createFirst {
			first, second = c, first
		}
		tr.Ingest(first)
		tr.Ingest(second)
		tr.Ingest(opEnd(0xa1, 0, 101))
		r := tr.Finish()
		for _, p := range r.Procs {
			if p.PID != 101 {
				continue
			}
			if _, ok := openOf(p, `C:\unrelated`); ok {
				t.Errorf("createFirst=%v: the unrelated process's open is in the worker's opens: %+v", createFirst, p.Opens)
			}
		}
		if r.Stats.UnlinkedEvents == 0 {
			t.Errorf("createFirst=%v: the create that no running process owns was not counted unlinked (stats %+v)", createFirst, r.Stats)
		}
	}
}
