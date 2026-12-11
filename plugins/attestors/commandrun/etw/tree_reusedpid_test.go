// jade:ring local

package etw

import "testing"

// A worker (pid 101) is running; its pid is reused by another process. The new process's file create
// is delivered BEFORE both the first worker's stop and the new process's start, so when it arrives the
// pid belongs to the old worker. Once the lifecycle events are in, the open belongs to the process
// that was running at its time, never to the old worker (review round 49). Every order of the three
// events.
func TestTreeReusedPidOpenDeliveredBeforeBothLifecycleEvents(t *testing.T) {
	stop := Event{Kind: KindProcStop, PID: 101, Time: 110}
	startNew := start(101, 100, 120, "other.exe", "other", true)
	c := createIrp(101, 0x10, 0xa1, 125, `C:\new`)
	c.CreateOptions = 1 << 24
	end := opEnd(0xa1, 0, 126)
	orders := [][]Event{{c, end, stop, startNew}, {c, end, startNew, stop}, {stop, c, end, startNew}, {startNew, c, end, stop}, {stop, startNew, c, end}, {startNew, stop, c, end}}
	for i, order := range orders {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		tr.Ingest(start(101, 100, 6, "worker.exe", "worker", true))
		for _, e := range order {
			tr.Ingest(e)
		}
		r := tr.Finish()
		for _, p := range r.Procs {
			if p.PID != 101 || p.Start != 6 {
				continue
			}
			if _, ok := openOf(p, `C:\new`); ok {
				t.Errorf("order %d: the reused pid's open is in the first worker's opens: %+v", i, p.Opens)
			}
		}
	}
}
