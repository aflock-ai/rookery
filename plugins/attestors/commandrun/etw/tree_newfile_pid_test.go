// jade:ring local

package etw

import "testing"

// A worker (pid 101) exits and its pid is reused. The new process's FILE_OPEN_IF create can arrive
// before the lifecycle events and its CreateNewFile record after them (or the record first): the
// create must not sit under the old worker while the record sits under the new process, or the pair
// is never matched and the file's write is lost (review round 50). Every order; the signed result
// must be the new process's one created file, the old worker's none.
func TestTreeNewFileOfAReusedPidIsMatchedToItsCreate(t *testing.T) {
	stop := Event{Kind: KindProcStop, PID: 101, Time: 110}
	startNew := start(101, 100, 120, "other.exe", "other", true)
	c := createIrp(101, 0x10, 0xa1, 125, `C:\new`)
	c.CreateOptions = 3 << 24 // FILE_OPEN_IF
	end := opEnd(0xa1, 0, 126)
	note := Event{Kind: KindFileCreate, PID: 101, TID: 0, Time: 126, FileObject: 0x10, Path: `C:\new`, New: true}
	orders := map[string][]Event{
		"create, stop, start, note": {c, end, stop, startNew, note},
		"create, note, stop, start": {c, end, note, stop, startNew},
		"note, create, start, stop": {note, c, end, startNew, stop},
		"start, stop, create, note": {startNew, stop, c, end, note},
		"create, start, note, stop": {c, end, startNew, note, stop},
	}
	for name, order := range orders {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		tr.Ingest(start(101, 100, 6, "worker.exe", "worker", true))
		for _, e := range order {
			tr.Ingest(e)
		}
		r := tr.Finish()
		var oldHas, newWrote bool
		for _, p := range r.Procs {
			if p.PID != 101 {
				continue
			}
			o, ok := openOf(p, `C:\new`)
			if p.Start == 6 && ok {
				oldHas = true
			}
			if p.Start == 120 && ok && o.Wrote {
				newWrote = true
			}
		}
		if oldHas || !newWrote {
			t.Errorf("%s: old worker has the open=%v, new process's open recorded as created=%v (stats %+v)", name, oldHas, newWrote, r.Stats)
		}
	}
}
