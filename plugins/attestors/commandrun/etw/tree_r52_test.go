// jade:ring local

package etw

import "testing"

// Creating a directory is not writing a file: a step that makes an empty directory must not sign an
// observed file write (review round 51).
func TestTreeDirectoryCreateIsNotAFileWrite(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	c := createIrp(100, 0x10, 0xa1, 20, `C:\newdir`)
	c.CreateOptions = 2<<24 | 1 // FILE_CREATE, FILE_DIRECTORY_FILE
	tr.Ingest(c)
	tr.Ingest(opEnd(0xa1, 0, 21))
	f := createIrp(100, 0x11, 0xa2, 30, `C:\newfile`)
	f.CreateOptions = 2 << 24 // FILE_CREATE of a file: a real write
	tr.Ingest(f)
	tr.Ingest(opEnd(0xa2, 0, 31))
	r := tr.Finish()
	p := find(t, r, 100)
	d, ok := openOf(p, `C:\newdir`)
	if !ok || d.Wrote || d.WriteAttempted {
		t.Errorf("a directory create signed as a file write: %+v (ok=%v)", d, ok)
	}
	if n, ok := openOf(p, `C:\newfile`); !ok || !n.Wrote {
		t.Errorf("a file create stopped counting as a write: %+v", n)
	}
}

// A worker's stop can arrive before its own start and before the stop of the process that had the pid
// before it. Each stop belongs to the incarnation whose lifetime holds it, settled once every start is
// known; the old worker's real stop is never discarded for the new one's (review round 51). Every
// order of the four events.
func TestTreeStopsAreSettledAfterEveryStartIsKnown(t *testing.T) {
	startA := start(101, 100, 6, "a.exe", "a", true)
	stopA := Event{Kind: KindProcStop, PID: 101, Time: 110}
	startB := start(101, 100, 120, "b.exe", "b", true)
	stopB := Event{Kind: KindProcStop, PID: 101, Time: 200}
	evs := []Event{startA, stopA, startB, stopB}
	var perms func(int)
	idx := []int{0, 1, 2, 3}
	var all [][]int
	perms = func(k int) {
		if k == 1 {
			all = append(all, append([]int(nil), idx...))
			return
		}
		perms(k - 1)
		for i := 0; i < k-1; i++ {
			if k%2 == 0 {
				idx[i], idx[k-1] = idx[k-1], idx[i]
			} else {
				idx[0], idx[k-1] = idx[k-1], idx[0]
			}
			perms(k - 1)
		}
	}
	perms(4)
	for _, order := range all {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		for _, i := range order {
			tr.Ingest(evs[i])
		}
		r := tr.Finish()
		for _, p := range r.Procs {
			if p.PID != 101 {
				continue
			}
			switch p.Start {
			case 6:
				if !p.Exited || p.Stop != 110 {
					t.Errorf("order %v: the first worker exited=%v at %d, want 110", order, p.Exited, p.Stop)
				}
			case 120:
				if !p.Exited || p.Stop != 200 {
					t.Errorf("order %v: the second worker exited=%v at %d, want 200", order, p.Exited, p.Stop)
				}
			}
		}
	}
}
