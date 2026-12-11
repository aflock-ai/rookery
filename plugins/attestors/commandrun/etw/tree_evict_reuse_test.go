// jade:ring local

package etw

import "testing"

// A is live on an address; B's first write arrives (B's create has not), more than eight earlier
// lives of the address arrive after A and push A out of the per-address memory, then B's create and
// B's second write. The first write was applied to A and, with A gone from the memory, nothing could
// move it: one written file signed as two. The live open is never the one evicted, so the later
// create can take the write back from it (review rounds 47 and 48); an open that does leave while
// its operations could still change owner has them discarded and counted.
func TestTreeEvictedOpenDoesNotKeepAnotherOpensWrite(t *testing.T) {
	create := func(irp, at uint64, path string) Event {
		c := createIrp(100, 0x10, irp, at, path)
		c.CreateOptions = 1 << 24 // FILE_OPEN
		return c
	}
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(create(0xa1, 100, `C:\a`))
	tr.Ingest(opEnd(0xa1, 0, 101))
	tr.Ingest(fileOp(KindFileWrite, 100, 0x10, 192)) // B's first write, applied to the live open A
	for i := uint64(0); i < 9; i++ {                 // earlier lives arriving late: they never take the address over
		tr.Ingest(create(0xb0+i, 20+i, `C:\early`+string(rune('0'+i))))
		tr.Ingest(opEnd(0xb0+i, 0, 21+i))
	}
	tr.Ingest(create(0xc1, 190, `C:\b`))
	tr.Ingest(opEnd(0xc1, 0, 191))
	tr.Ingest(fileOp(KindFileWrite, 100, 0x10, 195)) // B's second write
	tr.Ingest(fileOp(KindFileClose, 100, 0x10, 200))
	r := tr.Finish()
	p := find(t, r, 100)
	a, _ := openOf(p, `C:\a`)
	b, _ := openOf(p, `C:\b`)
	if a.WriteAttempted {
		t.Errorf("A signed as written: B's write stayed on it after A left the memory (stats %+v)", r.Stats)
	}
	if !b.WriteAttempted && r.Stats.OrphanFileOps == 0 {
		t.Errorf("B's own write was lost and nothing was counted (stats %+v)", r.Stats)
	}
}
