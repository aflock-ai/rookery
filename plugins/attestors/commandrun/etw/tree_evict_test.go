// jade:ring local

package etw

import "testing"

// Round 34's counting case (T1). On a busy runner a create can arrive after the ring has
// dropped both the failure that answers it and the start of a later request on the same IRP,
// while that later request's success is still held. Matched with what remains, the success
// looks like the create's own and a path the build never opened is signed as an open.
//
//	t=10  create X (a probe)          arrives LAST
//	t=11  completion: fails            arrives 1st, evicted
//	t=12  write request, same IRP      arrives 2nd, evicted
//	t=13  completion: succeeds         arrives 5th, held
func TestTreeCreateNearEvictedHistoryIsNotConfirmed(t *testing.T) {
	const irp, other1, other2 = 0xaa, 0xbb, 0xcc
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, RecentEnds: 3})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cmd.exe", "cmd", true))
	tr.Ingest(opEnd(irp, 0xC0000034, 11)) // the probe's failure
	w := fileOp(KindFileWrite, 100, 0x9, 12)
	w.Irp = irp
	tr.Ingest(w)                    // a later request on the same IRP
	tr.Ingest(opEnd(other1, 0, 14)) // filler: pushes the two above out of the ring
	tr.Ingest(opEnd(other2, 0, 15))
	tr.Ingest(opEnd(irp, 0, 13))                        // the later request's success, still held
	tr.Ingest(createIrp(100, 0x1, irp, 10, `C:\probe`)) // the create arrives last
	r := tr.Finish()
	o, ok := openOf(find(t, r, 100), `C:\probe`)
	if !ok {
		t.Fatalf("the probe is not among the opens at all: %+v", find(t, r, 100).Opens)
	}
	if o.Confirmed {
		t.Fatalf("the create was confirmed by a completion that was another request's: %+v stats %+v", o, r.Stats)
	}
	if r.Stats.OpensUnconfirmed != 1 || r.Stats.UnconfirmedBy["ring-evicted"] != 1 {
		t.Fatalf("stats %+v, want one unconfirmed open, why ring-evicted", r.Stats)
	}
}

// Nothing evicted near a create changes nothing: the same history with a ring that holds it all
// confirms the probe's failure (so the probe is not an open) and the later request's success is not
// the create's.
func TestTreeCreateIsMatchedWhenTheRingKeptTheHistory(t *testing.T) {
	const irp, other1, other2 = 0xaa, 0xbb, 0xcc
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, RecentEnds: 64})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cmd.exe", "cmd", true))
	tr.Ingest(opEnd(irp, 0xC0000034, 11))
	w := fileOp(KindFileWrite, 100, 0x9, 12)
	w.Irp = irp
	tr.Ingest(w)
	tr.Ingest(opEnd(other1, 0, 14))
	tr.Ingest(opEnd(other2, 0, 15))
	tr.Ingest(opEnd(irp, 0, 13))
	tr.Ingest(createIrp(100, 0x1, irp, 10, `C:\probe`))
	r := tr.Finish()
	if o, ok := openOf(find(t, r, 100), `C:\probe`); ok && o.Confirmed {
		t.Fatalf("a failed create was signed as an open: %+v", o)
	}
	if r.Stats.UnconfirmedBy["ring-evicted"] != 0 {
		t.Fatalf("nothing was evicted, yet %+v", r.Stats)
	}
}
