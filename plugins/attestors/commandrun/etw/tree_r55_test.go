// jade:ring local

package etw

import "testing"

// An object cannot be used before its create completes, so a completion later than any operation on it
// is not this create's. The earliest operation counts, whatever order the operations are delivered in:
// with operations at ticks 40 and 20 and a completion at tick 30, both orders leave the open unconfirmed
// (review round 4 of the core).
func TestTreeTheEarliestOperationBoundsTheCompletionInEveryOrder(t *testing.T) {
	for _, order := range [][]uint64{{20, 40}, {40, 20}} {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		tr.Ingest(createIrp(100, 0x10, 0xa1, 10, `C:\a`))
		tr.Ingest(opEnd(0xa1, 0, 30))
		for _, at := range order {
			tr.Ingest(fileOp(KindFileRead, 100, 0x10, at))
		}
		o, ok := openOf(find(t, tr.Finish(), 100), `C:\a`)
		if !ok || o.Confirmed {
			t.Errorf("operations delivered at %v: the completion at tick 30 is after the operation at tick 20, yet the open is confirmed: %+v", order, o)
		}
	}
	// the completion before every operation still confirms it, in either order
	for _, order := range [][]uint64{{40, 50}, {50, 40}} {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		tr.Ingest(createIrp(100, 0x10, 0xa1, 10, `C:\a`))
		tr.Ingest(opEnd(0xa1, 0, 30))
		for _, at := range order {
			tr.Ingest(fileOp(KindFileRead, 100, 0x10, at))
		}
		if o, ok := openOf(find(t, tr.Finish(), 100), `C:\a`); !ok || !o.Confirmed {
			t.Errorf("operations delivered at %v after the completion: the open is not confirmed: %+v", order, o)
		}
	}
}

// A create that arrives after the bounds that could end it were forgotten at the sweep (older than the
// delivery window): where it ended is unknown, so the write the build makes on a handle a server passed
// is not attributed to it (review round 4 of the core). The sweep is forced between the deliveries.
func TestTreeALateCreateBehindAForgottenBoundAttributesNoWrite(t *testing.T) {
	tr := NewTree(Options{Window: sweepWindow, HeldCap: 100})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	srv := createIrp(200, 0x10, 0xb1, 120, `C:\srvfile`)
	srv.CreateOptions = 2 << 24
	tr.Ingest(srv) // a process outside the tree creates the address at 120: a bound
	tr.Ingest(opEnd(0xb1, 0, 121))
	tr.Ingest(fileOp(KindFileRead, 100, 0x30, 200)) // time moves on
	tr.mu.Lock()
	tr.sweep(false) // the bound at 120 is older than the window: forgotten
	tr.mu.Unlock()
	late := createIrp(100, 0x10, 0xa1, 100, `C:\a`) // the build's earlier create, delivered late
	late.CreateOptions = 1 << 24
	tr.Ingest(late)
	tr.Ingest(opEnd(0xa1, 0, 101))
	tr.Ingest(fileOp(KindFileWrite, 100, 0x10, 125)) // the write through the handle the server passed
	o, ok := openOf(find(t, tr.Finish(), 100), `C:\a`)
	if ok && (o.WriteAttempted || o.Wrote) {
		t.Errorf("a read-only open signed as written, after its bound expired: %+v", o)
	}
}
