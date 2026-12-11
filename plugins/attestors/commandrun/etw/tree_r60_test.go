// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// An event the decoder refused may have been the CreateNewFile record of a FILE_OPEN_IF create: a file the
// build made must not be counted as an input it read, in any order of the create, its completion, the
// refusal and the close (review round 11 of the core).
func TestTreeAnUndecodableRecordLeavesAnOpenIfCreateNoRead(t *testing.T) {
	create := createIrp(100, 0x10, 0xa1, 100, `C:\made`)
	create.CreateOptions = 3 << 24 // FILE_OPEN_IF
	units := []dUnit{
		{"create", []Event{create, opEnd(0xa1, 0, 101)}},
		{"refused", nil}, // the record the decoder could not read: NoteUndecodable
		{"close", []Event{fileOp(KindFileClose, 100, 0x10, 120)}},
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
			if u.name == "refused" {
				tr.NoteUndecodable()
			}
			for _, e := range u.events {
				tr.Ingest(e)
			}
		}
		r := tr.Finish()
		o, ok := openOf(find(t, r, 100), `C:\made`)
		if ok && o.ConfirmedRead {
			bad++
			if first == "" {
				first = fmt.Sprintf("[%s]: a file the build may have made is a confirmed read: %+v", strings.Join(names, " "), o)
			}
		}
		if ok && r.Stats.OpensUnconfirmed == 0 {
			bad++ // withheld without being counted
			if first == "" {
				first = fmt.Sprintf("[%s]: the open was withheld and nothing counted it", strings.Join(names, " "))
			}
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders: %s", bad, orders, first)
	}
}

// Two pids' events are retained, and a worker joins the first: its events at or after the start replay and
// go, its earlier one stays, and the queue entries of the ones that went stay behind. A new event of the second
// pid must fit (one live event of the first, one of the second: two, the cap), and no live event is evicted for
// a stale entry (review round 11 of the core).
func TestTreeAStaleQueueEntryEvictsNothingThatIsLive(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 2})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(Event{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "svc.exe"})
	tr.Ingest(Event{Kind: KindProcRundown, PID: 102, ParentPID: 7, Time: 1, Image: "svc2.exe"})
	op := func(pid uint32, fo, irp, at uint64, path string) {
		tr.Ingest(createIrp(pid, fo, irp, at, path))
		tr.Ingest(opEnd(irp, 0, at+1))
	}
	op(101, 0x10, 0xa1, 50, `C:\early`)                // retained for pid 101: before the worker's start
	op(101, 0x11, 0xa2, 60, `C:\late`)                 // retained for pid 101: after it
	tr.Ingest(start(101, 100, 55, "w.exe", "w", true)) // the worker joins: its late create replays, the queue entry stays
	op(102, 0x20, 0xb1, 70, `C:\svc`)                  // one live event of pid 101 and this one: two, the cap, no eviction
	r := tr.Finish()
	if n := r.Stats.BoundHits["foreign-retained"]; n != 0 || r.Stats.HeldEvicted != 0 {
		t.Errorf("an event was evicted for room that was there: hits %d, held evicted %d (a stale queue entry took a live event)", n, r.Stats.HeldEvicted)
	}
}

// The request group's bound is reached only by a group of three entries on one IRP: three creates riding it
// overflow a bound of two, the tree counts the hit, and every order stays within the contract (review round
// 11 of the core).
func TestTreeAReusedIrpOverflowsTheRequestGroup(t *testing.T) {
	h := dHistory{lives: []dLife{{}, {}, {}}, sharedIrp: true}
	hits := uint64(0)
	us := h.units()
	permutations(us, func(order []dUnit) {
		tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, MaxGroup: 2})
		tr.SetRoot(100)
		tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
		for _, u := range order {
			for _, e := range u.events {
				tr.Ingest(e)
			}
		}
		hits += tr.Finish().Stats.BoundHits["request-group"]
	})
	if hits == 0 {
		t.Error("three creates on one IRP never overflowed a group bound of two: the bound is outside the model")
	}
	checkOrdersOf(t, 6, Options{MaxGroup: 2}, func(h dHistory) bool { return h.sharedIrp })
}
