// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// Two workers take a service's pid in turn, and the later worker's start can arrive first. Each worker's
// own file events are its own in every order: the earlier worker's open of an existing file stays its
// confirmed read, and the later worker's open-if create of a file it made is never a read (review round 10
// of the core).
func TestTreeTwoWorkersOnOneServicePidKeepTheirOwnEventsInEveryOrder(t *testing.T) {
	in := createIrp(101, 0x10, 0xa1, 30, `C:\ain`)
	in.CreateOptions = 1 << 24 // FILE_OPEN: the earlier worker reads an existing file
	made := createIrp(101, 0x20, 0xb1, 130, `C:\made`)
	made.CreateOptions = 3 << 24 // FILE_OPEN_IF: the later worker makes one
	units := []dUnit{
		{"rundown", []Event{{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "svc.exe"}}},
		{"startA", []Event{start(101, 100, 6, "a.exe", "a", true)}},
		{"startB", []Event{start(101, 100, 100, "b.exe", "b", true)}},
		{"aOpen", []Event{in, opEnd(0xa1, 0, 31)}},
		{"bOpen", []Event{made, opEnd(0xb1, 0, 131)}},
		{"bNote", []Event{{Kind: KindFileCreate, PID: 101, Time: 132, FileObject: 0x20, Path: `C:\made`, New: true}}},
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
		aRead, bRead := false, false
		for _, p := range tr.Finish().Procs {
			if o, ok := openOf(p, `C:\ain`); ok && o.ConfirmedRead {
				aRead = true
			}
			if o, ok := openOf(p, `C:\made`); ok && o.ConfirmedRead {
				bRead = true
			}
		}
		if !aRead || bRead {
			bad++
			if first == "" {
				first = fmt.Sprintf("[%s]: the earlier worker's read present=%v, the later worker's made file a read=%v", strings.Join(names, " "), aRead, bRead)
			}
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders: %s", bad, orders, first)
	}
}

// More than 64 CreateNewFile records of a service's pid were discarded before a worker took it over: the
// records no longer fit, so every open-if create of the worker at or before the latest of them is
// uncertain, a closed one included, and none is a confirmed read (review round 10 of the core).
func TestTreeMoreThanSixtyFourDiscardedNotesLeaveTheWorkersOpenIfUncertain(t *testing.T) {
	tr := NewTree(Options{Window: sweepWindow, HeldCap: 1000})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(Event{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "svc.exe"})
	for i := uint64(0); i < 65; i++ {
		tr.Ingest(Event{Kind: KindFileCreate, PID: 101, Time: 100 + i, FileObject: 0x100 + i, Path: fmt.Sprintf(`C:\svc\%d`, i), New: true})
	}
	tr.Ingest(fileOp(KindFileRead, 100, 0x30, 900)) // time moves on
	tr.mu.Lock()
	tr.sweep(false) // all of them expire
	tr.mu.Unlock()
	tr.Ingest(start(101, 100, 50, "worker.exe", "worker", true))
	c := createIrp(101, 0x10, 0xa1, 90, `C:\made`)
	c.CreateOptions = 3 << 24
	tr.Ingest(c)
	tr.Ingest(opEnd(0xa1, 0, 91))
	tr.Ingest(fileOp(KindFileClose, 101, 0x10, 120))
	r := tr.Finish()
	if r.Stats.HeldEvicted == 0 {
		t.Error("the discarded records were not declared when the worker took the pid over")
	}
	if o, ok := openOf(find(t, r, 101), `C:\made`); ok && o.ConfirmedRead {
		t.Errorf("a closed file the worker may have made is a confirmed read after 65 discarded records: %+v", o)
	}
}
