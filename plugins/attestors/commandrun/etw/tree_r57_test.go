// jade:ring local

package etw

import (
	"fmt"
	"strings"
	"testing"
)

// Windows can give a pid that a process outside the tree held to a build worker. A CreateNewFile record
// of the worker that arrives while the pid is still known as foreign is dropped; the worker's FILE_OPEN_IF
// create then stayed a confirmed read of a file it made. In every order of the foreign process's rundown and
// stop, the worker's start, its create with the completion, the record and the close, the open is never a
// confirmed read (review round 7 of the core).
func TestTreeAFileMadeByAWorkerWhosePidWasForeignIsNoRead(t *testing.T) {
	create := createIrp(101, 0x10, 0xa1, 130, `C:\made`)
	create.CreateOptions = 3 << 24 // FILE_OPEN_IF
	units := []dUnit{
		{"foreignRundown", []Event{{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "other.exe"}}}, // alive when the session began, outside the tree
		{"foreignStop", []Event{{Kind: KindProcStop, PID: 101, Time: 80}}},
		{"workerStart", []Event{start(101, 100, 120, "worker.exe", "worker", true)}},
		{"create", []Event{create, opEnd(0xa1, 0, 131)}},
		{"note", []Event{{Kind: KindFileCreate, PID: 101, Time: 132, FileObject: 0x10, Path: `C:\made`, New: true}}},
		{"close", []Event{fileOp(KindFileClose, 101, 0x10, 140)}},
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
		found := false
		for _, p := range tr.Finish().Procs {
			if o, ok := openOf(p, `C:\made`); ok {
				found = true
				if o.ConfirmedRead {
					bad++
					if first == "" {
						first = fmt.Sprintf("[%s]: a file the worker made is a confirmed read: %+v", strings.Join(names, " "), o)
					}
				}
			}
		}
		if !found { // the worker's create is at or after its start: it is the worker's open, whatever order it arrived in
			bad++
			if first == "" {
				first = fmt.Sprintf("[%s]: the worker's open of the file it made is missing", strings.Join(names, " "))
			}
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders credit a read of a file the worker made: %s", bad, orders, first)
	}
}

// A non-disk open (a pipe) keeps its file object address, so what is taken back from it when the address
// is reused for a disk file is replayed under that address and not under zero (review round 7 of the core).
func TestTreeAPipeAddressReusedByADiskFileReplaysUnderTheAddress(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, MapPath: func(n string) (string, bool) { return n, !strings.HasPrefix(n, `\Device\`) }})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(start(101, 100, 6, "child.exe", "child", true))
	pipe := createIrp(100, 0x10, 0xa1, 100, `\Device\NamedPipe\p`)
	pipe.CreateOptions = 1 << 24
	tr.Ingest(pipe)
	tr.Ingest(opEnd(0xa1, 0, 101))
	tr.Ingest(fileOp(KindFileWrite, 101, 0x10, 120)) // a write by another process of the tree, logged on the pipe
	disk := createIrp(100, 0x10, 0xa2, 110, `C:\disk`)
	disk.CreateOptions = 1 << 24
	tr.Ingest(disk) // the disk file's create, delivered after, at an earlier tick: the write is taken back from the pipe
	tr.Ingest(opEnd(0xa2, 0, 111))
	if n := len(tr.pendFO[0]); n != 0 {
		t.Errorf("%d events are held under file object 0: a pipe's record lost its address", n)
	}
	tr.Finish()
}

// A worker that takes over a pid the tree knew as another process: its FILE_OPEN of an existing file,
// delivered before its start record or after it, in every order, is the worker's confirmed read; and a
// create the old process made before the worker's start is not the worker's (review round 8 of the core).
func TestTreeAWorkersFirstOpenOnAForeignPidIsItsOwnInEveryOrder(t *testing.T) {
	open := createIrp(101, 0x10, 0xa1, 130, `C:\input`)
	open.CreateOptions = 1 << 24 // FILE_OPEN
	oldOpen := createIrp(101, 0x11, 0xa2, 60, `C:\old`)
	oldOpen.CreateOptions = 1 << 24
	units := []dUnit{
		{"foreignRundown", []Event{{Kind: KindProcRundown, PID: 101, ParentPID: 7, Time: 1, Image: "other.exe"}}},
		{"oldProcessOpen", []Event{oldOpen, opEnd(0xa2, 0, 61)}}, // the foreign process's, before the worker exists
		{"workerStart", []Event{start(101, 100, 120, "worker.exe", "worker", true)}},
		{"workerOpen", []Event{open, opEnd(0xa1, 0, 131)}},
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
		res := tr.Finish()
		in, old := false, false
		for _, p := range res.Procs {
			if o, ok := openOf(p, `C:\input`); ok && o.ConfirmedRead {
				in = true
			}
			if _, ok := openOf(p, `C:\old`); ok {
				old = true
			}
		}
		if !in || old {
			bad++
			if first == "" {
				first = fmt.Sprintf("[%s]: worker's open present=%v, the old process's open attributed=%v", strings.Join(names, " "), in, old)
			}
		}
	})
	if bad > 0 {
		t.Errorf("%d of %d orders: %s", bad, orders, first)
	}
}

// A CreateNewFile record dropped on one address makes no open-if create on another address uncertain
// (review round 8 of the core): the build's read of an existing cache stays a confirmed read while a
// service's log rotates, and nothing is counted lost for it.
func TestTreeADroppedNoteElsewhereLeavesAnOpenIfReadAlone(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, MaxRecs: 100})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(start(300, 7, 6, "svc.exe", "svc", true)) // a process outside the tree
	// a service creates a file: its note is dropped as a foreign pid's
	svc := createIrp(300, 0x20, 0xb1, 90, `C:\log
ot`)
	svc.CreateOptions = 2 << 24
	tr.Ingest(svc)
	tr.Ingest(opEnd(0xb1, 0, 91))
	tr.Ingest(Event{Kind: KindFileCreate, PID: 300, Time: 92, FileObject: 0x20, Path: `C:\log
ot`, New: true})
	// the build opens an existing cache with FILE_OPEN_IF: it exists, so no note follows
	c := createIrp(100, 0x10, 0xa1, 100, `C:\cache`)
	c.CreateOptions = 3 << 24
	tr.Ingest(c)
	tr.Ingest(opEnd(0xa1, 0, 101))
	tr.Ingest(fileOp(KindFileRead, 100, 0x10, 105))
	tr.Ingest(fileOp(KindFileClose, 100, 0x10, 110))
	r := tr.Finish()
	o, ok := openOf(find(t, r, 100), `C:\cache`)
	if !ok || !o.ConfirmedRead {
		t.Errorf("a record dropped for another address withheld the cache's confirmed read: %+v (ok=%v)", o, ok)
	}
	if r.Stats.OpensUnconfirmed != 0 {
		t.Errorf("%d opens declared unconfirmed with no record lost on their address", r.Stats.OpensUnconfirmed)
	}
}

// ...and one dropped on its own address is withheld AND counted, so the signed read count never falls
// without a declared gap. Two opens fit the cap; a third create's record takes a slot that the second's
// needs, so the open-if create's record is the one dropped.
func TestTreeAnOpenIfWhoseRecordWasDroppedIsWithheldAndCounted(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 100, MaxRecs: 2})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	mk := func(fo, irp, at uint64, path string, disp uint32) {
		c := createIrp(100, fo, irp, at, path)
		c.CreateOptions = disp << 24
		tr.Ingest(c)
		tr.Ingest(opEnd(irp, 0, at+1))
	}
	note := func(fo, at uint64, path string) {
		tr.Ingest(Event{Kind: KindFileCreate, PID: 100, Time: at, FileObject: fo, Path: path, New: true})
	}
	mk(0x10, 0xa1, 100, `C:\x`, 2) // FILE_CREATE: a rec and a note
	mk(0x11, 0xa2, 120, `C:\y`, 3) // FILE_OPEN_IF of a missing file: its record is the one the cap drops
	mk(0x12, 0xa3, 140, `C:\z`, 2) // a third create: its rec is past the cap, its note is not
	note(0x10, 102, `C:\x`)
	note(0x12, 142, `C:\z`)
	note(0x11, 122, `C:\y`) // the cap holds two: this one is dropped
	r := tr.Finish()
	if r.Stats.HeldEvicted == 0 {
		t.Fatal("no record was dropped at the cap")
	}
	o, ok := openOf(find(t, r, 100), `C:\y`)
	if ok && o.ConfirmedRead {
		t.Errorf("a file the build made is a confirmed read after its record was dropped: %+v", o)
	}
	if r.Stats.OpensUnconfirmed == 0 {
		t.Errorf("an open-if create whose record was dropped was withheld without being counted: %+v", r.Stats)
	}
}
