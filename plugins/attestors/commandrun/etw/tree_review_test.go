// jade:ring local
package etw

import "testing"

// The root can start before the launcher names it, and its parent is a
// foreign process (the launcher itself): it must not be classified away.
func TestTreeRootStartingBeforeSetRootIsKept(t *testing.T) {
	tr := newTree()
	tr.Ingest(Event{Kind: KindProcRundown, PID: 50, ParentPID: 4, Time: 1})
	tr.Ingest(Event{Kind: KindProcStart, PID: 100, ParentPID: 50, Time: 10, Image: "cmd.exe"})
	tr.Ingest(create(100, 0xA, 11, `C:\early.txt`, dispOpen))
	tr.Ingest(start(101, 100, 12, "kid.exe", "kid", true))
	tr.Ingest(create(101, 0xB, 13, `C:\kid.txt`, dispOpen))
	tr.SetRoot(100)
	r := tr.Finish()
	root := find(t, r, 100)
	if !root.Root {
		t.Fatalf("root: %+v", root)
	}
	if _, ok := openOf(root, `C:\early.txt`); !ok {
		t.Fatalf("the root's early open was discarded: %+v", root.Opens)
	}
	if _, ok := openOf(find(t, r, 101), `C:\kid.txt`); !ok {
		t.Fatal("the root's child was classified away")
	}
}

// The twin with the sequence numbers can arrive second. A child that joined on
// its parent's pid alone leaves the tree, with what joined through it.
func TestTreeMismatchedParentSeqOnTheSecondTwinEjects(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(Event{Kind: KindProcStart, PID: 100, ParentPID: 1, Seq: 5, Time: 10, Image: "cmd.exe"})
	tr.Ingest(start(200, 100, 20, "z.exe", "z", true)) // classic first: parent by pid alone
	tr.Ingest(start(201, 200, 21, "zz.exe", "zz", true))
	tr.Ingest(Event{Kind: KindProcStart, PID: 200, ParentPID: 100, ParentSeq: 99, Seq: 7, Time: 21, Image: `\Device\V\z.exe`})
	r := tr.Finish()
	for _, p := range r.Procs {
		if p.PID == 200 || p.PID == 201 {
			t.Fatalf("a child of another incarnation stayed: %+v", p)
		}
	}
}

// A short-lived child can open, close and exit while its start waits on its
// parent: the close and the stop replay in order behind the create.
func TestTreeHeldChildKeepsItsCloseAndStop(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(102, 101, 24, "x.exe", "x", true))
	tr.Ingest(create(102, 0xA, 25, `C:\b.txt`, dispOpen))
	tr.Ingest(fileOp(KindFileCleanup, 102, 0xA, 26))
	tr.Ingest(Event{Kind: KindProcStop, PID: 102, Time: 27})
	tr.Ingest(start(101, 100, 20, "y.exe", "y", true))
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	// The object's address coming round again must not reach the old record.
	tr.Ingest(fileOp(KindFileWrite, 102, 0xA, 30))
	r := tr.Finish()
	x := find(t, r, 102)
	if !x.Exited || x.Stop != 27 {
		t.Fatalf("the held stop was lost: %+v", x)
	}
	if o, ok := openOf(x, `C:\b.txt`); !ok || o.Count != 1 || o.Wrote {
		t.Fatalf("open: %+v ok=%v", o, ok)
	}
	if r.Stats.OrphanFileOps != 1 {
		t.Fatalf("the closed object stayed available: orphans=%d", r.Stats.OrphanFileOps)
	}
}

func TestTreeHeldTwinsKeepTheKernelImage(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(Event{Kind: KindProcStart, PID: 101, ParentPID: 100, Seq: 9, Time: 20, Image: `\Device\V\y.exe`})
	tr.Ingest(start(101, 100, 21, "y.exe", "y arg", true))
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	y := find(t, tr.Finish(), 101)
	if y.Image != `\Device\V\y.exe` || y.Cmdline != "y arg" || y.Seq != 9 {
		t.Fatalf("%+v", y)
	}
}

func TestTreeOpensComeOutSorted(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	for i, p := range []string{`C:\z`, `C:\m`, `C:\a`, `C:\q`} {
		tr.Ingest(create(100, uint64(i+1), 20, p, dispOpen))
	}
	p := find(t, tr.Finish(), 100)
	for i := 1; i < len(p.Opens); i++ {
		if p.Opens[i-1].Path > p.Opens[i].Path {
			t.Fatalf("not sorted: %+v", p.Opens)
		}
	}
}

func TestDecodeRealTimeLossGUID(t *testing.T) {
	ev, err := Decode(hdr(ProviderRTLost, 0, 32, 0), MapProps{})
	if err != nil || ev.Kind != KindLost {
		t.Fatalf("%+v %v", ev, err)
	}
}
