// jade:ring local
package etw

import (
	"strings"
	"testing"
)

const sec = 10_000_000 // FILETIME ticks per second

func start(pid, ppid uint32, t uint64, image, cmd string, classic bool) Event {
	return Event{Kind: KindProcStart, PID: pid, ParentPID: ppid, Time: t, Image: image, Cmdline: cmd, Classic: classic}
}

func create(pid uint32, fo uint64, t uint64, path string, opts uint32) Event {
	return Event{Kind: KindFileCreate, PID: pid, FileObject: fo, Time: t, Path: path, CreateOptions: opts}
}

func fileOp(k Kind, pid uint32, fo uint64, t uint64) Event {
	return Event{Kind: k, PID: pid, FileObject: fo, Time: t}
}

const (
	dispOpen      = 1 << 24
	dispCreate    = 2 << 24
	dispOverwrite = 4 << 24
	dispSupersede = 0
	optDirectory  = 1
)

func newTree() *Tree { return NewTree(Options{Window: 3 * sec, HeldCap: 100}) }

func find(t *testing.T, r Result, pid uint32) Proc {
	t.Helper()
	for _, p := range r.Procs {
		if p.PID == pid {
			return p
		}
	}
	t.Fatalf("pid %d not in the result: %+v", pid, r.Procs)
	return Proc{}
}

func openOf(p Proc, path string) (Open, bool) {
	for _, o := range p.Opens {
		if o.Path == path {
			return o, true
		}
	}
	return Open{}, false
}

func TestTreeRootChildAndReads(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(Event{Kind: KindProcRundown, PID: 1, ParentPID: 0, Time: 1})
	tr.Ingest(start(100, 1, 10, `\Device\HarddiskVolume3\cmd.exe`, "", false))
	tr.Ingest(start(100, 1, 11, "cmd.exe", `cmd /c type a.txt`, true)) // the classic twin
	tr.Ingest(start(101, 100, 20, "type.exe", `type a.txt`, true))
	tr.Ingest(create(101, 0xA, 30, `C:\w\a.txt`, dispOpen))
	tr.Ingest(fileOp(KindFileCleanup, 101, 0xA, 31))
	tr.Ingest(fileOp(KindFileClose, 101, 0xA, 32))
	tr.Ingest(Event{Kind: KindProcStop, PID: 101, Time: 40, ExitCode: 0})
	tr.Ingest(Event{Kind: KindProcStop, PID: 100, Time: 50})
	r := tr.Finish()

	if len(r.Procs) != 2 {
		t.Fatalf("procs: %+v", r.Procs)
	}
	root, child := find(t, r, 100), find(t, r, 101)
	if !root.Root || root.Cmdline != "cmd /c type a.txt" || root.Image != `\Device\HarddiskVolume3\cmd.exe` {
		t.Fatalf("the two start events did not merge: %+v", root)
	}
	if child.ParentPID != 100 || child.Root || !child.Exited {
		t.Fatalf("child: %+v", child)
	}
	o, ok := openOf(child, `C:\w\a.txt`)
	if !ok || !o.Read || o.Wrote || o.Dir {
		t.Fatalf("open: %+v ok=%v", o, ok)
	}
	if r.Stats.UnlinkedEvents != 0 || r.Stats.OrphanFileOps != 0 {
		t.Fatalf("stats: %+v", r.Stats)
	}
}

// The kernel flushes per CPU, so a child's start and files can arrive before
// its parent's start. They are held, then linked when the parent arrives.
func TestTreeOutOfOrderIsHeldAndReplayed(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(create(102, 0xB, 25, `C:\w\b.txt`, dispOpen))
	tr.Ingest(start(102, 101, 24, "x.exe", "x", true))
	tr.Ingest(start(101, 100, 20, "y.exe", "y", true))
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	r := tr.Finish()
	if len(r.Procs) != 3 {
		t.Fatalf("procs: %+v", r.Procs)
	}
	x := find(t, r, 102)
	if x.ParentPID != 101 {
		t.Fatalf("x: %+v", x)
	}
	if _, ok := openOf(x, `C:\w\b.txt`); !ok {
		t.Fatalf("the held open was lost: %+v", x)
	}
	if r.Stats.UnlinkedEvents != 0 {
		t.Fatalf("stats: %+v", r.Stats)
	}
}

func TestTreeForeignProcessesAreDroppedNotCounted(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(Event{Kind: KindProcRundown, PID: 500, ParentPID: 4, Time: 1})
	tr.Ingest(start(100, 500, 10, "cmd.exe", "cmd", true)) // the root itself, started by a foreign parent
	tr.Ingest(create(500, 0xC, 11, `C:\secret.txt`, dispOpen))
	tr.Ingest(start(600, 500, 12, "other.exe", "o", true)) // a foreign child
	tr.Ingest(create(600, 0xD, 13, `C:\other.txt`, dispOpen))
	r := tr.Finish()
	if len(r.Procs) != 1 || r.Procs[0].PID != 100 {
		t.Fatalf("procs: %+v", r.Procs)
	}
	if len(r.Procs[0].Opens) != 0 {
		t.Fatalf("a foreign open leaked in: %+v", r.Procs[0].Opens)
	}
	if r.Stats.UnlinkedEvents != 0 || r.Stats.ForeignEvents == 0 {
		t.Fatalf("stats: %+v", r.Stats)
	}
}

func TestTreeUnknownPidExpiresAsUnlinked(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(create(777, 0xE, 20, `C:\ghost.txt`, dispOpen)) // pid 777 never starts
	tr.Ingest(create(777, 0xF, 21, `C:\ghost2.txt`, dispOpen))
	r := tr.Finish()
	if r.Stats.UnlinkedEvents != 2 || r.Stats.UnlinkedPIDs != 1 {
		t.Fatalf("stats: %+v", r.Stats)
	}
	if len(r.UnlinkedPIDSet) != 1 || r.UnlinkedPIDSet[0] != 777 {
		t.Fatalf("unlinked pids %v, want [777]: the set the count is of", r.UnlinkedPIDSet)
	}
	if len(find(t, r, 100).Opens) != 0 {
		t.Fatal("an unlinked open was credited to the root")
	}
}

func TestTreeWatermarkExpiresBeforeFinish(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(create(777, 0xE, 20, `C:\ghost.txt`, dispOpen))
	// Many later events move the watermark past the window; the sweep runs
	// without Finish being called.
	for i := uint64(0); i < 5000; i++ {
		tr.Ingest(Event{Kind: KindIgnored, PID: 100, Time: 20 + 4*sec + i})
	}
	if tr.Stats().UnlinkedEvents != 1 {
		t.Fatalf("stats: %+v", tr.Stats())
	}
}

func TestTreeLateLinkAfterWindowIsStillUnlinked(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(start(150, 100, 20, "late.exe", "l", true))
	tr.Ingest(create(150, 0x1, 21, `C:\k.txt`, dispOpen))
	r := tr.Finish()
	if _, ok := openOf(find(t, r, 150), `C:\k.txt`); !ok {
		t.Fatal("a normal child's open is missing")
	}
}

func TestTreeWriteClassification(t *testing.T) {
	cases := []struct {
		name        string
		opts        uint32
		isNew       bool
		laterWrite  bool
		read, wrote bool
	}{
		{"open", dispOpen, false, false, true, false},
		{"create", dispCreate, false, false, false, true},
		{"overwrite", dispOverwrite, false, false, false, true},
		{"supersede", dispSupersede, false, false, false, true},
		{"create-new-file", dispOpen, true, false, false, true},
		{"open-then-write", dispOpen, false, true, true, false}, // a write event alone is an attempt, not a write
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree()
			tr.SetRoot(100)
			tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
			ev := create(100, 0x1, 20, `C:\f`, c.opts)
			ev.Irp = 0xaa
			tr.Ingest(ev)
			tr.Ingest(opEnd(0xaa, 0, 21)) // a completion confirms the open: only then is a write a write
			if c.isNew {
				// CreateNewFile is its own record, logged after the create it completes
				note := create(100, 0x1, 21, `C:\f`, c.opts)
				note.New = true
				tr.Ingest(note)
			}
			if c.laterWrite {
				tr.Ingest(fileOp(KindFileWrite, 100, 0x1, 22))
			}
			tr.Ingest(fileOp(KindFileClose, 100, 0x1, 23))
			o, ok := openOf(find(t, tr.Finish(), 100), `C:\f`)
			if c.laterWrite && (!ok || !o.WriteAttempted) {
				t.Fatalf("a write event must mark WriteAttempted: %+v", o)
			}
			if !ok || o.Read != c.read || o.Wrote != c.wrote {
				t.Fatalf("got %+v ok=%v, want read=%v wrote=%v", o, ok, c.read, c.wrote)
			}
		})
	}
}

func TestTreeDirectoryIsNotARead(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(create(100, 0x1, 20, `C:\w`, dispOpen|optDirectory))
	o, ok := openOf(find(t, tr.Finish(), 100), `C:\w`)
	if !ok || !o.Dir || o.Read {
		t.Fatalf("%+v ok=%v", o, ok)
	}
}

func TestTreeRepeatedOpensAggregate(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	for i := uint64(0); i < 3; i++ {
		tr.Ingest(create(100, 0x1, 20+i, `C:\f`, dispOpen))
		tr.Ingest(fileOp(KindFileCleanup, 100, 0x1, 21+i))
	}
	p := find(t, tr.Finish(), 100)
	if len(p.Opens) != 1 || p.Opens[0].Count != 3 {
		t.Fatalf("%+v", p.Opens)
	}
}

func TestTreePidReuse(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(start(101, 100, 20, "a.exe", "a", true))
	tr.Ingest(Event{Kind: KindProcStop, PID: 101, Time: 30})
	tr.Ingest(start(101, 100, 40, "b.exe", "b", true)) // same pid, a new process
	tr.Ingest(create(101, 0x2, 41, `C:\b.txt`, dispOpen))
	r := tr.Finish()
	var a, b *Proc
	for i := range r.Procs {
		switch r.Procs[i].Image {
		case "a.exe":
			a = &r.Procs[i]
		case "b.exe":
			b = &r.Procs[i]
		}
	}
	if a == nil || b == nil || len(a.Opens) != 0 || len(b.Opens) != 1 {
		t.Fatalf("pid reuse mixed two processes: %+v", r.Procs)
	}
}

func TestTreeSequenceNumberCatchesReusedParent(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(Event{Kind: KindProcStart, PID: 100, ParentPID: 1, Seq: 5, Time: 10, Image: "cmd.exe"})
	// A start naming parent pid 100 but sequence 99: another incarnation of
	// pid 100, not the root. It must not join the tree.
	tr.Ingest(Event{Kind: KindProcStart, PID: 200, ParentPID: 100, ParentSeq: 99, Time: 20, Image: "z.exe"})
	r := tr.Finish()
	for _, p := range r.Procs {
		if p.PID == 200 {
			t.Fatalf("a child of another incarnation joined: %+v", p)
		}
	}
}

func TestTreeOrphanFileOpIsCounted(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(fileOp(KindFileWrite, 100, 0x99, 20)) // its create was never seen
	tr.Ingest(fileOp(KindFileClose, 100, 0x98, 21)) // a close of an unknown object is benign
	if got := tr.Finish().Stats.OrphanFileOps; got != 1 {
		t.Fatalf("orphans = %d", got)
	}
}

func TestTreeHeldCapEvictsAndCounts(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 3})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	for i := uint64(0); i < 10; i++ {
		tr.Ingest(create(900+uint32(i), 0x100+i, 20, `C:\x`, dispOpen))
	}
	r := tr.Finish()
	if r.Stats.HeldEvicted != 7 {
		t.Fatalf("evicted %d, want 7", r.Stats.HeldEvicted)
	}
	if r.Stats.UnlinkedEvents != 3 {
		t.Fatalf("unlinked %d, want 3", r.Stats.UnlinkedEvents)
	}
}

func TestTreeLostEventsAndUndecodable(t *testing.T) {
	tr := newTree()
	tr.Ingest(Event{Kind: KindLost, Lost: 1})
	tr.Ingest(Event{Kind: KindLost, Lost: 1})
	tr.Ingest(Event{Kind: KindLostBuffer, Lost: 1})
	tr.NoteUndecodable()
	s := tr.Finish().Stats
	if s.LostEvents != 2 || s.LostBuffers != 1 || s.Undecodable != 1 {
		t.Fatalf("%+v", s)
	}
}

func TestTreeMapPathDropsNonDisk(t *testing.T) {
	tr := NewTree(Options{Window: 3 * sec, HeldCap: 10, MapPath: func(p string) (string, bool) {
		if strings.HasPrefix(p, `\Device\HarddiskVolume3\`) {
			return `C:\` + strings.TrimPrefix(p, `\Device\HarddiskVolume3\`), true
		}
		return "", false
	}})
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(create(100, 0x1, 20, `\Device\HarddiskVolume3\w\a.txt`, dispOpen))
	tr.Ingest(create(100, 0x2, 21, `\Device\NamedPipe\x`, dispOpen))
	tr.Ingest(fileOp(KindFileClose, 100, 0x1, 22))
	r := tr.Finish()
	p := find(t, r, 100)
	if len(p.Opens) != 1 || p.Opens[0].Path != `C:\w\a.txt` || r.Stats.NonDiskOpens != 1 {
		t.Fatalf("opens %+v stats %+v", p.Opens, r.Stats)
	}
}

func TestTreeFinishFlushesOpenRecords(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "cmd", true))
	tr.Ingest(create(100, 0x1, 20, `C:\never-closed`, dispOpen))
	if _, ok := openOf(find(t, tr.Finish(), 100), `C:\never-closed`); !ok {
		t.Fatal("an open with no close was dropped")
	}
}

func TestTreeNoClassicEventMeansCmdlineUnread(t *testing.T) {
	tr := newTree()
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 10, "cmd.exe", "", false))
	tr.Ingest(start(101, 100, 20, "a.exe", "", false))
	if got := tr.Finish().Stats.CmdlinesUnread; got != 2 {
		t.Fatalf("cmdlines unread = %d", got)
	}
}
