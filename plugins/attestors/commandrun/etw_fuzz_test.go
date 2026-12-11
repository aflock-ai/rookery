// jade:ring local
package commandrun

import (
	"fmt"
	"math/rand"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/etw"
)

// This is the contract the Windows tracer's signed counts follow, checked against a
// TRUE history. A generator makes a random but valid history (a process tree, creates
// that succeed or fail on disk, pipe and device names, writes and reads, IRPs reused
// across threads, the root's stop and the job's reading), derives the ETW stream from
// it, perturbs the stream (records dropped, delivered out of order, timestamps tied,
// a process left running) and runs the tree, the predicate builder and the coverage
// derivation over what is delivered. Then:
//
//	(a) no signed count exceeds its true value: opens, reads, writes observed,
//	    processes, outlived. Never an over-report. A "read" is a confirmed
//	    read-capable open: ETW's create event has no file type, so a directory opened
//	    without the directory option is indistinguishable from a file and counts; one
//	    opened with the option (or a trailing separator) is not a read. The job's
//	    unexplained processes and the unconfirmed descendants are disjoint, each
//	    bounded by what the tree does not have and what it has.
//	(b) a count below its true value is never silent: some uncertainty gap (events
//	    dropped, events unattributed, descendants unconfirmed) is declared; and the
//	    specific loss each perturbation causes has its specific gap (a stopless
//	    descendant is unconfirmed, a create whose completion was lost is unattributed,
//	    a dropped record is events-dropped).
//	(c) with no perturbation the counts are exact and no loss gap is declared.
//
// Review rounds 22-27 each found one case of (a) or (b) by hand; this finds the class.

type fuzzHistory struct {
	events               []etw.Event // in the order they truly happened, with distinct times
	rootStop             uint64
	poll                 uint64 // processes alive at the job's first reading after the root stopped
	trueOutlived         uint64
	trueProcs            uint64
	opens, writes, reads map[string]bool
	// attempts is the true set of (pid|path) disk opens that issued a write or a create with a write
	// disposition, whether or not it succeeded. WritesObserved + WritesUnconfirmed may never exceed it
	// (a signed attempt is a lower bound too). attemptsKnown is false for hand cases that do not state it.
	attempts      map[string]bool
	attemptsKnown bool
	// createAttempts is the subset of attempts made by a create with a write disposition: the only
	// write attempts a session that lost records can still vouch for, because the create record was
	// delivered, whereas an operation on a file object address cannot be tied to its open once a close
	// or a create is gone (rounds 35 to 37).
	createAttempts map[string]bool
	nonRoot        []uint32
	// slow: some request completed more than the tree's 30 s group window after it began. Such a
	// completion cannot be attributed, and the tree says so (events unattributed); the counts are
	// then lower bounds like any other loss, not exact.
	slow      bool
	procStart map[uint32]uint64
}

type simProc struct {
	pid, ppid uint32
	alive     bool
	busy      map[uint32]bool
	tids      []uint32
	objs      []*simObj
	inflight  int
}

type simObj struct {
	fo   uint64
	path string
	disk bool
}

type simOp struct {
	p          *simProc
	tid        uint32
	irp, fo    uint64
	at         uint64 // when the request began
	kind       etw.Kind
	disp       uint32
	ok         bool
	disk       bool
	path, name string
	obj        *simObj
	dir        bool // opened with the directory option
}

func fuzzMapPath(name string) (string, bool) {
	if strings.HasPrefix(name, `\Device\`) {
		return "", false
	}
	return name, true
}

func simulate(rng *rand.Rand) *fuzzHistory {
	h := &fuzzHistory{opens: map[string]bool{}, writes: map[string]bool{}, reads: map[string]bool{}, procStart: map[uint32]uint64{}, attempts: map[string]bool{}, createAttempts: map[string]bool{}, attemptsKnown: true}
	tick := uint64(1000)
	// The clock mostly creeps, and now and then jumps past the tree's windows (the 3 s held
	// window, the 30 s group window): a slow probe that fails half a minute after it began,
	// an IRP reused long after, the records between them gone from the retained window.
	next := func() uint64 {
		tick += 1 + uint64(rng.Intn(3))
		if rng.Intn(100) < 2 {
			tick += 250_000_000 + uint64(rng.Intn(200_000_000))
		}
		return tick
	}
	emit := func(e etw.Event) { h.events = append(h.events, e) }
	var procs []*simProc
	nextPID := uint32(101)
	var nextFO uint64 = 0x1000
	var freeFOs []uint64 // file objects of closed opens: an address comes round again
	pool := []uint64{0xa0, 0xa1, 0xa2, 0xa3, 0xa4}[:2+rng.Intn(4)]
	irpBusy := map[uint64]bool{}
	var inflight []*simOp

	spawn := func(parent *simProc, pid uint32) *simProc {
		p := &simProc{pid: pid, ppid: 1, alive: true, busy: map[uint32]bool{}}
		if parent != nil {
			p.ppid = parent.pid
		}
		for k := uint32(0); k < 2; k++ {
			p.tids = append(p.tids, pid*10+k)
		}
		procs = append(procs, p)
		t := next()
		h.procStart[pid] = t
		emit(etw.Event{Kind: etw.KindProcStart, PID: pid, ParentPID: p.ppid, Time: t, Image: fmt.Sprintf(`C:\w\bin\p%d.exe`, pid), Cmdline: fmt.Sprintf("p%d", pid), Classic: true})
		if pid != fuzzRootPID {
			h.nonRoot = append(h.nonRoot, pid)
		}
		return p
	}
	root := spawn(nil, fuzzRootPID)
	h.trueProcs = 1
	rootStopped := false
	pollLeft := -1
	aliveNonRoot := func() (n uint64) {
		for _, p := range procs {
			if p.alive && p != root {
				n++
			}
		}
		return n
	}
	stopProc := func(p *simProc) {
		p.alive = false
		emit(etw.Event{Kind: etw.KindProcStop, PID: p.pid, Time: next()})
	}
	finishRootStop := func() {
		rootStopped = true
		stopProc(root)
		h.rootStop = tick
		h.trueOutlived = aliveNonRoot()
		pollLeft = rng.Intn(4)
	}
	alive := func() []*simProc {
		var a []*simProc
		for _, p := range procs {
			if p.alive {
				a = append(a, p)
			}
		}
		return a
	}
	freeIRP := func() (uint64, bool) {
		var free []uint64
		for _, i := range pool {
			if !irpBusy[i] {
				free = append(free, i)
			}
		}
		if len(free) == 0 {
			return 0, false
		}
		return free[rng.Intn(len(free))], true
	}
	startOp := func() {
		a := alive()
		if len(a) == 0 {
			return
		}
		p := a[rng.Intn(len(a))]
		var tid uint32
		for _, t := range p.tids {
			if !p.busy[t] {
				tid = t
				break
			}
		}
		if tid == 0 {
			return
		}
		irp, ok := freeIRP()
		if !ok {
			return
		}
		op := &simOp{p: p, tid: tid, irp: irp, at: tick}
		r := rng.Intn(100)
		switch {
		case r < 60 || len(p.objs) == 0:
			op.kind = etw.KindFileCreate
			if len(freeFOs) > 0 && rng.Intn(100) < 45 {
				k := rng.Intn(len(freeFOs))
				op.fo = freeFOs[k]
				freeFOs = slices.Delete(freeFOs, k, k+1)
			} else {
				nextFO++
				op.fo = nextFO
			}
			op.disp = uint32(rng.Intn(6))
			op.ok = rng.Intn(10) < 7
			switch x := rng.Intn(100); {
			case x < 62:
				op.disk = true
				op.path = fmt.Sprintf(`C:\w\f%d`, rng.Intn(6))
				op.name = op.path
			case x < 72:
				op.disk, op.dir = true, true
				op.path = fmt.Sprintf(`C:\w\d%d`, rng.Intn(3))
				op.name = op.path
			case x < 85:
				op.name = fmt.Sprintf(`\Device\NamedPipe\p%d`, rng.Intn(3))
			default:
				op.name = `\Device\Null`
			}
			opts := op.disp << 24
			if op.dir {
				opts |= 1 // FILE_DIRECTORY_FILE
			}
			// Creating a directory is not writing a file (review round 51).
			if op.disk && !op.dir && (op.disp == 0 || op.disp == 2 || op.disp == 4 || op.disp == 5) {
				h.attempts[fmt.Sprintf("%d|%s", p.pid, op.path)] = true
				h.createAttempts[fmt.Sprintf("%d|%s", p.pid, op.path)] = true
			}
			emit(etw.Event{Kind: etw.KindFileCreate, PID: p.pid, TID: tid, Time: next(), FileObject: op.fo, Irp: irp, Path: op.name, CreateOptions: opts})
		default:
			op.obj = p.objs[rng.Intn(len(p.objs))]
			op.fo = op.obj.fo
			op.ok = rng.Intn(10) < 8
			switch {
			case r < 78:
				op.kind = etw.KindFileWrite
			case r < 88:
				op.kind = etw.KindFileRead
			default:
				// A close always succeeds, and nothing is issued on the object after it.
				op.kind = etw.KindFileClose
				op.ok = true
				freeFOs = append(freeFOs, op.obj.fo)
				for j, o := range p.objs {
					if o == op.obj {
						p.objs = slices.Delete(p.objs, j, j+1)
						break
					}
				}
			}
			if op.kind == etw.KindFileWrite && op.obj.disk {
				h.attempts[fmt.Sprintf("%d|%s", p.pid, op.obj.path)] = true
			}
			emit(etw.Event{Kind: op.kind, PID: p.pid, TID: tid, Time: next(), FileObject: op.fo, Irp: irp})
		}
		p.busy[tid] = true
		p.inflight++
		irpBusy[irp] = true
		inflight = append(inflight, op)
	}
	complete := func(i int) {
		op := inflight[i]
		inflight = slices.Delete(inflight, i, i+1)
		status := uint32(0)
		if !op.ok {
			status = 0xC0000035
		}
		endAt := next()
		if endAt-op.at >= fuzzGroupWindow {
			h.slow = true
		}
		emit(etw.Event{Kind: etw.KindFileOpEnd, Irp: op.irp, Status: status, Time: endAt, TID: op.tid})
		op.p.busy[op.tid] = false
		op.p.inflight--
		irpBusy[op.irp] = false
		switch op.kind {
		case etw.KindFileCreate:
			if !op.ok {
				return
			}
			obj := &simObj{fo: op.fo, path: op.path, disk: op.disk}
			op.p.objs = append(op.p.objs, obj)
			if !op.disk {
				return
			}
			key := fmt.Sprintf("%d|%s", op.p.pid, op.path)
			h.opens[key] = true
			if !op.dir && (op.disp == 0 || op.disp == 2 || op.disp == 4 || op.disp == 5) {
				h.writes[key] = true
			} else if !op.dir {
				h.reads[key] = true
			}
			if !op.dir && (op.disp == 2 || op.disp == 5) {
				emit(etw.Event{Kind: etw.KindFileCreate, PID: op.p.pid, TID: op.tid, Time: next(), FileObject: op.fo, Path: op.path, New: true})
			}
		}
	}
	steps := 15 + rng.Intn(50)
	for s := 0; s < steps; s++ {
		if pollLeft == 0 {
			h.poll = aliveNonRoot()
			pollLeft = -1
		} else if pollLeft > 0 {
			pollLeft--
		}
		switch x := rng.Intn(100); {
		case x < 8 && len(alive()) < 6:
			a := alive()
			if len(a) > 0 {
				p := a[rng.Intn(len(a))]
				spawn(p, nextPID)
				nextPID++
				h.trueProcs++
			}
		case x < 55:
			startOp()
		case x < 88 && len(inflight) > 0:
			complete(rng.Intn(len(inflight)))
		case x < 93:
			for _, p := range alive() {
				if p != root && p.inflight == 0 && rng.Intn(3) == 0 {
					stopProc(p)
					break
				}
			}
		case x < 97 && !rootStopped && s > steps/3 && root.inflight == 0:
			finishRootStop()
		}
	}
	for len(inflight) > 0 {
		complete(rng.Intn(len(inflight)))
	}
	if !rootStopped {
		finishRootStop()
	}
	if pollLeft >= 0 {
		h.poll = aliveNonRoot()
	}
	for _, p := range alive() {
		stopProc(p)
	}
	return h
}

const fuzzRootPID = 100

// fuzzGroupWindow is etw's groupWindow (30 s in FILETIME ticks): how far from a create a
// completion on its IRP can be and still be matched to it.
const fuzzGroupWindow = 30 * 10_000_000

type fuzzPerturb struct {
	drops     int
	dropped   []etw.Event
	reordered bool
	ties      int
	neverStop uint32 // a process whose stop is simply not in the trace (still running)
	// ring is the tree's ring size when the run forces eviction (0 is the default, 1 << 18): a create
	// arriving after the ring has dropped what answers it (round 34).
	ring int
}

const (
	fzDrop = 1 << iota
	fzReorder
	fzTie
	fzNeverStop
	fzDropRootStop  // the root's stop record is lost (and reported lost)
	fzDelayNew      // CreateNewFile records arrive late, after later records of the same object address
	fzSmallRing     // a tiny ring, and creates that arrive late: what answers a create can be evicted before it comes
	fzLateClose     // a close arrives after the next process's create and write on the recycled address (round 35 C2)
	fzForeignWrite  // a build's close is lost and a write from a process outside the build arrives on its file object address (round 36 C2)
	fzTieClose      // an open's last write, its close and the next create of the address share one clock tick (round 38 C2)
	fzDeliveryOrder // the next open's create and first write arrive before the previous open's close; its own close next; the previous create last; the next open's second write after that (round 40 C2)
	fzMasks         = 2048
)

func fuzzPerturbStream(rng *rand.Rand, in []etw.Event, mask uint, h *fuzzHistory) ([]etw.Event, fuzzPerturb) {
	ev := slices.Clone(in)
	var pb fuzzPerturb
	if mask&fzNeverStop != 0 && len(h.nonRoot) > 0 {
		pb.neverStop = h.nonRoot[rng.Intn(len(h.nonRoot))]
		ev = slices.DeleteFunc(ev, func(e etw.Event) bool { return e.Kind == etw.KindProcStop && e.PID == pb.neverStop })
	}
	if mask&fzTie != 0 && len(ev) > 2 {
		pb.ties = 1 + rng.Intn(3)
		for i := 0; i < pb.ties; i++ {
			k := 1 + rng.Intn(len(ev)-1)
			ev[k].Time = ev[k-1].Time
		}
		// A CreateNewFile record at the very time of the next create of its object
		// address (a file created, closed and reopened, the address reused): one clock
		// tick for the record and for the reopen.
		for k := range ev {
			if ev[k].Kind != etw.KindFileCreate || !ev[k].New || rng.Intn(2) != 0 {
				continue
			}
			for j := k + 1; j < len(ev); j++ {
				if ev[j].Kind == etw.KindFileCreate && !ev[j].New && ev[j].FileObject == ev[k].FileObject {
					ev[k].Time = ev[j].Time
					pb.ties++
					break
				}
			}
		}
	}
	if mask&fzDropRootStop != 0 {
		for k, e := range ev {
			if e.Kind == etw.KindProcStop && e.PID == fuzzRootPID {
				pb.dropped = append(pb.dropped, e)
				pb.drops++
				ev = slices.Delete(ev, k, k+1)
				break
			}
		}
	}
	if mask&fzDelayNew != 0 {
		for k := 0; k < len(ev); k++ {
			if ev[k].Kind == etw.KindFileCreate && ev[k].New && rng.Intn(2) == 0 {
				d := k + 1 + rng.Intn(12)
				if d >= len(ev) {
					d = len(ev) - 1
				}
				e := ev[k]
				ev = slices.Delete(ev, k, k+1)
				ev = slices.Insert(ev, d, e)
			}
		}
	}
	if mask&fzSmallRing != 0 {
		pb.ring = 2 + rng.Intn(14)
		for k := 0; k < len(ev); k++ {
			if ev[k].Kind == etw.KindFileCreate && !ev[k].New && ev[k].Irp != 0 && rng.Intn(2) == 0 {
				d := k + 3 + rng.Intn(25)
				if d >= len(ev) {
					d = len(ev) - 1
				}
				e := ev[k]
				ev = slices.Delete(ev, k, k+1)
				ev = slices.Insert(ev, d, e)
			}
		}
	}
	if mask&fzLateClose != 0 {
		pb.reordered = true
		for k := 0; k < len(ev); k++ {
			if ev[k].Kind != etw.KindFileClose && ev[k].Kind != etw.KindFileCleanup {
				continue
			}
			fo, pid := ev[k].FileObject, ev[k].PID
			cj, wj := -1, -1
			for j := k + 1; j < len(ev); j++ {
				if cj < 0 && ev[j].Kind == etw.KindFileCreate && !ev[j].New && ev[j].FileObject == fo && ev[j].PID != pid {
					cj = j
				}
				if cj >= 0 && ev[j].Kind == etw.KindFileWrite && ev[j].FileObject == fo && ev[j].PID == ev[cj].PID {
					wj = j
					break
				}
			}
			if wj < 0 {
				continue
			}
			// The write and the other process's create reach the tree before the close and before the
			// create: the tree sees a write on an address whose open it holds from an earlier life.
			cr, wr, cl := ev[cj], ev[wj], ev[k]
			rest := slices.Clone(ev[wj+1:])
			head := slices.Clone(ev[:wj])
			head = slices.Delete(head, cj, cj+1)
			head = slices.Delete(head, k, k+1)
			ev = append(append(head, wr, cl, cr), rest...)
			break
		}
	}
	if mask&fzDeliveryOrder != 0 {
		// An address with two lives, the second written twice: A's create and close, B's create,
		// two writes and close, in that order in the true history. Per-CPU delivery can bring them
		// as B create, B write 1, A close, B close, A create, B write 2.
		type life struct{ cr, cl int }
		seen := map[uint64]bool{}
		var fos []uint64
		for _, e := range ev {
			if e.Kind == etw.KindFileCreate && !e.New && !seen[e.FileObject] {
				seen[e.FileObject] = true
				fos = append(fos, e.FileObject)
			}
		}
		slices.Sort(fos) // a map's order differs per run; the same seed must pick the same address
		for _, fo := range fos {
			var idx []int
			for i, e := range ev {
				if e.FileObject == fo && (e.Kind == etw.KindFileCreate && !e.New || e.Kind == etw.KindFileClose || e.Kind == etw.KindFileWrite) {
					idx = append(idx, i)
				}
			}
			// find: create, close, create, write, write, close (other ops of other kinds are ignored)
			want := []etw.Kind{etw.KindFileCreate, etw.KindFileClose, etw.KindFileCreate, etw.KindFileWrite, etw.KindFileWrite, etw.KindFileClose}
			for st := 0; st+len(want) <= len(idx); st++ {
				ok := true
				for j, k := range want {
					if ev[idx[st+j]].Kind != k {
						ok = false
						break
					}
				}
				if !ok {
					continue
				}
				p := idx[st : st+6]
				e := []etw.Event{ev[p[0]], ev[p[1]], ev[p[2]], ev[p[3]], ev[p[4]], ev[p[5]]}
				order := []int{2, 3, 1, 5, 0, 4} // B create, B write 1, A close, B close, A create, B write 2
				for slot, from := range order {
					ev[p[slot]] = e[from]
				}
				pb.reordered = true
				break
			}
			if pb.reordered {
				break
			}
		}
	}
	if mask&fzTieClose != 0 {
		for k := range ev {
			if ev[k].Kind != etw.KindFileClose {
				continue
			}
			w, c := -1, -1
			for j := k - 1; j >= 0; j-- {
				if ev[j].Kind == etw.KindFileWrite && ev[j].FileObject == ev[k].FileObject {
					w = j
					break
				}
			}
			for j := k + 1; j < len(ev); j++ {
				if ev[j].Kind == etw.KindFileCreate && !ev[j].New && ev[j].FileObject == ev[k].FileObject {
					c = j
					break
				}
			}
			if w < 0 || c < 0 {
				continue
			}
			ev[w].Time, ev[c].Time = ev[k].Time, ev[k].Time
			pb.ties++
			if rng.Intn(2) == 0 {
				// The write is delivered after the create it ties with (events flush per CPU): the
				// direct path, not the replay of a held operation (review round 39, C2).
				e := ev[w]
				ev = slices.Delete(ev, w, w+1)
				ev = slices.Insert(ev, c, e) // the create is now at c-1; the write goes just after it
				pb.reordered = true
			}
			break
		}
	}
	if mask&fzForeignWrite != 0 {
		// The close of an open is lost, and a process that is no part of the build, its own create
		// lost too, writes on the same address: the tree has only the stale open to give the write
		// to, and the build never issued it. The true history has no such write, so a signed attempt
		// for it is an over-report.
		var closes []int
		for k := range ev {
			if ev[k].Kind == etw.KindFileClose {
				closes = append(closes, k)
			}
		}
		if len(closes) > 0 {
			k := closes[rng.Intn(len(closes))]
			fo, at := ev[k].FileObject, ev[k].Time
			pb.dropped = append(pb.dropped, ev[k])
			pb.drops++
			ev[k] = etw.Event{Kind: etw.KindFileWrite, PID: 9999, TID: 99990, Time: at + 1, FileObject: fo}
		}
	}
	if mask&fzDrop != 0 && len(ev) > 2 {
		n := 1 + rng.Intn(3)
		pb.drops += n
		for i := 0; i < n; i++ {
			k := rng.Intn(len(ev))
			pb.dropped = append(pb.dropped, ev[k])
			ev = slices.Delete(ev, k, k+1)
		}
	}
	if mask&fzReorder != 0 && len(ev) > 3 {
		pb.reordered = true
		for i := range ev {
			if rng.Intn(3) == 0 {
				j := i + 1 + rng.Intn(6)
				if j < len(ev) {
					ev[i], ev[j] = ev[j], ev[i]
				}
			}
		}
	}
	return ev, pb
}

type fuzzOutcome struct {
	dd     *WindowsETWDiagnostics
	gaps   map[string]uint64
	stats  etw.Stats
	linked map[uint32]bool // the processes the tree lists
	// total is every process the tree built, before the build tree dropped any: listed plus withheld
	// must be all of them (conservation), and a process is withheld only after a declared loss.
	total int
}

func runFuzz(h *fuzzHistory, delivered []etw.Event, pb fuzzPerturb) fuzzOutcome {
	tr := etw.NewTree(etw.Options{Window: 3 * 10_000_000, HeldCap: 1 << 16, MapPath: fuzzMapPath, RecentEnds: pb.ring})
	tr.SetRoot(fuzzRootPID)
	for _, e := range delivered {
		tr.Ingest(e)
	}
	if pb.drops > 0 {
		tr.Ingest(etw.Event{Kind: etw.KindLost, Lost: uint64(pb.drops)})
		tr.NoteSessionLoss()
	}
	res := tr.Finish()
	listed, dd := buildETWTree(etwBuildInput{Result: res, EventsLost: uint64(pb.drops), Outlived: h.poll})
	gaps := map[string]uint64{}
	deriveWindowsETWCoverage(dd, func(k string, n uint64, _ string) { gaps[k] += n }, func(k string, n uint64, _ string) {
		if n > 0 {
			gaps[k] += n
		}
	})
	// The processes the tree has are the ones it lists: after a loss one with no proof of ancestry is
	// withheld, and is one the tree does not have (review round 3 of the core).
	linked := map[uint32]bool{}
	for _, p := range listed {
		linked[uint32(p.ProcessID)] = true
	}
	return fuzzOutcome{dd: dd, gaps: gaps, stats: res.Stats, linked: linked, total: len(res.Procs)}
}

// fuzzViolations checks the contract and returns what it breaks, each as a short
// class and a detail.
func fuzzViolations(h *fuzzHistory, delivered []etw.Event, pb fuzzPerturb, out fuzzOutcome) []string {
	var v []string
	dd, g := out.dd, out.gaps
	over := func(name string, got, truth uint64) {
		if got > truth {
			v = append(v, fmt.Sprintf("a:%s signed %d > true %d", name, got, truth))
		}
	}
	over("opens", dd.Opens, uint64(len(h.opens)))
	over("reads", dd.ReadsUnhashed, uint64(len(h.reads)))
	over("writesObserved", dd.WritesObserved, uint64(len(h.writes)))
	over("processes", dd.Processes, h.trueProcs)
	// Conservation: every process the tree has is listed or declared withheld, never dropped silently
	// (the oracle must not take the production filter's word for which processes exist), and one is
	// withheld only after a declared loss. The withheld are the events counted unlinked beyond the
	// tree's own count.
	withheld := int(dd.Unlinked) - int(out.stats.UnlinkedEvents)
	if len(out.linked)+withheld != out.total {
		v = append(v, fmt.Sprintf("a:conservation: %d listed + %d declared withheld != the tree's %d processes", len(out.linked), withheld, out.total))
	}
	if withheld > 0 && dd.EventsLost == 0 && dd.BuffersLost == 0 {
		v = append(v, fmt.Sprintf("a:%d processes withheld with no loss declared", withheld))
	}
	over("outlived", dd.Outlived, h.trueOutlived)
	if g[GapDescendantsOutlived] > h.trueOutlived {
		v = append(v, fmt.Sprintf("a:survivor-gap count %d > true outlived %d", g[GapDescendantsOutlived], h.trueOutlived))
	}
	// The job's unexplained processes are processes the tree does not have; the
	// unconfirmed descendants are processes it has. Each is bounded by its own set.
	linkedNonRoot := uint64(0)
	for pid := range out.linked {
		if pid != fuzzRootPID {
			linkedNonRoot++
		}
	}
	if dd.OutlivedUnconfirmed > linkedNonRoot {
		v = append(v, fmt.Sprintf("a:outlivedUnconfirmed %d > the %d linked descendants", dd.OutlivedUnconfirmed, linkedNonRoot))
	}
	if notLinked := h.trueProcs - uint64(len(out.linked)); dd.OutlivedJobExcess > notLinked {
		v = append(v, fmt.Sprintf("a:outlivedJobExcess %d > the %d processes the tree does not have", dd.OutlivedJobExcess, notLinked))
	}
	if h.attemptsKnown && dd.WritesObserved+dd.WritesUnconfirmed > uint64(len(h.attempts)) {
		v = append(v, fmt.Sprintf("a:writeAttempts signed %d (observed %d + unconfirmed %d) > true %d", dd.WritesObserved+dd.WritesUnconfirmed, dd.WritesObserved, dd.WritesUnconfirmed, len(h.attempts)))
	}
	// A session that lost records cannot tie an operation on a file object address to its open (the
	// close or the create that bounds its lifetime may be what was lost): the only write attempts it
	// signs are those of creates with a write disposition. Anything beyond is a declared gap.
	if h.attemptsKnown && pb.drops > 0 && dd.WritesObserved+dd.WritesUnconfirmed > uint64(len(h.createAttempts)) {
		v = append(v, fmt.Sprintf("a:lossyWriteAttempts signed %d > %d attempts made by a create with a write disposition (the session lost %d records)", dd.WritesObserved+dd.WritesUnconfirmed, len(h.createAttempts), pb.drops))
	}
	uncertain := g[GapEventsDropped] > 0 || g[WindowsGapEventsUnattributed] > 0 || g[GapDescendantsUnconfirmed] > 0
	under := dd.Opens < uint64(len(h.opens)) || dd.ReadsUnhashed < uint64(len(h.reads)) || dd.WritesObserved < uint64(len(h.writes)) ||
		dd.Processes < h.trueProcs || dd.Outlived < h.trueOutlived
	if under && !uncertain {
		v = append(v, fmt.Sprintf("b:silent under-report (opens %d/%d reads %d/%d writes %d/%d procs %d/%d outlived %d/%d) with no uncertainty gap",
			dd.Opens, len(h.opens), dd.ReadsUnhashed, len(h.reads), dd.WritesObserved, len(h.writes), dd.Processes, h.trueProcs, dd.Outlived, h.trueOutlived))
	}
	if pb.drops > 0 && g[GapEventsDropped] == 0 {
		v = append(v, "b:records dropped but events-dropped not declared")
	}
	// A process whose start was delivered and whose stop was not, that started before
	// the root stopped (or the root's stop was not delivered), is an unconfirmed descendant.
	started, stopped := map[uint32]uint64{}, map[uint32]bool{}
	rootStopSeen := false
	for _, e := range delivered {
		switch e.Kind {
		case etw.KindProcStart:
			started[e.PID] = e.Time
		case etw.KindProcStop:
			stopped[e.PID] = true
			if e.PID == fuzzRootPID {
				rootStopSeen = true
			}
		}
	}
	for pid := range started {
		if pid != fuzzRootPID && out.linked[pid] && !stopped[pid] && (!rootStopSeen || h.procStart[pid] <= h.rootStop) && g[GapDescendantsUnconfirmed] == 0 {
			v = append(v, fmt.Sprintf("b:process %d has no stop event and may have outlived the root, but descendants-unconfirmed-dead is not declared", pid))
			break
		}
	}
	// A disk create of a delivered process whose completion was not delivered is an
	// unattributed open.
	compl := map[uint64]int{}
	for _, e := range delivered {
		if e.Kind == etw.KindFileOpEnd {
			compl[e.Irp]++
		}
	}
	for _, d := range pb.dropped {
		if d.Kind == etw.KindFileOpEnd {
			if g[GapEventsDropped] == 0 {
				v = append(v, "b:a completion was dropped but events-dropped is not declared")
			}
			break
		}
	}
	// (c) exactness with no perturbation
	if pb.drops == 0 && !pb.reordered && pb.ties == 0 && pb.neverStop == 0 && !h.slow && pb.ring == 0 {
		exact := func(name string, got, truth uint64) {
			if got != truth {
				v = append(v, fmt.Sprintf("c:%s %d != true %d with nothing lost", name, got, truth))
			}
		}
		exact("opens", dd.Opens, uint64(len(h.opens)))
		exact("reads", dd.ReadsUnhashed, uint64(len(h.reads)))
		exact("writesObserved", dd.WritesObserved, uint64(len(h.writes)))
		exact("processes", dd.Processes, h.trueProcs)
		exact("outlived", dd.Outlived, h.trueOutlived)
		for _, k := range []string{GapEventsDropped, GapEventsRejected, WindowsGapEventsUnattributed, GapDescendantsUnconfirmed} {
			if g[k] > 0 {
				v = append(v, fmt.Sprintf("c:%s declared (%d) with nothing lost", k, g[k]))
			}
		}
		if (h.trueOutlived > 0) != (g[GapDescendantsOutlived] > 0) {
			v = append(v, fmt.Sprintf("c:survivor gap declared=%v with true outlived %d", g[GapDescendantsOutlived] > 0, h.trueOutlived))
		}
	}
	return v
}

func dumpFuzz(h *fuzzHistory, delivered []etw.Event, pb fuzzPerturb, out fuzzOutcome) string {
	var b strings.Builder
	fmt.Fprintf(&b, "truth: opens=%d reads=%d writes=%d procs=%d outlived=%d poll=%d rootStop=%d\n", len(h.opens), len(h.reads), len(h.writes), h.trueProcs, h.trueOutlived, h.poll, h.rootStop)
	fmt.Fprintf(&b, "perturb: drops=%d reorder=%v ties=%d neverStop=%d ring=%d\n", pb.drops, pb.reordered, pb.ties, pb.neverStop, pb.ring)
	fmt.Fprintf(&b, "signed: %+v\ngaps: %v\n", *out.dd, out.gaps)
	for _, e := range delivered {
		fmt.Fprintf(&b, "  t=%d %d pid=%d tid=%d irp=%#x fo=%#x st=%#x %s new=%v\n", e.Time, e.Kind, e.PID, e.TID, e.Irp, e.FileObject, e.Status, e.Path, e.New)
	}
	return b.String()
}

func fuzzOne(seed int64, mask uint) (h *fuzzHistory, delivered []etw.Event, pb fuzzPerturb, out fuzzOutcome, viol []string) {
	rng := rand.New(rand.NewSource(seed))
	h = simulate(rng)
	delivered, pb = fuzzPerturbStream(rng, h.events, mask, h)
	out = runFuzz(h, delivered, pb)
	return h, delivered, pb, out, fuzzViolations(h, delivered, pb, out)
}

func fuzzMaskFor(i int) uint {
	r := rand.New(rand.NewSource(int64(i) * 7919))
	if r.Intn(5) < 2 {
		return 0
	}
	return uint(r.Intn(fzMasks))
}

// The deterministic run: a fixed seed range, so CI is reproducible.
// runFuzzSweep checks the contract over the first n deterministic histories and reports every
// class of violation with its first case.
func runFuzzSweep(t *testing.T, n int) {
	t.Helper()
	classes := map[string]int{}
	var firstOf = map[string]string{}
	for i := 0; i < n; i++ {
		h, delivered, pb, out, viol := fuzzOne(int64(i), fuzzMaskFor(i))
		for _, x := range viol {
			cls := x
			if j := strings.IndexAny(x, "0123456789"); j > 0 {
				cls = x[:j]
			}
			classes[cls]++
			if _, ok := firstOf[cls]; !ok {
				firstOf[cls] = fmt.Sprintf("seed=%d mask=%d: %s\n%s", i, fuzzMaskFor(i), x, dumpFuzz(h, delivered, pb, out))
			}
		}
	}
	if len(classes) > 0 {
		keys := make([]string, 0, len(classes))
		for k := range classes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			t.Errorf("%d violations of %q\nfirst: %s", classes[k], k, firstOf[k])
		}
	}
}

// The local ring's share of the search: a fixed corpus of histories, so pre-push is quick and
// reproducible. The long sweep (100,000 histories, or ETW_FUZZ_N by hand) is the nightly
// ring's, in etw_fuzz_nightly_test.go. ETW_FUZZ_N is honoured here only up to a cap, so a stray
// value cannot turn a pre-push run into an hour.
func TestETWAccountingContractHoldsAgainstAFixedCorpus(t *testing.T) {
	const corpus, maxN = 3_000, 20_000
	n := corpus
	if v, err := strconv.Atoi(os.Getenv("ETW_FUZZ_N")); err == nil && v > 0 {
		n = min(max(v, corpus), maxN) // the fixed corpus is never smaller than advertised
	}
	runFuzzSweep(t, n)
}

// Go's fuzzer over the same contract; the seed corpus is the deterministic range
// plus the perturbations that review rounds 22-27 found by hand.
func FuzzETWAccountingContract(f *testing.F) {
	for i := 0; i < 64; i++ {
		f.Add(int64(i), uint(fuzzMaskFor(i)))
	}
	for m := uint(0); m < fzMasks; m++ {
		f.Add(int64(1000+m), m)
	}
	// What the generator found in the tree and the builder, as (seed, perturbation):
	// a read request counted as a read, a stop at the root's own time, and a tied
	// completion that a later one was matched to.
	f.Add(int64(6), uint(10))
	f.Add(int64(1364), uint(6))
	f.Add(int64(60242), uint(12))
	f.Add(int64(147440), uint(36)) // r29: a CreateNewFile record at the time of the reopen of its object address
	// r34 (T1): a create that arrives after a tiny ring has dropped what answers it
	f.Add(int64(3336), uint(68))
	f.Add(int64(17744), uint(96))
	f.Add(int64(2885), uint(72))
	f.Add(int64(29774), uint(98))
	// r31: a completion more than the 30 s window after its create, and one at the instant of a create
	f.Add(int64(19981), uint(0))
	f.Add(int64(12130), uint(0))
	f.Add(int64(148749), uint(4))
	f.Add(int64(164200), uint(46))
	// r31: records on an IRP that came before its creates, too new for the first and in the window of the next
	f.Add(int64(1291424), uint(2))
	f.Add(int64(1296210), uint(46))
	f.Fuzz(func(t *testing.T, seed int64, mask uint) {
		h, delivered, pb, out, viol := fuzzOne(seed, mask%fzMasks)
		if len(viol) > 0 {
			t.Fatalf("seed=%d mask=%d: %v\n%s", seed, mask%fzMasks, viol, dumpFuzz(h, delivered, pb, out))
		}
	})
}
