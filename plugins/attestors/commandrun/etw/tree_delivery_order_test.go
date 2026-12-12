// jade:ring local

package etw

import (
	"fmt"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
)

// Every tree.go critical since round 38 has been one property: for one fixed set of events the signed
// result depended on the ORDER the events were delivered in (ETW flushes per CPU, so nothing orders
// two events of one address). This tests the property exhaustively on small histories instead of
// one review at a time.
//
// A history is up to three opens, in turn, on one file object address. Each open is a create (with
// its completion delivered right after it, a unit), an optional write by the build's own process, an
// optional write by another process of the tree (a handle passed to a child, or a stranger's write
// on a recycled address), and a close. Up to seven delivery units: every one of the up to 5,040
// delivery orders of each history is run through a tree, and each result is checked against an
// order-free oracle that knows the true history:
//
//	over-report     an open is signed as a write attempt that the build never made
//	silent loss     a write the build made is not signed and nothing says why (no unattributed count)
//	order dependent the attempts signed differ from the attempts of the same events delivered in order
//
// The other process's write is never an open's attempt (it is unattributed or held), so it is in no
// oracle set; where it falls in time must not change what the build's own writes sign.
type dHistory struct {
	lives []dLife
	// tie puts each owner write at the very tick of the next create; lost loses the first open's
	// close and tells the tree the session lost a record.
	tie, lost bool
	// tieCreate puts every life's create at one clock tick (a close and the next create within a tick of
	// a recycled address): their order is not in the times (review round 46).
	tieCreate bool
	// inter puts, after life inter-1, an interloper: a process outside the tree creates the recycled
	// address (FILE_CREATE, its own file) and the build writes through a handle it was passed. The
	// write is the interloper's file's, never an earlier open's (review round 1 of the core); lives
	// of such a history only read, so any write attempt on a path is an over-report. interSeen says the
	// interloper's start is in the stream (a known foreign process); otherwise it was never seen.
	inter     int
	interSeen bool
	// sharedIrp makes every life's create ride the one IRP address, as a driver that recycles request packets
	// does: the creates compete for the completions (review round 11 of the core: a group of three entries
	// is the only way the group bound is reached).
	sharedIrp bool
}

// pipe makes the life a non-disk object (a pipe's create is recorded for what it is and nothing else).
// dir makes the life a directory create (FILE_CREATE with FILE_DIRECTORY_FILE): creating a directory
// is not writing a file, so it is never a write attempt and never an observed write (round 51).
//
// openIf makes the life a FILE_OPEN_IF create of a missing file, which the build makes: the CreateNewFile
// record that follows is a unit of its own, and the open is never a read, whatever order it arrives in or
// whether the tree's cap dropped it (review round 5 of the core).
type dLife struct{ write, foreign, pipe, dir, openIf bool }

func (h dHistory) String() string {
	var b strings.Builder
	if h.tie {
		b.WriteString("tie ")
	}
	if h.lost {
		b.WriteString("lost-close ")
	}
	if h.sharedIrp {
		b.WriteString("shared-irp ")
	}
	if h.inter > 0 {
		fmt.Fprintf(&b, "interloper-after-life%d(seen=%v) ", h.inter-1, h.interSeen)
	}
	if h.tieCreate {
		b.WriteString("tie-create ")
	}
	for i, l := range h.lives {
		fmt.Fprintf(&b, "[life%d", i)
		if l.write {
			b.WriteString(" write")
		}
		if l.foreign {
			b.WriteString(" foreign-write")
		}
		if l.pipe {
			b.WriteString(" pipe")
		}
		if l.dir {
			b.WriteString(" dir")
		}
		if l.openIf {
			b.WriteString(" open-if-new")
		}
		b.WriteString("]")
	}
	return b.String()
}

type dUnit struct {
	name   string
	events []Event
}

// interloperUnits are the create by a process outside the tree on the recycled address, and the write
// the build makes on the handle it was passed, between life i and the next.
func interloperUnits(i int, base uint64) []dUnit {
	srv := createIrp(200, 0x10, uint64(0xd0+i), base+20, fmt.Sprintf(`C:\srvfile%d`, i))
	srv.CreateOptions = 2 << 24 // FILE_CREATE: the interloper's own file
	return []dUnit{
		{fmt.Sprintf("interloper-create%d", i), []Event{srv, opEnd(uint64(0xd0+i), 0, base+21)}},
		{fmt.Sprintf("passed-handle-write%d", i), []Event{fileOp(KindFileWrite, 100, 0x10, base+25)}},
	}
}

func (h dHistory) units() []dUnit {
	var us []dUnit
	for i, l := range h.lives {
		base := uint64(100 + 30*i)
		if h.tieCreate {
			base = 100
		}
		path := fmt.Sprintf(`C:\p%d`, i)
		if l.pipe {
			path = fmt.Sprintf(`\Device\NamedPipe\p%d`, i)
		}
		irp := uint64(0xa0 + i)
		if h.sharedIrp {
			irp = 0xa0
		}
		c := createIrp(100, 0x10, irp, base, path)
		c.CreateOptions = 1 << 24 // FILE_OPEN: the create itself writes nothing
		if l.dir {
			c.CreateOptions = 2<<24 | 1 // FILE_CREATE of a directory
		}
		if l.openIf {
			c.CreateOptions = 3 << 24 // FILE_OPEN_IF
		}
		us = append(us, dUnit{fmt.Sprintf("create%d", i), []Event{c, opEnd(irp, 0, base+1)}})
		if l.openIf {
			// the CreateNewFile record, logged after the create completes: the file did not exist
			us = append(us, dUnit{fmt.Sprintf("newfile%d", i), []Event{{Kind: KindFileCreate, PID: 100, Time: base + 2, FileObject: 0x10, Path: path, New: true}}})
		}
		if l.write {
			at := base + 5
			if h.tieCreate {
				at = base + 1 + uint64(i)
			}
			if h.tie && i+1 < len(h.lives) {
				at = base + 30 // the next create's tick
			}
			kind := KindFileWrite
			if l.dir {
				kind = KindFileRename // a directory renamed (review round 52): still no file write
			}
			us = append(us, dUnit{fmt.Sprintf("write%d", i), []Event{fileOp(kind, 100, 0x10, at)}})
		}
		if l.foreign {
			us = append(us, dUnit{fmt.Sprintf("foreign%d", i), []Event{fileOp(KindFileWrite, 101, 0x10, base+7)}})
		}
		if h.lost && i == 0 {
			if h.inter == i+1 {
				us = append(us, interloperUnits(i, base)...)
			}
			continue // the close is lost
		}
		cl := base + 15
		if h.tieCreate {
			cl = base + 5 + uint64(i)
		}
		if h.tie && i+1 < len(h.lives) && l.write {
			cl = base + 30 // the close at the same tick too
		}
		us = append(us, dUnit{fmt.Sprintf("close%d", i), []Event{fileOp(KindFileClose, 100, 0x10, cl)}})
		if h.inter == i+1 {
			us = append(us, interloperUnits(i, base)...)
		}
	}
	return us
}

// readViolations checks the reads a run signed against the history: a confirmed read is signed only for
// a life that opened an existing file (never a directory, a pipe, or a create of a missing file), and
// every life that did is either signed as a read or counted (unconfirmed, or a declared loss).
func (h dHistory) readViolations(reads, settled map[string]bool, orphans uint64, declared bool) (over, silent bool) {
	for i, l := range h.lives {
		path := fmt.Sprintf(`C:\p%d`, i)
		want := !l.pipe && !l.dir && !l.openIf
		if reads[path] && !want {
			over = true
		}
		if want && !reads[path] && !settled[path] && orphans == 0 && !declared {
			silent = true
		}
	}
	return over, silent
}

// makesFile says the open of path is a FILE_OPEN_IF create of a missing file.
func (h dHistory) makesFile(path string) bool {
	for i, l := range h.lives {
		if l.openIf && path == fmt.Sprintf(`C:\p%d`, i) {
			return true
		}
	}
	return false
}

func (h dHistory) oracle() map[string]bool {
	want := map[string]bool{}
	for i, l := range h.lives {
		if l.openIf {
			continue // it makes the file: a write attempt or an observed write are both right, and it is never a read (readViolations)
		}
		want[fmt.Sprintf(`C:\p%d`, i)] = l.write && !l.pipe && !l.dir && !h.lost // after a loss only a create that writes is counted, and these create nothing
	}
	return want
}

type dResult struct {
	attempts map[string]bool
	wrote    map[string]bool // an open signed as an observed write (a confirmed create that made the file)
	reads    map[string]bool // an open signed as a confirmed read
	// readSettled: the open is present and a read is signed or counted (unconfirmed): not silent.
	readSettled map[string]bool
	// orphans counts every loss the tree declared: unattributed operations and held events dropped.
	orphans uint64
	// unlinked is the part of orphans that is events never linked to a process of the tree.
	unlinked uint64
	hits     map[string]uint64
	// aIn, bIn and bMade are the two workers' opens of the two-workers variants: the first worker's read of an
	// existing file, the second's, and the second's create-if of a missing file, each as a confirmed read.
	aIn, bIn, bMade bool
}

// sweepWindow is a delivery window of a few ticks: with it, held events and kept bounds expire at the
// sweep, which runs between every two deliveries, so every unit is delivered after the watermark of
// the ones before it (review round 4 of the core).
const sweepWindow = 8

func runDelivery(t *testing.T, h dHistory, order []dUnit, caps Options) dResult {
	sweepEach := caps.Window == sweepWindow
	if caps.Window == 0 {
		caps.Window = 3 * sec
	}
	if caps.HeldCap == 0 {
		caps.HeldCap = 100
	}
	caps.MapPath = func(n string) (string, bool) { return n, !strings.HasPrefix(n, `\Device\`) }
	tr := NewTree(caps)
	tr.SetRoot(100)
	tr.Ingest(start(100, 1, 5, "cc.exe", "cc", true))
	tr.Ingest(start(101, 100, 6, "child.exe", "child", true))
	if h.interSeen {
		tr.Ingest(start(200, 7, 6, "srv.exe", "srv", true)) // a process outside the tree
	}
	for _, u := range order {
		for _, e := range u.events {
			tr.Ingest(e)
		}
		if sweepEach {
			tr.mu.Lock()
			tr.sweep(false)
			tr.mu.Unlock()
		}
	}
	if h.lost {
		tr.Ingest(Event{Kind: KindLost, Lost: 1})
		tr.NoteSessionLoss()
	}
	r := tr.Finish()
	p := find(t, r, 100)
	got := map[string]bool{}
	wrote := map[string]bool{}
	reads := map[string]bool{}
	settled := map[string]bool{}
	for i := range h.lives {
		path := fmt.Sprintf(`C:\p%d`, i)
		o, ok := openOf(p, path)
		if !ok {
			got[path] = false
			continue
		}
		got[path] = o.WriteAttempted
		wrote[path] = o.Wrote
		reads[path] = o.ConfirmedRead
		settled[path] = o.ConfirmedRead || o.Unconfirmed || !o.Confirmed
	}
	return dResult{attempts: got, wrote: wrote, reads: reads, readSettled: settled, orphans: r.Stats.OrphanFileOps + r.Stats.HeldEvicted + r.Stats.BoundsEvicted + r.Stats.UnlinkedEvents}
}

func permutations(us []dUnit, f func([]dUnit)) {
	if len(us) == 0 {
		f(nil) // the one order of nothing
		return
	}
	a := slices.Clone(us)
	var heap func(k int)
	heap = func(k int) {
		if k == 1 {
			f(a)
			return
		}
		heap(k - 1)
		for i := 0; i < k-1; i++ {
			if k%2 == 0 {
				a[i], a[k-1] = a[k-1], a[i]
			} else {
				a[0], a[k-1] = a[k-1], a[0]
			}
			heap(k - 1)
		}
	}
	heap(len(a))
}

// reads is a history whose lives only read: no write of the build's own, no other process's write, no
// pipe, no directory create. The interloper's write cannot be told from a life's own on any other.
func reads(h dHistory) bool {
	for _, l := range h.lives {
		if l.write || l.foreign || l.pipe || l.dir {
			return false
		}
	}
	return true
}

func allHistories(maxUnits int) []dHistory {
	var out []dHistory
	var rec func(h dHistory, n int)
	rec = func(h dHistory, n int) {
		if len(h.lives) == n {
			if len(h.units()) <= maxUnits {
				out = append(out, h)
			}
			return
		}
		rec(dHistory{lives: append(slices.Clone(h.lives), dLife{dir: true})}, n)
		rec(dHistory{lives: append(slices.Clone(h.lives), dLife{dir: true, write: true})}, n)
		for _, w := range []bool{false, true} {
			for _, f := range []bool{false, true} {
				for _, p := range []bool{false, true} {
					rec(dHistory{lives: append(slices.Clone(h.lives), dLife{write: w, foreign: f, pipe: p})}, n)
				}
			}
		}
	}
	for n := 1; n <= 4; n++ {
		rec(dHistory{}, n)
	}
	var all []dHistory
	for _, h := range out {
		all = append(all, h)
		if len(h.lives) > 1 {
			for _, v := range []dHistory{{lives: h.lives, tie: true}, {lives: h.lives, lost: true}, {lives: h.lives, tie: true, lost: true}, {lives: h.lives, tieCreate: true}} {
				all = append(all, v)
			}
		}
	}
	// The interloper axis, crossed with ties, a lost close and every life count: histories of reads only
	// (the interloper's write is the one thing that must sign nothing), the interloper after each life,
	// known to the tree or never seen.
	base := slices.Clone(all)
	for _, h := range out {
		if reads(h) {
			base = append(base, dHistory{lives: h.lives, lost: true}) // the single life too: its close lost, then the interloper
		}
	}
	for _, h := range base {
		if !reads(h) {
			continue
		}
		for k := 1; k <= len(h.lives); k++ {
			for _, seen := range []bool{false, true} {
				v := h
				v.inter, v.interSeen = k, seen
				if len(v.units()) <= maxUnits {
					all = append(all, v)
				}
			}
		}
	}
	// The shared-IRP axis: every read-only history of three lives with its creates on one IRP, so a group of
	// three entries reaches the group bound.
	for _, h := range out {
		if reads(h) && len(h.lives) == 3 {
			v := dHistory{lives: slices.Clone(h.lives), sharedIrp: true}
			if len(v.units()) <= maxUnits {
				all = append(all, v)
			}
		}
	}
	// The create-a-missing-file axis: every life of a read-only history opened with FILE_OPEN_IF, its
	// CreateNewFile record delivered in any order, with the tree's caps (opens 1 to 3) free to drop it.
	for _, h := range out {
		if reads(h) && len(h.lives) <= 3 {
			v := dHistory{lives: slices.Clone(h.lives)}
			for i := range v.lives {
				v.lives[i].openIf = true
			}
			if len(v.units()) <= maxUnits {
				all = append(all, v)
			}
		}
	}
	return all
}

// Local ring: every delivery order of every history of up to six units (the nightly ring runs seven and
// eight, and every bound; review round 49). The concrete regression histories stay in their own tests.
func TestTreeAttributionDoesNotDependOnDeliveryOrder(t *testing.T) {
	checkDeliveryOrders(t, 6, Options{})
}

// The sweep watermark is a dimension: the sweep runs between every two deliveries with a window of a
// few ticks, so held events and kept bounds expire while the rest of the history is still to arrive.
// What expires is a declared loss; nothing it leaves behind may be an over-report.
func TestTreeAttributionWithASweepBetweenEveryDelivery(t *testing.T) {
	checkDeliveryOrders(t, 6, Options{Window: sweepWindow})
}

// The remembered-opens bound is the one whose fix shipped broken in round 47, so its smallest config
// (one open remembered, seven units: the live open, a late earlier life that pushes it out, a third
// life with a write) runs in the local ring too, over the focused histories only.
func TestTreeAttributionWithOneRememberedOpen(t *testing.T) {
	checkOrdersOf(t, 7, Options{FoRecsMax: 1}, focusedHistory)
}

// checkDeliveryOrders runs every delivery order of every history of up to maxUnits units, with the
// tree's bounds set to caps. With no bound set (the zero Options) the result must also be the same
// in every order; with one, only a declared loss may make it differ.
func checkDeliveryOrders(t *testing.T, maxUnits int, caps Options) {
	t.Helper()
	checkOrdersOf(t, maxUnits, caps, nil)
}

// focusedHistory is the smallest shape that can push a one-open memory: three lives, at most one write
// among them (the owner's or another process's), no ties and no loss. It keeps the depth the bound
// needs (seven units) at a fraction of the cost, so the local ring can run the bound that has already
// shipped a broken fix.
func focusedHistory(h dHistory) bool {
	if len(h.lives) != 3 || h.tie || h.lost || h.tieCreate {
		return false
	}
	w := 0
	for _, l := range h.lives {
		if l.write {
			w++
		}
		if l.foreign {
			w++
		}
	}
	return w <= 1
}

// checkOrdersOf is checkDeliveryOrders over the histories keep accepts (all when nil).
func checkOrdersOf(t *testing.T, maxUnits int, caps Options, keep func(dHistory) bool) {
	t.Helper()
	// Every order builds a fresh tree and drops it, so the live heap stays a few MiB and the collector,
	// at the default target, ran ~12,000 cycles over the seven-unit search: on one CPU the search spent
	// 44% of its samples in mallocgc. At 1600 the same search took 48-56s against 73-103s, interleaved
	// on one mint worker, with a heap of ~160 MiB (#24834). Nothing here runs in parallel.
	defer debug.SetGCPercent(debug.SetGCPercent(1600))
	bounded := caps.OpLogMax+caps.FoRecsMax+caps.HeldCap+caps.MaxRecs+caps.MaxGroup+caps.RecentEnds != 0 || caps.Window != 0
	type failure struct {
		class string
		h     dHistory
		order string
		got   dResult
	}
	var fails []failure
	counts := map[string]int{}
	histories, orders := 0, 0
	for _, h := range allHistories(maxUnits) {
		if keep != nil && !keep(h) {
			continue
		}
		histories++
		want := h.oracle()
		units := h.units()
		// exact is decided from the history alone: an unbounded tree, a trace that lost nothing, no tie and no
		// shared address. On such a history nothing may be missing, whatever the tree counted as orphaned, so a
		// regression that turns a valid completion into an orphan cannot also skip the check (review 15, issue
		// 25634 item 7).
		exact := !bounded && !h.lost && !h.tie && !h.tieCreate && h.inter == 0 && !h.sharedIrp
		inOrder := runDelivery(t, h, units, caps)
		failed := map[string]bool{}
		permutations(units, func(order []dUnit) {
			orders++
			got := runDelivery(t, h, order, caps)
			names := make([]string, len(order))
			for i, u := range order {
				names[i] = u.name
			}
			note := func(class string) {
				failed[class] = true
				counts[class]++
				if len(fails) < 6 {
					fails = append(fails, failure{class, h, strings.Join(names, " "), got})
				}
			}
			for path, w := range got.wrote {
				if w && !h.makesFile(path) { // only an open-if life creates a file: nothing else may be signed as an observed write
					note("over-report")
				}
			}
			// A file the build made is an observed write on a trace that lost nothing and is not ambiguous: the
			// create, its completion and its CreateNewFile record are all there, in whatever order they came.
			// The oracle used to skip these lives, so a tree that dropped every one of them passed (issue 25634).
			if exact {
				for i, l := range h.lives {
					path := fmt.Sprintf(`C:\p%d`, i)
					if l.openIf && !l.pipe && !l.dir && !got.wrote[path] {
						note("silent loss")
					}
				}
			}
			readOrphans := got.orphans
			if exact {
				readOrphans = 0 // what may be missing is decided from the history, not from what the tree counted
			}
			over, silent := h.readViolations(got.reads, got.readSettled, readOrphans, h.lost)
			if over {
				note("read over-report")
			}
			if silent {
				note("silent read loss")
			}
			for path, w := range want {
				switch {
				case got.attempts[path] && !w:
					note("over-report")
				case !got.attempts[path] && w && (exact || got.orphans == 0):
					note("silent loss")
				}
			}
			if !maps_equal(got.attempts, inOrder.attempts) && (!bounded || (got.orphans == 0 && inOrder.orphans == 0)) {
				note("order dependent")
			}
		})
		_ = failed
	}
	t.Logf("%d histories, %d delivery orders", histories, orders)
	for class, n := range counts {
		t.Errorf("%s: %d orders", class, n)
	}
	for _, f := range fails {
		t.Errorf("%s: %s delivered as [%s] signs %v (orphans %d)", f.class, f.h, f.order, f.got.attempts, f.got.orphans)
	}
}

func maps_equal(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
