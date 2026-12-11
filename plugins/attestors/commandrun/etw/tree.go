// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package etw

import (
	"cmp"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
)

// Options configures a Tree.
type Options struct {
	// RecentEnds is how many requests and completions the ring keeps for a create that
	// arrives after them; 0 is the default (1 << 18). A test sets it small to force eviction.
	RecentEnds int
	// OpLogMax bounds the operations logged per kind per open (0 is the default, 1024). Past it the
	// oldest but the first is dropped and counted as an unattributed operation: a loss is declared,
	// never silent. A test sets it small.
	OpLogMax int
	// FoRecsMax bounds the opens remembered per file object address (0 is 8), MaxRecs the opens the tree
	// keeps (0 is 1 << 22) and MaxGroup the entries a request group keeps (0 is 1 << 16). Each is a loss
	// that is counted when it is met; a test sets them small so the contract is checked at the bound.
	FoRecsMax, MaxRecs, MaxGroup int
	// Window is how long (FILETIME ticks) an event from a pid not yet linked to
	// the tree is held before it counts as unlinked: the session's flush timer
	// plus slack. An event is older than the window when the newest event seen
	// is more than Window past its time.
	Window uint64
	// HeldCap bounds the held events; one past it is dropped and counted.
	HeldCap int
	// ForeignNotesMax bounds, per pid, the discarded CreateNewFile records of a pid outside the tree that are
	// kept one by one for a worker that takes the pid over (0: 64); past it they are kept as a span.
	ForeignNotesMax int
	// LostNotesMax bounds the dropped CreateNewFile records kept for the open-if creates they could answer
	// (0: 4096); past it every open-if create is uncertain.
	LostNotesMax int
	// MapPath turns a kernel file name into the path to record. ok false means
	// the name is not a file on a disk (a pipe, a device): it is counted, not
	// recorded. Nil keeps every name as it is.
	MapPath func(name string) (path string, ok bool)
}

// Proc is one process of the tree.
type Proc struct {
	PID, ParentPID uint32
	Seq, ParentSeq uint64
	Image, Cmdline string
	Start, Stop    uint64
	Exited         bool
	ExitCode       uint32
	Root           bool
	Opens          []Open
}

// Open is one path a process opened, over all its opens of it.
type Open struct {
	Path string
	// Read: some open of it was not one that destroys or creates content (ETW
	// has no DesiredAccess, so an open that only wanted attributes reads too).
	Read bool
	// Wrote: some open of it that a completion confirmed made or truncated it (a
	// create-new, supersede, overwrite or create disposition, or CreateNewFile). It is a
	// lower bound: a file that was opened and then written to is WriteAttempted, because
	// the write request's own completion is not settled. WriteAttempted: a write,
	// set-information, rename or delete event, or a write disposition no completion
	// confirmed (CREATE_NEW on a file that exists fails), none of which is a write.
	Wrote          bool
	WriteAttempted bool
	// Confirmed: some open of it was settled by exactly one completion that
	// succeeded (or is a CreateNewFile, which exists only for a file made).
	Confirmed bool
	Dir       bool
	Count     int
	First     uint64
	// FirstRead is the time of the first open that may have read it (First
	// may be an earlier write's); 0 when none did.
	FirstRead uint64
	// ConfirmedRead: some open that may have read it was settled by exactly one
	// completion (see settleAll); only such a read is signed as read evidence.
	// Read without it is an attempt that may have failed.
	ConfirmedRead bool
	// Unconfirmed: some open that may have read it was not settled.
	Unconfirmed bool
	Renamed     bool
	Deleted     bool
}

// Stats is what the tree could not place, for the coverage record.
type Stats struct {
	Events uint64
	// UnendedBy counts, by request kind, requests on an IRP that had no
	// completion before the next request on it (or the end of the trace): which
	// events lack an OperationEnd. Not signed.
	UnendedBy map[string]uint64
	// UnconfirmedBy counts the unconfirmed opens by the reason: session-loss,
	// group-overflow, thread-mismatch, after-first-use, retired, no-completion,
	// no-irp. Not signed.
	UnconfirmedBy map[string]uint64
	// LostEvents and LostBuffers are the session's in-stream loss records.
	LostEvents, LostBuffers uint64
	// Undecodable: events Decode refused (NoteUndecodable).
	Undecodable uint64
	// NonActivity: header and configuration records of the session. Not a gap.
	NonActivity uint64
	// UnlinkedEvents are held events that never joined the tree before the
	// watermark or the end; UnlinkedPIDs the distinct pids among them.
	UnlinkedEvents, UnlinkedPIDs uint64
	// HeldEvicted: events dropped because the hold buffer was full.
	HeldEvicted uint64
	// BoundHits counts, by name, each time a bound of the retention was reached.
	BoundHits map[string]uint64
	// LossKnown: the tree knew of a loss (the session's, or a refused record) when it settled its opens.
	LossKnown bool
	// BoundsEvicted: closes and foreign creates dropped because the bounds buffer was full (the oldest
	// first). An open whose end was one of them may keep an operation that is the next life's: it is
	// declared with the held events dropped.
	BoundsEvicted uint64
	// FailedOpens: creates whose completion status was a failure; not opens.
	FailedOpens uint64
	// OpensUnconfirmed: recorded opens whose completion was never seen, so
	// they may have failed.
	OpensUnconfirmed uint64
	// UnconfirmedSample names up to eight of them (path, irp, create time),
	// for a log; never signed.
	UnconfirmedSample []string
	// OrphanFileOps: reads, writes and renames on a file object whose create
	// the tree never saw.
	OrphanFileOps uint64
	// NonDiskOpens: creates of a name MapPath said is not a disk file.
	NonDiskOpens uint64
	// ForeignEvents: events of processes known to be outside the tree. Not a gap.
	ForeignEvents uint64
	// CmdlinesUnread: tree processes with no command line (the classic
	// provider was not enabled or its event was lost).
	CmdlinesUnread uint64
	// PIDReuse: a start of a pid whose earlier process the tree had not seen stop.
	PIDReuse  uint64
	Processes uint64
}

type rec struct {
	p                      *procState
	path                   string
	first                  uint64
	fo                     uint64 // the file object address
	wrote, read, dir, skip bool
	// createWrote: the create itself made or truncated the file (a create, overwrite,
	// supersede or create-new disposition, or a CreateNewFile event). With a confirming
	// completion that is a write; a write, set-information, rename or delete request
	// is not (its own completion is not settled), and only sets wrote.
	createWrote                 bool
	renamed, deleted, readEvent bool
	irp                         uint64
	tid                         uint32 // the issuing thread: a completion on another is another request's
	// used is the time of the first operation on the object after its create:
	// its own completion is behind that, so a later one is another request's.
	used      uint64
	confirmed bool // settled by exactly one completion, which succeeded
	failed    bool // settled by exactly one completion, which failed
	ambiguous bool // more than one create competed for the completion
	newFile   bool // CreateNewFile followed it: the file was created
	// openIf: the create was FILE_OPEN_IF, which reads the file if it exists and makes it if not: only the
	// CreateNewFile record that follows tells which, so without it the open is no confirmed read.
	openIf bool
	why    string // why it is unconfirmed (set by settleAll)
	// ops is, per operation kind, the operations applied to this open with the times they happened
	// (the first and the newest opMax of them). Operations are attributed on arrival, but events
	// flush per CPU: a later life of the same file object address can reach the tree before this
	// open's close, so an operation recorded here may belong to that later life. The log is what lets
	// the tree take each one back, with its own time, when the close or the later create arrives
	// (trimOps); a time is never made up.
	ops [5][]opAt
	// closedAt is the time of the close that ended this open, once it has been seen (0 before).
	closedAt uint64
}

// evictSpan is the time from the first create to the last close of the opens evicted from an address.
type evictSpan struct{ lo, hi uint64 }

type procStop struct {
	at   uint64
	code uint32
}

type opAt struct {
	t        uint64
	pid, tid uint32
}

// defaultOpLogMax bounds the operations logged per kind per open when Options.OpLogMax is 0.
const defaultOpLogMax = 1024

func opSlot(k Kind) int {
	switch k {
	case KindFileRead:
		return 0
	case KindFileWrite:
		return 1
	case KindFileSetInfo:
		return 2
	case KindFileRename:
		return 3
	case KindFileDelete:
		return 4
	}
	return -1
}

var opKinds = [5]Kind{KindFileRead, KindFileWrite, KindFileSetInfo, KindFileRename, KindFileDelete}

// trimOps takes back the operations of r later than from (or at it, unless tieAtFrom): they belong
// to a later life of the object's address. It returns each one with its own time, counts one at the
// very tick of from as unattributed when tieAtFrom (it may be this open's last or the next one's
// first, and the clock cannot say), and recomputes r's flags from what stays.
func (t *Tree) trimOps(r *rec, from uint64, tieAtFrom bool) []Event {
	var moved []Event
	changed := false
	for i := range r.ops {
		var keep []opAt
		for _, o := range r.ops[i] {
			switch {
			case o.t < from:
				keep = append(keep, o)
			case tieAtFrom && o.t == from:
				t.stats.OrphanFileOps++
				changed = true
			default:
				moved = append(moved, Event{Kind: opKinds[i], PID: o.pid, TID: o.tid, Time: o.t, FileObject: r.fo})
				changed = true
			}
		}
		r.ops[i] = keep
	}
	if !changed {
		return nil
	}
	r.readEvent = len(r.ops[0]) > 0
	r.renamed = len(r.ops[3]) > 0
	r.deleted = len(r.ops[4]) > 0
	r.wrote = r.createWrote || len(r.ops[1]) > 0 || len(r.ops[2]) > 0 || len(r.ops[3]) > 0 || len(r.ops[4]) > 0
	return moved
}

type procState struct {
	Proc
	classic, kernel bool
	ejected         bool
	idx             map[string]int
}

// bound is one close, or one create by a process outside the tree, on a file object address.
type bound struct {
	fo, at uint64
	create bool
}

type finfo struct {
	ev Event
}

// Tree builds the process tree under one root from the event stream.
type Tree struct {
	mu   sync.Mutex
	opt  Options
	root uint32
	now  uint64

	procs   []*procState
	members map[uint32]*procState
	foreign map[uint32]finfo
	fos     map[uint64]*rec
	// newNotes are the CreateNewFile records, matched to their opens at Finish: the
	// record is logged after its create completes and, delivered out of order, can
	// arrive before or after other lives of the same object address, so it is matched
	// by address, process, path and time over every open, not to whichever is current.
	newNotes []newNote
	recs     []*rec // every open of a disk file, settled and counted at Finish
	groups   map[uint64]*group
	ring     map[uint64][]entry // recent requests and completions, for a create that comes after them
	ringQ    []endKey
	// evicted is, per IRP address, what the ring dropped that no group held: a create whose
	// window reaches it may be matched to the wrong completion, so it is left unconfirmed.
	evicted map[uint64]evictRange
	seq     uint64
	lossy   bool // the session reported loss: nothing is confirmed

	pendFO    map[uint64][]Event // file operations on an object whose create has not arrived, by object
	pendStart map[uint32][]Event // by parent pid
	pendFile  map[uint32][]Event // by pid
	held      int
	unlinked  map[uint32]struct{}
	stats     Stats
	// foRecs is every open seen on a file object address, live or closed, newest last (the last
	// foRecsMax): a close that arrives late, or one that was lost, leaves an earlier open holding
	// operations that belong to a later life of the address, and the create of that life takes them back.
	foRecs map[uint64][]*rec
	// foLossy marks an address whose remembered opens overflowed (see rememberFO).
	foLossy map[uint64]bool
	// foTied marks an address where two opens were created at the very same tick: which of them a
	// later operation belongs to is not in the times, so no write on the address is attributed (it is
	// counted unattributed) from then on.
	foTied map[uint64]bool
	// foEvicted is, per address, the span of time covered by the lifetimes of opens that left the
	// memory (their create to their close, or to infinity while open-ended): a write inside it may
	// belong to one of them, and none can be asked any more.
	foEvicted map[uint64]evictSpan
	// bounds are the closes and the creates by processes outside the tree that arrived for an address,
	// kept for the window (boundQ is their arrival order): an open of the address ends at the first of
	// them after its own create, whichever order they arrived in. A close that came before its create
	// or a create the tree skipped (a build server's) is the end of the earlier life: without it the
	// earlier open would hold a write that belongs to the next life, which a passed handle can put in
	// the build's hands (review round 1 of the core).
	bounds map[uint64][]bound
	boundQ []bound
	// boundFloor is the latest time of a bound that expired at the sweep: an open created at or before it
	// may have had its end among the forgotten, and its writes are not attributed (review round 4 of
	// the core).
	boundFloor uint64
	// byPID lists every incarnation of a pid in arrival order: issuer reads one pid's history, not every
	// process of the tree.
	byPID map[uint32][]*procState
	// stops keeps every process stop seen, per pid: a stop can arrive before its own start and before the
	// stop of the pid's earlier owner, so each is given to an incarnation only when all starts are known.
	stops map[uint32][]procStop
	// lostNotes are the CreateNewFile records that were dropped (at the cap, held and expired unmatched): an
	// open-if create on the same address that began at or before one may be the file it made, and is no
	// confirmed read. Scoped to the address and the time: a record dropped elsewhere says nothing about
	// another open (review round 8 of the core). Past lostNotesMax the list is not kept and every open-if
	// create is uncertain (notesAll), declared like any other loss.
	lostNotes []bound
	notesAll  bool
	// fgn are the file events of pids known to be outside the tree, kept for the window: a build worker can
	// take such a pid over, and its first events can arrive before its process start. They replay, those at
	// or after the start, when the worker joins (review round 8 of the core). fgnQ is their arrival order;
	// fgnLostAt is, per pid, the latest time of a retained event that was evicted or expired, and fgnLostNotes
	// the CreateNewFile records among them: a worker that starts on the pid at or before one of them lost
	// events that were its own, declared when it joins; one that starts after them lost nothing of its own
	// (review round 9 of the core).
	fgn          map[uint32][]fgnEv
	fgnQ         []fgnRef
	fgnSeq       uint64
	fgnLostAt    map[uint32]uint64
	fgnLostNotes map[uint32][]bound
	// fgnNotesOver is, per pid, the latest time of a discarded CreateNewFile record that did not fit in
	// fgnLostNotes (64 per pid); a worker that starts at or before it has every open-if create at or before it
	// uncertain (lostAll), whatever its address (review round 10 of the core).
	fgnNotesOver map[uint32]uint64
	lostAll      []lostAll
}

// NewTree returns an empty tree.
func NewTree(o Options) *Tree {
	return &Tree{opt: o, members: map[uint32]*procState{}, foreign: map[uint32]finfo{}, fos: map[uint64]*rec{}, foRecs: map[uint64][]*rec{}, foLossy: map[uint64]bool{}, foTied: map[uint64]bool{}, foEvicted: map[uint64]evictSpan{}, bounds: map[uint64][]bound{}, fgn: map[uint32][]fgnEv{}, fgnLostAt: map[uint32]uint64{}, fgnLostNotes: map[uint32][]bound{}, fgnNotesOver: map[uint32]uint64{}, byPID: map[uint32][]*procState{}, stops: map[uint32][]procStop{}, groups: map[uint64]*group{}, ring: map[uint64][]entry{}, evicted: map[uint64]evictRange{},
		pendFO: map[uint64][]Event{}, pendStart: map[uint32][]Event{}, pendFile: map[uint32][]Event{}, unlinked: map[uint32]struct{}{}}
}

// SetRoot names the build's root process. It may come after the root's own
// start event: that event is then found held, or among the foreign ones.
func (t *Tree) SetRoot(pid uint32) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.root = pid
	var again []Event
	if fi, ok := t.foreign[pid]; ok && fi.ev.Kind == KindProcStart {
		again = append(again, fi.ev)
		delete(t.foreign, pid)
	}
	// Every held start is looked at again: those held for want of a root,
	// and the root's own, wherever it waits.
	for ppid, evs := range t.pendStart {
		again = append(again, evs...)
		t.held -= len(evs)
		delete(t.pendStart, ppid)
	}
	sort.SliceStable(again, func(i, j int) bool { return again[i].Time < again[j].Time })
	for _, e := range again {
		t.start(e)
	}
}

// NoteUndecodable counts an event Decode refused.
func (t *Tree) NoteUndecodable() {
	t.mu.Lock()
	t.stats.Undecodable++
	// An event the decoder refused may have been the CreateNewFile record of an open-if create: every
	// such create is uncertain from here on, and is withheld and counted, never a confirmed read (review
	// round 11 of the core).
	t.notesAll = true
	t.mu.Unlock()
}

// Stats is a snapshot of the counters so far.
func (t *Tree) Stats() Stats {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.stats
	s.UnlinkedPIDs = uint64(len(t.unlinked))
	return s
}

// Ingest feeds one decoded event, in arrival order.
func (t *Tree) Ingest(ev Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.stats.Events++
	if ev.Time > t.now {
		t.now = ev.Time
	}
	// Every request with a start event competes for a completion on its IRP and
	// thread: a read or a write that reuses the IRP of a create whose completion
	// was lost must not hand that create its own success. Noted once, here: a
	// held event replays through dispatch and must not count twice.
	if ev.Irp != 0 && ev.Kind >= KindFileCleanup && ev.Kind <= KindFileRequest && ev.Kind != KindFileOpEnd {
		t.note(ev.Irp, entry{at: ev.Time, kind: entRequest, tid: ev.TID, id: ev.ID, ek: ev.Kind})
	}
	t.dispatch(ev)
	if t.stats.Events%4096 == 0 {
		t.sweep(false)
	}
}

func (t *Tree) dispatch(ev Event) {
	switch ev.Kind {
	case KindLost:
		t.stats.LostEvents += ev.Lost
	case KindLostBuffer:
		t.stats.LostBuffers += ev.Lost
	case KindNonActivity:
		t.stats.NonActivity++
	case KindProcRundown:
		if m := t.members[ev.PID]; m != nil && !m.Exited {
			return
		}
		t.markForeign(ev)
	case KindProcStart:
		t.start(ev)
	case KindProcStop:
		if !slices.Contains(t.stops[ev.PID], procStop{ev.Time, ev.ExitCode}) {
			t.stops[ev.PID] = append(t.stops[ev.PID], procStop{ev.Time, ev.ExitCode})
		}
		if m := t.members[ev.PID]; m != nil {
			// A stop belongs to the incarnation of the pid that was running at its time: the pid may
			// already have been reused by a process whose start arrived first (review round 50). A
			// stop earlier than every known incarnation is an earlier, unknown process's.
			var inc *procState
			for _, p := range t.byPID[ev.PID] {
				if p.Start <= ev.Time && (inc == nil || p.Start > inc.Start) {
					inc = p
				}
			}
			if inc != nil && !inc.Exited {
				inc.Exited, inc.Stop, inc.ExitCode = true, ev.Time, ev.ExitCode
			}
		} else if _, ok := t.foreign[ev.PID]; !ok && t.hasPending(ev.PID) {
			t.hold(&t.pendFile, ev.PID, ev) // its start is held: the stop replays after it
		}
	case KindFileCreate, KindFileCleanup, KindFileClose, KindFileRead, KindFileWrite, KindFileSetInfo, KindFileRename, KindFileDelete, KindFileOpEnd, KindFileRequest:
		t.file(ev)
	}
}

func (t *Tree) window() uint64 {
	if t.opt.Window == 0 {
		return 30_000_000
	}
	return t.opt.Window
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}

// twin reports whether ev is the other source's event for the same process.
func twin(classic, kernel bool, at uint64, ev Event, window uint64) bool {
	if ev.Classic && classic || !ev.Classic && kernel {
		return false
	}
	return absDiff(at, ev.Time) <= window
}

func (t *Tree) markForeign(ev Event) {
	t.foreign[ev.PID] = finfo{ev: ev}
	delete(t.members, ev.PID)
	t.releaseForeign(ev.PID)
}

func (t *Tree) start(ev Event) {
	w := t.window()
	if m := t.members[ev.PID]; m != nil && !m.Exited && twin(m.classic, m.kernel, m.Start, ev, w) {
		t.merge(m, ev)
		return
	}
	for i, h := range t.pendStart[ev.ParentPID] {
		if h.PID == ev.PID && h.Kind == KindProcStart && twin(h.Classic, !h.Classic, h.Time, ev, w) {
			t.pendStart[ev.ParentPID][i] = mergeEvent(h, ev)
			return
		}
	}
	if fi, ok := t.foreign[ev.PID]; ok && fi.ev.Kind == KindProcStart && twin(fi.ev.Classic, !fi.ev.Classic, fi.ev.Time, ev, w) {
		t.foreign[ev.PID] = finfo{ev: mergeEvent(fi.ev, ev)}
		return
	}
	switch {
	case t.root != 0 && ev.PID == t.root && t.members[ev.PID] == nil:
		t.join(ev, true)
	case t.members[ev.ParentPID] != nil:
		par := t.members[ev.ParentPID]
		if ev.ParentSeq != 0 && par.Seq != 0 && ev.ParentSeq != par.Seq {
			t.markForeign(ev) // a child of another incarnation of that pid
			return
		}
		t.join(ev, false)
	default:
		// Until the root is named, a start under a foreign parent may be the
		// root's own: it waits for SetRoot instead of being classified.
		if _, ok := t.foreign[ev.ParentPID]; ok && t.root != 0 {
			t.markForeign(ev)
			return
		}
		t.hold(&t.pendStart, ev.ParentPID, ev)
	}
}

// mergeEvent joins a process's two start events: the classic one's command
// line and parent, the kernel one's sequence numbers and full NT image path.
func mergeEvent(a, b Event) Event {
	cl, kn := a, b
	if b.Classic {
		cl, kn = b, a
	}
	if !cl.Classic || kn.Classic {
		return a // two of the same source are not a pair
	}
	cl.Seq, cl.ParentSeq = kn.Seq, kn.ParentSeq
	if kn.Image != "" {
		cl.Image = kn.Image
	}
	return cl
}

func (t *Tree) merge(m *procState, ev Event) {
	// The twin that carries the sequence numbers may arrive second: a child
	// that joined on its parent's pid alone is checked against the parent's
	// incarnation now, and leaves the tree if it is another one's.
	if !ev.Classic && ev.ParentSeq != 0 && !m.Root {
		if par := t.members[m.ParentPID]; par != nil && par.Seq != 0 && ev.ParentSeq != par.Seq {
			t.eject(m)
			return
		}
	}
	if ev.Classic {
		m.classic = true
		m.Cmdline = ev.Cmdline
		return
	}
	m.kernel = true
	if ev.Seq != 0 {
		m.Seq, m.ParentSeq = ev.Seq, ev.ParentSeq
	}
	if ev.Image != "" {
		m.Image = ev.Image // the kernel one is the full NT path
	}
}

// eject takes a process, and everything that joined through it, out of the
// tree, and marks its pid foreign.
func (t *Tree) eject(m *procState) {
	m.ejected = true
	delete(t.members, m.PID)
	t.foreign[m.PID] = finfo{ev: Event{Kind: KindProcStart, PID: m.PID, ParentPID: m.ParentPID, Time: m.Start}}
	for _, c := range t.procs {
		if !c.ejected && c.ParentPID == m.PID && c.Start >= m.Start {
			t.eject(c)
		}
	}
}

func (t *Tree) join(ev Event, root bool) {
	if old := t.members[ev.PID]; old != nil && !old.Exited {
		t.stats.PIDReuse++
	}
	delete(t.foreign, ev.PID)
	p := &procState{Proc: Proc{PID: ev.PID, ParentPID: ev.ParentPID, Seq: ev.Seq, ParentSeq: ev.ParentSeq,
		Image: ev.Image, Cmdline: ev.Cmdline, Start: ev.Time, Root: root}, classic: ev.Classic, kernel: !ev.Classic,
		idx: map[string]int{}}
	t.procs = append(t.procs, p)
	t.byPID[ev.PID] = append(t.byPID[ev.PID], p)
	t.members[ev.PID] = p
	files, kids := t.pendFile[ev.PID], t.pendStart[ev.PID]
	delete(t.pendFile, ev.PID)
	delete(t.pendStart, ev.PID)
	t.held -= len(files) + len(kids)
	// What the pid did while it was known as another process: the events at or after this start are the
	// new process's own (nothing it does precedes its start); the earlier ones are the old process's.
	if over, ok := t.fgnNotesOver[ev.PID]; ok && over >= ev.Time {
		t.lostAll = append(t.lostAll, lostAll{p: p, to: over})
	}
	if at, ok := t.fgnLostAt[ev.PID]; ok {
		if at >= ev.Time {
			t.stats.HeldEvicted++ // events of this process were dropped before its start arrived: declared
		}
		for _, n := range t.fgnLostNotes[ev.PID] {
			if n.at >= ev.Time {
				t.noteLost(n.fo, n.at) // a dropped CreateNewFile record that may be this process's own
			}
		}
	}
	if keptAll := t.fgn[ev.PID]; len(keptAll) > 0 {
		kept := make([]Event, len(keptAll))
		for i, k := range keptAll {
			kept[i] = k.ev
		}
		// The events before this start stay for an earlier incarnation of the pid whose own start has not
		// arrived yet (two workers can take a service's pid in turn, the later one's start first); they
		// expire with the window (review round 10 of the core).
		var rest []fgnEv
		for i, e := range kept {
			if e.Time >= ev.Time {
				files = append(files, e)
			} else {
				rest = append(rest, keptAll[i])
			}
		}
		if len(rest) == 0 {
			delete(t.fgn, ev.PID)
		} else {
			t.fgn[ev.PID] = rest
		}
		slices.SortStableFunc(files, func(a, b Event) int { return cmp.Compare(a.Time, b.Time) })
	}
	for _, e := range files {
		if e.Kind == KindFileCreate && !e.New {
			// A create held for this process was kept as a provisional bound (it may have been another
			// process's); it is this process's own open now, which replays below, and must not bound
			// itself (review round 2 of the core).
			t.removeBound(bound{e.FileObject, e.Time, true})
		}
	}
	for _, e := range files {
		t.dispatch(e)
	}
	for _, e := range kids {
		t.dispatch(e)
	}
}

func (t *Tree) releaseForeign(pid uint32) {
	files, kids := t.pendFile[pid], t.pendStart[pid]
	delete(t.pendFile, pid)
	delete(t.pendStart, pid)
	t.held -= len(files) + len(kids)
	t.stats.ForeignEvents += uint64(len(files))
	for _, e := range files {
		t.retainForeign(e)
	}
	for _, e := range kids {
		t.dispatch(e)
	}
}

func (t *Tree) hold(m *map[uint32][]Event, key uint32, ev Event) {
	if t.held >= t.opt.HeldCap {
		t.stats.HeldEvicted++
		if ev.Kind == KindFileCreate && ev.New {
			t.noteLost(ev.FileObject, ev.Time) // a CreateNewFile record gone: an open-if create on that address is no read
		}
		return
	}
	t.held++
	(*m)[key] = append((*m)[key], ev)
}

// disposition is the CreateDisposition kept in the top byte of CreateOptions
// (design: to be confirmed on a real host).
func disposition(opts uint32) uint32 { return opts >> 24 }

func destroysOrCreates(opts uint32, isNew bool) bool {
	if isNew {
		return true
	}
	switch disposition(opts) {
	case 0, 2, 4, 5: // SUPERSEDE, CREATE, OVERWRITE, OVERWRITE_IF
		return true
	}
	return false
}

// recentEnds bounds the completions kept for a create that arrives after them
// (events flush per CPU, and a create can wait for its process); maxRecs the
// opens kept until Finish.
const (
	recentEnds = 1 << 18
	maxRecs    = 1 << 22
	maxGroup   = 1 << 16
	// groupWindow is how far (FILETIME ticks, 30 s) from a create a request or
	// completion on the same IRP address can be and still compete for it. An
	// address is reused all the time, so what is days away is another request.
	groupWindow = 30 * 10_000_000
)

// Entry kinds of a request stream, in the order they sort at one time.
const (
	entCreate  = iota // a create, which a completion may confirm
	entRequest        // any other request with a start event: a read, a write, a close...
	entEnd            // a completion
)

// entry is one thing that happened on an irpTid: a request that began, or a
// completion.
type entry struct {
	at     uint64
	kind   uint8
	tid    uint32 // the thread that issued the request, or completed it
	id     uint16 // the Kernel-File event id of a request
	ek     Kind   // the event kind of a request
	r      *rec   // the create (entCreate)
	status uint32
	seq    uint64 // identity: the queue entry that bounds the cache names this
}

type endKey struct {
	key uint64
	seq uint64
	at  uint64
}

// evictRange is the span of times of the records of one IRP address that the ring dropped
// before any create's group had them: what a create near that span can no longer be matched
// against.
type evictRange struct {
	n      int
	lo, hi uint64
}

// group holds everything seen on one irpTid once it has a create.
type group struct {
	entries    []entry
	have       map[uint64]struct{} // entry seqs already held
	overflow   bool
	lastCreate uint64 // time of the latest create in the group
	lastPull   uint64 // ring entries up to this seq were looked at
}

// add keeps e in the group once; false when the group is full.
func (g *group) add(e entry, max int) {
	if _, dup := g.have[e.seq]; dup {
		return
	}
	if len(g.entries) >= max {
		g.overflow = true
		return
	}
	g.have[e.seq] = struct{}{}
	g.entries = append(g.entries, e)
}

func (t *Tree) file(ev Event) {
	if ev.Kind == KindFileCreate {
		t.fileCreate(ev)
		return
	}
	if ev.Kind == KindFileOpEnd {
		t.opEnd(ev)
		return
	}
	if ev.Kind == KindFileRequest {
		return // a request kind this tree has no other use for (noted at arrival, in Ingest)
	}
	if r := t.fos[ev.FileObject]; r != nil {
		// A delayed operation of the object's earlier life, arriving after the
		// address was reused: not this open's.
		closeKind := ev.Kind == KindFileCleanup || ev.Kind == KindFileClose
		if ev.Time < r.first || (ev.Time == r.first && closeKind) {
			// It belongs to a life of the address that began earlier (a close at the very tick of
			// this open's create is the earlier open's: this open cannot have been closed before it
			// did anything). Give it to the remembered open whose lifetime holds its time (a close
			// ends that open; it must not end this one).
			at := ev.Time
			if ev.Time == r.first {
				at = ev.Time - 1
			}
			if cr := t.lifeAt(ev.FileObject, at); cr != nil && cr != r {
				if ev.Kind == KindFileCleanup || ev.Kind == KindFileClose {
					// A close that arrives after the operations it ends: what the open took after the close is
					// the next life's, so it is taken back and held for the create that covers it.
					t.closeAt(ev.FileObject, cr, ev.Time)
				} else if isOpKind(ev.Kind) {
					t.routeOp(cr, ev) // a non-disk open logs it too, so a disk create that follows can take it back
				} else {
					t.stats.OrphanFileOps++
				}
				return
			}
			if ev.Kind != KindFileCleanup && ev.Kind != KindFileClose {
				t.holdFO(ev.FileObject, ev) // an earlier life's create may still come; the sweep counts it otherwise
			} else {
				t.addBound(ev.FileObject, ev.Time, false)
			}
			return
		}
		t.routeOp(r, ev)
		return
	}
	if isOpKind(ev.Kind) {
		if cr := t.lifeAt(ev.FileObject, ev.Time); cr != nil {
			// The live open of this address ended (its close was seen) before this operation was
			// delivered: it belongs to the remembered open whose lifetime holds its time.
			t.routeOp(cr, ev)
			return
		}
	}
	if ev.Kind == KindFileCleanup || ev.Kind == KindFileClose {
		// A close of an object this tree never opened, or already finished, opens nothing; it is kept as
		// the end of any open of the address whose create has not arrived yet. One behind a held create
		// replays after it.
		t.addBound(ev.FileObject, ev.Time, false)
		if t.members[ev.PID] == nil && len(t.pendFile[ev.PID]) > 0 {
			t.hold(&t.pendFile, ev.PID, ev)
		}
		return
	}
	switch {
	case t.members[ev.PID] != nil:
		// Events flush per CPU, so a write can arrive before its create:
		// it waits for the create, and counts as an orphan only if none comes.
		if t.held >= t.opt.HeldCap {
			t.stats.HeldEvicted++
			return
		}
		t.held++
		t.pendFO[ev.FileObject] = append(t.pendFO[ev.FileObject], ev)
	default:
		if _, ok := t.foreign[ev.PID]; ok {
			t.stats.ForeignEvents++
			t.retainForeign(ev)
			return
		}
		t.hold(&t.pendFile, ev.PID, ev)
	}
}

// opEnd keeps a completion. Matching a completion to the create it answers is
// done once, at Finish (settleAll): arrival order across CPUs says nothing
// about which request a completion belongs to, and a verdict given on arrival
// cannot be taken back.
func (t *Tree) opEnd(ev Event) {
	t.note(ev.Irp, entry{at: ev.Time, kind: entEnd, tid: ev.TID, status: ev.Status})
}

func (t *Tree) ringCap() int {
	if t.opt.RecentEnds > 0 {
		return t.opt.RecentEnds
	}
	return recentEnds
}

// noteEvicted records a record the ring is dropping, unless a group already holds it. A create
// that arrives later and whose window reaches what was dropped cannot be matched with certainty:
// the dropped record may be the failure of that create, or the start of a request whose success
// the ring still holds, so settleAll leaves such a create unconfirmed.
func (t *Tree) noteEvicted(old endKey) {
	if g := t.groups[old.key]; g != nil {
		if _, held := g.have[old.seq]; held {
			return
		}
	}
	r := t.evicted[old.key]
	if r.n == 0 || old.at < r.lo {
		r.lo = old.at
	}
	if r.n == 0 || old.at > r.hi {
		r.hi = old.at
	}
	r.n++
	t.evicted[old.key] = r
}

// note keeps a request or a completion of an irpTid: in its group if it has
// one, and always in the bounded ring, which a create that arrives later reads.
func (t *Tree) note(key uint64, e entry) {
	t.seq++
	e.seq = t.seq
	if g := t.groups[key]; g != nil && e.at <= g.lastCreate+groupWindow {
		g.add(e, t.maxGroup()) // later than that, a create that comes pulls it from the ring
	}
	if len(t.ringQ) >= t.ringCap() {
		old := t.ringQ[0]
		t.ringQ = t.ringQ[1:]
		t.noteEvicted(old)
		l := t.ring[old.key]
		// The global queue is in arrival order, so the evicted entry is the oldest
		// of its key: the head of the per-key slice, removed in constant time.
		if len(l) > 0 && l[0].seq == old.seq {
			l[0] = entry{} // drop the create's rec reference
			l = l[1:]
		} else {
			for i, x := range l {
				if x.seq == old.seq {
					l = append(l[:i:i], l[i+1:]...)
					break
				}
			}
		}
		if len(l) == 0 {
			delete(t.ring, old.key)
		} else {
			t.ring[old.key] = l
		}
	}
	t.ring[key] = append(t.ring[key], e)
	t.ringQ = append(t.ringQ, endKey{key: key, seq: e.seq, at: e.at})
}

// lost says whether the session reported any lost event or buffer.
func (t *Tree) lost() bool {
	// An event the decoder refused is a record that may have been any: a process start or stop the ownership
	// of an open depends on included. It is a loss for everything that is settled from the records (review
	// round 12 of the core).
	return t.lossy || t.stats.LostEvents > 0 || t.stats.LostBuffers > 0 || t.stats.Undecodable > 0
}

// NoteSessionLoss tells the tree the session reported lost events or buffers
// (its final counters, or events dropped before they reached the tree). Nothing
// is confirmed in such a trace: a lost completion or request makes every match
// a guess.
func (t *Tree) NoteSessionLoss() {
	t.mu.Lock()
	t.lossy = true
	t.mu.Unlock()
}

// settleRec records the verdict of the one completion that answered r. A
// status that is not NT_SUCCESS, or is STATUS_REPARSE, means the open did not
// happen (a reparse re-issues the create under the target's name, which is
// its own event).
func (t *Tree) settleRec(r *rec, status uint32) {
	if status >= 0x80000000 || status == 0x104 {
		r.failed = true
		t.stats.FailedOpens++
		return
	}
	r.confirmed = true
}

// settleAll gives each create its completion, and only when that is certain.
//
// Per IRP the creates, the other requests with a start event and the
// completions are put in time order (a create before another request before a
// completion at the same time). The I/O manager does not hand out an IRP that
// is still outstanding, so a request that starts on an IRP proves every earlier
// request on it has finished: it is retired, with a status this tree did not
// see (a create so retired stays unconfirmed, and is never read evidence), and
// no longer competes. A completion then confirms a create only when that create
// is the one unretired request, the completion is on the thread that issued it,
// and it comes before the first use of the create's object. Anything else is
// left unconfirmed. When the session lost anything, nothing is confirmed.
//
// I could not find a Microsoft statement of the no-reuse-while-outstanding rule
// in the documentation of IRPs (learn.microsoft.com, "I/O Request Packets" and
// "Handling IRPs"); it follows from an IRP being a packet the I/O manager
// allocates for a request and frees at IoCompleteRequest, and from the pointer
// being the request's identity in these events. Treat it as the model's
// assumption, which the real-host runs back (OpensUnconfirmed 0) and the
// unended-request log (Stats.UnendedBy) keeps in view.
func (t *Tree) settleAll() {
	if t.lost() {
		for _, r := range t.recs {
			r.why = "session-loss"
		}
		return // confirm nothing: every open stays an unconfirmed attempt
	}
	for key, g := range t.groups {
		t.completeGroup(key, g)
		creates := 0
		for _, e := range g.entries {
			if e.kind == entCreate {
				creates++
			}
		}
		if creates == 0 {
			continue
		}
		if er := t.evicted[key]; er.n > 0 {
			for _, e := range g.entries {
				if e.kind == entCreate && er.hi+groupWindow >= e.at && er.lo <= e.at+groupWindow {
					e.r.ambiguous = true
					if e.r.why == "" {
						e.r.why = "ring-evicted"
					}
				}
			}
		}
		if g.overflow {
			t.hit("request-group")
			for _, e := range g.entries {
				if e.kind == entCreate {
					e.r.ambiguous = true
					e.r.why = "group-overflow"
				}
			}
			continue
		}
		items := append([]entry(nil), g.entries...)
		sort.SliceStable(items, func(i, j int) bool {
			if items[i].at != items[j].at {
				return items[i].at < items[j].at
			}
			if items[i].kind != items[j].kind {
				return items[i].kind < items[j].kind
			}
			return items[i].seq < items[j].seq
		})
		var pending *entry
		poisoned := false // an ambiguous cluster of records at one time: nothing after it on this IRP is matched
		for i := 0; i < len(items); {
			// The records at one time, in the order they sort. A cluster holding a
			// completion is ambiguous when it cannot be told whose completion it is: it
			// shares its time with a start while an earlier request is still waiting (the
			// completion may be that one's), or holds more than one start with a completion,
			// or more than one completion, or a create and a completion with nothing waiting.
			j := i
			ends, starts, creates := 0, 0, 0
			for j < len(items) && items[j].at == items[i].at {
				switch items[j].kind {
				case entEnd:
					ends++
				case entCreate:
					starts++
					creates++
				default:
					starts++
				}
				j++
			}
			// A completion at the instant of a create with no request waiting before it may
			// be the completion of one this tree no longer holds (its start was older than the
			// retained window): it cannot be told from the create's own.
			if ends > 0 && ((starts > 0 && (pending != nil || starts > 1)) || ends > 1 || (creates > 0 && pending == nil)) {
				poisoned = true
			}
			if poisoned {
				// Order is not known from here: no create at or after this point on the
				// IRP is confirmed (a completion that arrives later may be the earlier
				// request's, not the newer one's).
				if pending != nil && pending.kind == entCreate && pending.r.why == "" {
					pending.r.why = "timestamp-tie"
				}
				pending = nil
				for k := i; k < j; k++ {
					if items[k].kind == entCreate && items[k].r.why == "" {
						items[k].r.why = "timestamp-tie"
					}
				}
				i = j
				continue
			}
			for k := i; k < j; k++ {
				it := items[k]
				switch it.kind {
				case entCreate, entRequest:
					if pending != nil {
						t.noteUnended(*pending) // retired: it finished, status unseen
						if pending.kind == entCreate && pending.r.why == "" {
							pending.r.why = "retired"
						}
					}
					pending = &items[k]
				case entEnd:
					if pending == nil {
						continue // a completion of a request this tree never saw begin
					}
					if pending.kind == entCreate {
						r := pending.r
						if it.at > pending.at+groupWindow {
							// The group keeps only what is within groupWindow of a create. What came
							// between this create and a completion that far away may have been
							// discarded (the failure of this one, the start of another request), so
							// the completion is not known to be its own: left unconfirmed.
							if r.why == "" {
								r.why = "beyond-window"
							}
							pending = nil
							continue
						}
						if it.tid != pending.tid {
							if r.why == "" {
								r.why = "thread-mismatch"
							}
							continue // another thread's: not this create's
						}
						if r.used != 0 && it.at > r.used {
							if r.why == "" {
								r.why = "after-first-use"
							}
							continue // behind the object's first use: not this create's
						}
						t.settleRec(r, it.status)
					}
					pending = nil
				}
			}
			i = j
		}
		if pending != nil {
			t.noteUnended(*pending)
		}
	}
	for _, r := range t.recs {
		if r.ambiguous {
			r.confirmed, r.failed = false, false
		}
		if r.newFile && !r.failed {
			r.confirmed = true // CreateNewFile exists only for a file that was created
		}
		if r.confirmed || r.failed {
			r.why = ""
		} else if r.why == "" {
			r.why = "no-completion"
			if r.irp == 0 {
				r.why = "no-irp"
			}
		}
	}
}

// completeGroup gives a group every entry of its IRP the ring still holds that is
// within groupWindow of one of its creates. A create takes what is near it from the ring
// when it arrives, and a record that came before it and was too new for an earlier create
// (the creates of a process are held until its start arrives, and events are flushed per
// CPU) would otherwise never be looked at again for a later one: its failure, or the start
// of another request, missing from the group lets a stranger's completion settle the create.
func (t *Tree) completeGroup(key uint64, g *group) {
	ring := t.ring[key]
	if len(ring) == 0 {
		return
	}
	var times []uint64
	for _, e := range g.entries {
		if e.kind == entCreate {
			times = append(times, e.at)
		}
	}
	if len(times) == 0 {
		return
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	for _, e := range ring {
		if _, held := g.have[e.seq]; held {
			continue
		}
		var lo uint64
		if e.at > groupWindow {
			lo = e.at - groupWindow
		}
		// the earliest create at or after e.at-groupWindow; near e.at if it is at most e.at+groupWindow
		i := sort.Search(len(times), func(i int) bool { return times[i] >= lo })
		if i < len(times) && times[i] <= e.at+groupWindow {
			g.add(e, t.maxGroup())
		}
	}
}

// noteUnended counts a request that never got a completion before the next
// request on its IRP (or the end), by kind, so a run says which events lack one.
func (t *Tree) noteUnended(e entry) {
	name := "create"
	if e.kind == entRequest {
		switch e.ek {
		case KindFileCleanup:
			name = "cleanup"
		case KindFileClose:
			name = "close"
		case KindFileRead:
			name = "read"
		case KindFileWrite:
			name = "write"
		case KindFileSetInfo:
			name = "setinfo"
		case KindFileRename:
			name = "rename"
		case KindFileDelete:
			name = "delete"
		default:
			name = fmt.Sprintf("id%d", e.id)
		}
	}
	if t.stats.UnendedBy == nil {
		t.stats.UnendedBy = map[string]uint64{}
	}
	if _, ok := t.stats.UnendedBy[name]; ok || len(t.stats.UnendedBy) < 32 {
		t.stats.UnendedBy[name]++
	}
}

// buildOpens aggregates the settled opens into each process's Opens.
func (t *Tree) buildOpens() {
	for _, r := range t.recs {
		if r.failed {
			continue
		}
		// Revalidate whose open this is against the lifetimes of every incarnation of the pid, now that
		// all the process events have arrived: a create delivered before its process's start or before
		// the stop of the pid's earlier owner was attributed to whoever was known then (review round 49).
		if r.p != nil {
			inc := t.issuer(r.p.PID, r.first)
			if inc != r.p {
				if inc == nil || inc.ejected {
					t.stats.UnlinkedEvents++ // no process of this tree was running: not this tree's open
					continue
				}
				r.p = inc
			}
		}
		// After a loss a descendant's identity cannot be established: its stop, or the start of an
		// unrelated process that reused its pid, may be the record that is gone, and a stop carries no
		// sequence number to say whose it is. Its opens are not attributed to it (review round 52);
		// they are counted with the events never linked, a declared gap. The root's pid cannot be
		// reused while cilock holds the root, so its opens stay.
		if t.lost() && !r.p.Root {
			t.stats.UnlinkedEvents++
			continue
		}
		unconfirmed := !r.confirmed
		if r.confirmed && r.openIf && !r.newFile && !t.lost() && t.noteMayBeLost(r) {
			// Its CreateNewFile record may be one that was dropped, so what it did is not known: counted with
			// the opens whose completion could not settle, never silently (review round 8 of the core).
			t.stats.OpensUnconfirmed++
			if t.stats.UnconfirmedBy == nil {
				t.stats.UnconfirmedBy = map[string]uint64{}
			}
			t.stats.UnconfirmedBy["create-if-record-may-be-lost"]++
		}
		if unconfirmed {
			t.stats.OpensUnconfirmed++
			if t.stats.UnconfirmedBy == nil {
				t.stats.UnconfirmedBy = map[string]uint64{}
			}
			t.stats.UnconfirmedBy[r.why]++
			if len(t.stats.UnconfirmedSample) < 8 {
				t.stats.UnconfirmedSample = append(t.stats.UnconfirmedSample, fmt.Sprintf("%s irp=%#x at=%d why=%s", r.path, r.irp, r.first, r.why))
			}
		}
		i, ok := r.p.idx[r.path]
		if !ok {
			i = len(r.p.Opens)
			r.p.idx[r.path] = i
			r.p.Opens = append(r.p.Opens, Open{Path: r.path, First: r.first})
		}
		o := &r.p.Opens[i]
		o.Count++
		readCand := r.read || r.readEvent
		o.Read = o.Read || readCand
		if readCand && !r.dir {
			if unconfirmed || !r.read || (r.openIf && !r.newFile && (t.lost() || t.noteMayBeLost(r))) {
				// A read request on an open is not settled by its own completion (it may
				// have failed), so a read known only from the request is an unconfirmed
				// read, like an open no completion confirmed.
				o.Unconfirmed = true
			} else {
				o.ConfirmedRead = true
				if o.FirstRead == 0 || r.first < o.FirstRead {
					o.FirstRead = r.first
				}
			}
		}
		if r.confirmed {
			o.Confirmed = true
		}
		// A write is observed only when the create that opened the file was confirmed and
		// itself made or truncated it. A write, set-information, rename or delete request
		// is an attempt (it may have failed: a full volume), whatever the open's status.
		if r.confirmed && r.createWrote {
			o.Wrote = true
		} else if r.wrote && !r.dir && !t.issuedByOthers(r) && (r.createWrote || !t.lost()) {
			// (a directory is never a file write: a rename or set-information on one is no attempt)
			// A write, set-information, rename or delete known only from an operation on the file
			// object is an attempt only while the session lost nothing. Once a record is gone, the
			// close or the create that bounds an open's lifetime may be the one that was lost, and the
			// operation may be another open's on a recycled address (review rounds 35 to 37): it is
			// not counted, and the loss is already a declared gap (events dropped).
			o.WriteAttempted = true
		}
		o.Dir = o.Dir || r.dir
		o.Renamed = o.Renamed || r.renamed
		o.Deleted = o.Deleted || r.deleted
		if r.first < o.First {
			o.First = r.first
		}
	}
}

// hasPending reports whether events of pid wait for the tree to reach it.
func (t *Tree) hasPending(pid uint32) bool {
	if len(t.pendFile[pid]) > 0 {
		return true
	}
	for _, evs := range t.pendStart {
		for _, e := range evs {
			if e.PID == pid {
				return true
			}
		}
	}
	return false
}

func (t *Tree) fileCreate(ev Event) {
	p := t.members[ev.PID]
	if p != nil {
		// The process that was running at the create's time, whatever the arrival order of process
		// events. When no known incarnation of the pid was running then (the create is an earlier,
		// unrelated process's that had this pid, or a stopped one's), the create is not this
		// process's: it waits for the process that owns it and is counted unlinked if none comes
		// (review round 48).
		p = t.issuer(ev.PID, ev.Time)
	}
	if p == nil {
		if !ev.New {
			t.addBound(ev.FileObject, ev.Time, true) // another process's create: the address is a new life from here
		}
		if _, ok := t.foreign[ev.PID]; ok {
			t.stats.ForeignEvents++
			t.retainForeign(ev) // a worker may take this pid over, and its first create can precede its start
			return
		}
		t.hold(&t.pendFile, ev.PID, ev)
		return
	}
	path, ok := ev.Path, true
	if t.opt.MapPath != nil {
		path, ok = t.opt.MapPath(ev.Path)
	}
	if ev.New && ok {
		if len(t.newNotes) >= t.maxRecs() {
			t.stats.HeldEvicted++
			t.noteLost(ev.FileObject, ev.Time)
		} else {
			t.newNotes = append(t.newNotes, newNote{ev: ev, p: p, path: path})
		}
		return
	}
	// A create that arrives after a later create of the same object address (events
	// flush per CPU) is the address's earlier life: it must not take the address over.
	cur := t.fos[ev.FileObject]
	earlier := cur != nil && ev.Time < cur.first
	for _, prev := range t.foRecs[ev.FileObject] {
		// An open that began after this create has the address already (it may have closed since):
		// this create is the address's earlier life and must not take it over (review round 40, C2).
		if prev.first > ev.Time {
			earlier = true
		}
	}
	var rehomed []Event
	for _, prev := range t.foRecs[ev.FileObject] {
		if prev.first == ev.Time {
			// Two creates at one tick on one address: neither is known to be later, so what either
			// holds from that tick on cannot be told apart (review round 46). Take it back and count
			// it, and attribute no write on the address from now on.
			t.foTied[ev.FileObject] = true
			t.foLossy[ev.FileObject] = true
			t.stats.OrphanFileOps += uint64(len(t.trimOps(prev, ev.Time, false)))
		}
	}
	for _, prev := range t.foRecs[ev.FileObject] {
		if prev.first < ev.Time {
			rehomed = append(rehomed, t.trimOps(prev, ev.Time, true)...)
		}
	}
	if cur != nil && !earlier {
		delete(t.fos, ev.FileObject) // its close was lost; the object address came round again
	}
	if !ok {
		t.stats.NonDiskOpens++
		sr := &rec{skip: true, first: ev.Time, fo: ev.FileObject}
		if !earlier {
			t.fos[ev.FileObject] = sr
		}
		t.rememberFO(ev.FileObject, sr)
		t.applyBounds(ev.FileObject, sr)
		// The create is still a request on its IRP: a pipe's create and completion
		// are part of the history a later create on that IRP is matched against (a
		// completion at the time of the next request cannot be told from its own).
		if ev.Irp != 0 {
			t.note(ev.Irp, entry{at: ev.Time, kind: entRequest, tid: ev.TID, id: 12, ek: KindFileCreate})
		}
		t.resolveFO(ev.FileObject, rehomed)
		return
	}
	// FILE_DIRECTORY_FILE, or a name ending in a separator: Windows opens a
	// directory that way without the option (path canonicalization does, with
	// FILE_OPEN_REPARSE_POINT), and a file's name never ends in one.
	dir := ev.CreateOptions&1 != 0 || strings.HasSuffix(ev.Path, `\`)
	w := destroysOrCreates(ev.CreateOptions, ev.New) && !dir // creating a directory is not writing a file (review round 51)
	r := &rec{p: p, path: path, first: ev.Time, fo: ev.FileObject, dir: dir, wrote: w, createWrote: w, read: !w && !dir, irp: ev.Irp, tid: ev.TID, openIf: disposition(ev.CreateOptions) == 3}
	if len(t.recs) >= t.maxRecs() {
		t.stats.HeldEvicted++ // an open past the cap is a loss, declared like any held event dropped
		// It is still a request on its IRP: it retires the request before it, as a pipe's create does, so a
		// completion later on the IRP is not taken for that earlier request's (issue 25634).
		if ev.Irp != 0 {
			t.note(ev.Irp, entry{at: ev.Time, kind: entRequest, tid: ev.TID, id: 12, ek: KindFileCreate})
		}
		return
	}
	if !earlier {
		t.fos[ev.FileObject] = r
	}
	t.recs = append(t.recs, r)
	t.rememberFO(ev.FileObject, r)
	t.applyBounds(ev.FileObject, r)
	if r.first <= t.boundFloor {
		// A create that arrives after the bounds that could end it were forgotten (older than the
		// delivery window): where it ended is unknown, so no write on the address from its time on is
		// attributed (declared, as for an evicted bound).
		t.unboundFrom(ev.FileObject, r.first)
	}
	if ev.Irp != 0 {
		key := ev.Irp
		g := t.groups[key]
		if g == nil {
			g = &group{have: map[uint64]struct{}{}}
			t.groups[key] = g
		}
		// What arrived on this IRP near this create before the group knew it:
		// everything on first sight, then what came since the last create.
		ring := t.ring[key]
		for i := len(ring) - 1; i >= 0; i-- {
			e := ring[i]
			if e.seq <= g.lastPull {
				break
			}
			if e.at+groupWindow >= r.first && e.at <= r.first+groupWindow {
				g.add(e, t.maxGroup())
			}
		}
		g.lastPull = t.seq
		if r.first > g.lastCreate {
			g.lastCreate = r.first
		}
		t.seq++
		g.add(entry{at: r.first, kind: entCreate, tid: r.tid, id: 12, ek: KindFileCreate, r: r, seq: t.seq}, t.maxGroup())
	}
	t.resolveFO(ev.FileObject, rehomed)
}

// resolveFO is what a create of an address (disk or not) settles: operations that arrived before any
// create that covers them, and what the earlier opens held that falls after this create. Each goes
// to the remembered open whose lifetime covers its time (the new one included), whatever order the
// creates arrived in. One that no known open covers waits for an earlier create, and the final
// sweep counts it.
func (t *Tree) resolveFO(fo uint64, rehomed []Event) {
	early := t.pendFO[fo]
	delete(t.pendFO, fo)
	t.held -= len(early)
	early = append(append([]Event(nil), early...), rehomed...)
	for _, e := range early {
		if target := t.lifeAt(fo, e.Time); target != nil {
			t.routeOp(target, e)
		} else {
			t.holdFO(fo, e)
		}
	}
}

// holdFO keeps an operation for a create that may still come (counted if the cap is full).
func (t *Tree) holdFO(fo uint64, e Event) {
	if t.held >= t.opt.HeldCap {
		t.stats.HeldEvicted++
		return
	}
	t.held++
	t.pendFO[fo] = append(t.pendFO[fo], e)
}

// fgnEv is a retained foreign file event with the number it arrived under; fgnRef names it in the arrival
// queue. A join or the sweep removes events from the pid's list and leaves their queue entries behind: an
// entry is live only while the pid's list still holds its number (review round 11 of the core).
type fgnEv struct {
	ev  Event
	seq uint64
}

type fgnRef struct {
	pid uint32
	seq uint64
}

// lostAll says every open-if create of p that began at or before to may have had its record dropped.
type lostAll struct {
	p  *procState
	to uint64
}

type newNote struct {
	ev   Event
	p    *procState
	path string
	// orphan: no incarnation of the pid was running at the record's time once every process event was
	// known: it is no process of the tree's, and is dropped (review round 9 of the core).
	orphan bool
}

// applyNewNotes gives each CreateNewFile record to the open it belongs to: the open of
// the same address, process and path that began last before the record. One with no
// open is an operation on an object whose create was never seen. A record at the very
// time of the open it would pick, with another open of the same address, process and
// path at or before it (a file created, closed and reopened, the address reused), or
// two opens at one time, cannot be given to either: both are left unconfirmed
// (timestamp-tie) and marked as maybe written, and neither is called a write nor has
// its read taken away.
// settleOwners gives every open and every CreateNewFile record to the process incarnation running at
// its time, now that all process events are in, BEFORE the two are matched (they are matched by
// process): a pid reused by a worker can have its create arrive before the lifecycle events and its
// CreateNewFile record after them, and the two would otherwise sit under different owners (review
// round 50). A record no incarnation of the tree was running for keeps its owner here and is dropped
// by buildOpens.
// settleStops gives every stop to the incarnation of its pid whose lifetime holds it, now that every
// start is known: an incarnation's stop is the earliest stop at or after its start and before the next
// incarnation's start (review round 51). Arrival order decided it before, and a stop that arrived
// before its own start was given to the previous owner of the pid, whose real stop was then dropped.
func (t *Tree) settleStops() {
	for pid, incs := range t.byPID {
		sorted := slices.Clone(incs)
		slices.SortStableFunc(sorted, func(a, b *procState) int {
			switch {
			case a.Start < b.Start:
				return -1
			case a.Start > b.Start:
				return 1
			}
			return 0
		})
		stops := slices.Clone(t.stops[pid])
		slices.SortFunc(stops, func(a, b procStop) int {
			switch {
			case a.at < b.at:
				return -1
			case a.at > b.at:
				return 1
			}
			return 0
		})
		for i, inc := range sorted {
			hi := ^uint64(0)
			if i+1 < len(sorted) {
				hi = sorted[i+1].Start
			}
			inc.Exited, inc.Stop, inc.ExitCode = false, 0, 0
			for _, st := range stops {
				if st.at >= inc.Start && st.at < hi {
					inc.Exited, inc.Stop, inc.ExitCode = true, st.at, st.code
					break
				}
			}
		}
	}
}

func (t *Tree) settleOwners() {
	for _, r := range t.recs {
		if r.p == nil {
			continue
		}
		if inc := t.issuer(r.p.PID, r.first); inc != nil && !inc.ejected {
			r.p = inc
		}
	}
	for i := range t.newNotes {
		n := &t.newNotes[i]
		if inc := t.issuer(n.ev.PID, n.ev.Time); inc != nil && !inc.ejected {
			n.p = inc
		} else {
			n.orphan = true
		}
	}
}

func (t *Tree) applyNewNotes() {
	if len(t.newNotes) == 0 {
		return
	}
	type key struct {
		fo   uint64
		p    *procState
		path string
	}
	by := map[key][]*rec{}
	for _, r := range t.recs {
		if !r.skip && r.fo != 0 {
			k := key{r.fo, r.p, r.path}
			by[k] = append(by[k], r)
		}
	}
	for _, l := range by {
		sort.SliceStable(l, func(i, j int) bool { return l[i].first < l[j].first })
	}
	for _, n := range t.newNotes {
		if n.orphan {
			t.stats.UnlinkedEvents++ // owned by no process of the tree: counted with the events never linked
			t.noteLost(n.ev.FileObject, n.ev.Time)
			continue
		}
		l := by[key{n.ev.FileObject, n.p, n.path}]
		// the opens that began at or before the record: l[:i]
		i := sort.Search(len(l), func(i int) bool { return l[i].first > n.ev.Time })
		if i == 0 {
			t.stats.OrphanFileOps++
			continue
		}
		best := l[i-1]
		if best.closedAt != 0 && n.ev.Time > best.closedAt {
			// The record is after the open's close: it is another life's, not this open's (review round 9).
			t.stats.OrphanFileOps++
			continue
		}
		j := i - 1 // the first of the opens at best's time
		for j > 0 && l[j-1].first == best.first {
			j--
		}
		switch {
		case j < i-1: // two or more opens at one time
			t.tieNew(l[j:i])
		case best.first == n.ev.Time && j > 0: // the record is at the later open's time: whose is it?
			t.tieNew(l[j-1 : i])
		case best.dir:
			// The companion of a directory create made a directory, not a file: no file write, and no
			// new file (review round 53).
		default:
			best.wrote, best.read, best.newFile, best.createWrote = true, false, true, true
		}
	}
	t.newNotes = nil
}

// tieNew marks opens a CreateNewFile record could belong to, and cannot be given to.
func (t *Tree) tieNew(rs []*rec) {
	for _, r := range rs {
		r.wrote, r.ambiguous = true, true
		if r.why == "" {
			r.why = "timestamp-tie"
		}
	}
}

// rememberFO adds r to the opens remembered for the address (disk and non-disk, so that an
// operation is never given to an open that an unrecorded later life of the address replaced).
func (t *Tree) rememberFO(fo uint64, r *rec) {
	fr := append(t.foRecs[fo], r)
	for len(fr) > t.foRecsMax() && len(fr) > 1 {
		// An open leaves the memory: an operation in its lifetime can no longer be told from one of an
		// open that is still open-ended, so out-of-order resolution on this address is uncertain from
		// here on (lifeAt refuses it, and the operation is counted, never attributed). The open that
		// is live now is never the one to go: operations keep arriving for it, and a later create
		// can only take them back from an open it can find (review rounds 47 and the bounds test).
		live := t.fos[fo]
		k := 0
		if fr[0] == live {
			k = 1
		}
		gone := fr[k]
		t.foLossy[fo] = true
		hi := ^uint64(0)
		if gone.closedAt != 0 {
			hi = gone.closedAt
		}
		if sp, ok := t.foEvicted[fo]; ok {
			sp.lo, sp.hi = min(sp.lo, gone.first), max(sp.hi, hi)
			t.foEvicted[fo] = sp
		} else {
			t.foEvicted[fo] = evictSpan{lo: gone.first, hi: hi}
		}
		if !(gone.closedAt != 0 && t.now > gone.closedAt+t.window()) {
			// Its lifetime is open-ended, or it closed within the delivery skew the tree already
			// assumes (Window): an open whose create has not arrived yet can still take operations from
			// it, and after this it can never be moved. Discard and count them: an operation that
			// cannot be placed is a declared loss. An open that closed longer ago than any delivery
			// skew is settled and keeps its operations.
			t.stats.OrphanFileOps += uint64(len(t.trimOps(gone, 0, false)))
		}
		fr = slices.Delete(fr, k, k+1)
	}
	t.foRecs[fo] = fr
}

// defaultFoRecsMax bounds the opens remembered per file object address.
const defaultFoRecsMax = 8

func (t *Tree) foRecsMax() int {
	if t.opt.FoRecsMax > 0 {
		return t.opt.FoRecsMax
	}
	return defaultFoRecsMax
}

func (t *Tree) maxRecs() int {
	if t.opt.MaxRecs > 0 {
		return t.opt.MaxRecs
	}
	return maxRecs
}

func (t *Tree) maxGroup() int {
	if t.opt.MaxGroup > 0 {
		return t.opt.MaxGroup
	}
	return maxGroup
}

// routeOp is the one rule that decides whether an operation is an open's, for a live open and for one
// that was closed (found by lifetime) alike, so the same I/O signs the same whatever order it was
// delivered in (review round 41). A write-class operation at exactly the tick of the open's create is
// unattributed (counted): it is the open's first or the previous life's last and the clock cannot say.
// One from another process, on an open whose create did not itself write, waits for the create of
// its own life (the address may be another open's; a handle passed to a child also looks like this),
// and the sweep counts it if none comes: a gap, never a count. Anything else is the open's.
func (t *Tree) routeOp(r *rec, ev Event) { t.routeOpMode(r, ev, true) }

// routeOpMode is routeOp; with hold false (the final sweep) a write from another process is counted
// unattributed instead of waiting again.
func (t *Tree) routeOpMode(r *rec, ev Event, hold bool) {
	if sp, ok := t.foEvicted[ev.FileObject]; ok && isWriteClass(ev.Kind) && ev.Time >= sp.lo && ev.Time <= sp.hi {
		t.stats.OrphanFileOps++ // inside the lifetime of an open that left the memory: its owner is not known
		return
	}
	if t.foTied[ev.FileObject] && isWriteClass(ev.Kind) {
		t.stats.OrphanFileOps++ // opens tied at one tick: the owner of a write is not known
		return
	}
	if ev.Time == r.first && isWriteClass(ev.Kind) {
		t.stats.OrphanFileOps++ // a non-disk open too: the write may be the earlier disk open's
		return
	}
	if !r.skip && r.p != nil && ev.PID != r.p.PID && !r.createWrote && isWriteClass(ev.Kind) {
		if !hold {
			t.stats.OrphanFileOps++
			return
		}
		if t.held >= t.opt.HeldCap {
			t.stats.HeldEvicted++
			return
		}
		t.held++
		t.pendFO[ev.FileObject] = append(t.pendFO[ev.FileObject], ev)
		return
	}
	t.applyFile(r, ev)
}

// logOp records an operation of kind slot i on r with its own time. Past the bound the oldest but the
// first is dropped and counted unattributed: its owner can no longer be settled, and that is said.
func (t *Tree) logOp(r *rec, i int, ev Event) {
	max := t.opt.OpLogMax
	if max <= 0 {
		max = defaultOpLogMax
	}
	l := append(r.ops[i], opAt{t: ev.Time, pid: ev.PID, tid: ev.TID})
	for len(l) > max && len(l) > 1 {
		l = append(l[:1], l[2:]...)
		t.stats.OrphanFileOps++
	}
	r.ops[i] = l
}

// issuedByOthers settles, at the end, whose operations an open's write marks are: a write, set-
// information, rename or delete counts for the open only when the process that made it is the process
// that opened the file. The process that made an operation is the incarnation of its pid whose
// lifetime holds the operation's time (a pid is reused, and a process that has stopped makes no
// more). Operations of another process are counted unattributed. True only when the open's writes are
// all known from operations and none of them is the opener's: with no operation log to judge by
// (a write at create, a CreateNewFile, an ambiguous tick) the open keeps its mark.
func (t *Tree) issuedByOthers(r *rec) bool {
	if r.createWrote || r.ambiguous || r.newFile || r.p == nil {
		return false
	}
	valid, bad := 0, uint64(0)
	for i := 1; i <= 4; i++ {
		for _, o := range r.ops[i] {
			if t.issuer(o.pid, o.t) == r.p {
				valid++
			} else {
				bad++
			}
		}
	}
	t.stats.OrphanFileOps += bad
	return valid == 0 && bad > 0
}

// issuer is the process incarnation of pid that was running at time at: the latest that had started
// by then, unless it had already stopped. Nil when none was.
func (t *Tree) issuer(pid uint32, at uint64) *procState {
	var best *procState
	for _, p := range t.byPID[pid] {
		if p.Start <= at && (best == nil || p.Start > best.Start) {
			best = p
		}
	}
	if best != nil && best.Exited && at > best.Stop {
		return nil
	}
	return best
}

func isOpKind(k Kind) bool { return opSlot(k) >= 0 }

// lifeAt is the remembered open of the address whose lifetime holds time at: the latest that began
// at or before it and had not been closed by then. Nil when none does.
func (t *Tree) lifeAt(fo, at uint64) *rec {
	var best *rec
	for _, r := range t.foRecs[fo] {
		if r.first > at || (r.closedAt != 0 && at > r.closedAt) {
			continue
		}
		if best == nil || r.first > best.first {
			best = r
		}
	}
	if best != nil && best.closedAt == 0 && t.foLossy[fo] && best != t.fos[fo] {
		return nil // the open that covers this time may have left the memory
	}
	return best
}

func isWriteClass(k Kind) bool {
	return k == KindFileWrite || k == KindFileSetInfo || k == KindFileRename || k == KindFileDelete
}

func (t *Tree) applyFile(r *rec, ev Event) {
	// Nothing can be issued on an object before its create completes, so its
	// completion is behind this first use.
	if r.used == 0 || ev.Time < r.used {
		r.used = ev.Time // the earliest operation, whatever order they were delivered in
	}
	if r.skip {
		if i := opSlot(ev.Kind); i >= 0 {
			t.logOp(r, i, ev) // so a disk create that follows can take back what is not this one's
		}
		if ev.Kind == KindFileCleanup || ev.Kind == KindFileClose {
			t.closeOpen(r, ev)
		}
		return
	}
	if i := opSlot(ev.Kind); i >= 0 {
		t.logOp(r, i, ev)
	}
	switch ev.Kind {
	case KindFileRead:
		r.readEvent = true
	case KindFileWrite, KindFileSetInfo:
		r.wrote = true
	case KindFileRename:
		r.wrote, r.renamed = true, true
	case KindFileDelete:
		r.wrote, r.deleted = true, true
	case KindFileCleanup, KindFileClose:
		t.closeOpen(r, ev)
	}
}

// addBound keeps a close or a foreign create of an address and ends, at it, every open of the address
// that began before it and has not ended earlier. The queue is bounded by HeldCap: the oldest past it
// is dropped and counted like any held event.
func (t *Tree) addBound(fo, at uint64, create bool) {
	if t.opt.HeldCap <= 0 {
		t.stats.BoundsEvicted++
		t.unboundFrom(fo, at)
		return
	}
	if len(t.boundQ) >= t.opt.HeldCap {
		old := t.boundQ[0]
		t.dropBound(old)
		t.boundQ = t.boundQ[1:]
		t.stats.BoundsEvicted++
		t.unboundFrom(old.fo, old.at)
	}
	b := bound{fo, at, create}
	t.boundQ = append(t.boundQ, b)
	t.bounds[fo] = append(t.bounds[fo], b)
	for _, r := range t.foRecs[fo] {
		t.applyBound(fo, r, b)
	}
}

const (
	defaultLostNotesMax    = 4096
	defaultForeignNotesMax = 64
)

func (t *Tree) lostNotesMax() int {
	if t.opt.LostNotesMax > 0 {
		return t.opt.LostNotesMax
	}
	return defaultLostNotesMax
}

func (t *Tree) foreignNotesMax() int {
	if t.opt.ForeignNotesMax > 0 {
		return t.opt.ForeignNotesMax
	}
	return defaultForeignNotesMax
}

// hit counts a bound that was reached, by name, so a model can prove it reaches every one.
func (t *Tree) hit(name string) {
	if t.stats.BoundHits == nil {
		t.stats.BoundHits = map[string]uint64{}
	}
	t.stats.BoundHits[name]++
}

// noteLost records a CreateNewFile record that was dropped.
func (t *Tree) noteLost(fo, at uint64) {
	if len(t.lostNotes) >= t.lostNotesMax() {
		t.hit("lost-notes")
		t.notesAll = true
		return
	}
	b := bound{fo: fo, at: at}
	if slices.Contains(t.lostNotes, b) {
		return
	}
	t.lostNotes = append(t.lostNotes, b)
}

// noteMayBeLost says a dropped CreateNewFile record could be the one of r: the same address, at or after
// its create and not after its close.
func (t *Tree) noteMayBeLost(r *rec) bool {
	if t.notesAll {
		return true
	}
	for _, la := range t.lostAll {
		if r.p == la.p && r.first <= la.to {
			return true
		}
	}
	for _, n := range t.lostNotes {
		if n.fo == r.fo && n.at >= r.first && (r.closedAt == 0 || n.at <= r.closedAt) {
			return true
		}
	}
	return false
}

// forgetForeign records a retained foreign event that is discarded before any worker claimed it: the latest
// time per pid, and the CreateNewFile records (address and time) a worker's open-if create could have
// been answered by.
func (t *Tree) forgetForeign(pid uint32, e Event) {
	if e.Time > t.fgnLostAt[pid] {
		t.fgnLostAt[pid] = e.Time
	}
	if e.Kind == KindFileCreate && e.New {
		if l := t.fgnLostNotes[pid]; len(l) < t.foreignNotesMax() {
			t.fgnLostNotes[pid] = append(l, bound{fo: e.FileObject, at: e.Time})
		} else if t.hit("foreign-notes"); e.Time > t.fgnNotesOver[pid] {
			t.fgnNotesOver[pid] = e.Time // too many to keep one by one: tracked as a span, never a made-up time
		}
	}
}

// retainForeign keeps a file event of a pid outside the tree until the window is over, or a worker takes
// the pid over. The oldest is evicted past HeldCap and the pid marked lossy.
func (t *Tree) retainForeign(ev Event) {
	if t.opt.HeldCap <= 0 {
		return
	}
	live := 0
	for _, l := range t.fgn {
		live += len(l)
	}
	for live >= t.opt.HeldCap && len(t.fgnQ) > 0 {
		ref := t.fgnQ[0]
		t.fgnQ = t.fgnQ[1:]
		l := t.fgn[ref.pid]
		if len(l) == 0 || l[0].seq != ref.seq {
			continue // a join or the sweep already took this event out: nothing is evicted for it
		}
		t.hit("foreign-retained")
		t.forgetForeign(ref.pid, l[0].ev)
		if len(l) == 1 {
			delete(t.fgn, ref.pid)
		} else {
			t.fgn[ref.pid] = l[1:]
		}
		live--
	}
	t.fgnSeq++
	t.fgn[ev.PID] = append(t.fgn[ev.PID], fgnEv{ev: ev, seq: t.fgnSeq})
	t.fgnQ = append(t.fgnQ, fgnRef{pid: ev.PID, seq: t.fgnSeq})
}

// removeBound takes one kept bound back (the queue entry too).
func (t *Tree) removeBound(b bound) {
	for i := range t.boundQ {
		if t.boundQ[i] == b {
			t.boundQ = slices.Delete(t.boundQ, i, i+1)
			break
		}
	}
	t.dropBound(b)
}

// unboundFrom records that a bound of the address left the memory before its time came: an open that
// began before it would have ended there, and now looks open-ended. Any write on the address from that
// time on can belong to the open that should have ended, so none is attributed (it is counted
// unattributed, a declared loss), as for an open that left the remembered ones (review round 3 of the
// core).
func (t *Tree) unboundFrom(fo, at uint64) {
	t.foLossy[fo] = true
	if sp, ok := t.foEvicted[fo]; ok {
		sp.lo, sp.hi = min(sp.lo, at), ^uint64(0)
		t.foEvicted[fo] = sp
	} else {
		t.foEvicted[fo] = evictSpan{lo: at, hi: ^uint64(0)}
	}
}

func (t *Tree) dropBound(b bound) {
	l := t.bounds[b.fo]
	for i := range l {
		if l[i] == b {
			l = slices.Delete(l, i, i+1)
			break
		}
	}
	if len(l) == 0 {
		delete(t.bounds, b.fo)
	} else {
		t.bounds[b.fo] = l
	}
}

// applyBounds ends a newly created open at the first kept bound after its own create.
func (t *Tree) applyBounds(fo uint64, r *rec) {
	for _, b := range t.bounds[fo] {
		t.applyBound(fo, r, b)
	}
}

func (t *Tree) applyBound(fo uint64, r *rec, b bound) {
	switch {
	case b.at < r.first:
		return
	case b.at == r.first:
		if b.create {
			// Two creates at one tick on one address: neither is known to be later (review round 46).
			t.foTied[fo] = true
			t.foLossy[fo] = true
			t.stats.OrphanFileOps += uint64(len(t.trimOps(r, b.at, false)))
		}
		return // a close at the very tick of the create is the earlier open's
	}
	end := b.at
	if b.create {
		end = b.at - 1 // operations at the foreign create's tick are the new life's
	}
	if r.closedAt != 0 && r.closedAt <= end {
		return
	}
	t.closeAt(fo, r, end)
}

// closeAt ends an open at a time, as closeOpen does at a close it saw.
func (t *Tree) closeAt(fo uint64, r *rec, at uint64) {
	if t.fos[fo] == r {
		delete(t.fos, fo)
	}
	if r.closedAt == 0 || at < r.closedAt {
		r.closedAt = at
	}
	for _, m := range t.trimOps(r, at+1, false) {
		t.holdFO(fo, m)
	}
}

// closeOpen ends an open (disk or not) at a close. What was recorded on it after the close is the
// next life's: it reached the tree first, so it is taken back and held for the create that covers it.
func (t *Tree) closeOpen(r *rec, ev Event) {
	delete(t.fos, ev.FileObject)
	if r.closedAt == 0 || ev.Time < r.closedAt {
		r.closedAt = ev.Time
	}
	for _, m := range t.trimOps(r, ev.Time+1, false) {
		t.holdFO(ev.FileObject, m)
	}
}

// sweep ends the wait of held events older than the window (all of them when
// final): each is counted as unlinked, never dropped silently.
func (t *Tree) sweep(final bool) {
	w := t.window()
	expired := func(ev Event) bool { return final || ev.Time+w < t.now }
	for key, evs := range t.pendFile {
		kept := evs[:0]
		for _, e := range evs {
			if expired(e) {
				t.stats.UnlinkedEvents++
				t.unlinked[e.PID] = struct{}{}
				t.held--
				if e.Kind == KindFileCreate && e.New {
					t.noteLost(e.FileObject, e.Time) // a held CreateNewFile record expired unmatched
				}
			} else {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(t.pendFile, key)
		} else {
			t.pendFile[key] = kept
		}
	}
	for fo, evs := range t.pendFO {
		kept := evs[:0]
		for _, e := range evs {
			if expired(e) {
				t.held--
				if target := t.lifeAt(fo, e.Time); target != nil {
					t.routeOpMode(target, e, false)
				} else {
					t.stats.OrphanFileOps++
				}
			} else {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(t.pendFO, fo)
		} else {
			t.pendFO[fo] = kept
		}
	}
	for pid, evs := range t.fgn {
		kept := evs[:0]
		for _, e := range evs {
			if !expired(e.ev) {
				kept = append(kept, e)
			} else if !final {
				t.forgetForeign(pid, e.ev)
			}
		}
		if len(kept) == 0 {
			delete(t.fgn, pid)
		} else {
			t.fgn[pid] = kept
		}
	}
	if final {
		t.fgnQ = nil
	} else if len(t.fgnQ) > 0 {
		// The queue holds a stale entry for every event a join or this sweep took out of the lists: compact it,
		// so it is bounded by what is live on a long trace (review round 12 of the core).
		live := map[uint64]struct{}{}
		for _, l := range t.fgn {
			for _, e := range l {
				live[e.seq] = struct{}{}
			}
		}
		keep := t.fgnQ[:0]
		for _, ref := range t.fgnQ {
			if _, ok := live[ref.seq]; ok {
				keep = append(keep, ref)
			}
		}
		t.fgnQ = keep
	}
	for len(t.boundQ) > 0 && (final || t.boundQ[0].at+w < t.now) {
		if !final {
			t.boundFloor = max(t.boundFloor, t.boundQ[0].at)
		}
		t.dropBound(t.boundQ[0])
		t.boundQ = t.boundQ[1:]
	}
	for key, evs := range t.pendStart {
		kept := evs[:0]
		for _, e := range evs {
			if expired(e) {
				t.stats.UnlinkedEvents++
				t.unlinked[e.PID] = struct{}{}
				t.held--
			} else {
				kept = append(kept, e)
			}
		}
		if len(kept) == 0 {
			delete(t.pendStart, key)
		} else {
			t.pendStart[key] = kept
		}
	}
}

// Result is the finished tree.
type Result struct {
	Procs []Proc
	Stats Stats
	// UnlinkedPIDSet is the distinct pids Stats.UnlinkedPIDs counts, sorted, so a reader that adds pids of
	// its own counts the union and not the sum (review 15, issue 25634 item 6).
	UnlinkedPIDSet []uint32
}

// Finish ends the trace: records still open are finalized and every held
// event is counted as unlinked.
func (t *Tree) Finish() Result {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.fos = map[uint64]*rec{}
	t.foRecs = map[uint64][]*rec{}
	t.foLossy = map[uint64]bool{}
	t.foTied = map[uint64]bool{}
	t.foEvicted = map[uint64]evictSpan{}
	t.sweep(true)
	t.settleStops()
	t.settleOwners()
	t.applyNewNotes()
	t.settleAll()
	t.buildOpens()
	out := make([]Proc, 0, len(t.procs))
	for _, p := range t.procs {
		if p.ejected {
			continue
		}
		sort.Slice(p.Opens, func(i, j int) bool { return p.Opens[i].Path < p.Opens[j].Path })
		if p.Cmdline == "" {
			t.stats.CmdlinesUnread++
		}
		out = append(out, p.Proc)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].PID < out[j].PID
	})
	t.stats.Processes = uint64(len(out))
	s := t.stats
	s.UnlinkedPIDs = uint64(len(t.unlinked))
	s.LossKnown = t.lost()
	pids := make([]uint32, 0, len(t.unlinked))
	for pid := range t.unlinked {
		pids = append(pids, pid)
	}
	slices.Sort(pids)
	return Result{Procs: out, Stats: s, UnlinkedPIDSet: pids}
}
