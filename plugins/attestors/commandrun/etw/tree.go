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
	"sort"
	"sync"
)

// Options configures a Tree.
type Options struct {
	// Window is how long (FILETIME ticks) an event from a pid not yet linked to
	// the tree is held before it counts as unlinked: the session's flush timer
	// plus slack. An event is older than the window when the newest event seen
	// is more than Window past its time.
	Window uint64
	// HeldCap bounds the held events; one past it is dropped and counted.
	HeldCap int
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
	// Wrote: a create-new, supersede, overwrite or create disposition, or a
	// write, set-information, rename or delete event on the open.
	Wrote   bool
	Dir     bool
	Count   int
	First   uint64
	Renamed bool
	Deleted bool
}

// Stats is what the tree could not place, for the coverage record.
type Stats struct {
	Events uint64
	// LostEvents and LostBuffers are the session's in-stream loss records.
	LostEvents, LostBuffers uint64
	// Undecodable: events Decode refused (NoteUndecodable).
	Undecodable uint64
	// UnlinkedEvents are held events that never joined the tree before the
	// watermark or the end; UnlinkedPIDs the distinct pids among them.
	UnlinkedEvents, UnlinkedPIDs uint64
	// HeldEvicted: events dropped because the hold buffer was full.
	HeldEvicted uint64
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
	p                           *procState
	path                        string
	first                       uint64
	wrote, read, dir, skip      bool
	renamed, deleted, readEvent bool
}

type procState struct {
	Proc
	classic, kernel bool
	ejected         bool
	idx             map[string]int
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

	pendStart map[uint32][]Event // by parent pid
	pendFile  map[uint32][]Event // by pid
	held      int
	unlinked  map[uint32]struct{}
	stats     Stats
}

// NewTree returns an empty tree.
func NewTree(o Options) *Tree {
	return &Tree{opt: o, members: map[uint32]*procState{}, foreign: map[uint32]finfo{}, fos: map[uint64]*rec{},
		pendStart: map[uint32][]Event{}, pendFile: map[uint32][]Event{}, unlinked: map[uint32]struct{}{}}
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
	case KindProcRundown:
		if m := t.members[ev.PID]; m != nil && !m.Exited {
			return
		}
		t.markForeign(ev)
	case KindProcStart:
		t.start(ev)
	case KindProcStop:
		if m := t.members[ev.PID]; m != nil {
			if !m.Exited {
				m.Exited, m.Stop, m.ExitCode = true, ev.Time, ev.ExitCode
			}
		} else if _, ok := t.foreign[ev.PID]; !ok && t.hasPending(ev.PID) {
			t.hold(&t.pendFile, ev.PID, ev) // its start is held: the stop replays after it
		}
	case KindFileCreate, KindFileCleanup, KindFileClose, KindFileRead, KindFileWrite, KindFileSetInfo, KindFileRename, KindFileDelete:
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
	t.members[ev.PID] = p
	files, kids := t.pendFile[ev.PID], t.pendStart[ev.PID]
	delete(t.pendFile, ev.PID)
	delete(t.pendStart, ev.PID)
	t.held -= len(files) + len(kids)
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
	for _, e := range kids {
		t.dispatch(e)
	}
}

func (t *Tree) hold(m *map[uint32][]Event, key uint32, ev Event) {
	if t.held >= t.opt.HeldCap {
		t.stats.HeldEvicted++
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

func (t *Tree) file(ev Event) {
	if ev.Kind == KindFileCreate {
		t.fileCreate(ev)
		return
	}
	if r := t.fos[ev.FileObject]; r != nil {
		t.applyFile(r, ev)
		return
	}
	if ev.Kind == KindFileCleanup || ev.Kind == KindFileClose {
		// A close of an object this tree never opened, or already finished,
		// is nothing; one behind a held create replays after it.
		if t.members[ev.PID] == nil && len(t.pendFile[ev.PID]) > 0 {
			t.hold(&t.pendFile, ev.PID, ev)
		}
		return
	}
	switch {
	case t.members[ev.PID] != nil:
		t.stats.OrphanFileOps++
	default:
		if _, ok := t.foreign[ev.PID]; ok {
			t.stats.ForeignEvents++
			return
		}
		t.hold(&t.pendFile, ev.PID, ev)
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
	if p == nil {
		if _, ok := t.foreign[ev.PID]; ok {
			t.stats.ForeignEvents++
			return
		}
		t.hold(&t.pendFile, ev.PID, ev)
		return
	}
	if old := t.fos[ev.FileObject]; old != nil {
		t.finalize(old) // its close was lost; the object address came round again
		delete(t.fos, ev.FileObject)
	}
	path, ok := ev.Path, true
	if t.opt.MapPath != nil {
		path, ok = t.opt.MapPath(ev.Path)
	}
	if !ok {
		t.stats.NonDiskOpens++
		t.fos[ev.FileObject] = &rec{skip: true}
		return
	}
	dir := ev.CreateOptions&1 != 0 // FILE_DIRECTORY_FILE
	w := destroysOrCreates(ev.CreateOptions, ev.New)
	t.fos[ev.FileObject] = &rec{p: p, path: path, first: ev.Time, dir: dir, wrote: w, read: !w && !dir}
}

func (t *Tree) applyFile(r *rec, ev Event) {
	if r.skip {
		if ev.Kind == KindFileCleanup || ev.Kind == KindFileClose {
			delete(t.fos, ev.FileObject)
		}
		return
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
		t.finalize(r)
		delete(t.fos, ev.FileObject)
	}
}

func (t *Tree) finalize(r *rec) {
	if r.skip || r.p == nil {
		return
	}
	i, ok := r.p.idx[r.path]
	if !ok {
		i = len(r.p.Opens)
		r.p.idx[r.path] = i
		r.p.Opens = append(r.p.Opens, Open{Path: r.path, First: r.first})
	}
	o := &r.p.Opens[i]
	o.Count++
	o.Read = o.Read || r.read || r.readEvent
	o.Wrote = o.Wrote || r.wrote
	o.Dir = o.Dir || r.dir
	o.Renamed = o.Renamed || r.renamed
	o.Deleted = o.Deleted || r.deleted
	if r.first < o.First {
		o.First = r.first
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
}

// Finish ends the trace: records still open are finalized and every held
// event is counted as unlinked.
func (t *Tree) Finish() Result {
	t.mu.Lock()
	defer t.mu.Unlock()
	for fo, r := range t.fos {
		t.finalize(r)
		delete(t.fos, fo)
	}
	t.sweep(true)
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
	return Result{Procs: out, Stats: s}
}
