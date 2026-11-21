// Copyright 2026 TestifySec, Inc.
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

package commandrun

import (
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The Endpoint Security process tree: fork, exec and exit place processes,
// file mutation events are filed on the image that made them, and reads and
// execs become hash jobs bound to that image (es_hash.go). The liveness
// barrier and the predicate diagnostics are later slices of #13428; nothing
// selects this backend yet.
//
// A process is its audit token, never a bare pid. The tracer is cilock's
// exact token. The root is the first fork (or, when that fork was dropped,
// the first exec) whose parent is the tracer's token, whose child pid is the
// command's, and whose stream position is after the launch boundary: the
// launcher reads observed() once its readiness probe's exec is applied and
// before it starts the command, so every earlier tracer child on that pid is
// at or before it. No clock is read. Every fork by an in-tree token admits
// its child. A record is one image: a fork child's first record is the image
// it inherited, and every exec opens a new record. A token with no pid
// cannot be placed in or out of the tree, so it refuses the run.
//
// Residual: the boundary assumes one traced run per cilock process; a second
// run's children would be tracer children too.

// maxESPending bounds the messages held before noteRoot and maxESRecords the
// records. Hitting either refuses the run: what is dropped here already
// passed sequence tracking and would hide behind a zero drop count.
var (
	maxESPending = 1 << 16
	maxESRecords = 1 << 20
)

// esCounters are internal; the completeness slice maps them to diagnostics.
type esCounters struct {
	EventsObserved uint64
	ForksObserved  uint64
	ExecsObserved  uint64
	ExitsObserved  uint64
	// ForeignEvents: fork, exec and exit by processes outside the tree.
	ForeignEvents uint64
	// TokensMissing: an actor, fork child or exec target with no pid.
	TokensMissing uint64
	// PathsTruncated: events whose path the kernel cut, one per event.
	PathsTruncated uint64
	// UnixSocketConnects: in-tree unix-domain connects recorded. Inet
	// traffic is not observed by this backend at all.
	UnixSocketConnects uint64
	// MalformedEvents: in-tree file events that named no path.
	MalformedEvents uint64
	// InheritedRecordsOmitted: inherited images that did nothing observable.
	InheritedRecordsOmitted uint64
	// ReadOpens: in-tree read opens of regular files, each one a hash job.
	ReadOpens uint64
	// ReadsIdentityMismatched: reads whose path was another file by hash
	// time; ReadsChangedSinceOpen: reads whose file was rewritten in place.
	// Both are refused as unhashed opens.
	ReadsIdentityMismatched uint64
	ReadsChangedSinceOpen   uint64
	// ImagesUnhashed: exec images that could not be hashed; ImagesReplaced:
	// exec images whose path was another file, or rewritten, by hash time.
	// Neither gets a digest.
	ImagesUnhashed uint64
	ImagesReplaced uint64
	// UnreadEvents: events of a kind this backend does not decode. The
	// stream carries only kinds the collector subscribed to, so one is a
	// subscription this state machine cannot account for, and it refuses.
	UnreadEvents uint64
	// PostExecCloses: closes filed on the image before an exec. The kernel
	// closes close-on-exec descriptors after NOTIFY_EXEC, under the pre-exec
	// audit token (measured: cargo, macOS 27.2).
	PostExecCloses uint64
	// ReadsBuildWritten: unhashed reads of a vnode the build created and
	// wrote first, given the build-written reason.
	ReadsBuildWritten uint64
	// ClonesNotFiles: clones and copies whose source is not a regular file
	// (uv clones whole package directories). The event names no file; reads
	// under the destination are recorded as they happen.
	ClonesNotFiles uint64
	// XPCConnects: in-tree XPC connects, by service name. The service runs
	// outside the subtree, so what it does is not in the trace.
	XPCConnects map[string]uint64
}

// esRecord is one image of one process; execd is false for the image a fork
// child inherited.
type esRecord struct {
	info  *ProcessInfo
	execd bool
	// writes dedups FileOps.Writes per path, as the Linux recorders do.
	writes map[string]bool
	// reads holds each read's hashed result by path until build settles it;
	// read is set by the open itself, so an image whose hash has not landed
	// still did something observable.
	reads map[string][]esReadObs
	read  bool
}

// esProc is one incarnation: admitted by a fork (or the root's exec),
// re-keyed by every exec, retired by exit.
type esProc struct {
	token   esToken
	records []*esRecord
}

func (p *esProc) current() *esRecord { return p.records[len(p.records)-1] }

type esPending struct {
	m   *esMessage
	pos uint64
}

type esState struct {
	mu sync.Mutex

	tracer    esToken
	rootPid   int
	boundary  uint64
	rootKnown bool

	pending         []esPending
	pendingOverflow bool

	// pos is the stream position: messages applied or held so far.
	pos     uint64
	byToken map[esToken]*esProc
	procs   []*esProc
	root    *esProc
	nrec    int
	capHit  bool

	// preExec maps a token an exec retired to the image it named, for the
	// closes the kernel delivers under it after the exec. A token is never
	// reused (pidversion moves on every fork and exec), so an entry can only
	// ever match that image's own descriptors.
	preExec map[esToken]*esRecord

	// born and written are the vnodes an in-tree process created and was
	// seen writing, so far in the stream. A read of a vnode in both, made
	// after both, read bytes the build wrote (esHashJob.buildWritten).
	born, written map[esVnode]bool

	seq *esSeqTracker
	n   esCounters

	// jobs are hash jobs made since the last takeJobs; readSeq orders reads.
	jobs    []esHashJob
	readSeq uint64
}

// newESState starts a tree for one run; tracer is cilock's own audit token.
func newESState(tracer esToken) *esState {
	return &esState{tracer: tracer, byToken: make(map[esToken]*esProc, 256),
		preExec: make(map[esToken]*esRecord), born: make(map[esVnode]bool), written: make(map[esVnode]bool),
		seq: newESSeqTracker()}
}

// takeJobs hands over the hash jobs made since the last call, in stream
// order, for a hasher to run outside the state's lock.
func (s *esState) takeJobs() []esHashJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs := s.jobs
	s.jobs = nil
	return jobs
}

// observed is the stream position, the launch boundary noteRoot takes.
func (s *esState) observed() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pos
}

// noteRoot announces the command's pid and the launch boundary, and replays
// what arrived before it, each message at the position it arrived.
func (s *esState) noteRoot(rootPid int, boundary uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rootPid, s.boundary, s.rootKnown = rootPid, boundary, true
	pending := s.pending
	s.pending = nil
	for _, pm := range pending {
		s.applyLocked(pm.m, pm.pos)
	}
}

// apply feeds one message. Every message's sequence numbers are observed: a
// drop is a drop whoever the lost event was for.
func (s *esState) apply(m *esMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seq.observe(m)
	s.pos++
	s.n.EventsObserved++
	if !s.rootKnown {
		if len(s.pending) >= maxESPending {
			s.pendingOverflow = true
			return
		}
		s.pending = append(s.pending, esPending{m: m, pos: s.pos})
		return
	}
	s.applyLocked(m, s.pos)
}

// isRootEdge reports whether the process parent created as childPid at
// stream position pos is the command cilock launched.
func (s *esState) isRootEdge(parent esToken, childPid int, pos uint64) bool {
	return s.root == nil && parent == s.tracer && childPid == s.rootPid && pos > s.boundary
}

func (s *esState) applyLocked(m *esMessage, pos uint64) {
	actor := m.Process.AuditToken.token()
	if !actor.valid() {
		s.n.TokensMissing++
		return
	}
	// Every process token the event carries is checked before the event is
	// placed in or out of the tree: a fork child or exec target with no pid
	// could be the command's, so it is never filed as foreign.
	var created esToken
	switch {
	case m.Event.Fork != nil:
		created = m.Event.Fork.Child.AuditToken.token()
	case m.Event.Exec != nil:
		created = m.Event.Exec.Target.AuditToken.token()
	}
	if (m.Event.Fork != nil || m.Event.Exec != nil) && !created.valid() {
		s.n.TokensMissing++
		return
	}
	p := s.byToken[actor]
	switch {
	case m.Event.Fork != nil:
		s.n.ForksObserved++
		switch {
		case p != nil:
			s.admit(created, actor.PID, p.current().info)
		case s.isRootEdge(actor, created.PID, pos):
			s.root = s.admit(created, actor.PID, nil)
		default:
			s.n.ForeignEvents++
		}
	case m.Event.Exec != nil:
		s.n.ExecsObserved++
		if p == nil && s.isRootEdge(m.Process.ParentAuditToken.token(), actor.PID, pos) {
			// The root's fork was dropped; its exec names the same edge.
			p = s.admit(actor, s.tracer.PID, nil)
			s.root = p
		}
		if p == nil {
			s.n.ForeignEvents++
			return
		}
		s.recordExec(p, created, m)
	case m.Event.Exit != nil:
		s.n.ExitsObserved++
		if p == nil {
			s.n.ForeignEvents++
			return
		}
		p.current().info.ExitCode = esExitCode(m.Event.Exit.Stat)
		delete(s.byToken, actor)
	case m.kind() == "":
		// A subscribed kind this backend cannot read. Dropping it would
		// let a clone or a write vanish from the record, so it refuses.
		s.n.UnreadEvents++
	case p == nil && m.Event.Close != nil && s.preExec[actor] != nil:
		s.n.PostExecCloses++
		s.recordFileEvent(s.preExec[actor], m)
	case p == nil:
		s.n.ForeignEvents++
	default:
		s.recordFileEvent(p.current(), m)
	}
}

// BSD open flags as es_event_open_t.fflag carries them (sys/fcntl.h FFLAGS).
const (
	esFREAD  = 0x0001
	esFWRITE = 0x0002
	esOCREAT = 0x0200
	esOTRUNC = 0x0400
)

// esOpenGrantsWrite is the Linux backends' write-intent rule (openGrantsWrite)
// in FFLAGS form: write access, or O_CREAT or O_TRUNC in any mode. Read-write
// alone counts, because a shared writable mapping changes the file with no
// write call, and the open is then the only trace of it.
func esOpenGrantsWrite(fflag int) bool { return fflag&(esFWRITE|esOCREAT|esOTRUNC) != 0 }

// recordFileEvent files an in-tree file event on the image that made it.
// Writes are paths the build may have produced (hashed at the end of the run
// by a later slice); renames and unlinks are mutations; a unix-domain
// connect is recorded beside the counter. Only regular files are writes: a
// terminal, /dev/null or a directory is not an output. Every path goes
// through untruncated, and an event whose path is cut counts once.
func (s *esState) recordFileEvent(r *esRecord, m *esMessage) {
	ev := &m.Event
	switch {
	case ev.Open != nil:
		f := &ev.Open.File
		if esOpenGrantsWrite(ev.Open.FFlag) && f.regular() {
			s.recordWrite(r, f.Path, f.PathTruncated, m.Time)
		}
		if ev.Open.FFlag&esFREAD != 0 && f.regular() {
			s.queueRead(r, f)
		}
	case ev.Close != nil:
		f := &ev.Close.Target
		// A writable mapping is a write the modified flag can miss (ld writes
		// its output through mmap).
		if (ev.Close.Modified || ev.Close.WasMappedWritable) && f.regular() {
			s.recordWrite(r, f.Path, f.PathTruncated, m.Time)
			s.noteWritten(f)
		}
	case ev.Create != nil:
		if path, truncated, regular := ev.Create.Destination.path(); regular || truncated || path == "" {
			s.recordWrite(r, path, truncated, m.Time)
		}
		s.noteBorn(ev.Create.Destination)
	case ev.Link != nil:
		// A new name for existing bytes is a path the build produced, when
		// those bytes are a regular file: the link's type is its source's.
		// Its bytes reach that path with no open, so they are read there:
		// a dependency linked into an output is an input.
		if ev.Link.Source.regular() {
			path := esJoin(ev.Link.TargetDir.Path, ev.Link.TargetFilename)
			s.recordWrite(r, path, ev.Link.TargetDir.PathTruncated, m.Time)
			if path != "" && !ev.Link.TargetDir.PathTruncated { // a cut name is counted once, by recordWrite
				s.queueRead(r, &esFile{Path: path, Stat: ev.Link.Source.Stat})
			}
		}
	case ev.Truncate != nil:
		if f := &ev.Truncate.Target; f.regular() {
			s.recordWrite(r, f.Path, f.PathTruncated, m.Time)
			s.noteWritten(f)
		}
	case ev.Write != nil:
		if f := &ev.Write.Target; f.regular() {
			s.recordWrite(r, f.Path, f.PathTruncated, m.Time)
			s.noteWritten(f)
		}
	case ev.Clone != nil:
		c := ev.Clone
		s.recordCopy(r, &c.Source, esJoin(c.TargetDir.Path, c.TargetName), c.TargetDir.PathTruncated, m.Time)
	case ev.Copyfile != nil:
		c := ev.Copyfile
		dst, truncated := esJoin(c.TargetDir.Path, c.TargetName), c.TargetDir.PathTruncated
		if c.TargetFile != nil && c.TargetFile.Path != "" {
			dst, truncated = c.TargetFile.Path, c.TargetFile.PathTruncated
		}
		s.recordCopy(r, &c.Source, dst, truncated, m.Time)
	case ev.Exchangedata != nil:
		// Each file now holds the other's bytes: both were written, and
		// both sets of bytes are inputs no open named, so each file is read
		// as it is now (the pair of contents is the pair from before).
		for _, f := range []*esFile{&ev.Exchangedata.File1, &ev.Exchangedata.File2} {
			if f.regular() {
				s.recordWrite(r, f.Path, f.PathTruncated, m.Time)
				s.queueForeignRead(r, f)
				s.noteWritten(f)
			}
		}
	case ev.XPCConnect != nil:
		if s.n.XPCConnects == nil {
			s.n.XPCConnects = make(map[string]uint64)
		}
		s.n.XPCConnects[ev.XPCConnect.ServiceName]++
	case ev.Rename != nil:
		src := ev.Rename.Source
		dst, dstTruncated, _ := ev.Rename.Destination.path()
		if src.PathTruncated || dstTruncated {
			// One event, one count: either end being wrong makes the
			// whole rename unusable.
			s.n.PathsTruncated++
			return
		}
		if !filepath.IsAbs(src.Path) || !filepath.IsAbs(dst) {
			s.n.MalformedEvents++
			return
		}
		fo := esFileOps(r.info)
		fo.Renames = append(fo.Renames, FileRename{OldPath: src.Path, NewPath: dst, Timestamp: m.Time})
		// The moved file's bytes now sit at dst with no open: a dependency
		// moved into an output is an input, so it is read there.
		if src.regular() {
			s.queueRead(r, &esFile{Path: dst, Stat: src.Stat})
		}
	case ev.Unlink != nil:
		if path, ok := s.namedPath(ev.Unlink.Target.Path, ev.Unlink.Target.PathTruncated); ok {
			fo := esFileOps(r.info)
			fo.Deletes = append(fo.Deletes, FileDelete{Path: path, Timestamp: m.Time})
		}
	case ev.UIPCConnect != nil:
		path, ok := s.namedPath(ev.UIPCConnect.File.Path, ev.UIPCConnect.File.PathTruncated)
		if !ok {
			return
		}
		s.n.UnixSocketConnects++
		if r.info.Network == nil {
			r.info.Network = &NetworkActivity{}
		}
		r.info.Network.Connections = append(r.info.Network.Connections, NetworkConnection{
			Syscall: "connect", Family: "AF_UNIX", Address: path, FD: FDNotObservable, Timestamp: m.Time,
		})
	}
}

// queueRead makes a read open of a regular file a hash job for the image
// that opened it. A read-write open is both a write and a read.
func (s *esState) queueRead(r *esRecord, f *esFile) {
	path, ok := s.namedPath(f.Path, f.PathTruncated)
	if !ok {
		return
	}
	s.n.ReadOpens++
	s.readSeq++
	r.read = true
	job := esHashJob{kind: esHashRead, path: path, rec: r, seq: s.readSeq}
	esJobFromStat(&job, f.Stat)
	if v, ok := esVnodeOf(f); ok {
		job.buildWritten = s.born[v] && s.written[v]
	}
	s.jobs = append(s.jobs, job)
}

// queueForeignRead queues a read of bytes the build did not write: the
// contents exchangedata swapped in came from the other file, so a credit the
// vnode earned before the swap does not carry to them, whatever the ledger
// already holds for it.
func (s *esState) queueForeignRead(r *esRecord, f *esFile) {
	n := len(s.jobs)
	s.queueRead(r, f)
	for i := n; i < len(s.jobs); i++ {
		s.jobs[i].buildWritten = false
	}
}

// esVnode is a file's identity on this Mac: APFS assigns inode numbers from a
// per-volume counter and does not hand a freed one out again, so (dev, ino)
// names one file for the life of a run.
type esVnode struct {
	dev int64
	ino uint64
}

func esVnodeOf(f *esFile) (esVnode, bool) {
	if f == nil || f.Stat == nil || f.Stat.Ino == 0 {
		return esVnode{}, false
	}
	return esVnode{f.Stat.Dev, f.Stat.Ino}, true
}

// noteBorn records a regular file an in-tree process created. Only the
// existing-file form carries the new vnode's identity; a new-path create
// names a directory and a name, so it credits nothing.
func (s *esState) noteBorn(d *esDestination) {
	if d == nil || d.ExistingFile == nil || !d.ExistingFile.regular() {
		return
	}
	if v, ok := esVnodeOf(d.ExistingFile); ok {
		s.born[v] = true
	}
}

// noteWritten records a write an in-tree process was seen making: a modified
// or mapped-writable close, a write, a truncate, an exchangedata. An open
// for writing is intent, not a write, and credits nothing.
func (s *esState) noteWritten(f *esFile) {
	if v, ok := esVnodeOf(f); ok {
		s.written[v] = true
	}
}

// recordHash files a hasher's result on the record the job was made for.
//
// The event named the vnode the tracee opened, and its size and ctime then;
// the hasher resolved the path again later. A digest of another inode is of
// a replacement, and one whose size or ctime moved is of an in-place
// rewrite. Neither is what the tracee read, so both are refused as unhashed
// opens, even when another read of the path was hashed. A digest the event
// cannot bind (no inode, or no ctime) is kept as suspect, so it is never
// read as a bound material. A read that could not be hashed at all is a gap.
func (s *esState) recordHash(job esHashJob, res esHashResult) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := job.rec
	if r == nil {
		return
	}
	if job.kind == esHashExec {
		s.recordExecHash(r, job, res)
		return
	}
	if res.Digest != nil {
		switch {
		case job.ino != 0 && !res.IdentityMatched:
			s.n.ReadsIdentityMismatched++
			s.readGap(job, "the file at the path is not the inode the kernel reported for the open; "+
				"it was replaced between the open and the hash, so its digest is not what the tracee read")
			return
		case res.ChangedSinceOpen:
			s.n.ReadsChangedSinceOpen++
			s.readGap(job, "the file changed after the open (its size or ctime differ from what the "+
				"open event carried); it was rewritten in place before the hash, so its digest is not what the tracee read")
			return
		case job.ino == 0 && res.Status == esHashStable:
			res.Status = esHashSuspect
			res.Reason = "the open event carried no vnode identity, so the bytes hashed are not bound to the vnode opened"
		case !res.ContentChecked && res.Status == esHashStable:
			res.Status = esHashSuspect
			res.Reason = "the open event carried no ctime, so the bytes hashed cannot be shown to be the bytes the tracee read"
		}
	}
	switch res.Status {
	case esHashStable, esHashSuspect:
		if res.Digest == nil {
			s.readGap(job, "the hasher returned no digest")
			return
		}
		if r.reads == nil {
			r.reads = make(map[string][]esReadObs)
		}
		r.reads[job.path] = append(r.reads[job.path], esReadObs{
			seq: job.seq, digest: res.Digest, suspect: res.Status == esHashSuspect, reason: res.Reason,
		})
	case esHashNonRegular:
		if job.regular {
			s.n.ReadsIdentityMismatched++
			s.readGap(job, "the open event named a regular file, but by the hash the path was not a "+
				"regular file; it was replaced, so what the tracee read is not in the trace")
		}
	default:
		s.readGap(job, res.Reason)
	}
}

// recordExecHash binds the exec image's digest under the label it earns. The
// event's stat is the kernel's identity of the exec target: a digest of
// another inode, or of a file rewritten since, is of bytes that did not run,
// so the record keeps the path with no digest rather than another file's.
func (s *esState) recordExecHash(r *esRecord, job esHashJob, res esHashResult) {
	switch {
	case res.Digest == nil || (res.Status != esHashStable && res.Status != esHashSuspect):
		s.n.ImagesUnhashed++
		return
	case job.ino != 0 && !res.IdentityMatched, res.ChangedSinceOpen:
		s.n.ImagesReplaced++
		return
	}
	r.info.setProgram(job.path, res.Digest)
	downgrade := ExeDigestDowngradeNotKernelBound
	if job.ino != 0 {
		// Bound to the inode the kernel exec'd, but nothing kept the bytes
		// write-protected across the measurement.
		downgrade = ExeDigestDowngradeUnprotected
	}
	r.info.setExeDigest(res.Digest, ExeDigestSourcePathHash, downgrade, execImage{})
}

// readGap records a read the hasher could not bind to the bytes the event
// saw. When the trace saw an in-tree process create that vnode and write it
// before the read (job.buildWritten), the bytes read were the build's own
// derived data and the inputs behind them are in the read set: the reason
// gains the build-written prefix, which countUnhashedOpens counts apart from
// opens-unhashed, as the Linux born ledger's credit is (writer_verdict.go).
// The descendants client sees no writer outside the subtree, so, as with
// products-outsider-unguarded, an outside process writing the same file
// between the build's write and its read is not excluded.
func (s *esState) readGap(job esHashJob, reason string) {
	if job.buildWritten {
		s.n.ReadsBuildWritten++
		reason = reasonBuildWritten + ": " + reason
	}
	esAddReadGap(job.rec.info, job.path, reason)
}

// esAddReadGap records a read whose content is not in the trace. It does not
// defer to an earlier digest of the same path: that digest is of another
// read. Entries are de-duplicated on path and reason.
func esAddReadGap(info *ProcessInfo, path, reason string) {
	for _, u := range info.UnhashedOpens {
		if u.Path == path && u.Reason == reason {
			return
		}
	}
	info.UnhashedOpens = append(info.UnhashedOpens, UnhashedOpen{Path: path, Reason: reason})
}

// settled returns a copy of r's process record with its reads settled: per
// path the material is the earliest stable read in stream order (else the
// earliest suspect one), each suspect read carries an event, and stable
// reads that disagree with the material add one mutation event. Paths and
// gaps come out sorted, so nothing depends on the order hashes finished in.
// r is not changed, so build can run again after more results land.
func (r *esRecord) settled() ProcessInfo {
	out := *r.info
	out.UnhashedOpens = slices.Clone(r.info.UnhashedOpens)
	sort.SliceStable(out.UnhashedOpens, func(i, j int) bool {
		a, b := out.UnhashedOpens[i], out.UnhashedOpens[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Reason < b.Reason
	})
	if len(r.reads) == 0 {
		return out
	}
	out.OpenedFiles = maps.Clone(r.info.OpenedFiles)
	if out.OpenedFiles == nil {
		out.OpenedFiles = make(map[string]cryptoutil.DigestSet, len(r.reads))
	}
	out.SyscallEvents = slices.Clone(r.info.SyscallEvents)
	for _, path := range slices.Sorted(maps.Keys(r.reads)) {
		obs := slices.Clone(r.reads[path])
		sort.Slice(obs, func(i, j int) bool { return obs[i].seq < obs[j].seq })
		chosen := obs[0]
		for _, o := range obs {
			if !o.suspect {
				chosen = o
				break
			}
		}
		out.OpenedFiles[path] = chosen.digest
		mutated := false
		for _, o := range obs {
			if o.suspect {
				out.SyscallEvents = append(out.SyscallEvents, SyscallEvent{
					Syscall: "open",
					Detail:  fmt.Sprintf("TOCTOU-suspect: %s (path=%s)", o.reason, path),
					Path:    path,
				})
				continue
			}
			mutated = mutated || !esDigestSetsEqual(o.digest, chosen.digest)
		}
		if mutated {
			out.SyscallEvents = append(out.SyscallEvents, SyscallEvent{
				Syscall: "open",
				Detail:  fmt.Sprintf("TOCTOU-mutation: same path, different digest on another open (path=%s)", path),
				Path:    path,
			})
		}
	}
	return out
}

// namedPath is untruncated for a path an event must carry: a cut path is
// counted as truncated, an empty or relative one (its location unknown) as
// malformed, and neither is recorded.
func (s *esState) namedPath(path string, truncated bool) (string, bool) {
	path, ok := s.untruncated(path, truncated)
	if ok && !filepath.IsAbs(path) {
		s.n.MalformedEvents++
		return "", false
	}
	return path, ok
}

// recordCopy files a clone or a copyfile: the destination is a write, and the
// source is a read, because the destination's bytes are the source's and the
// source (a cache entry, an earlier output) is where they came from. A
// source that is not a regular file is counted and names nothing.
func (s *esState) recordCopy(r *esRecord, src *esFile, dst string, dstTruncated bool, ts string) {
	if !src.regular() {
		s.n.ClonesNotFiles++
		return
	}
	s.recordWrite(r, dst, dstTruncated, ts)
	s.queueRead(r, src)
}

// recordWrite records path as written by the image, once per image.
func (s *esState) recordWrite(r *esRecord, path string, truncated bool, ts string) {
	path, ok := s.namedPath(path, truncated)
	if !ok || r.writes[path] {
		return
	}
	if r.writes == nil {
		r.writes = make(map[string]bool)
	}
	r.writes[path] = true
	fo := esFileOps(r.info)
	fo.Writes = append(fo.Writes, FileWrite{Path: path, Timestamp: ts})
}

func esFileOps(info *ProcessInfo) *FileActivity {
	if info.FileOps == nil {
		info.FileOps = &FileActivity{}
	}
	return info.FileOps
}

// admit creates an incarnation under tok whose first record is the image it
// inherited (from; nil for the root, whose inherited image is cilock's).
func (s *esState) admit(tok esToken, parentPid int, from *ProcessInfo) *esProc {
	p := &esProc{token: tok}
	info := &ProcessInfo{ProcessID: tok.PID, ParentPID: parentPid}
	if from != nil {
		info.setProgram(from.Program, nil)
		info.Comm, info.Cmdline = from.Comm, from.Cmdline
	}
	if !s.addRecord(p, &esRecord{info: info}) {
		return nil
	}
	s.byToken[tok] = p
	s.procs = append(s.procs, p)
	return p
}

func (s *esState) addRecord(p *esProc, r *esRecord) bool {
	if s.nrec >= maxESRecords {
		s.capHit = true
		return false
	}
	s.nrec++
	p.records = append(p.records, r)
	return true
}

// recordExec re-keys the incarnation to the post-exec token and opens a
// record for the new image. NOTIFY_EXEC means the exec succeeded, so the
// event's Outcome stays empty, as on Linux.
func (s *esState) recordExec(p *esProc, target esToken, m *esMessage) {
	ev := m.Event.Exec
	s.preExec[p.token] = p.current()
	delete(s.byToken, p.token)
	p.token = target
	s.byToken[target] = p
	info := &ProcessInfo{ProcessID: target.PID, ParentPID: p.records[0].info.ParentPID}
	if !s.addRecord(p, &esRecord{info: info, execd: true}) {
		return // still keyed, so its later events are not foreign; the cap refuses
	}
	// The exec is recorded whatever its path (it ran, with its argv); a cut,
	// empty or relative image path is counted and left out.
	path, ok := s.namedPath(ev.Target.Executable.Path, ev.Target.Executable.PathTruncated)
	if !ok {
		path = ""
	}
	if path != "" {
		// The exec image, bound to this record; the event's stat is the
		// kernel's identity of the file it exec'd.
		job := esHashJob{kind: esHashExec, path: path, rec: p.current()}
		esJobFromStat(&job, ev.Target.Executable.Stat)
		s.jobs = append(s.jobs, job)
	}
	if path != "" {
		info.Comm = esComm(path)
	}
	info.Cmdline = procCmdline(strings.Join(ev.Args, "\x00"))
	info.setProgram(path, nil)
	info.SyscallEvents = append(info.SyscallEvents, SyscallEvent{
		Syscall:   "execve",
		Path:      path,
		Detail:    "endpoint-security notify_exec",
		Timestamp: m.Time,
	})
}

// untruncated passes a path through only when the kernel did not cut it; a
// cut path names another file or none. Every recorded path goes through it.
func (s *esState) untruncated(path string, truncated bool) (string, bool) {
	if truncated {
		s.n.PathsTruncated++
		return "", false
	}
	return path, true
}

// esComm is p_comm: the image's basename cut to MAXCOMLEN (16).
func esComm(path string) string {
	base := filepath.Base(path)
	if len(base) > 16 {
		base = base[:16]
	}
	return base
}

// esExitCode decodes a wait status as the shell does: status, or 128+signal.
func esExitCode(stat int) int {
	if stat&0x7f == 0 {
		return (stat >> 8) & 0xff
	}
	return 128 + stat&0x7f
}

// refusal says why the tree cannot be signed as complete, or nil.
func (s *esState) refusal() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.rootKnown:
		return notAttestable("macOS Endpoint Security tracing: the traced command's pid was never announced, " +
			"so no process could be placed in its tree; this run is not attestable")
	case s.pendingOverflow:
		return notAttestablef("macOS Endpoint Security tracing: more than %d events arrived before the traced "+
			"command's pid was known and the excess was not kept; the front of the tree is incomplete, so this "+
			"run is not attestable", maxESPending)
	case s.capHit:
		return notAttestablef("macOS Endpoint Security tracing: the tree exceeded %d process records and later "+
			"ones were not recorded; a truncated tree must not read as complete, so this run is not attestable",
			maxESRecords)
	case s.n.TokensMissing > 0:
		return notAttestablef("macOS Endpoint Security tracing: %d event(s) named a process with no pid in its "+
			"audit token; such a process cannot be placed in or out of the command's tree, so this run is not "+
			"attestable", s.n.TokensMissing)
	case s.n.UnreadEvents > 0:
		return notAttestablef("macOS Endpoint Security tracing: %d event(s) were of a kind this cilock does not "+
			"read; what they did to the build's files is not in the record, so this run is not attestable",
			s.n.UnreadEvents)
	case s.root == nil:
		return notAttestable("macOS Endpoint Security tracing: no fork or exec in the event stream created the " +
			"traced command from cilock after the launch boundary, so the tree has no root; this run is not " +
			"attestable")
	}
	return nil
}

// build emits the root's records first, then the rest by pid, each
// process's images in the order they ran. An inherited image that did
// nothing observable is omitted, unless it is the root's only record.
func (s *esState) build() ([]ProcessInfo, esCounters) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.n
	var out, rest []ProcessInfo
	for _, p := range s.procs {
		for _, r := range p.records {
			switch {
			case !r.execd && !esRecordActive(r) && (p != s.root || len(p.records) > 1):
				n.InheritedRecordsOmitted++
			case p == s.root:
				out = append(out, r.settled())
			default:
				rest = append(rest, r.settled())
			}
		}
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].ProcessID < rest[j].ProcessID })
	return append(out, rest...), n
}

// esRecordActive reports whether an image did anything observable, so an
// inherited image that read, wrote or connected is kept.
func esRecordActive(r *esRecord) bool {
	info := r.info
	return r.read || len(info.OpenedFiles) > 0 || len(info.UnhashedOpens) > 0 || info.FileOps != nil ||
		info.Network != nil || len(info.SyscallEvents) > 0
}
