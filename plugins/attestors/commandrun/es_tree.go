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
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// The Endpoint Security process tree, identity core only (fork, exec, exit).
// File events, hashing, the liveness barrier and the predicate diagnostics
// are later slices of #13428; nothing selects this backend yet.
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
	// PathsTruncated: exec images whose path the kernel cut.
	PathsTruncated uint64
	// InheritedRecordsOmitted: inherited images that did nothing observable.
	InheritedRecordsOmitted uint64
}

// esRecord is one image of one process; execd is false for the image a fork
// child inherited.
type esRecord struct {
	info  *ProcessInfo
	execd bool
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

	seq *esSeqTracker
	n   esCounters
}

// newESState starts a tree for one run; tracer is cilock's own audit token.
func newESState(tracer esToken) *esState {
	return &esState{tracer: tracer, byToken: make(map[esToken]*esProc, 256), seq: newESSeqTracker()}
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
	}
	// Other event kinds are a later slice's; until then they are ignored.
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
	delete(s.byToken, p.token)
	p.token = target
	s.byToken[target] = p
	info := &ProcessInfo{ProcessID: target.PID, ParentPID: p.records[0].info.ParentPID}
	if !s.addRecord(p, &esRecord{info: info, execd: true}) {
		return // still keyed, so its later events are not foreign; the cap refuses
	}
	path, _ := s.untruncated(ev.Target.Executable.Path, ev.Target.Executable.PathTruncated)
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
			case !r.execd && !esRecordActive(r.info) && (p != s.root || len(p.records) > 1):
				n.InheritedRecordsOmitted++
			case p == s.root:
				out = append(out, *r.info)
			default:
				rest = append(rest, *r.info)
			}
		}
	}
	sort.SliceStable(rest, func(i, j int) bool { return rest[i].ProcessID < rest[j].ProcessID })
	return append(out, rest...), n
}

// esRecordActive: the identity core fills none of these; the file-event
// slice does.
func esRecordActive(info *ProcessInfo) bool {
	return len(info.OpenedFiles) > 0 || len(info.UnhashedOpens) > 0 || info.FileOps != nil ||
		info.Network != nil || len(info.SyscallEvents) > 0
}
