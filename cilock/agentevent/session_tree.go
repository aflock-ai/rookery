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

package agentevent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// Hooks run asynchronously and race. Every change to the tree (a mint, a cap,
// a close, a reopen, an end signed) is made under one lock on the store, so a
// child is admitted only under a parent that is not closing. An end is two
// phases: Close marks the whole subtree closed at once, then each pending end
// is signed and recorded with EndSigned. A failed or interrupted end stays
// pending, and the next end of that session or an ancestor signs it.

// Started is what Start did.
type Started struct {
	Session Session
	// Minted is true only the first time the harness session is seen: the
	// one start that signs.
	Minted bool
	// Capped is true when the start was at the depth cap: Session is the
	// parent, which this harness does not own, so nothing may be signed for it
	// under this harness's id.
	Capped bool
	// Refused says why the inherited id was not taken as the parent, or "".
	Refused string
}

// ErrHarnessEnded is returned by Start for a harness session whose end
// arrived before any start minted its session: it ran and is gone.
var ErrHarnessEnded = errors.New("this harness session ended before its session was minted")

// Start finds or mints the session of harness. inherited is the
// CILOCK_SESSION_ID the process inherited, or "". It is the parent only when
// it names a different, open session of st.Agent; otherwise the start is a
// root and Refused says why. A start that would pass MaxDepth mints nothing
// and returns the parent, which this harness then does not own; that decision
// is kept, so the harness stays capped after the parent ends. A closed session
// stays closed; only Reopen, on an explicit resume, opens it.
func (st Store) Start(harness, inherited string) (got Started, err error) {
	path, err := st.path(harness)
	if err != nil {
		return Started{}, err
	}
	began := st.now() // before waiting for the lock
	err = st.locked(func() error {
		got, err = st.start(path, inherited, began, nil)
		return err
	})
	return got, err
}

func (st Store) start(path, inherited string, began time.Time, bind func(*Session) error) (Started, error) {
	if got, ok, err := st.known(path, began); ok || err != nil {
		return got, err
	}
	var parent *Session
	refused := ""
	if inherited != "" {
		p, why, err := st.admit(inherited)
		switch {
		case err != nil:
			return Started{}, err
		case why != "":
			refused = "CILOCK_SESSION_ID " + why + "; started a root session"
		case p.Depth >= MaxDepth:
			if err := st.link(marker(path, "capped"), []byte(p.ID)); err != nil && !errors.Is(err, os.ErrExist) {
				return Started{}, err
			}
			return Started{Session: p, Capped: true}, nil
		default:
			parent = &p
		}
	}
	s, minted, err := st.findOrMint(path, parent, bind)
	return Started{Session: s, Minted: minted, Refused: refused}, err
}

// known answers for a harness seen before: its own record, its end that came
// before any start, or its cap. ok is false when the harness is new.
func (st Store) known(path string, began time.Time) (Started, bool, error) {
	if s, err := readSession(path); err == nil {
		s, err := st.mine(s)
		return Started{Session: s}, true, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return Started{}, true, err
	}
	// An end that came before any start left the time it began: a start
	// that began before it is the late start of that ended harness session
	// and mints nothing; a later start (the harness resumed) begins afresh.
	// The marker stays: every later start is compared against it.
	if ended, ok, err := endedMarker(path); err != nil {
		return Started{}, true, err
	} else if ok && !began.After(ended) {
		return Started{}, true, ErrHarnessEnded
	}
	b, err := os.ReadFile(marker(path, "capped")) // #nosec G304 -- <store dir>/<validated UUID>.capped; Find checks its content
	if errors.Is(err, os.ErrNotExist) {
		return Started{}, false, nil
	} else if err != nil {
		return Started{}, true, err
	}
	_, p, err := st.Find(string(b))
	if err == nil {
		p, err = st.mine(p)
	}
	return Started{Session: p, Capped: true}, true, err
}

// admit checks inherited as a parent. why is "" when it may be one, else why
// it may not.
func (st Store) admit(inherited string) (Session, string, error) {
	all, err := st.all()
	if err != nil {
		return Session{}, "", err
	}
	byID := make(map[string]Session, len(all))
	for _, o := range all {
		byID[o.Session.ID] = o.Session
	}
	p, found := byID[inherited]
	switch {
	case !found:
		return Session{}, "names no session in the store", nil
	case p.Agent != st.Agent:
		return Session{}, "names another agent's session", nil
	case endedLine(byID, p):
		return Session{}, "names an ended session, or one under an ended session", nil
	}
	return p, "", nil
}

// endedLine reports whether s or any ancestor is ended. A close writes the
// top of the subtree first, so a close cut short still admits nothing under
// it.
func endedLine(byID map[string]Session, s Session) bool {
	for i := 0; i <= MaxDepth; i++ {
		if s.Ended {
			return true
		}
		p, ok := byID[s.Parent]
		if s.Parent == "" || !ok {
			return false
		}
		s = p
	}
	return false
}

// Find returns the session whose id is id and the harness session that owns
// it, or os.ErrNotExist.
func (st Store) Find(id string) (string, Session, error) {
	if !uuidRE.MatchString(id) {
		return "", Session{}, os.ErrNotExist
	}
	all, err := st.all()
	if err != nil {
		return "", Session{}, err
	}
	for _, o := range all {
		if o.Session.ID == id {
			return o.Harness, o.Session, nil
		}
	}
	return "", Session{}, os.ErrNotExist
}

// Resolve finds this process's session: the one envID (CILOCK_SESSION_ID)
// names when st.Agent minted it, else the one harness owns. ok is false when
// neither names one. The environment only selects; it never credits. A store
// with an Agent never resolves a record another agent minted.
func (st Store) Resolve(envID, harness string) (Session, bool) {
	if envID != "" && st.Agent != "" {
		_, s, err := st.Find(envID)
		if err == nil && s.Agent == st.Agent {
			return s, true
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return Session{}, false // the store could not be read: no answer, not a guess
		}
	}
	if s, err := st.Lookup(harness); err == nil && (st.Agent == "" || s.Agent == "" || s.Agent == st.Agent) {
		return s, true
	}
	return Session{}, false
}

// Lookup reads the session harness minted: os.ErrNotExist when it minted
// none, another error when the record cannot be read.
func (st Store) Lookup(harness string) (Session, error) {
	path, err := st.path(harness)
	if err != nil {
		return Session{}, err
	}
	return readSession(path)
}

// Reopen opens harness's closed session again: the harness resumed it, and
// its next end is signed anew. It signs nothing.
func (st Store) Reopen(harness string) error {
	now := time.Now
	if st.Now != nil {
		now = st.Now
	}
	return st.update(harness, func(s *Session) error {
		// A resume is a new opening whether or not the end before it has
		// arrived yet: an end still in flight for the earlier opening must
		// find a token it no longer matches.
		s.OpenedAt = now().UTC().Format(time.RFC3339Nano)
		if s.Ended {
			s.Ended, s.EndSigned = false, false
		}
		return nil
	})
}

// Owned is one stored session and the harness session that minted it.
type Owned struct {
	Harness string
	Session Session
}

// Close closes harness's session and every descendant at once, so no child
// is admitted under them from here on, and returns every end still to sign
// in that subtree, deepest first, the session last. A harness that minted no
// session (a start at the depth cap, or an end that beat its start) closes
// nothing, and its end is remembered so a late start mints nothing.
//
// openedAt is the OpenedAt of the opening the end is for, or "" when the end
// hook runs in order with the start hooks (registered synchronously). A
// non-empty openedAt that is not the session's current one is refused with
// ErrStaleEnd: the session was resumed after that end was sent.
func (st Store) Close(harness, openedAt string) (pending []Owned, err error) {
	path, err := st.path(harness)
	if err != nil {
		return nil, err
	}
	err = st.locked(func() error {
		pending, err = st.close(path, harness, openedAt, st.now())
		return err
	})
	return pending, err
}

func (st Store) close(path, harness, openedAt string, endedAt time.Time) ([]Owned, error) {
	return st.closeAt(path, harness, openedAt, endedAt)
}

// closeAt closes harness's session and its subtree at endedAt.
func (st Store) closeAt(path, harness, openedAt string, endedAt time.Time) (pending []Owned, err error) {
	self, err := readSession(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, st.closeUnminted(path, endedAt)
	} else if err != nil {
		return nil, err
	}
	if self, err = st.mine(self); err != nil {
		return nil, err
	}
	if openedAt != "" && openedAt != opened(self) {
		return nil, ErrStaleEnd
	}
	subtree, err := st.subtree(Owned{Harness: harness, Session: self})
	if err != nil {
		return nil, err
	}
	for _, o := range subtree {
		if err := st.endOne(&o, endedAt); err != nil {
			return nil, err
		}
		if !o.Session.EndSigned {
			pending = append(pending, o)
		}
	}
	sort.SliceStable(pending, func(i, j int) bool { return pending[i].Session.Depth > pending[j].Session.Depth })
	return pending, nil
}

// endOne records the end of o at endedAt. It reads no transcript itself:
// EndSynced advances the log first, and End closes it at the last head a
// start, sync, checkpoint or synced end recorded. An end of
// a session that already ended still moves EndedAt forward, never back, so a
// start that began before this end reopens nothing.
func (st Store) endOne(o *Owned, endedAt time.Time) error {
	later := laterStamp(o.Session.EndedAt, endedAt)
	if o.Session.Ended && later == o.Session.EndedAt {
		return nil
	}
	if !o.Session.Ended {
		o.Session.Closes++
	}
	o.Session.Ended, o.Session.EndedAt = true, later
	return st.write(filepath.Join(st.Dir, o.Harness+".json"), o.Session)
}

// openedAfter reports whether s's current opening began after t.
func openedAfter(s Session, t time.Time) bool {
	opening, err := time.Parse(time.RFC3339Nano, opened(s))
	return err == nil && opening.After(t)
}

// endedMarker is when the end recorded in path's .ended marker began: the
// time the marker holds, or, for a marker an older store wrote empty, its
// modification time. ok is false when there is no marker.
func endedMarker(path string) (time.Time, bool, error) {
	m := marker(path, "ended")
	b, err := os.ReadFile(m) // #nosec G304 -- <store dir>/<validated UUID>.ended
	if errors.Is(err, os.ErrNotExist) {
		return time.Time{}, false, nil
	} else if err != nil {
		return time.Time{}, false, err
	}
	if t, err := time.Parse(time.RFC3339Nano, string(b)); err == nil {
		return t, true, nil
	}
	fi, err := os.Stat(m)
	if err != nil {
		return time.Time{}, false, err
	}
	return fi.ModTime(), true, nil
}

// closeUnminted closes a harness that minted no session: a capped one owns
// nothing, and only its parent's agent may say so; any other is remembered as
// ended, so a late start mints nothing.
func (st Store) closeUnminted(path string, sent time.Time) error {
	b, err := os.ReadFile(marker(path, "capped")) // #nosec G304 -- <store dir>/<validated UUID>.capped; Find checks its content
	if err == nil {
		_, p, err := st.Find(string(b))
		if err == nil {
			_, err = st.mine(p)
		}
		return err
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// The marker holds when the end began, kept at the latest of the ends.
	stamp := sent.UTC().Format(time.RFC3339Nano)
	if b, err := os.ReadFile(marker(path, "ended")); err == nil { // #nosec G304 -- <store dir>/<validated UUID>.ended
		stamp = laterStamp(string(b), sent)
	}
	tmp, err := st.writeTemp([]byte(stamp))
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()        // #nosec G703 -- a temp file this store created in its own directory
	return os.Rename(tmp, marker(path, "ended")) // #nosec G703 -- <store dir>/<validated UUID>.ended
}

// subtree is root and every descendant of its agent, top-down.
func (st Store) subtree(root Owned) ([]Owned, error) {
	all, err := st.all()
	if err != nil {
		return nil, err
	}
	children := map[string][]Owned{}
	for _, o := range all {
		if o.Session.Parent != "" && o.Session.Agent == root.Session.Agent {
			children[o.Session.Parent] = append(children[o.Session.Parent], o)
		}
	}
	out := []Owned{root}
	for i := 0; i < len(out); i++ {
		out = append(out, children[out[i].Session.ID]...)
	}
	return out, nil
}

// End ends harness's session for an end hook that began at sent. Sessions
// are independent: the end closes this session only, and a child session ends
// with its own harness. An end that began before the session's current
// opening (a resume landed while it waited) is for the opening before and is
// refused with ErrStaleEnd.
func (st Store) End(harness string, sent time.Time) error {
	path, err := st.path(harness)
	if err != nil {
		return err
	}
	return st.locked(func() error {
		s, err := readSession(path)
		if errors.Is(err, os.ErrNotExist) {
			return st.closeUnminted(path, sent)
		} else if err != nil {
			return err
		}
		if s, err = st.mine(s); err != nil {
			return err
		}
		if openedAfter(s, sent) {
			return ErrStaleEnd
		}
		return st.endOne(&Owned{Harness: harness, Session: s}, sent)
	})
}

// ErrEndDeadline is returned by EndSynced when the transcript could not be
// read into the log before the deadline: the session is left open, never
// closed at a head that omits the final turn.
var ErrEndDeadline = errors.New("the transcript was not synced before the end's deadline; the session is left open")

// EndSynced is End that first reads the transcript's new lines into the log,
// so the closed head carries the final turn: the head and the end are one
// write of the record under the store lock. If the sync fails, or finishes
// after deadline, nothing is written and the session stays open (an end is
// optional, and a dangling session is valid). No pending checkpoint is taken:
// no collection is signed by an end, so the closed head is the log's head.
func (st Store) EndSynced(harness string, sent, deadline time.Time) error {
	path, err := st.path(harness)
	if err != nil {
		return err
	}
	return st.locked(func() error {
		s, err := readSession(path)
		if errors.Is(err, os.ErrNotExist) {
			return st.closeUnminted(path, sent)
		} else if err != nil {
			return err
		}
		if s, err = st.mine(s); err != nil {
			return err
		}
		if openedAfter(s, sent) {
			return ErrStaleEnd
		}
		if !s.Ended {
			if err := st.syncForEnd(harness, path, &s, deadline); err != nil {
				return err
			}
		}
		return st.endOne(&Owned{Harness: harness, Session: s}, sent)
	})
}

// syncForEnd advances open session s's log from its transcript, in memory,
// for the end's write; it fails, and the end writes nothing, when the read
// fails or finishes after deadline. A session with no transcript bound yet
// has no log to advance.
func (st Store) syncForEnd(harness, path string, s *Session, deadline time.Time) error {
	// An end that spent its budget waiting for the lock reads nothing under it.
	if st.now().After(deadline) {
		return ErrEndDeadline
	}
	var err error
	if s.Log == nil {
		if s.Log, err = sidecarLog(path); err != nil {
			return err
		}
	}
	if s.Log != nil {
		if _, err := st.advance(harness, s, false); err != nil {
			return fmt.Errorf("syncing the transcript before the end: %w; the session is left open", err)
		}
	}
	if st.now().After(deadline) {
		return ErrEndDeadline
	}
	return nil
}

// laterStamp is the later of the RFC 3339 stamp cur and t, as a stamp; a
// stamp that does not parse counts as earlier than any time.
func laterStamp(cur string, t time.Time) string {
	if c, err := time.Parse(time.RFC3339Nano, cur); err == nil && !t.After(c) {
		return cur
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// now is the store's clock.
func (st Store) now() time.Time {
	if st.Now != nil {
		return st.Now()
	}
	return time.Now()
}

// ErrStaleEnd is returned by Close for an end meant for an earlier opening
// of the session than the current one.
var ErrStaleEnd = errors.New("the end names an earlier opening of the session than the current one")

// opened is s's OpenedAt, or its StartedAt for a record kept before OpenedAt.
func opened(s Session) string {
	if s.OpenedAt != "" {
		return s.OpenedAt
	}
	return s.StartedAt
}

// ErrEndClaimed is returned by ClaimEnd and MarkEndSigned when another
// process holds that end, it is already signed, or the session was reopened
// since the close it was for.
var ErrEndClaimed = errors.New("another process is ending this session, or the close it was for is over")

// ClaimEnd takes the one right to sign the end of o, a pending end Close
// returned. release gives it back, signed or not, so a failed end stays
// pending for the next end to sign. The claim is a kernel lock, so a holder
// that dies releases it; one that dies after signing and before
// MarkEndSigned leaves the end to be signed again, twice rather than never.
func (st Store) ClaimEnd(o Owned) (release func(), err error) {
	path, err := st.path(o.Harness)
	if err != nil {
		return nil, err
	}
	release, err = lockSigning(path)
	if err != nil {
		return nil, err
	}
	s, err := readSession(path)
	if err == nil {
		s, err = st.mine(s)
	}
	if err == nil && (s.EndSigned || !s.Ended || s.Closes != o.Session.Closes) {
		err = ErrEndClaimed
	}
	if err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// ErrSessionEnded is returned by ClaimCheckpoint for a closed session: no
// checkpoint is signed for it after its end, until a resume reopens it.
var ErrSessionEnded = errors.New("the session has ended")

// ClaimCheckpoint takes harness's signing lock, the one ClaimEnd takes, for a
// checkpoint other than the end, and returns the session as it stands under
// the lock. A checkpoint signed under it is signed before any end of the
// session or not at all: a close that lands first makes it ErrSessionEnded,
// and an end waits for the lock. ErrEndClaimed means another signer holds it.
func (st Store) ClaimCheckpoint(harness string) (Session, func(), error) {
	path, err := st.path(harness)
	if err != nil {
		return Session{}, nil, err
	}
	release, err := lockSigning(path)
	if err != nil {
		return Session{}, nil, err
	}
	s, err := readSession(path)
	if err == nil {
		s, err = st.mine(s)
	}
	if err == nil && s.Ended {
		err = ErrSessionEnded
	}
	if err != nil {
		release()
		return Session{}, nil, err
	}
	return s, release, nil
}

// lockSigning takes the kernel lock beside path that every signature for the
// session is made under, or ErrEndClaimed when another process holds it.
func lockSigning(path string) (func(), error) {
	f, err := os.OpenFile(marker(path, "ending"), os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- <store dir>/<validated UUID>.ending
	if err != nil {
		return nil, err
	}
	held, err := auth.TryLockFile(f)
	if err != nil || !held {
		_ = f.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrEndClaimed
	}
	return func() {
		auth.UnlockFile(f)
		_ = f.Close()
	}, nil
}

// MarkStartSigned records that harness's start checkpoint was signed. Call it
// under the ClaimCheckpoint lock the start was signed under.
func (st Store) MarkStartSigned(harness string) error {
	return st.update(harness, func(s *Session) error {
		s.StartSigned = true
		return nil
	})
}

// MarkEndSigned records that o's end checkpoint was signed, for the close it
// was claimed for only.
func (st Store) MarkEndSigned(o Owned) error {
	return st.update(o.Harness, func(s *Session) error {
		if !s.Ended || s.Closes != o.Session.Closes {
			return ErrEndClaimed
		}
		s.EndSigned = true
		return nil
	})
}

// update changes harness's record under the lock; it refuses another agent's.
func (st Store) update(harness string, change func(*Session) error) error {
	path, err := st.path(harness)
	if err != nil {
		return err
	}
	return st.locked(func() error {
		s, err := readSession(path)
		if err != nil {
			return err
		}
		if s, err = st.mine(s); err != nil {
			return err
		}
		if err := change(&s); err != nil {
			return err
		}
		return st.write(path, s)
	})
}

// locked runs fn holding the store's lock.
func (st Store) locked(fn func() error) error {
	return auth.WithStoreLock(filepath.Join(st.Dir, "sessions"), fn)
}

// marker is the file beside a harness's record that holds one fact about it.
func marker(path, kind string) string { return strings.TrimSuffix(path, ".json") + "." + kind }

// write replaces path with s, whole or not at all.
func (st Store) write(path string, s Session) error {
	b, _ := json.Marshal(s)
	tmp, err := st.writeTemp(b)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	return os.Rename(tmp, path)
}

// link creates path holding b, failing with os.ErrExist when it is there.
func (st Store) link(path string, b []byte) error {
	tmp, err := st.writeTemp(b)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	return os.Link(tmp, path)
}

// all reads every session in the store. A malformed record is skipped; any
// other failure to read one fails the whole read, so a close never passes
// over a child it could not read.
func (st Store) all() ([]Owned, error) {
	entries, err := os.ReadDir(st.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var out []Owned
	for _, e := range entries {
		h, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok || !uuidRE.MatchString(h) {
			continue
		}
		s, err := readSession(filepath.Join(st.Dir, e.Name()))
		if errors.Is(err, ErrMalformed) {
			continue // names no agent or parent anyone can trust
		} else if err != nil {
			return nil, err
		}
		out = append(out, Owned{Harness: h, Session: s})
	}
	return out, nil
}
