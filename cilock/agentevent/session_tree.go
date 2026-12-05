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
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// Hooks run asynchronously and race. Every change to the session tree is
// made under one lock on the store, so whether a child is admitted is decided
// against the parent as it is at that moment (sessions-by-observation.md 1.4).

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

// Start finds or mints the session of harness. inherited is the
// CILOCK_SESSION_ID the process inherited, or "". It is the parent only when
// it names a different, open session of st.Agent; otherwise the start is a
// root and Refused says why. A start that would pass MaxDepth mints nothing
// and returns the parent, which this harness then does not own; that decision
// is kept, so the harness stays capped whatever its environment says later.
func (st Store) Start(harness, inherited string) (got Started, err error) {
	path, err := st.path(harness)
	if err != nil {
		return Started{}, err
	}
	err = st.locked(func() error {
		got, err = st.start(path, inherited)
		return err
	})
	return got, err
}

func (st Store) start(path, inherited string) (Started, error) {
	if s, err := readSession(path); err == nil {
		s, err := st.mine(s)
		return Started{Session: s}, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return Started{}, err
	}
	if b, err := os.ReadFile(marker(path, "capped")); err == nil { // #nosec G304 -- <store dir>/<validated UUID>.capped; Find checks its content
		_, p, err := st.Find(string(b))
		return Started{Session: p, Capped: true}, err
	}
	var parent *Session
	var refused string
	if inherited != "" {
		_, p, err := st.Find(inherited)
		switch {
		case errors.Is(err, os.ErrNotExist):
			refused = "names no session in the store"
		case err != nil:
			return Started{}, err
		case p.Agent != st.Agent:
			refused = "names another agent's session"
		case p.Ended:
			refused = "names an ended session"
		case p.Depth >= MaxDepth:
			if err := st.link(marker(path, "capped"), []byte(p.ID)); err != nil && !errors.Is(err, os.ErrExist) {
				return Started{}, err
			}
			return Started{Session: p, Capped: true}, nil
		default:
			parent = &p
		}
	}
	s, minted, err := st.findOrMint(path, parent)
	if refused != "" {
		refused = "CILOCK_SESSION_ID " + refused + "; started a root session"
	}
	return Started{Session: s, Minted: minted, Refused: refused}, err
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
		if _, s, err := st.Find(envID); err == nil && s.Agent == st.Agent {
			return s, true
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

// Owned is one stored session and the harness session that minted it.
type Owned struct {
	Harness string
	Session Session
}

// locked runs fn holding the store's lock.
func (st Store) locked(fn func() error) error {
	return auth.WithStoreLock(filepath.Join(st.Dir, "sessions"), fn)
}

// marker is the file beside a harness's record that holds one fact about it.
func marker(path, kind string) string { return strings.TrimSuffix(path, ".json") + "." + kind }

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
// other failure to read one fails the whole read, so no decision passes over
// a session it could not read.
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
