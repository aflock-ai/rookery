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
	"crypto/sha1" //nolint:gosec // UUIDv5 is defined over SHA-1 (RFC 9562 §5.5); it names, it does not protect
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// The session id and its parent chain follow
// docs/design/planned/sessions-by-observation.md §1.2 and §1.4.

// NSAgentSession is the namespace of every agent session id. It never
// changes: another value would make every stored id fail recomputation.
const NSAgentSession = "ae3d75b7-c1b4-4926-9dd6-e41fe5ea6dc4"

// NoNode is the node of a session no registered node vouches for.
const NoNode = "none"

// MaxDepth is the deepest child session; a root is depth 0.
const MaxDepth = 4

// ErrNoAgent is returned for a mint with no signer: a session id is bound to
// the enrolled agent that signs it.
var ErrNoAgent = errors.New("no enrolled agent signs on this machine; a session is minted only for the agent")

// SessionID is UUIDv5(NSAgentSession, agent "\n" node "\n" startedAt "\n"
// nonce). Every input is in the record, so a verifier recomputes it, and an
// agent that copies another agent's id fails, since its own SPIFFE ID signed.
func SessionID(agent, node, startedAt, nonce string) string {
	ns, _ := hex.DecodeString(strings.ReplaceAll(NSAgentSession, "-", ""))
	h := sha1.New() //nolint:gosec // see the import
	h.Write(ns)
	h.Write([]byte(agent + "\n" + node + "\n" + startedAt + "\n" + nonce))
	b := h.Sum(nil)[:16]
	b[6] = 0x50 | (b[6] & 0x0f)
	b[8] = 0x80 | (b[8] & 0x3f)
	s := hex.EncodeToString(b)
	return s[0:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:32]
}

// checkMinted refuses a record that carries a nonce but whose id does not
// recompute, or whose parent and depth disagree. A session minted before the
// nonce existed has none and is read as it always was.
func checkMinted(s Session) error {
	if s.ID[14] == '7' && s.Agent == "" && s.Node == "" && s.StartedAt == "" && s.Nonce == "" && s.Parent == "" && s.Depth == 0 {
		return nil // a UUIDv7 session minted before §1.2: no inputs to recompute
	}
	if s.Nonce == "" || s.Agent == "" {
		return errors.New("it names no agent and nonce to recompute its id from")
	}
	if SessionID(s.Agent, s.Node, s.StartedAt, s.Nonce) != s.ID {
		return errors.New("its id does not recompute from its agent, node, start and nonce")
	}
	if s.Depth < 0 || s.Depth > MaxDepth || (s.Depth == 0) != (s.Parent == "") {
		return errors.New("its parent and depth disagree")
	}
	return nil
}

// ErrOtherAgent is returned for a harness session whose record another agent
// minted: signing for it would put this agent's signature on that agent's id.
var ErrOtherAgent = errors.New("this harness session's record was minted for another agent")

// mine refuses a record another agent minted. A UUIDv7 record names no agent
// and stays usable, as it was before §1.2.
func (st Store) mine(s Session) (Session, error) {
	if s.Agent != "" && s.Agent != st.Agent {
		return Session{}, ErrOtherAgent
	}
	return s, nil
}

// path is the record of harness, its store directory made and checked.
func (st Store) path(harness string) (string, error) {
	if !uuidRE.MatchString(harness) {
		return "", ErrHarnessID
	}
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(st.Dir); err != nil || !fi.IsDir() {
		return "", fmt.Errorf("session store %s is not a directory", st.Dir)
	}
	return filepath.Join(st.Dir, harness+".json"), nil
}
