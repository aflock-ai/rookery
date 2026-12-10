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
	"fmt"
	"os"
)

// ErrNoLiveSession is returned by Live when no open session of the store's
// agent is named.
var ErrNoLiveSession = errors.New("no live session of the enrolled agent is named by this process's environment")

// HarnessFromEnv names the harness session a process runs in: Claude Code's
// CLAUDE_CODE_SESSION_ID or Codex's CODEX_THREAD_ID. Both set means one
// harness started inside the other, and the inner one inherited the outer
// one's variable. The environment cannot say which is innermost, so the
// observed process ancestry decides: nearest names the adapter of the nearest
// ancestor process that is a known harness binary ("" when there is none),
// and that harness's own variable names the session. No harness ancestor, or
// a nearest harness with no session variable here (opencode), is refused:
// neither id is guessed. nearest is read only when both are set. Live then
// requires the chosen session to be a live record of the store's agent.
func HarnessFromEnv(getenv func(string) string, nearest func() (string, error)) (adapter, harness string, err error) {
	c, x := getenv("CLAUDE_CODE_SESSION_ID"), getenv("CODEX_THREAD_ID")
	switch {
	case c != "" && x != "":
		a, err := nearest()
		if err != nil {
			return "", "", fmt.Errorf("both CLAUDE_CODE_SESSION_ID and CODEX_THREAD_ID are set and the process ancestry could not be read: %w; name the session with --adapter and --harness-session", err)
		}
		switch a {
		case AdapterClaudeCode:
			return a, c, nil
		case AdapterCodex:
			return a, x, nil
		case "":
			return "", "", errors.New("both CLAUDE_CODE_SESSION_ID and CODEX_THREAD_ID are set and no ancestor process is a known harness; name the session with --adapter and --harness-session")
		}
		return "", "", fmt.Errorf("both CLAUDE_CODE_SESSION_ID and CODEX_THREAD_ID are set and the nearest harness ancestor is %s, whose session variable is not set; name the session with --adapter and --harness-session", a)
	case c != "":
		return AdapterClaudeCode, c, nil
	case x != "":
		return AdapterCodex, x, nil
	}
	return "", "", nil
}

// Live finds the open session this process runs in: harness's own when the
// process names a harness session, else the one envID (CILOCK_SESSION_ID)
// names. A harness session with no record has no live session: it is never
// resolved to the session that launched it. Only a session the store's agent
// minted is ever returned; the environment selects, it never credits. A
// session is live only once its transcript is attached and its first head
// recorded (Attach), and until it ends.
func (st Store) Live(envID, harness string) (string, Session, error) {
	if st.Agent == "" {
		return "", Session{}, ErrNoAgent
	}
	if harness != "" {
		s, err := st.Lookup(harness)
		switch {
		case err == nil && s.Agent != st.Agent:
			return "", Session{}, ErrOtherAgent
		case err == nil:
			return st.liveOnly(harness, s)
		case !errors.Is(err, os.ErrNotExist):
			return "", Session{}, err
		}
		return "", Session{}, ErrNoLiveSession
	}
	if envID != "" {
		h, s, err := st.Find(envID)
		switch {
		case err == nil && s.Agent == st.Agent:
			return st.liveOnly(h, s)
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return "", Session{}, err
		}
	}
	return "", Session{}, ErrNoLiveSession
}

func (st Store) liveOnly(harness string, s Session) (string, Session, error) {
	if s.Ended {
		return "", Session{}, ErrSessionEnded
	}
	if s.Log == nil {
		// A log kept in the older sidecar is this session's until a sync
		// carries it into the record.
		rec, err := st.path(harness)
		if err != nil {
			return "", Session{}, err
		}
		if l, err := sidecarLog(rec); err != nil {
			return "", Session{}, err
		} else if l == nil {
			return "", Session{}, ErrNoLiveSession
		}
	}
	return harness, s, nil
}
