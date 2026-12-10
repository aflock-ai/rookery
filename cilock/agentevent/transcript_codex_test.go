// jade:ring local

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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The fixtures are one real Codex 0.169 session, recorded 2026-12-10 with
// `codex exec` and SessionStart/SessionEnd hooks that saved their stdin:
// testdata/codex-hook-start.json and codex-hook-end.json are those payloads,
// and testdata/codex-rollout.jsonl is the rollout the payloads name, every
// line kept, scrubbed by allowlist: only record and payload types, roles, ids,
// timestamps and the prompt survive; every other key, string and number is
// replaced. The payloads have the home directory rewritten to /home/user.
const codexThread = "01a260d3-14d7-7bf3-b30e-ed212d63385d"

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name)) // #nosec G304 -- fixed test fixture
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// codexHome lays the recorded rollout out where Codex wrote it, under a
// CODEX_HOME of the test's, and returns its path there.
func codexHome(t *testing.T) string {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("CODEX_HOME", home)
	p := filepath.Join(home, "sessions", "2026", "12", "10", "rollout-2026-12-10T10-39-35-"+codexThread+".jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, readFixture(t, "codex-rollout.jsonl"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// Codex's real hook payloads name the thread and its rollout; the rollout
// sits where CheckTranscript and Locate look, and is the file the payload
// names once the recorded home is this test's.
func TestCodexHookPayloadsNameTheRollout(t *testing.T) {
	path := codexHome(t)
	for _, name := range []string{"codex-hook-start.json", "codex-hook-end.json"} {
		p, err := Parse(bytes.NewReader(readFixture(t, name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if p.SessionID != codexThread {
			t.Errorf("%s: session_id %q, want the rollout's thread", name, p.SessionID)
		}
		rel, ok := strings.CutPrefix(p.TranscriptPath, "/home/user/.codex/")
		if !ok {
			t.Fatalf("%s: transcript_path %q is not under ~/.codex", name, p.TranscriptPath)
		}
		local := filepath.Join(os.Getenv("CODEX_HOME"), rel)
		if local != path {
			t.Errorf("%s: names %s, want %s", name, local, path)
		}
		if err := CheckTranscript(AdapterCodex, p.SessionID, local); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if got, err := Locate(AdapterCodex, codexThread); err != nil || got != path {
		t.Errorf("Locate = %q, %v; want %s", got, err, path)
	}
}

// A session started from the real start payload reads the real rollout: one
// leaf per line Codex wrote, each SHA-256(salt || 0x00 || line), and a line
// Codex is still writing waits for its newline.
func TestACodexSessionReadsItsRealRolloutAsLeaves(t *testing.T) {
	path := codexHome(t)
	raw := readFixture(t, "codex-rollout.jsonl")
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	st := Store{Dir: t.TempDir(), Agent: agentA, Adapter: AdapterCodex, Tier: TierHooks}
	got, err := st.Begin(codexThread, "", path)
	if err != nil {
		t.Fatal(err)
	}
	s, err := st.Lookup(codexThread)
	if err != nil {
		t.Fatal(err)
	}
	salt, _ := hex.DecodeString(s.Salt)
	leaves := got.Synced.Leaves
	if len(leaves) != len(lines) || len(lines) != 18 {
		t.Fatalf("%d leaves for %d lines, want 18", len(leaves), len(lines))
	}
	for i, l := range lines {
		if want := sha256.Sum256(append(append(append([]byte{}, salt...), 0x00), l...)); leaves[i] != want {
			t.Errorf("leaf %d is not SHA-256(salt || 0x00 || line)", i)
		}
	}
	if got.Synced.State.Offset != int64(len(raw)) || s.Adapter != AdapterCodex || s.Tier != TierHooks {
		t.Errorf("offset %d of %d, adapter %q, tier %q", got.Synced.State.Offset, len(raw), s.Adapter, s.Tier)
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600) // #nosec G304 -- test temp dir
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"type":"event_msg","payload":{"type":"token_count"`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	again, err := st.Sync(codexThread)
	if err != nil {
		t.Fatal(err)
	}
	if again.State.Head != got.Synced.State.Head || again.Rewrote {
		t.Errorf("a partial line moved the head: %+v", again.State)
	}
}
