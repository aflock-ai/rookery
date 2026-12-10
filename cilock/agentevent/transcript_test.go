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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// logFixture is a Claude Code session of agentA with its transcript attached.
type logFixture struct {
	st         Store
	harness    string
	transcript string
}

func newLogFixture(t *testing.T, initial string) logFixture {
	t.Helper()
	cfg := t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	f := logFixture{st: Store{Dir: t.TempDir(), Agent: agentA, Adapter: "claude-code"}, harness: harnessN(1)}
	f.transcript = filepath.Join(cfg, "projects", "-Users-x-proj", f.harness+".jsonl")
	if err := os.MkdirAll(filepath.Dir(f.transcript), 0o700); err != nil {
		t.Fatal(err)
	}
	f.write(t, initial)
	if _, err := f.st.Begin(f.harness, "", f.transcript); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f logFixture) write(t *testing.T, s string) {
	t.Helper()
	if err := os.WriteFile(f.transcript, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f logFixture) append(t *testing.T, s string) {
	t.Helper()
	fh, err := os.OpenFile(f.transcript, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = fh.Close() }()
	if _, err := fh.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

func (f logFixture) sync(t *testing.T) Synced {
	t.Helper()
	got, err := f.st.Sync(f.harness)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// TestALeafIsTheSaltedHashOfTheRawLine holds the contract's leaf formula
// (agent-sessions.md 13.1) against the leaves the log computes, byte for byte:
// a carriage return and an empty line are records as written.
func TestALeafIsTheSaltedHashOfTheRawLine(t *testing.T) {
	lines := []string{`{"type":"user"}`, "", "crlf\r", `{"big":"` + string(make([]byte, 200<<10)) + `"}`}
	f := newLogFixture(t, lines[0]+"\n"+lines[1]+"\n"+lines[2]+"\n"+lines[3]+"\n")
	s, _ := f.st.Lookup(f.harness)
	salt, _ := hex.DecodeString(s.Salt)
	got := f.sync(t)
	if len(got.Leaves) != len(lines) {
		t.Fatalf("%d leaves for %d lines", len(got.Leaves), len(lines))
	}
	for i, l := range lines {
		want := sha256.Sum256(append(append(append([]byte{}, salt...), 0x00), l...))
		if got.Leaves[i] != want {
			t.Errorf("leaf %d is not SHA-256(salt || 0x00 || line)", i)
		}
	}
	if got.State.Head != HeadOf(got.Leaves) || got.State.Epoch != 0 || got.Rewrote {
		t.Errorf("state %+v", got.State)
	}
}

func TestSyncWaitsForAPartialLineAndOnlyExtends(t *testing.T) {
	f := newLogFixture(t, "a\nb\nc")
	first := f.sync(t)
	if first.State.Head.Size != 2 || first.State.Offset != 4 {
		t.Fatalf("a line with no newline was read: %+v", first.State)
	}
	f.append(t, "\nd\n")
	second := f.sync(t)
	if second.State.Head.Size != 4 || second.State.Epoch != 0 || second.Rewrote {
		t.Fatalf("%+v", second.State)
	}
	p, _ := ConsistencyProof(second.Leaves, 2)
	if err := VerifyConsistency(first.State.Head, second.State.Head, p); err != nil {
		t.Fatal(err)
	}
}

// TestARewrittenTranscriptStartsTheNextEpoch is the attacker's side: every
// way of changing bytes the last head covered starts a new epoch, visibly,
// and never yields a head in the old epoch that does not extend the last.
func TestARewrittenTranscriptStartsTheNextEpoch(t *testing.T) {
	const orig = "one\ntwo\nthree\n"
	cases := map[string]func(t *testing.T, f logFixture){
		"a line rewritten, same length":   func(t *testing.T, f logFixture) { f.write(t, "one\nTWO\nthree\nfour\n") },
		"a line inserted at the start":    func(t *testing.T, f logFixture) { f.write(t, "zero\n"+orig) },
		"truncated to fewer lines":        func(t *testing.T, f logFixture) { f.write(t, "one\n") },
		"truncated inside the last line":  func(t *testing.T, f logFixture) { f.write(t, "one\ntwo\nthr") },
		"emptied":                         func(t *testing.T, f logFixture) { f.write(t, "") },
		"replaced by another file":        func(t *testing.T, f logFixture) { replaceFile(t, f.transcript, "uno\ndos\ntres\ncuatro\n") },
		"a newline removed between lines": func(t *testing.T, f logFixture) { f.write(t, "onetwo\nthree\n\n") },
	}
	for name, rewrite := range cases {
		t.Run(name, func(t *testing.T) {
			f := newLogFixture(t, orig)
			if got := f.sync(t); got.State.Head.Size != 3 {
				t.Fatalf("%+v", got.State)
			}
			rewrite(t, f)
			got := f.sync(t)
			if !got.Rewrote || got.State.Epoch != 1 || got.State.Head != HeadOf(got.Leaves) {
				t.Fatalf("no new epoch: %+v rewrote=%v", got.State, got.Rewrote)
			}
			again := f.sync(t)
			if again.Rewrote || again.State.Epoch != 1 || again.State.Head != got.State.Head {
				t.Fatalf("the new epoch did not hold: %+v", again.State)
			}
		})
	}
}

func replaceFile(t *testing.T, path, content string) {
	t.Helper()
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatal(err)
	}
}

// TestConcurrentAppendsAndSyncsOnlyExtend runs syncs while the harness writes
// lines in two pieces each. A sync taken between the pieces covers exactly
// the complete records before it, and every head any concurrent sync
// returned is a prefix of the final log in epoch 0, so no half-written line
// was ever a record.
func TestConcurrentAppendsAndSyncsOnlyExtend(t *testing.T) {
	f := newLogFixture(t, "")
	var mu sync.Mutex
	var seen []Synced
	done := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				got, err := f.st.Sync(f.harness)
				if err != nil {
					t.Error(err)
					return
				}
				mu.Lock()
				seen = append(seen, got)
				mu.Unlock()
				select {
				case <-done:
					return
				default:
				}
			}
		}()
	}
	for i := range 300 {
		f.append(t, fmt.Sprintf(`{"n":%d,"half":"`, i))
		if got := f.sync(t); got.State.Head.Size != uint64(i) {
			t.Fatalf("a sync between the halves of record %d covers %d records", i, got.State.Head.Size)
		}
		f.append(t, "rest\"}\n")
	}
	close(done)
	wg.Wait()
	final := f.sync(t)
	if final.State.Head.Size != 300 || final.State.Epoch != 0 {
		t.Fatalf("final %+v", final.State)
	}
	if len(seen) < 4 {
		t.Fatalf("only %d concurrent syncs completed", len(seen))
	}
	for _, s := range seen {
		if s.State.Epoch != 0 || s.Rewrote || HeadOf(final.Leaves[:s.State.Head.Size]) != s.State.Head {
			t.Fatalf("a head that is not a prefix of the final log: %+v", s.State)
		}
	}
}

func TestCheckTranscriptRefusesEveryOtherFile(t *testing.T) {
	// Glob metacharacters in the roots: Locate reads them literally.
	cfg, codex, outside := filepath.Join(t.TempDir(), "cfg[1]"), filepath.Join(t.TempDir(), "co*dex"), t.TempDir()
	t.Setenv("CLAUDE_CONFIG_DIR", cfg)
	t.Setenv("CODEX_HOME", codex)
	h, other := harnessN(7), harnessN(8)
	proj := filepath.Join(cfg, "projects", "slug")
	day := filepath.Join(codex, "sessions", "2026", "12", "09")
	backup := filepath.Join(codex, "sessions", "backup", "old", "copy")
	for _, d := range []string{proj, day, filepath.Join(proj, "deeper"), backup} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	mk := func(p string) string {
		if err := os.WriteFile(p, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := mk(filepath.Join(proj, h+".jsonl"))
	goodCodex := mk(filepath.Join(day, "rollout-2026-12-09T10-00-00-"+h+".jsonl"))
	secret := mk(filepath.Join(outside, h+".jsonl"))
	link := filepath.Join(proj, other+".jsonl")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	escape := filepath.Join(cfg, "projects", "escape")
	if err := os.Symlink(outside, escape); err != nil {
		t.Fatal(err)
	}
	if err := CheckTranscript("claude-code", h, good); err != nil {
		t.Fatalf("the session's own transcript: %v", err)
	}
	if err := CheckTranscript("codex", h, goodCodex); err != nil {
		t.Fatalf("the thread's own rollout: %v", err)
	}
	refused := []struct{ adapter, harness, path string }{
		{"claude-code", other, good},                                      // another session's transcript
		{"claude-code", h, secret},                                        // outside the projects directory
		{"claude-code", other, link},                                      // a symlink in place
		{"claude-code", h, filepath.Join(escape, h+".jsonl")},             // a directory that leads out
		{"claude-code", h, mk(filepath.Join(proj, "deeper", h+".jsonl"))}, // not projects/<slug>/<id>.jsonl
		{"claude-code", h, "slug/" + h + ".jsonl"},                        // relative
		{"claude-code", h, proj + "/../slug/" + h + ".jsonl"},             // not clean
		{"codex", other, goodCodex},                                       // another thread's rollout
		{"codex", h, good},                                                // Claude Code's file for Codex
		{"codex", h, mk(filepath.Join(codex, "sessions", "rollout-2026-12-09T10-00-00-"+h+".jsonl"))}, // wrong depth
		{"codex", h, mk(filepath.Join(backup, "rollout-2026-12-09T10-00-00-"+h+".jsonl"))},            // not under yyyy/mm/dd
		{"opencode", h, good}, // no transcript read for it
		{"claude-code", "NOT-A-UUID", good},
	}
	for _, c := range refused {
		if err := CheckTranscript(c.adapter, c.harness, c.path); err == nil {
			t.Errorf("%s %s %s: accepted", c.adapter, c.harness, c.path)
		}
	}
	if p, err := Locate("claude-code", h); err != nil || p != good {
		t.Errorf("Locate: %q %v", p, err)
	}
	if p, err := Locate("codex", h); err != nil || p != goodCodex {
		t.Errorf("Locate beside a backup copy: %q %v", p, err)
	}
	mk(filepath.Join(day, "rollout-2026-12-09T11-00-00-"+h+".jsonl"))
	if _, err := Locate("codex", h); err == nil {
		t.Error("Locate chose one of two rollouts of the same thread")
	}
}

func TestBeginBindsOneTranscriptForever(t *testing.T) {
	f := newLogFixture(t, "a\n")
	if _, err := f.st.Begin(f.harness, "", f.transcript); err != nil {
		t.Fatalf("the same transcript again: %v", err)
	}
	second := filepath.Join(filepath.Dir(filepath.Dir(f.transcript)), "other", f.harness+".jsonl")
	if err := os.MkdirAll(filepath.Dir(second), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.Begin(f.harness, "", second); !errors.Is(err, ErrTranscriptBound) {
		t.Fatalf("rebinding: %v", err)
	}
}

// TestCheckpointReturnsTheEpochsLastCheckpoint: the first checkpoint has no
// predecessor, one resolved unwritten is no one's predecessor, a later one
// returns the last written head even after a plain sync moved the log, and a
// rewrite forgets the old epoch's.
func TestCheckpointReturnsTheEpochsLastCheckpoint(t *testing.T) {
	f := newLogFixture(t, "a\n")
	first, err := f.st.Checkpoint(f.harness)
	if err != nil || first.Previous != nil {
		t.Fatalf("first checkpoint: previous %+v, %v", first.Previous, err)
	}
	if err := f.st.ResolveCheckpoint(f.harness, first.State.Epoch, first.State.Head, true, ""); err != nil {
		t.Fatal(err)
	}
	f.append(t, "b\n")
	unsigned, err := f.st.Checkpoint(f.harness)
	if err != nil || unsigned.Previous == nil || *unsigned.Previous != first.State.Head {
		t.Fatalf("unsigned checkpoint: previous %+v, %v", unsigned.Previous, err)
	}
	if err := f.st.ResolveCheckpoint(f.harness, unsigned.State.Epoch, unsigned.State.Head, false, ""); err != nil {
		t.Fatal(err)
	}
	f.sync(t)
	f.append(t, "c\n")
	second, err := f.st.Checkpoint(f.harness)
	if err != nil || second.Previous == nil || *second.Previous != first.State.Head {
		t.Fatalf("second checkpoint: previous %+v, want %+v, %v", second.Previous, first.State.Head, err)
	}
	f.write(t, "x\n")
	third, err := f.st.Checkpoint(f.harness)
	if err != nil || !third.Rewrote || third.Previous != nil || third.State.Epoch != 1 {
		t.Fatalf("checkpoint after a rewrite: %+v previous %+v, %v", third.State, third.Previous, err)
	}
}

// TestTheCheckpointIsHeldByOneActionAtATime: a second hold while the first
// is held is refused without waiting, and succeeds once it is released.
func TestTheCheckpointIsHeldByOneActionAtATime(t *testing.T) {
	f := newLogFixture(t, "a\n")
	release, err := f.st.HoldCheckpoint(f.harness)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.HoldCheckpoint(f.harness); !errors.Is(err, ErrCheckpointBusy) {
		t.Fatalf("a second hold: %v", err)
	}
	release()
	again, err := f.st.HoldCheckpoint(f.harness)
	if err != nil {
		t.Fatalf("a hold after the release: %v", err)
	}
	again()
}

// TestResolveCheckpointResolvesOnlyItsOwnTake: a resolve naming another
// epoch or another head changes nothing; the take's own resolve records it.
func TestResolveCheckpointResolvesOnlyItsOwnTake(t *testing.T) {
	f := newLogFixture(t, "a\n")
	one, _ := f.st.Checkpoint(f.harness)
	for _, c := range []struct {
		epoch int
		head  Head
	}{
		{one.State.Epoch + 7, one.State.Head},
		{one.State.Epoch, HeadOf([]Hash{{9}})},
	} {
		if err := f.st.ResolveCheckpoint(f.harness, c.epoch, c.head, true, ""); err != nil {
			t.Fatal(err)
		}
		if l := logOf(t, f.st, f.harness); l.Checkpoint != nil || l.Pending == nil {
			t.Fatalf("a resolve of epoch %d head %+v moved the log: %+v", c.epoch, c.head, l)
		}
	}
	if err := f.st.ResolveCheckpoint(f.harness, one.State.Epoch, one.State.Head, true, ""); err != nil {
		t.Fatal(err)
	}
	f.append(t, "b\n")
	two, _ := f.st.Checkpoint(f.harness)
	if two.Previous == nil || *two.Previous != one.State.Head || two.State.Epoch != one.State.Epoch {
		t.Fatalf("previous %+v epoch %d, want %+v in %d", two.Previous, two.State.Epoch, one.State.Head, one.State.Epoch)
	}
}

// TestAnUnresolvedTakeStartsTheNextEpoch: an action that died after its take,
// or whose resolve was never written, may or may not have written its
// collection, so the next take names no previous and starts the next epoch.
func TestAnUnresolvedTakeStartsTheNextEpoch(t *testing.T) {
	f := newLogFixture(t, "a\n")
	one, _ := f.st.Checkpoint(f.harness)
	if err := f.st.ResolveCheckpoint(f.harness, one.State.Epoch, one.State.Head, true, ""); err != nil {
		t.Fatal(err)
	}
	f.append(t, "b\n")
	lost, _ := f.st.Checkpoint(f.harness) // never resolved
	f.append(t, "c\n")
	next, err := f.st.Checkpoint(f.harness)
	if err != nil || next.Previous != nil || next.State.Epoch != lost.State.Epoch+1 {
		t.Fatalf("after an unresolved take: previous %+v epoch %d (was %d), %v", next.Previous, next.State.Epoch, lost.State.Epoch, err)
	}
}

func TestTranscriptDirNeedsNoHomeWhenConfigured(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("CODEX_HOME", "/opt/codex")
	if d, err := TranscriptDir(AdapterCodex); err != nil || d != filepath.Join("/opt/codex", "sessions") {
		t.Fatalf("%q %v", d, err)
	}
}

func TestOnlyTheMintingAgentSyncsItsSession(t *testing.T) {
	f := newLogFixture(t, "a\n")
	b := Store{Dir: f.st.Dir, Agent: agentB, Adapter: "claude-code"}
	if _, err := b.Sync(f.harness); !errors.Is(err, ErrOtherAgent) {
		t.Errorf("another agent synced: %v", err)
	}
	if _, err := f.st.Sync(harnessN(2)); err == nil {
		t.Error("a harness session with no session synced")
	}
}
