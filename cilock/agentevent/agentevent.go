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

// Package agentevent turns one coding-agent hook payload into an
// agent-session checkpoint plan: which checkpoint, which ticket references a
// prompt named, and a salted digest of that prompt. It signs nothing and
// reaches no network; `cilock agent event` does that with the plan.
//
// Claude Code and Codex send the same field names on stdin (session_id,
// hook_event_name, prompt, cwd, notification_type), so one parser serves
// both. An event with no mapping produces no checkpoint: the adapter drops
// it rather than inventing a kind (docs/design/planned/agent-work-provenance.md
// §6a).
package agentevent

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// MaxPayload bounds what is read from stdin. A prompt larger than this is
// still digested only up to the bound, so the hook never stalls on input.
const MaxPayload = 1 << 20

// MaxRefs bounds the references one prompt can bind.
const MaxRefs = 8

// Adapters are the harnesses this package maps.
var Adapters = []string{"claude-code", "codex"}

// Payload is the subset of a hook payload the mapping reads.
type Payload struct {
	SessionID        string `json:"session_id"`
	HookEventName    string `json:"hook_event_name"`
	Prompt           string `json:"prompt"`
	Cwd              string `json:"cwd"`
	NotificationType string `json:"notification_type"`
	// Source is why SessionStart fired: startup, resume, clear or compact.
	Source string `json:"source"`
}

// ParseWithin is Parse bounded by ctx: a producer that never closes r cannot
// hold the caller past its deadline. The read goroutine is left to finish or
// to die with the process.
func ParseWithin(ctx context.Context, r io.Reader) (Payload, error) {
	type result struct {
		p   Payload
		err error
	}
	done := make(chan result, 1)
	go func() {
		p, err := Parse(r)
		done <- result{p, err}
	}()
	select {
	case res := <-done:
		return res.p, res.err
	case <-ctx.Done():
		return Payload{}, fmt.Errorf("reading the hook payload: %w", ctx.Err())
	}
}

// Parse reads one payload from r, at most MaxPayload bytes.
func Parse(r io.Reader) (Payload, error) {
	var p Payload
	b, err := io.ReadAll(io.LimitReader(r, MaxPayload))
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return p, fmt.Errorf("hook payload is not JSON: %w", err)
	}
	return p, nil
}

// Plan is one checkpoint to sign.
type Plan struct {
	Checkpoint string
	WaitingOn  string
	// Inputs are "<via>=<ref>" in the agent-session attestor's grammar.
	Inputs []string
	// PromptDigest is set for a prompt that named a ticket.
	PromptDigest string
}

// Map returns the checkpoint for one event, or false when the event maps to
// none. origin is "owner/repo" of the working tree's GitHub remote, or "".
func Map(adapter string, p Payload, origin string, s Session) (Plan, bool) {
	if !known(adapter) {
		return Plan{}, false
	}
	switch p.HookEventName {
	case "SessionStart":
		// Only a session that begins is a start. Claude Code also fires
		// SessionStart when it resumes a session or compacts its context,
		// under the same session id; signing start there would claim a new
		// session where one kept running. No source (an older harness) is a
		// start, as it was before the field existed.
		switch p.Source {
		case "", "startup", "clear":
			return Plan{Checkpoint: "start"}, true
		}
		return Plan{}, false
	case "UserPromptSubmit":
		refs := ExtractRefs(p.Prompt, origin)
		if len(refs) == 0 {
			return Plan{}, false
		}
		in := make([]string, 0, len(refs))
		for _, r := range refs {
			in = append(in, "prompt="+r)
		}
		return Plan{Checkpoint: "input-bound", Inputs: in, PromptDigest: Digest(s.Salt, p.Prompt)}, true
	case "Notification":
		switch p.NotificationType {
		case "permission_prompt", "idle_prompt":
			return Plan{Checkpoint: "waiting", WaitingOn: "human"}, true
		}
		return Plan{}, false
	case "Stop":
		return Plan{Checkpoint: "done-claimed"}, true
	case "SessionEnd":
		return Plan{Checkpoint: "end"}, true
	}
	return Plan{}, false
}

func known(adapter string) bool { return slices.Contains(Adapters, adapter) }

var (
	issueURLRE = regexp.MustCompile(`https://github\.com/([A-Za-z0-9_.-]{1,39})/([A-Za-z0-9_.-]{1,100})/(?:issues|pull)/([1-9][0-9]{0,9})\b`)
	repoRefRE  = regexp.MustCompile(`(?:^|[\s(])([A-Za-z0-9_.-]{1,39})/([A-Za-z0-9_.-]{1,100})#([1-9][0-9]{0,9})\b`)
	bareRefRE  = regexp.MustCompile(`(?:^|[\s(])#([1-9][0-9]{0,9})\b`)
)

// ExtractRefs returns the GitHub references a prompt names, in order of first
// appearance, at most MaxRefs: issue and pull URLs, owner/repo#N, and #N read
// against origin when origin is known. Bare keys like ABC-123 are not read:
// without a connector they could be Linear or Jira (work-intent.md §3).
func ExtractRefs(text, origin string) []string {
	type hit struct {
		at  int
		ref string
	}
	var hits []hit
	// Every match is kept until deduplication: a cap applied before it would let
	// one ref repeated many times hide a distinct one after it. The work is
	// linear in the text, which Parse bounds at MaxPayload.
	for _, m := range issueURLRE.FindAllStringSubmatchIndex(text, -1) {
		hits = append(hits, hit{m[0], "github:" + text[m[2]:m[3]] + "/" + text[m[4]:m[5]] + "#" + text[m[6]:m[7]]})
	}
	for _, m := range repoRefRE.FindAllStringSubmatchIndex(text, -1) {
		hits = append(hits, hit{m[2], "github:" + text[m[2]:m[3]] + "/" + text[m[4]:m[5]] + "#" + text[m[6]:m[7]]})
	}
	if origin != "" {
		for _, m := range bareRefRE.FindAllStringSubmatchIndex(text, -1) {
			hits = append(hits, hit{m[2], "github:" + origin + "#" + text[m[2]:m[3]]})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].at < hits[j].at })
	seen := map[string]bool{}
	var out []string
	for _, h := range hits {
		if len(out) == MaxRefs {
			break
		}
		// GitHub owner and repository names are case-insensitive; the first
		// spelling is the one kept.
		key := strings.ToLower(h.ref)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, h.ref)
	}
	return out
}

var (
	ownerRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,39}$`)
	repoRE  = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

// OriginFromRemote returns "owner/repo" for a remote whose host is github.com,
// or "". The host is parsed, never searched for: "github.com" in a path on
// another host is not GitHub.
func OriginFromRemote(remote string) string {
	remote = strings.TrimSpace(remote)
	var path string
	if rest, ok := strings.CutPrefix(remote, "git@github.com:"); ok {
		path = rest
	} else {
		u, err := url.Parse(remote)
		if err != nil || !strings.EqualFold(u.Hostname(), "github.com") ||
			(u.Scheme != "https" && u.Scheme != "ssh" && u.Scheme != "git") {
			return ""
		}
		path = u.Path
	}
	path = strings.TrimSuffix(strings.Trim(path, "/"), ".git")
	owner, repo, ok := strings.Cut(path, "/")
	if !ok || !ownerRE.MatchString(owner) || !repoRE.MatchString(repo) {
		return ""
	}
	return owner + "/" + repo
}

// Digest is HMAC-SHA256 of the prompt under the session's salt, lowercase
// hex. A plain hash of a short prompt can be guessed; a per-session salt that
// never leaves this machine cannot.
func Digest(saltHex, prompt string) string {
	key, _ := hex.DecodeString(saltHex)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(prompt))
	return hex.EncodeToString(m.Sum(nil))
}

// Session is cilock's record of one harness session.
type Session struct {
	ID   string `json:"id"`
	Salt string `json:"salt"`
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ErrHarnessID is returned for a harness session id that is not a lowercase
// UUID; it never becomes a path.
var ErrHarnessID = errors.New("harness session id is not a lowercase UUID")

// Store keeps one 0600 file per harness session under Dir.
type Store struct {
	Dir  string
	Now  func() time.Time
	Rand io.Reader
}

// Session returns the record for harness, creating it on first sight. Two
// hooks racing on a new session agree: the loser of the exclusive create
// reads the winner's file.
func (st Store) Session(harness string) (Session, error) {
	if !uuidRE.MatchString(harness) {
		return Session{}, ErrHarnessID
	}
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		return Session{}, err
	}
	if fi, err := os.Lstat(st.Dir); err != nil || !fi.IsDir() {
		return Session{}, fmt.Errorf("session store %s is not a directory", st.Dir)
	}
	path := filepath.Join(st.Dir, harness+".json")
	if s, err := readSession(path); err == nil {
		return s, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return Session{}, err
	}
	s, err := st.mint()
	if err != nil {
		return Session{}, err
	}
	b, _ := json.Marshal(s)
	// Write the whole record to a private temp file, then link it into place:
	// the link is exclusive and the name appears only with full content, so a
	// concurrent hook reads either nothing or the complete winner.
	tmp, err := os.CreateTemp(st.Dir, ".session-*")
	if err != nil {
		return Session{}, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return Session{}, err
	}
	if err := tmp.Close(); err != nil {
		return Session{}, err
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return readSession(path)
		}
		return Session{}, err
	}
	return s, nil
}

func readSession(path string) (Session, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Session{}, err
	}
	if !fi.Mode().IsRegular() {
		return Session{}, fmt.Errorf("session file %s is not a regular file", path)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- <store dir>/<validated UUID>.json, checked regular above
	if err != nil {
		return Session{}, err
	}
	var s Session
	if err := json.Unmarshal(b, &s); err != nil || !uuidRE.MatchString(s.ID) || !validSalt(s.Salt) {
		return Session{}, fmt.Errorf("session file %s is malformed", path)
	}
	return s, nil
}

// validSalt reports a salt that decodes to exactly 32 bytes, the HMAC key
// Digest needs. A salt of the right length that is not hex would leave the
// key partial or empty.
func validSalt(saltHex string) bool {
	key, err := hex.DecodeString(saltHex)
	return err == nil && len(key) == 32
}

func (st Store) mint() (Session, error) {
	now := time.Now
	rnd := rand.Reader
	if st.Now != nil {
		now = st.Now
	}
	if st.Rand != nil {
		rnd = st.Rand
	}
	id, err := UUIDv7(now(), rnd)
	if err != nil {
		return Session{}, err
	}
	salt := make([]byte, 32)
	if _, err := io.ReadFull(rnd, salt); err != nil {
		return Session{}, err
	}
	return Session{ID: id, Salt: hex.EncodeToString(salt)}, nil
}

// UUIDv7 formats a version 7 UUID (RFC 9562 §5.7): 48 bits of Unix
// milliseconds, then random bits, with the version and variant set.
func UUIDv7(t time.Time, rnd io.Reader) (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rnd, b[6:]); err != nil {
		return "", err
	}
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(t.UnixMilli())) // #nosec G115 -- a post-1970 clock; only the low 48 bits are used
	copy(b[0:6], ts[2:8])
	b[6] = 0x70 | (b[6] & 0x0f)
	b[8] = 0x80 | (b[8] & 0x3f)
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// Args renders a plan as the agent-session attestor's options, in order.
func Args(p Plan, s Session, harness, adapter string) [][2]string {
	args := [][2]string{
		{"checkpoint", p.Checkpoint},
		{"session", s.ID},
		{"harness-session", harness},
		{"tier", "hooks"},
		{"adapter", adapter},
	}
	if p.WaitingOn != "" {
		args = append(args, [2]string{"waiting-on", p.WaitingOn})
	}
	for _, in := range p.Inputs {
		args = append(args, [2]string{"input", in})
	}
	if p.PromptDigest != "" {
		args = append(args, [2]string{"prompt-digest", p.PromptDigest})
	}
	return args
}
