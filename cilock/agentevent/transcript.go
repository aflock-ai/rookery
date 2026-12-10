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
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// A session's log is the harness transcript read as records: each line the
// harness wrote, without its newline, is one record, and its leaf is salted
// with the session's salt (agent-sessions.md 13.1). Only complete lines count:
// a line the harness is still writing is read at the next sync.
//
// The log is append-only. Every sync reads the transcript from its start and
// checks that the lines the last head covered still hash to that head; if they
// do not (the harness rewrote or truncated its file), the sync starts the next
// epoch over the file as it now stands and says so. It never replaces a head
// inside an epoch. Reading the prefix again is the price of detecting a
// rewrite; nothing but the head is kept between syncs.
//
// The log state lives in the session's own record (Session.Log), so every
// transition of a session (its first start, a resume, a sync, a checkpoint,
// its end) is one atomic replacement of one file.

// LogState is what the store keeps of one session's log.
type LogState struct {
	Transcript string `json:"transcript"`
	Epoch      int    `json:"epoch"`
	Head       Head   `json:"head"`
	// Offset is the transcript bytes Head covers, newlines included.
	Offset int64 `json:"offset"`
	// Checkpoint is the head of the epoch's last signed checkpoint.
	Checkpoint *Head `json:"checkpoint,omitempty"`
	// CheckpointSegment is the sha256 of the segment that checkpoint names,
	// "" when it names none; written with Checkpoint, in the same record.
	CheckpointSegment string `json:"checkpointSegment,omitempty"`
	// Pending is the head of the checkpoint an action took, written before
	// its collection is, until the action resolves it (ResolveCheckpoint).
	Pending *Head `json:"pending,omitempty"`
}

// Synced is one sync of a session's log.
type Synced struct {
	State LogState
	// Rewrote is true when this sync started State.Epoch because the
	// transcript no longer extended the previous head.
	Rewrote bool
	// Leaves are every leaf of the epoch, in order.
	Leaves []Hash
	// Previous is, for Checkpoint, the epoch's last signed checkpoint, or nil
	// when none was signed in this epoch.
	Previous *Head
	// Session is the session as this sync read it, under the same lock.
	Session Session
}

// ErrTranscriptBound is returned by Begin for a session already reading
// another transcript: a log never changes files.
var ErrTranscriptBound = errors.New("the session already reads another transcript")

// ErrNoTranscript is returned by Sync for a session no transcript was attached to.
var ErrNoTranscript = errors.New("no transcript is attached to the session")

// Every change to a session's lifecycle and log (a start, a resume, a sync, a
// checkpoint, an end) is made under the store's one lock and written as one
// replacement of the session's record, so each is wholly before or after any
// other and none is half done: no head is recorded for a session after its
// end. An end (EndSynced) reads the transcript into the log in the same
// write that closes it, so the closed head carries the final turn.

// Begun is what Begin did.
type Begun struct {
	Started
	Synced Synced
}

// Begin starts harness's session reading the transcript at path, or resumes
// it: in one step under the store lock it mints the session (Start's rules)
// with its transcript bound and its first head recorded in the record it
// publishes; a later start records the head and, when the session ended,
// opens it again, in the same record write. path
// must be the harness's own transcript (CheckTranscript); a log never changes
// files.
func (st Store) Begin(harness, inherited, path string) (got Begun, err error) {
	rec, err := st.path(harness)
	if err != nil {
		return Begun{}, err
	}
	began := st.now() // before waiting for the lock
	err = st.locked(func() error {
		bind := func(s *Session) error {
			got.Synced, err = st.bind(harness, s, path)
			return err
		}
		if got.Started, err = st.start(rec, inherited, began, bind); err != nil || got.Minted || got.Capped {
			return err
		}
		got.Session, got.Synced, err = st.resumeLocked(rec, harness, path, began)
		return err
	})
	return got, err
}

// bind sets s's first log from the transcript at path; the caller writes s.
// A transcript the harness has not written yet (Claude Code creates it with
// the first message, after SessionStart) binds with an empty head; every
// later sync checks the file in full.
func (st Store) bind(harness string, s *Session, path string) (Synced, error) {
	s.Tier = st.Tier
	err := CheckTranscript(adapterOf(st, *s), harness, path)
	if errors.Is(err, os.ErrNotExist) && CheckTranscriptPath(adapterOf(st, *s), harness, path) == nil {
		first := Synced{State: LogState{Transcript: path, Head: HeadOf(nil)}}
		s.Log = &first.State
		return first, nil
	}
	if err != nil {
		return Synced{}, err
	}
	salt, _ := hex.DecodeString(s.Salt) // minted or checked by readSession
	leaves, offset, err := ReadLeaves(path, salt)
	if err != nil {
		return Synced{}, err
	}
	first := Synced{State: LogState{Transcript: path, Head: HeadOf(leaves), Offset: offset}, Leaves: leaves}
	s.Log = &first.State
	return first, nil
}

// resumeLocked is a later start of an existing session: the head is recorded
// and an ended session opened again, in one write of its record. The caller
// holds the store lock.
func (st Store) resumeLocked(rec, harness, path string, began time.Time) (Session, Synced, error) {
	s, err := readSession(rec)
	if err == nil {
		s, err = st.mine(s)
	}
	if err != nil {
		return Session{}, Synced{}, err
	}
	if err := st.mayReopen(s, began); err != nil {
		return Session{}, Synced{}, err
	}
	if s.Log == nil {
		if s.Log, err = st.legacyLog(rec, path); err != nil {
			return Session{}, Synced{}, err
		}
	}
	var synced Synced
	switch {
	case s.Log == nil:
		synced, err = st.bind(harness, &s, path)
	case s.Log.Transcript != path:
		err = ErrTranscriptBound
	default:
		synced, err = st.advance(harness, &s, false)
	}
	if err != nil {
		return Session{}, Synced{}, err
	}
	// Every later start is a new opening, ended or not: an end still in
	// flight for the opening before it (its hook began earlier) is stale and
	// closes nothing.
	// OpenedAt only moves forward: a start older than the current opening
	// never makes an end meant for that opening look stale.
	s.Ended, s.EndSigned = false, false
	s.OpenedAt = laterStamp(opened(s), began)
	s.Tier = st.Tier
	if err := writeRecord(st, rec, s); err != nil {
		return Session{}, Synced{}, err
	}
	return s, synced, nil
}

// mayReopen refuses to reopen an ended session for a start that began before
// the end that closed it: that start is for the closed opening. Sessions are
// independent, so only the session's own end counts.
func (st Store) mayReopen(s Session, began time.Time) error {
	if !s.Ended {
		return nil
	}
	if ended, err := time.Parse(time.RFC3339Nano, s.EndedAt); err == nil && began.Before(ended) {
		return ErrStaleStart
	}
	return nil
}

// ErrStaleStart is returned by Begin for a start that began before the end
// that closed its session.
var ErrStaleStart = errors.New("the start began before the end that closed the session")

// legacyLog is the log a store kept beside the record before the record held
// it (<harness>.log), for a start binding path; a sidecar bound to another
// transcript refuses the start rather than being replaced.
func (st Store) legacyLog(rec, path string) (*LogState, error) {
	l, err := sidecarLog(rec)
	if err != nil || l == nil {
		return nil, err
	}
	if l.Transcript != path {
		return nil, ErrTranscriptBound
	}
	return l, nil
}

// sidecarLog reads <harness>.log beside the record rec: nil when there is
// none, an error when it is malformed. The next record write carries it, so
// its epoch and checkpoint survive.
func sidecarLog(rec string) (*LogState, error) {
	b, err := os.ReadFile(marker(rec, "log")) // #nosec G304 -- <store dir>/<validated UUID>.log
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	var l LogState
	if json.Unmarshal(b, &l) != nil || checkLog(&l) != nil {
		return nil, fmt.Errorf("the session's older log %s: %w", marker(rec, "log"), ErrMalformed)
	}
	return &l, nil
}

// writeRecord replaces a session's record; tests replace it to fail.
var writeRecord = func(st Store, path string, s Session) error { return st.write(path, s) }

// Sync reads the transcript of harness's open session and advances its log: a
// new head that extends the last one, or the first head of the next epoch. The
// session is read, checked open and its head recorded in one write of its
// record under the store lock Close also holds, so no head is ever recorded
// for a session after its end.
func (st Store) Sync(harness string) (Synced, error) { return st.sync(harness, false) }

// Checkpoint is Sync that also takes the new head as the epoch's pending
// checkpoint, in the same write, and returns the last signed one as Previous.
// The caller holds the session's checkpoint (HoldCheckpoint) and resolves the
// take (ResolveCheckpoint) once it knows whether its collection was written,
// so previous is always a head a written collection carries. A take an
// earlier action never resolved (it died, or the state write failed after its
// collection was written) may or may not be carried by a written collection:
// no previous can be named across it, so the take starts the next epoch.
func (st Store) Checkpoint(harness string) (Synced, error) { return st.sync(harness, true) }

func (st Store) sync(harness string, checkpoint bool) (Synced, error) {
	rec, err := st.path(harness)
	if err != nil {
		return Synced{}, err
	}
	var out Synced
	err = st.locked(func() error {
		s, err := readSession(rec)
		if err == nil {
			s, err = st.mine(s)
		}
		if err != nil {
			return err
		}
		if s.Ended {
			return ErrSessionEnded
		}
		if s.Log == nil {
			if s.Log, err = sidecarLog(rec); err != nil {
				return err
			}
		}
		if out, err = st.advance(harness, &s, checkpoint); err != nil {
			return err
		}
		out.Session = s
		return writeRecord(st, rec, s)
	})
	return out, err
}

// advance computes s's next log from its transcript and sets it on s; the
// caller writes s.
func (st Store) advance(harness string, s *Session, checkpoint bool) (Synced, error) {
	prev := s.Log
	if prev == nil {
		return Synced{}, ErrNoTranscript
	}
	var out Synced
	next := *prev
	err := CheckTranscript(adapterOf(st, *s), harness, prev.Transcript)
	switch {
	case errors.Is(err, os.ErrNotExist) && prev.Head.Size == 0:
		// The harness has not written it yet: the head stays empty.
	case err != nil:
		return Synced{}, err
	default:
		salt, _ := hex.DecodeString(s.Salt) // readSession checked it
		leaves, offset, err := ReadLeaves(prev.Transcript, salt)
		if err != nil {
			return Synced{}, err
		}
		next.Head, next.Offset, out.Leaves = HeadOf(leaves), offset, leaves
		if !extendsHead(prev.Head, leaves) {
			next.Epoch++
			next.Checkpoint, next.CheckpointSegment, next.Pending = nil, "", nil
			out.Rewrote = true
		}
	}
	if checkpoint {
		if next.Pending != nil {
			next.Epoch++
			next.Checkpoint, next.CheckpointSegment = nil, ""
			out.Rewrote = true
		}
		if next.Checkpoint != nil {
			c := *next.Checkpoint
			out.Previous = &c
		}
		h := next.Head
		next.Pending = &h
	}
	out.State = next
	s.Log = &next
	return out, nil
}

// ErrCheckpointBusy is returned by HoldCheckpoint while another action of the
// session holds its checkpoint.
var ErrCheckpointBusy = errors.New("another action of this session is being signed with its checkpoint")

// HoldCheckpoint takes the session's checkpoint for one action until release:
// actions of a session are checkpointed one at a time, so each names the one
// before it. It never waits: while another action holds it (an overlapping
// action, or a cilock run inside one) it returns ErrCheckpointBusy. The kernel
// drops the hold when the process exits, however it exits.
func (st Store) HoldCheckpoint(harness string) (release func(), err error) {
	rec, err := st.path(harness)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(marker(rec, "checkpoint"), os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- <store dir>/<validated UUID>.checkpoint
	if err != nil {
		return nil, err
	}
	got, err := auth.TryLockFile(f)
	if err != nil || !got {
		_ = f.Close()
		return nil, errors.Join(err, ErrCheckpointBusy)
	}
	return func() { auth.UnlockFile(f); _ = f.Close() }, nil
}

// ResolveCheckpoint resolves the pending take of head in epoch: written, its
// collection was written and head becomes the epoch's signed checkpoint, with
// segment the sha256 of the segment it names ("" for none); otherwise it is
// dropped. A take the log has left (another epoch, another
// head) resolves nothing.
func (st Store) ResolveCheckpoint(harness string, epoch int, head Head, written bool, segment string) error {
	rec, err := st.path(harness)
	if err != nil {
		return err
	}
	return st.locked(func() error {
		s, err := readSession(rec)
		if err == nil {
			s, err = st.mine(s)
		}
		if err != nil {
			return err
		}
		l := s.Log
		if l == nil || l.Epoch != epoch || l.Pending == nil || *l.Pending != head {
			return nil
		}
		if written {
			l.Checkpoint, l.CheckpointSegment = &head, segment
		}
		l.Pending = nil
		return writeRecord(st, rec, s)
	})
}

// adapterOf is the adapter that minted s, else the store's.
func adapterOf(st Store, s Session) string {
	if s.Adapter != "" {
		return s.Adapter
	}
	return st.Adapter
}

// extendsHead reports whether the first prev.Size leaves hash to prev.
func extendsHead(prev Head, leaves []Hash) bool {
	return prev.Size <= uint64(len(leaves)) && HeadOf(leaves[:prev.Size]) == prev
}

// ReadLeaves hashes every complete line of the file at path under salt, and
// returns the leaves and the bytes they cover. A last line with no newline is
// not read. The file is opened once and checked to be the regular file the
// name named when it was opened.
func ReadLeaves(path string, salt []byte) ([]Hash, int64, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, 0, err
	}
	f, err := os.Open(path) // #nosec G304 -- CheckTranscript bound the path to the harness's transcript directory
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = f.Close() }()
	if got, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !os.SameFile(fi, got) {
		return nil, 0, fmt.Errorf("transcript %s is not the regular file it named", path)
	}
	var leaves []Hash
	var offset, line int64
	h := sha256.New()
	begin := func() { h.Reset(); h.Write(salt); h.Write([]byte{0x00}) }
	begin()
	r := bufio.NewReaderSize(f, 64<<10)
	for {
		chunk, err := r.ReadSlice('\n')
		if n := len(chunk); n > 0 && chunk[n-1] == '\n' {
			h.Write(chunk[:n-1])
			var leaf Hash
			h.Sum(leaf[:0])
			leaves = append(leaves, leaf)
			offset += line + int64(n)
			line = 0
			begin()
		} else {
			h.Write(chunk)
			line += int64(n)
		}
		switch {
		case err == nil, errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			return leaves, offset, nil
		default:
			return nil, 0, err
		}
	}
}

var codexRollout = regexp.MustCompile(`^rollout-[0-9T:-]+-([0-9a-f-]{36})\.jsonl$`)

// The harnesses whose transcripts cilock reads.
const (
	AdapterClaudeCode = "claude-code"
	AdapterCodex      = "codex"
)

// TranscriptDir is the directory adapter keeps its transcripts under: Claude
// Code's projects directory, Codex's sessions directory.
func TranscriptDir(adapter string) (string, error) {
	env, sub, dflt := "", "", ""
	switch adapter {
	case AdapterClaudeCode:
		env, sub, dflt = "CLAUDE_CONFIG_DIR", "projects", ".claude"
	case AdapterCodex:
		env, sub, dflt = "CODEX_HOME", "sessions", ".codex"
	default:
		return "", fmt.Errorf("adapter %q keeps no transcript cilock reads", adapter)
	}
	if d := os.Getenv(env); d != "" {
		return filepath.Join(d, sub), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, dflt, sub), nil
}

// CheckTranscript refuses a path that is not adapter's own transcript of
// harness: an absolute .jsonl file, not a symlink, inside TranscriptDir, named
// for that harness session (Claude Code: projects/<slug>/<id>.jsonl; Codex:
// sessions/<yyyy>/<mm>/<dd>/rollout-<time>-<id>.jsonl). A session's log can
// then never be pointed at another file of the user's.
func CheckTranscript(adapter, harness, path string) error {
	if !uuidRE.MatchString(harness) {
		return ErrHarnessID
	}
	root, err := TranscriptDir(adapter)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("transcript %q is not a clean absolute path", path)
	}
	depth, err := transcriptDepth(adapter, harness, filepath.Base(path))
	if err != nil {
		return fmt.Errorf("transcript %s: %w", path, err)
	}
	rel, ok := under(root, path, depth)
	if !ok || (adapter == AdapterCodex && !codexDay.MatchString(filepath.ToSlash(rel))) {
		return fmt.Errorf("transcript %s is not inside %s where the harness writes it", path, root)
	}
	fi, err := os.Lstat(path) // #nosec G703 -- path was bound above to adapter's transcript directory and file name
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("transcript %s is not a regular file", path)
	}
	return nil
}

// depths is how many path elements below TranscriptDir an adapter's
// transcript sits: projects/<slug>/<id>.jsonl, sessions/<yyyy>/<mm>/<dd>/<file>.
var depths = map[string]int{AdapterClaudeCode: 2, AdapterCodex: 4}

var codexDay = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2}/[^/]+$`)

// CheckTranscriptPath is CheckTranscript for a file the harness may not have
// written yet: the path is clean and absolute, named for harness, and sits
// where adapter writes it below TranscriptDir, by its components alone. The
// file itself is checked in full (CheckTranscript) once it exists.
func CheckTranscriptPath(adapter, harness, path string) error {
	if !uuidRE.MatchString(harness) {
		return ErrHarnessID
	}
	root, err := TranscriptDir(adapter)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("transcript %q is not a clean absolute path", path)
	}
	depth, err := transcriptDepth(adapter, harness, filepath.Base(path))
	if err != nil {
		return fmt.Errorf("transcript %s: %w", path, err)
	}
	rel, err := filepath.Rel(filepath.Clean(root), path)
	if err != nil || strings.HasPrefix(rel, "..") || strings.Count(rel, string(filepath.Separator)) != depth-1 ||
		(adapter == AdapterCodex && !codexDay.MatchString(filepath.ToSlash(rel))) {
		return fmt.Errorf("transcript %s is not inside %s where the harness writes it", path, root)
	}
	return nil
}

// transcriptDepth checks that base is adapter's file name for harness and
// returns how many path elements below TranscriptDir the file sits.
func transcriptDepth(adapter, harness, base string) (int, error) {
	switch adapter {
	case AdapterClaudeCode:
		if base != harness+".jsonl" {
			return 0, fmt.Errorf("not Claude Code's transcript of session %s", harness)
		}
	case AdapterCodex:
		if m := codexRollout.FindStringSubmatch(base); m == nil || m[1] != harness {
			return 0, fmt.Errorf("not Codex's rollout of thread %s", harness)
		}
	default:
		return 0, fmt.Errorf("adapter %q keeps no transcript cilock reads", adapter)
	}
	return depths[adapter], nil
}

// under returns path relative to root, both with their directories' symlinks
// resolved, and whether it sits exactly depth path elements below root.
func under(root, path string, depth int) (string, bool) {
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", false
	}
	realDir, err := filepath.EvalSymlinks(filepath.Dir(path))
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(realRoot, filepath.Join(realDir, filepath.Base(path)))
	ok := err == nil && !strings.HasPrefix(rel, "..") && strings.Count(rel, string(filepath.Separator)) == depth-1
	return rel, ok
}

// Locate finds adapter's transcript of harness: exactly one file, or an error.
func Locate(adapter, harness string) (string, error) {
	if !uuidRE.MatchString(harness) {
		return "", ErrHarnessID
	}
	root, err := TranscriptDir(adapter)
	if err != nil {
		return "", err
	}
	// The directories are listed, never globbed: the root is a literal path,
	// whatever characters CLAUDE_CONFIG_DIR or CODEX_HOME hold.
	// A directory that cannot be listed fails the search: a unique match
	// among the readable ones is not a unique match.
	dirs := []string{root}
	for range depths[adapter] - 1 {
		if dirs, err = subdirs(dirs); err != nil {
			return "", err
		}
	}
	var found []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			return "", err
		}
		for _, e := range entries {
			if p := filepath.Join(d, e.Name()); CheckTranscript(adapter, harness, p) == nil {
				found = append(found, p)
			}
		}
	}
	if len(found) != 1 {
		return "", fmt.Errorf("found %d %s transcripts of session %s under %s, want one", len(found), adapter, harness, root)
	}
	return found[0], nil
}

// subdirs lists the directories directly inside each of dirs.
func subdirs(dirs []string) ([]string, error) {
	var out []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				out = append(out, filepath.Join(d, e.Name()))
			}
		}
	}
	return out, nil
}

// checkLog refuses a log state that is not one cilock wrote.
func checkLog(l *LogState) error {
	if l == nil {
		return nil
	}
	if _, err := decodeRoot(l.Head.Root); err != nil || l.Epoch < 0 || l.Offset < 0 || l.Transcript == "" {
		return ErrMalformed
	}
	return nil
}
