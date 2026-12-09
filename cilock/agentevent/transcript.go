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

// LogState is what the store keeps of one session's log.
type LogState struct {
	Transcript string `json:"transcript"`
	Epoch      int    `json:"epoch"`
	Head       Head   `json:"head"`
	// Offset is the transcript bytes Head covers, newlines included.
	Offset int64 `json:"offset"`
	// Checkpoint is the head the last checkpoint of this epoch carried.
	Checkpoint *Head `json:"checkpoint,omitempty"`
}

// Synced is one sync of a session's log.
type Synced struct {
	State LogState
	// Rewrote is true when this sync started State.Epoch because the
	// transcript no longer extended the previous head.
	Rewrote bool
	// Leaves are every leaf of the epoch, in order.
	Leaves []Hash
	// Previous is, for Checkpoint, the head the epoch's last checkpoint
	// carried, or nil when this is the epoch's first.
	Previous *Head
}

// ErrTranscriptBound is returned by Attach for a session already reading
// another transcript: a log never changes files.
var ErrTranscriptBound = errors.New("the session already reads another transcript")

// ErrNoTranscript is returned by Sync for a session no transcript was attached to.
var ErrNoTranscript = errors.New("no transcript is attached to the session")

// Attach binds harness's session to the transcript at path, once. path must be
// the harness's own transcript for that session (CheckTranscript).
func (st Store) Attach(harness, path string) error {
	s, err := st.Lookup(harness)
	if err == nil {
		s, err = st.mine(s)
	}
	if err != nil {
		return err
	}
	logPath, err := st.logPath(harness)
	if err != nil {
		return err
	}
	if err := CheckTranscript(adapterOf(st, s), harness, path); err != nil {
		return err
	}
	return auth.WithStoreLock(logPath, func() error {
		cur, err := readLogState(logPath)
		switch {
		case err == nil && cur.Transcript == path:
			return nil
		case err == nil:
			return ErrTranscriptBound
		case !errors.Is(err, os.ErrNotExist):
			return err
		}
		return st.writeLog(logPath, LogState{Transcript: path, Head: HeadOf(nil)})
	})
}

// Sync reads harness's transcript and advances its log: a new head that
// extends the last one, or the first head of the next epoch.
func (st Store) Sync(harness string) (Synced, error) { return st.sync(harness, false) }

// Checkpoint syncs and records the new head as the epoch's last checkpoint,
// in one step under the session's lock, and returns the one it replaces.
func (st Store) Checkpoint(harness string) (Synced, error) { return st.sync(harness, true) }

func (st Store) sync(harness string, checkpoint bool) (Synced, error) {
	s, err := st.Lookup(harness)
	if err == nil {
		s, err = st.mine(s)
	}
	if err != nil {
		return Synced{}, err
	}
	salt, _ := hex.DecodeString(s.Salt) // readSession checked it
	logPath, err := st.logPath(harness)
	if err != nil {
		return Synced{}, err
	}
	var out Synced
	err = auth.WithStoreLock(logPath, func() error {
		prev, err := readLogState(logPath)
		if errors.Is(err, os.ErrNotExist) {
			return ErrNoTranscript
		} else if err != nil {
			return err
		}
		if err := CheckTranscript(adapterOf(st, s), harness, prev.Transcript); err != nil {
			return err
		}
		leaves, offset, err := ReadLeaves(prev.Transcript, salt)
		if err != nil {
			return err
		}
		next := LogState{Transcript: prev.Transcript, Epoch: prev.Epoch, Head: HeadOf(leaves), Offset: offset, Checkpoint: prev.Checkpoint}
		if !extendsHead(prev.Head, leaves) {
			next.Epoch++
			next.Checkpoint = nil
			out.Rewrote = true
		}
		if checkpoint {
			out.Previous = next.Checkpoint
			next.Checkpoint = &next.Head
		}
		out.State, out.Leaves = next, leaves
		return st.writeLog(logPath, next)
	})
	return out, err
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
	fi, err := os.Lstat(path)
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

func (st Store) logPath(harness string) (string, error) {
	p, err := st.path(harness)
	if err != nil {
		return "", err
	}
	return marker(p, "log"), nil
}

func readLogState(path string) (LogState, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- <store dir>/<validated UUID>.log
	if err != nil {
		return LogState{}, err
	}
	var s LogState
	if err := json.Unmarshal(b, &s); err != nil {
		return LogState{}, fmt.Errorf("session log %s: %w", path, ErrMalformed)
	}
	if _, err := decodeRoot(s.Head.Root); err != nil || s.Epoch < 0 || s.Offset < 0 {
		return LogState{}, fmt.Errorf("session log %s: %w", path, ErrMalformed)
	}
	return s, nil
}

func (st Store) writeLog(path string, s LogState) error {
	b, _ := json.Marshal(s)
	tmp, err := st.writeTemp(b)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp) }()
	return os.Rename(tmp, path)
}
