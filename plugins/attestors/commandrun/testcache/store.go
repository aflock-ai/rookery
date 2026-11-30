// Copyright 2026 The Rookery Contributors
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

package testcache

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

// MaxCandidates is how many entries one pre-key may hold before a lookup is a
// miss: a cap must not feed an exact answer (design section 2, step 2).
const MaxCandidates = 50

// Entry is one recorded run. Only a servable pass is ever a candidate.
type Entry struct {
	V        int      `json:"v"`
	Step     string   `json:"step"`
	Pre      string   `json:"pre"`
	Key      string   `json:"key"`
	Manifest Manifest `json:"manifest"`
	Verdict  string   `json:"verdict"` // pass or fail
	Servable bool     `json:"servable"`
	// Relaxed is Servable with the recorder's own gaps ignored. Nothing serves
	// on it; the replay counts it to size what the gaps cost.
	Relaxed   bool          `json:"relaxed"`
	Refusals  []string      `json:"refusals"`
	Recorder  string        `json:"recorder"`
	Trust     string        `json:"trust"`
	Gaps      []readset.Gap `json:"gaps"`
	WallMS    int64         `json:"wall_ms"`
	HashMS    int64         `json:"hash_ms"`
	CreatedAt time.Time     `json:"created_at"`
}

// Store is a directory of entries, one file per key, plus a log of shadow events.
type Store struct{ Dir string }

func (s Store) path(pre, key string) string {
	return filepath.Join(s.Dir, "entries", pre[:2], pre, key+".json")
}

// guard refuses a store path that goes through a symlink below the root: a
// store dir inside a checkout is writable by whoever wrote the checkout.
func (s Store) guard(p string) error {
	rel, err := filepath.Rel(s.Dir, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("testcache: %s is outside the store", p)
	}
	cur := s.Dir
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		if fi, err := os.Lstat(cur); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("testcache: %s is a symlink inside the store", cur)
		}
	}
	return nil
}

// Put writes e atomically; an entry for the same key is replaced.
func (s Store) Put(e Entry) error {
	p := s.path(e.Pre, e.Key)
	if err := s.guard(filepath.Dir(p)); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		return err
	}
	if err := s.guard(filepath.Dir(p)); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	_, werr := tmp.Write(b)
	cerr := tmp.Close()
	if err := errors.Join(werr, cerr); err != nil {
		_ = os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), p)
}

// Candidates returns the servable passes under pre, newest first. tooMany is
// true when more than MaxCandidates exist: the caller must treat that as a
// miss, not pick among a truncated set. An unreadable entry is skipped; it can
// only remove a hit.
func (s Store) Candidates(pre string, relaxed bool) (out []Entry, tooMany bool, err error) {
	dir := filepath.Dir(s.path(pre, "x"))
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(files) > MaxCandidates {
		return nil, true, nil // a cap must not feed an exact answer: too many is a miss, read or not
	}
	var held int64
	for _, f := range files {
		b, err := readEntry(filepath.Join(dir, f.Name()))
		if err != nil {
			continue
		}
		if held += int64(len(b)); held > maxStoreBytes {
			return nil, true, nil
		}
		var e Entry
		if json.Unmarshal(b, &e) != nil || e.Pre != pre || e.Verdict != "pass" || !(e.Servable || (relaxed && e.Relaxed)) {
			continue
		}
		out = append(out, e)
	}
	if len(out) > MaxCandidates {
		return nil, true, nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, false, nil
}

// Append adds one line to the shadow event log.
func (s Store) Append(ev Event) error {
	if err := os.MkdirAll(s.Dir, 0o750); err != nil {
		return err
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(s.Dir, "shadow.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY|openNoFollow, 0o640) //nolint:gosec // G304: inside the store
	if err != nil {
		return err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("testcache: %s is not a regular file", filepath.Join(s.Dir, "shadow.jsonl"))
	}
	_, werr := f.Write(append(b, '\n'))
	return errors.Join(werr, f.Close())
}

// maxEntryBytes bounds one stored entry. A real manifest is a few MiB at most
// (77k reads measured at about 12 MiB); a larger file is not one of ours.
const maxEntryBytes = 16 << 20

// maxStoreBytes bounds what one lookup holds in memory across all candidates.
const maxStoreBytes = 256 << 20

// readEntry reads one entry file without trusting it: no symlink is followed,
// nothing but a regular file is read, and the read is bounded, so a store
// inside a checkout cannot point cilock at /dev/zero or a FIFO.
func readEntry(p string) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|openNoFollow, 0) //nolint:gosec // G304: inside the store
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxEntryBytes {
		return nil, fmt.Errorf("testcache: %s is not a regular entry of bounded size", p)
	}
	return io.ReadAll(io.LimitReader(f, maxEntryBytes+1))
}

// Get reads one entry, servable or not: the replay's mutation arm needs the
// manifest of a run whatever its verdict.
func (s Store) Get(pre, key string) (Entry, error) {
	var e Entry
	b, err := readEntry(s.path(pre, key))
	if err != nil {
		return e, err
	}
	return e, json.Unmarshal(b, &e)
}
