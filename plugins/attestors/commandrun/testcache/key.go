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

// Package testcache is the observed key of the attested test cache
// (docs/design/planned/attested-test-reuse.md sections 2 and 3). It turns a
// read set into a key and checks a stored key against the tree as it is now.
//
// Only a shadow consumer exists: Begin says what a cache would have done and
// nothing in this package can make a caller skip a command (shadow.go).
package testcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Version is the key's "v". Any change to what the key holds bumps it.
const Version = 1

// Spec is what the key holds before anything runs: the declared half.
type Spec struct {
	Step     string            // the suite or step name
	Argv     []string          // the command as run
	Platform string            // "linux/amd64"
	Tool     map[string]string // declared tool probes (name to output)
	Env      map[string]string // the allowlisted environment, by value
	// Base is cut from every recorded path, so two checkouts of one tree
	// share a key. Scratch lists directories private to one run (TMPDIR):
	// what is under them is not an input.
	Base    string
	Scratch []string
	// Alias gives a directory a stable name, for one whose own name is random
	// (a test binary built under a temp dir): a path under it is recorded as
	// "<name>/rest" and its content is still hashed. Checked before Base.
	Alias map[string]string
}

var envName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Validate refuses a spec that would key on less than it claims. Names are
// ASCII so the canonical form's key order is the same under UTF-8 and UTF-16.
func (s Spec) Validate() error {
	if s.Step == "" || len(s.Argv) == 0 || s.Platform == "" {
		return errors.New("testcache: step, argv and platform are required")
	}
	for _, m := range []map[string]string{s.Tool, s.Env} {
		for k := range m {
			if !envName.MatchString(k) {
				return fmt.Errorf("testcache: name %q is not [A-Za-z0-9_.-]+", k)
			}
		}
	}
	return nil
}

// PreKey is sha256(JCS({v, step, argv, platform, tool, env})): cheap, known
// before the run, and the lookup name of an entry.
func (s Spec) PreKey() (string, error) {
	if err := s.Validate(); err != nil {
		return "", err
	}
	argv := make([]any, len(s.Argv))
	for i, a := range s.Argv {
		argv[i] = a
	}
	return digest(map[string]any{
		"v": Version, "step": s.Step, "argv": argv, "platform": s.Platform,
		"tool": strMap(s.Tool), "env": strMap(s.Env),
	}), nil
}

// Item is one fact of the manifest: a path and what it was.
type Item struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// Manifest is the strong half of the key: every file read with its content,
// every file executed, every probe with its result, every listing with its
// entry digest. Each list is sorted by path.
type Manifest struct {
	Reads    []Item `json:"reads"`
	Execs    []Item `json:"execs"`
	Probes   []Item `json:"probes"`
	Listings []Item `json:"listings"`
}

// Digest is sha256(JCS(manifest)).
func (m Manifest) Digest() string {
	list := func(items []Item) []any {
		out := make([]any, len(items))
		for i, it := range items {
			out[i] = map[string]any{"path": it.Path, "digest": it.Digest}
		}
		return out
	}
	return digest(map[string]any{"reads": list(m.Reads), "execs": list(m.Execs), "probes": list(m.Probes), "listings": list(m.Listings)})
}

// Key is sha256(JCS({pre, manifest})): the entry's name.
func Key(pre string, m Manifest) string {
	return digest(map[string]any{"v": Version, "pre": pre, "manifest": m.Digest()})
}

func (m Manifest) size() int { return len(m.Reads) + len(m.Execs) + len(m.Probes) + len(m.Listings) }

func sortItems(items []Item) {
	sort.Slice(items, func(i, j int) bool { return items[i].Path < items[j].Path })
}

func strMap(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func digest(v any) string {
	sum := sha256.Sum256(canon(v))
	return hex.EncodeToString(sum[:])
}

// canon is RFC 8785 for the value shapes used here: strings, ints, arrays and
// objects. Object members sort by key; a string escapes only what JSON must.
func canon(v any) []byte {
	var b strings.Builder
	writeCanon(&b, v)
	return []byte(b.String())
}

func writeCanon(b *strings.Builder, v any) {
	switch x := v.(type) {
	case string:
		b.WriteByte('"')
		for _, r := range x {
			switch {
			case r == '"':
				b.WriteString(`\"`)
			case r == '\\':
				b.WriteString(`\\`)
			case r == '\b':
				b.WriteString(`\b`)
			case r == '\f':
				b.WriteString(`\f`)
			case r == '\n':
				b.WriteString(`\n`)
			case r == '\r':
				b.WriteString(`\r`)
			case r == '\t':
				b.WriteString(`\t`)
			case r < 0x20:
				fmt.Fprintf(b, `\u%04x`, r)
			default:
				b.WriteRune(r)
			}
		}
		b.WriteByte('"')
	case int:
		b.WriteString(strconv.Itoa(x))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanon(b, e)
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeCanon(b, k)
			b.WriteByte(':')
			writeCanon(b, x[k])
		}
		b.WriteByte('}')
	default:
		panic(fmt.Sprintf("testcache: canon of %T", v))
	}
}
