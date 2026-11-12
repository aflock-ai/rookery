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

// Package gitchanges proves which paths a commit changed.
//
// The proof is a delta of the base side against the head side (delta.go) and
// a walk that rebuilds every base tree from the head tree plus the delta and
// hashes it (walk.go). The walk trusts nothing it is handed: a tree or a delta
// record that is missing, forged or surplus makes it answer incomplete, never
// "unchanged". The design is docs/design/planned/proof-carrying-changes.md.
package gitchanges

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/pjbgf/sha1cd"
)

// Reasons a verification is incomplete. Each means "treat every path as changed".
const (
	ReasonCommitMismatch = "commit_mismatch"
	ReasonBaseMismatch   = "base_mismatch"
	ReasonHeadTreeMiss   = "head_tree_missing"
	ReasonDeltaMismatch  = "delta_mismatch"
	ReasonObjectMalform  = "object_malformed"
	ReasonListMismatch   = "list_mismatch"
	ReasonPathUnrepr     = "path_unrepresentable"
	ReasonTooLarge       = "too_large"
	ReasonUnsupported    = "unsupported_object_format"
	ReasonAttIncomplete  = "attestation_incomplete"
	ReasonTypeUnknown    = "changes_type_unknown"
)

// failure carries a reason out of the walk.
type failure struct{ reason, detail string }

func (f *failure) Error() string { return f.reason + ": " + f.detail }

func fail(reason, format string, args ...any) error {
	return &failure{reason: reason, detail: fmt.Sprintf(format, args...)}
}

// OID is a SHA-1 object id.
type OID [20]byte

func (o OID) String() string { return fmt.Sprintf("%x", o[:]) }

// ParseOID reads 40 lowercase hex digits.
func ParseOID(s string) (OID, error) {
	var o OID
	if len(s) != 40 || strings.ToLower(s) != s {
		return o, errors.New("not a 40 digit lowercase hex object id")
	}
	if _, err := hex.Decode(o[:], []byte(s)); err != nil {
		return o, errors.New("not a hex object id")
	}
	return o, nil
}

// Entry is one entry of a git tree. Mode is octal exactly as git writes it in
// a tree: "40000" for a directory.
type Entry struct {
	Name string
	Mode string
	OID  OID
}

// IsTree reports whether the entry is a directory.
func (e Entry) IsTree() bool { return e.Mode == modeTree }

const modeTree = "40000"

// The only modes a tree entry may carry, indexed by the delta's mode code.
var modeCodes = [...]string{"100644", "100755", "120000", "160000", modeTree, "100664"}

func modeCode(mode string) (byte, bool) {
	for i, m := range modeCodes {
		if m == mode {
			return byte(i), true
		}
	}
	return 0, false
}

// Kind is the kind of a leaf mode: blob, link or gitlink, or "" for a tree or
// an unknown mode. It is the kind that separates M from T.
func Kind(mode string) string {
	switch mode {
	case "100644", "100755", "100664":
		return "blob"
	case "120000":
		return "link"
	case "160000":
		return "gitlink"
	}
	return ""
}

// validName is the strict name grammar: nothing git's own tools would refuse
// to check out, and nothing a path could misread. A name with a slash would
// split into two path segments; ".git" in any case is the repository itself.
func validName(n string) error {
	switch {
	case n == "" || n == "." || n == "..":
		return fmt.Errorf("name %q", n)
	case len(n) > MaxPath:
		// No path through such a name fits MaxPath, and an unbounded name is
		// work the budgets cannot see: it is hashed again on every visit.
		return fmt.Errorf("a name of %d bytes", len(n))
	case strings.ContainsAny(n, "/\x00"):
		return fmt.Errorf("name %q holds a slash or NUL", n)
	case strings.EqualFold(n, ".git"):
		return fmt.Errorf("name %q is the repository", n)
	}
	return nil
}

// sortKey is git's tree order: bytewise on the name, a tree sorting as "name/".
func sortKey(e Entry) string {
	if e.IsTree() {
		return e.Name + "/"
	}
	return e.Name
}

// ParseTree reads raw tree bytes (no object header) under a strict grammar and
// fails closed. A tree git accepts but this refuses is incomplete, never read
// differently: "040000" read as a file would swallow a whole directory.
func ParseTree(b []byte) ([]Entry, error) {
	var out []Entry
	seen := map[string]bool{}
	prev := ""
	for len(b) > 0 {
		sp := bytes.IndexByte(b, ' ')
		if sp < 0 {
			return nil, fail(ReasonObjectMalform, "tree entry without a mode")
		}
		mode := string(b[:sp])
		if _, ok := modeCode(mode); !ok {
			return nil, fail(ReasonObjectMalform, "tree entry mode %q", mode)
		}
		b = b[sp+1:]
		nul := bytes.IndexByte(b, 0)
		if nul < 0 || len(b) < nul+1+20 {
			return nil, fail(ReasonObjectMalform, "truncated tree entry")
		}
		e := Entry{Name: string(b[:nul]), Mode: mode}
		copy(e.OID[:], b[nul+1:nul+21])
		b = b[nul+21:]
		if err := validName(e.Name); err != nil {
			return nil, fail(ReasonObjectMalform, "%v", err)
		}
		if seen[e.Name] {
			return nil, fail(ReasonObjectMalform, "tree names %q twice", e.Name)
		}
		seen[e.Name] = true
		if k := sortKey(e); len(out) > 0 && k <= prev {
			return nil, fail(ReasonObjectMalform, "tree entries out of order at %q", e.Name)
		} else {
			prev = k
		}
		out = append(out, e)
	}
	return out, nil
}

// SerializeTree writes entries in git's tree order. It sorts a copy.
func SerializeTree(entries []Entry) []byte {
	s := append([]Entry(nil), entries...)
	sort.Slice(s, func(i, j int) bool { return sortKey(s[i]) < sortKey(s[j]) })
	var b bytes.Buffer
	for _, e := range s {
		b.WriteString(e.Mode)
		b.WriteByte(' ')
		b.WriteString(e.Name)
		b.WriteByte(0)
		b.Write(e.OID[:])
	}
	return b.Bytes()
}

// HashTree is the object id of raw tree bytes, over "tree <len>\x00" + bytes,
// with collision-detecting SHA-1. Bytes that carry the near-collision blocks
// of a chosen-prefix attack are refused, the way the git attestor refuses a
// commit: a plain SHA-1 would hash them to the id the attacker wants.
func HashTree(raw []byte) (OID, error) {
	h := sha1cd.New()
	cd, ok := h.(interface {
		CollisionResistantSum(in []byte) ([]byte, bool)
	})
	if !ok {
		return OID{}, errors.New("tree hasher is not collision-detecting")
	}
	_, _ = fmt.Fprintf(h, "tree %d\x00", len(raw))
	_, _ = h.Write(raw)
	sum, collision := cd.CollisionResistantSum(nil)
	if collision {
		return OID{}, fail(ReasonObjectMalform, "tree bytes carry SHA-1 collision blocks")
	}
	var o OID
	copy(o[:], sum)
	return o, nil
}
