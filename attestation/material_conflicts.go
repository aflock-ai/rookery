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

package attestation

import (
	"crypto"
	"encoding/json"
	"fmt"
	"iter"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
)

// MaterialTypeV04 is the material predicate that may carry signed read
// conflicts (docs/design/planned/trace-material-read-conflicts.md, section 8).
// Verifiers decode it; producers still emit material/v0.3.
const MaterialTypeV04 = "https://aflock.ai/attestations/material/v0.4"

// MaterialTypeV03 is the material predicate cilock emits today. v0.4 is its
// one-way upgrade (legacy.go upgradedTypes).
const MaterialTypeV03 = "https://aflock.ai/attestations/material/v0.3"

// MaterialConflict is one path a step read with more than one content. It is
// not a material: the path has no leaf, and every content read is listed.
type MaterialConflict struct {
	Path        string   `json:"path"`
	FileDigests []string `json:"fileDigests"`
	Source      string   `json:"source,omitempty"`
}

// The conflict sources a producer signs for a conflict the trace explains by
// the step's own opens (docs/design/planned/trace-material-read-conflicts.md,
// section 11). Any other source, an empty one included, is unexplained (class
// G): the step read the path through a read-only open before, or without, a
// write of its own. No verifier rule reads these values: under a v0.3 pin
// every conflict refuses whatever its source (section 9.2, 11 Decided 2), and
// under a v0.4 pin the artifactsFrom rules read no source either. A v0.4
// policy's Rego may read them and admit what it chooses.
const (
	// MaterialConflictSourceOwnWrite (class O): every open that read the path
	// came after an open of the step's that emptied or created the file, on
	// the same path, device and inode (a compiler's archive the linker reads
	// back). That is order and identity, not content: the tracer does not see
	// the bytes a write left, so a process outside the step that rewrote the
	// file in between still leaves this source (design 11.3).
	MaterialConflictSourceOwnWrite = "trace-own-write"
	// MaterialConflictSourceWriteOpen (class W): every open that read the path
	// either is one MaterialConflictSourceOwnWrite describes or itself asked
	// for write access, and at least one is the second kind: state the step
	// keeps in place (a counter every tool process updates). Its first read is
	// of bytes that were there before the step.
	MaterialConflictSourceWriteOpen = "trace-write-open"
)

// ExplainedMaterialConflictSource reports whether source is one of the two a
// producer signs for a conflict the trace explains by the step's own opens.
// It is the producer's classification, not a verdict.
func ExplainedMaterialConflictSource(source string) bool {
	return source == MaterialConflictSourceOwnWrite || source == MaterialConflictSourceWriteOpen
}

// MaterialConflicter is implemented by attestations that sign read conflicts.
type MaterialConflicter interface {
	MaterialConflicts() map[string][]cryptoutil.DigestSet
}

// ValidateMaterialConflicts refuses a conflict list no conformant producer
// writes. Each rule closes a reading that would let a conflict go unseen: an
// empty path matches nothing, one digest is a material rather than a conflict,
// a duplicate path collapses two entries into one, and an unsorted or
// duplicated digest list has more than one signed spelling.
func ValidateMaterialConflicts(cs []MaterialConflict) error {
	seen := make(map[string]struct{}, len(cs))
	total := 0
	for _, c := range cs {
		if c.Path == "" {
			return fmt.Errorf("material conflicts: empty path")
		}
		if _, dup := seen[c.Path]; dup {
			return fmt.Errorf("material conflicts: duplicate path %q", c.Path)
		}
		seen[c.Path] = struct{}{}
		if len(c.FileDigests) < 2 {
			return fmt.Errorf("material conflicts: %q lists %d digest(s); a conflict needs at least two", c.Path, len(c.FileDigests))
		}
		total += len(c.FileDigests)
		if total > fileinventory.MaxEntries {
			return fmt.Errorf("material conflicts: more than %d digests", fileinventory.MaxEntries)
		}
		for i, d := range c.FileDigests {
			if !lowerHexSHA256(d) {
				return fmt.Errorf("material conflicts: %q digest %q is not a lowercase hex sha256", c.Path, d)
			}
			if i > 0 && c.FileDigests[i-1] >= d {
				return fmt.Errorf("material conflicts: %q digests are not strictly sorted", c.Path)
			}
		}
	}
	return nil
}

// ValidateMaterialConflictLeaves refuses a conflict path that is also a leaf
// path of the same predicate: the leaf asserts one content for a path the
// predicate says was read with several (design section 8.2). It runs wherever
// the leaves become known: at decode for inline leaves, at hydration for an
// inventory or manifest.
func ValidateMaterialConflictLeaves(cs []MaterialConflict, leafPaths iter.Seq[string]) error {
	if len(cs) == 0 {
		return nil
	}
	conflicted := make(map[string]struct{}, len(cs))
	for _, c := range cs {
		conflicted[c.Path] = struct{}{}
	}
	for p := range leafPaths {
		if _, ok := conflicted[p]; ok {
			return fmt.Errorf("material conflicts: %q is both a conflict and a leaf", p)
		}
	}
	return nil
}

// MaterialConflictMap is the verifier's view of a validated conflict list.
func MaterialConflictMap(cs []MaterialConflict) map[string][]cryptoutil.DigestSet {
	if len(cs) == 0 {
		return nil
	}
	out := make(map[string][]cryptoutil.DigestSet, len(cs))
	for _, c := range cs {
		ds := make([]cryptoutil.DigestSet, 0, len(c.FileDigests))
		for _, d := range c.FileDigests {
			ds = append(ds, cryptoutil.DigestSet{{Hash: crypto.SHA256}: d})
		}
		out[c.Path] = ds
	}
	return out
}

// decodeMaterialConflicts reads and validates the optional "conflicts" key of
// a material parent predicate.
func decodeMaterialConflicts(data []byte) ([]MaterialConflict, error) {
	var p struct {
		Conflicts []MaterialConflict `json:"conflicts"`
	}
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if err := ValidateMaterialConflicts(p.Conflicts); err != nil {
		return nil, err
	}
	return p.Conflicts, nil
}

func lowerHexSHA256(d string) bool {
	if len(d) != 64 {
		return false
	}
	for _, c := range d {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// MaterialConflicts aggregates the read conflicts every attestation in the
// collection signed. A path conflicted in any attestation is conflicted.
func (c *Collection) MaterialConflicts() map[string][]cryptoutil.DigestSet {
	var out map[string][]cryptoutil.DigestSet
	for _, a := range c.Attestations {
		mc, ok := a.Attestation.(MaterialConflicter)
		if !ok {
			continue
		}
		for p, ds := range mc.MaterialConflicts() {
			if out == nil {
				out = make(map[string][]cryptoutil.DigestSet)
			}
			out[p] = append(out[p], ds...)
		}
	}
	return out
}
