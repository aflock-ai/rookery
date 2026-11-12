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

package gitchanges

// formal:differential
//
// Replays formal/proof-carrying-changes/vectors/changes.json, the Lean model's
// answers, against the real verifier. Each case is a pair of abstract trees, a
// delta (honest, or already attacked), the head trees shipped, and the model's
// outcome: the exact change list, or "incomplete". The harness builds real git
// tree bytes (synthetic blob ids, real SHA-1 of every tree), serializes the
// model's delta records to bytes, runs Walk, and demands:
//
//   - the same outcome as the model (complete with the same changes, or
//     incomplete), and, when it is complete, the true change list;
//   - for an unattacked case, that Encode writes exactly the model's delta
//     bytes and ships exactly the head trees the model says are needed;
//   - when Encode refuses a malformed tree, that counts as incomplete.
//
// The vectors live in the Judge monorepo, so this test skips when rookery is
// built on its own, unless JADE_FORMAL_DIFFERENTIAL=1 makes their absence fatal.

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

const changesVectors = "../../../../formal/proof-carrying-changes/vectors/changes.json"

type fvTree struct {
	Mode string   `json:"mode"`
	Blob string   `json:"blob"`
	Dir  *[]fvKid `json:"dir"`
}

type fvKid struct {
	N string `json:"n"`
	T fvTree `json:"t"`
}

type fvOp struct {
	K     string  `json:"k"`
	Name  string  `json:"name"`
	Mode  string  `json:"mode"`
	Blob  string  `json:"blob"`
	DirAt *string `json:"dir_at"`
}

type fvRec struct {
	Ops   *[]fvOp `json:"ops"`
	Whole *string `json:"whole"`
	// Tamper ships different bytes than the tree the parent names.
	Tamper bool `json:"tamper"`
}

type fvChange struct {
	Path    string  `json:"path"`
	Status  string  `json:"status"`
	OldMode *string `json:"old_mode"`
	OldBlob *string `json:"old_blob"`
	NewMode *string `json:"new_mode"`
	NewBlob *string `json:"new_blob"`
}

type fvCase struct {
	Name       string  `json:"name"`
	Attack     string  `json:"attack"`
	Base       fvTree  `json:"base"`
	Head       fvTree  `json:"head"`
	AltBase    *fvTree `json:"alt_base"`
	UseAltBase bool    `json:"use_alt_base"`
	Heads      []struct {
		Path  string `json:"path"`
		Forge bool   `json:"forge"`
	} `json:"heads"`
	Delta  []fvRec     `json:"delta"`
	Truth  *[]fvChange `json:"truth"`
	Expect struct {
		Complete bool       `json:"complete"`
		Changes  []fvChange `json:"changes"`
	} `json:"expect"`
}

// fvBuild turns an abstract tree into real git tree bytes.
type fvBuild struct {
	mem  memTrees
	raw  map[string][]byte // directory path -> raw tree bytes
	oid  map[string]OID    // directory path -> tree id
	root OID
}

func fvBlob(label string) OID { return OID(sha1.Sum([]byte("blob:" + label))) }

func (b *fvBuild) dir(t *testing.T, path string, kids []fvKid) OID {
	var raw []byte
	for _, k := range kids {
		sub := k.N
		if path != "" {
			sub = path + "/" + k.N
		}
		if k.T.Dir != nil {
			raw = append(raw, rawEntry("40000", k.N, b.dir(t, sub, *k.T.Dir))...)
		} else {
			raw = append(raw, rawEntry(k.T.Mode, k.N, fvBlob(k.T.Blob))...)
		}
	}
	id := b.mem.add(t, raw)
	b.raw[path], b.oid[path] = raw, id
	return id
}

func newFvBuild(t *testing.T, mem memTrees, tree fvTree) *fvBuild {
	b := &fvBuild{mem: mem, raw: map[string][]byte{}, oid: map[string]OID{}}
	b.root = b.dir(t, "", *tree.Dir)
	return b
}

// fvDelta serializes the model's records the way design 3.1 writes them. ok is
// false when a record is not representable in bytes (an unknown mode).
func fvDelta(recs []fvRec, base *fvBuild) (out []byte, ok bool) {
	var uv = func(v int) { out = binary.AppendUvarint(out, uint64(v)) }
	for _, r := range recs {
		if r.Whole != nil {
			raw, found := base.raw[*r.Whole]
			if !found {
				return nil, false
			}
			raw = append([]byte(nil), raw...)
			if r.Tamper {
				raw[len(raw)-1] ^= 0xff
			}
			uv(0)
			uv(len(raw))
			out = append(out, raw...)
			continue
		}
		uv(len(*r.Ops))
		for _, o := range *r.Ops {
			code := map[string]byte{"add": opAdd, "del": opDel, "set": opSet}[o.K]
			out = append(out, code)
			uv(len(o.Name))
			out = append(out, o.Name...)
			if o.K == "del" {
				continue
			}
			var id OID
			mode := o.Mode
			if o.DirAt != nil {
				mode, id = modeTree, base.oid[*o.DirAt]
			} else {
				id = fvBlob(o.Blob)
			}
			mc, known := modeCode(mode)
			if !known {
				return nil, false
			}
			out = append(out, mc)
			out = append(out, id[:]...)
		}
	}
	return out, true
}

// fvPlain lists changes as comparable lines, undoing the R pairing the way
// plain() does; blob ids are spelled as hex of the synthetic ids.
func fvPlain(cs []Change) []string {
	var out []string
	line := func(st, path, om, oo, nm, no string) {
		out = append(out, strings.Join([]string{st, path, om, oo, nm, no}, "|"))
	}
	for _, c := range cs {
		if c.Status == "R" {
			line("D", c.OldPath, c.OldMode, c.OldOID, "", "")
			line("A", c.Path, "", "", c.NewMode, c.NewOID)
		} else {
			line(c.Status, c.Path, c.OldMode, c.OldOID, c.NewMode, c.NewOID)
		}
	}
	sort.Strings(out)
	return out
}

func fvExpected(cs []fvChange) []string {
	out := make([]string, 0, len(cs))
	hex := func(m, b *string) (string, string) {
		if m == nil {
			return "", ""
		}
		return *m, fvBlob(*b).String()
	}
	for _, c := range cs {
		om, oo := hex(c.OldMode, c.OldBlob)
		nm, no := hex(c.NewMode, c.NewBlob)
		out = append(out, strings.Join([]string{c.Status, c.Path, om, oo, nm, no}, "|"))
	}
	sort.Strings(out)
	return out
}

func TestFormalDifferentialChanges(t *testing.T) {
	raw, err := os.ReadFile(filepath.Clean(changesVectors))
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("formal:differential: JADE_FORMAL_DIFFERENTIAL=1 but the model's vectors are unreadable: %v", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v); set JADE_FORMAL_DIFFERENTIAL=1 to make this fatal", err)
	}
	var v struct {
		Schema int      `json:"schema"`
		Cases  []fvCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if v.Schema != 1 || len(v.Cases) == 0 {
		t.Fatalf("unexpected vector file: schema %d, %d cases", v.Schema, len(v.Cases))
	}
	var complete, incomplete int
	for _, c := range v.Cases {
		t.Run(c.Name, func(t *testing.T) {
			mem := memTrees{}
			base, head := newFvBuild(t, mem, c.Base), newFvBuild(t, mem, c.Head)
			baseRoot := base.root
			if c.UseAltBase {
				baseRoot = newFvBuild(t, mem, *c.AltBase).root
			}
			attacked := c.Attack != "none"

			// Encode: the honest minter on the same trees.
			built, encErr := Encode(mem, base.root, head.root)
			if !attacked && c.Expect.Complete && encErr != nil {
				t.Fatalf("the encoder refused a case the model accepts: %v", encErr)
			}
			if encErr != nil {
				if r, _ := Reason(encErr); r != ReasonObjectMalform && r != ReasonPathUnrepr && r != ReasonTooLarge {
					t.Fatalf("encoder failed with an unexpected reason: %v", encErr)
				}
			}

			// The model's delta, as bytes.
			delta, encodable := fvDelta(c.Delta, base)
			if !attacked && encErr == nil {
				if !encodable || !bytes.Equal(delta, built.Delta) {
					t.Fatalf("Encode wrote a different delta than the model's\n got %x\nwant %x", built.Delta, delta)
				}
				var shipped, want []string
				for _, id := range built.HeadTrees {
					shipped = append(shipped, id.String())
				}
				for _, h := range c.Heads {
					want = append(want, head.oid[h.Path].String())
				}
				sort.Strings(shipped)
				sort.Strings(want)
				if strings.Join(shipped, ",") != strings.Join(want, ",") {
					t.Fatalf("Encode ships head trees %v, the model says %v are needed", shipped, want)
				}
			}

			// The verifier's view: the model's delta and head trees.
			var got []Change
			var walkErr error
			if encodable {
				var pool [][]byte
				for _, h := range c.Heads {
					r := append([]byte(nil), head.raw[h.Path]...)
					if h.Forge {
						r[len(r)-1] ^= 0xff
					}
					pool = append(pool, r)
				}
				var ht *HeadTrees
				if ht, walkErr = LoadHeadTrees(pool); walkErr == nil {
					got, walkErr = Walk(delta, baseRoot, head.root, ht)
				}
			} else {
				walkErr = fail(ReasonDeltaMismatch, "model delta is not representable")
			}

			switch {
			case walkErr != nil && c.Expect.Complete:
				t.Fatalf("model says complete, verifier says incomplete: %v", walkErr)
			case walkErr != nil:
				incomplete++
				return
			case !c.Expect.Complete:
				msg := "verifier accepted what the model refuses"
				if c.Truth != nil && fmt.Sprint(fvPlain(got)) == fmt.Sprint(fvExpected(*c.Truth)) {
					msg += " (its answer is the true diff: the model is stricter)"
				} else {
					msg += " AND its answer is not the true diff: UNSOUND"
				}
				t.Fatal(msg)
			}
			complete++
			if g, w := fvPlain(got), fvExpected(c.Expect.Changes); fmt.Sprint(g) != fmt.Sprint(w) {
				t.Fatalf("changes differ\n got %v\nwant %v", g, w)
			}
		})
	}
	t.Logf("formal:differential: cases=%d complete=%d incomplete=%d", len(v.Cases), complete, incomplete)
	if complete == 0 || incomplete == 0 {
		t.Fatal("the vectors must exercise both outcomes")
	}
}
