// jade:ring local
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

package material

import (
	"crypto"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	validation "github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/stretchr/testify/require"
)

// material/v0.4 read conflicts, verifier side (#13477 step 1; design
// docs/design/planned/trace-material-read-conflicts.md section 8).

const materialV04URI = "https://aflock.ai/attestations/material/v0.4"

type conflictReporter interface {
	MaterialConflicts() map[string][]cryptoutil.DigestSet
}

var (
	digestA = strings.Repeat("a", 64)
	digestB = strings.Repeat("b", 64)
	digestC = strings.Repeat("c", 64)
)

// predicateWithConflicts is a real minted predicate (inline or compact) with
// a conflicts list added.
func predicateWithConflicts(t *testing.T, compact bool, conflicts any) []byte {
	t.Helper()
	var opts []Option
	if compact {
		opts = append(opts, WithCompactInventory(true))
	}
	a := makeMaterialAttestor(t, map[string]string{"a": "content"}, opts...)
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	if conflicts != nil {
		m["conflicts"] = conflicts
	}
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return out
}

func decodeCollectionAttestation(typ string, predicate []byte) (attestation.CollectionAttestation, error) {
	env, _ := json.Marshal(map[string]any{"type": typ, "attestation": json.RawMessage(predicate)})
	var ca attestation.CollectionAttestation
	err := json.Unmarshal(env, &ca)
	return ca, err
}

func oneConflict(path string, ds ...string) []map[string]any {
	return []map[string]any{{"path": path, "fileDigests": ds, "source": "trace-readtap"}}
}

// Both type URIs, both representations, decode through the material attestor
// and report the signed conflict.
func TestConflictsDecodeOnEitherTypeAndRepresentation(t *testing.T) {
	for _, typ := range []string{Type, materialV04URI} {
		for _, compact := range []bool{false, true} {
			name := typ[strings.LastIndex(typ, "/")+1:]
			if compact {
				name += "/compact"
			}
			t.Run(name, func(t *testing.T) {
				ca, err := decodeCollectionAttestation(typ, predicateWithConflicts(t, compact, oneConflict("src/A.java", digestA, digestB)))
				require.NoError(t, err)
				_, isMaterial := ca.Attestation.(*Attestor)
				require.True(t, isMaterial, "%s must decode through the material attestor, got %T", typ, ca.Attestation)
				cr, ok := ca.Attestation.(conflictReporter)
				require.True(t, ok, "%T does not report conflicts", ca.Attestation)
				got := cr.MaterialConflicts()["src/A.java"]
				require.Len(t, got, 2)
				sha := cryptoutil.DigestValue{Hash: crypto.SHA256}
				require.Equal(t, digestA, got[0][sha])
				require.Equal(t, digestB, got[1][sha])
			})
		}
	}
}

// Every conflict list no conformant producer writes is refused at decode, in
// both representations.
func TestMalformedConflictsAreRefused(t *testing.T) {
	cases := map[string]any{
		"empty path":       oneConflict("", digestA, digestB),
		"one digest":       oneConflict("f", digestA),
		"no digests":       oneConflict("f"),
		"duplicate digest": oneConflict("f", digestA, digestA),
		"unsorted":         oneConflict("f", digestB, digestA),
		"uppercase hex":    oneConflict("f", strings.ToUpper(digestA), digestB),
		"short digest":     oneConflict("f", "abcd", digestB),
		"duplicate path": []map[string]any{
			{"path": "f", "fileDigests": []string{digestA, digestB}},
			{"path": "f", "fileDigests": []string{digestA, digestC}},
		},
	}
	for name, c := range cases {
		for _, compact := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				_, err := decodeCollectionAttestation(materialV04URI, predicateWithConflicts(t, compact, c))
				require.Error(t, err)
			})
		}
	}
}

// The signed bytes survive a decode/encode round trip, and a predicate with no
// conflicts gains no key.
func TestConflictsRoundTripAndAreAbsentWhenNone(t *testing.T) {
	in := predicateWithConflicts(t, false, oneConflict("src/A.java", digestA, digestB))
	var a Attestor
	require.NoError(t, json.Unmarshal(in, &a))
	out, err := json.Marshal(&a)
	require.NoError(t, err)
	require.JSONEq(t, string(in), string(out))

	plain := makeMaterialAttestor(t, map[string]string{"a": "content"})
	raw, err := json.Marshal(plain)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "conflicts")
	require.Equal(t, Type, plain.Type(), "the producer still emits v0.3")
}

// The published schema admits a predicate with conflicts, inline and compact.
func TestSchemaAdmitsConflicts(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	require.NoError(t, err)
	schema, err := validation.CompileString("material.json", string(raw))
	require.NoError(t, err)
	for _, compact := range []bool{false, true} {
		var v map[string]any
		require.NoError(t, json.Unmarshal(predicateWithConflicts(t, compact, oneConflict("src/A.java", digestA, digestB)), &v))
		require.NoError(t, schema.Validate(v))
	}
}

// A detached predicate learns its leaves from the manifest, so the
// conflict-versus-leaf refusal runs there too (design section 8.2).
func TestHydrateFromManifestRefusesConflictThatIsALeaf(t *testing.T) {
	files := fixtureFiles(t)
	body := manifestBody(t, newAttestedFixture(t, true, files))
	for path, wantErr := range map[string]bool{"go.mod": true, "pom.xml": false} {
		t.Run(path, func(t *testing.T) {
			consumer := newAttestedFixture(t, true, files)
			consumer.leaves = nil
			consumer.materials = nil
			consumer.conflicts = []attestation.MaterialConflict{{Path: path, FileDigests: []string{digestA, digestB}}}
			err := consumer.HydrateFromManifest(body)
			if !wantErr {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrMaterialManifestMismatch)
			require.Nil(t, consumer.Materials(), "a refused manifest must install no leaves")
		})
	}
}

// sharedConflictTable is the material/v0.4 conflict table the platform's ingest
// parser and web viewer also run (a byte-identical platform copy is held equal
// by a test on that side). The verifier must refuse exactly what they refuse
// (#14162).
const sharedConflictTable = "../../../attestation/testdata/material-v04-conflicts.json"

type sharedConflictCase struct {
	Name      string          `json:"name"`
	Conflicts json.RawMessage `json:"conflicts"`
}

// Inline (the table's own body) and compact (a minted predicate over the same
// leaf paths), on both type URIs: every refused case fails to decode or
// hydrate, every accepted case decodes, hydrates and reports its conflicts.
func TestSharedConflictTable(t *testing.T) {
	raw, err := os.ReadFile(sharedConflictTable)
	require.NoError(t, err)
	var table struct {
		Body     map[string]json.RawMessage `json:"body"`
		Accepted []sharedConflictCase       `json:"accepted"`
		Refused  []sharedConflictCase       `json:"refused"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Accepted)
	require.GreaterOrEqual(t, len(table.Refused), 12, "%s shrank", sharedConflictTable)

	var leaves []MaterialLeaf
	require.NoError(t, json.Unmarshal(table.Body["leaves"], &leaves))
	files := make(map[string]string, len(leaves))
	for _, l := range leaves {
		files[l.Path] = "content of " + l.Path
	}
	minted := makeMaterialAttestor(t, files, WithCompactInventory(true))
	inventory, err := minted.InventoryBytes()
	require.NoError(t, err)
	compactRaw, err := json.Marshal(minted)
	require.NoError(t, err)
	var compactBody map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(compactRaw, &compactBody))

	with := func(body map[string]json.RawMessage, conflicts json.RawMessage) []byte {
		b := make(map[string]json.RawMessage, len(body)+1)
		for k, v := range body {
			b[k] = v
		}
		b["conflicts"] = conflicts
		out, err := json.Marshal(b)
		require.NoError(t, err)
		return out
	}
	decode := func(typ string, compact bool, conflicts json.RawMessage) (*Attestor, error) {
		body := table.Body
		if compact {
			body = compactBody
		}
		ca, err := decodeCollectionAttestation(typ, with(body, conflicts))
		if err != nil {
			return nil, err
		}
		a, ok := ca.Attestation.(*Attestor)
		require.True(t, ok, "%s must decode through the material attestor, got %T", typ, ca.Attestation)
		if compact {
			if err := a.HydrateInventory(inventory); err != nil {
				return nil, err
			}
		}
		return a, nil
	}

	for _, typ := range []string{Type, materialV04URI} {
		for _, compact := range []bool{false, true} {
			name := typ[strings.LastIndex(typ, "/")+1:] + "/inline"
			if compact {
				name = typ[strings.LastIndex(typ, "/")+1:] + "/compact"
			}
			for _, c := range table.Refused {
				t.Run(name+"/refused/"+c.Name, func(t *testing.T) {
					_, err := decode(typ, compact, c.Conflicts)
					require.Error(t, err)
				})
			}
			for _, c := range table.Accepted {
				t.Run(name+"/accepted/"+c.Name, func(t *testing.T) {
					a, err := decode(typ, compact, c.Conflicts)
					require.NoError(t, err)
					require.Len(t, a.Materials(), len(leaves))
					var want []attestation.MaterialConflict
					require.NoError(t, json.Unmarshal(c.Conflicts, &want))
					require.Len(t, a.MaterialConflicts(), len(want))
				})
			}
		}
	}
}
