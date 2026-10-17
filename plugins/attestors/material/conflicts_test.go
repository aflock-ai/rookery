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
