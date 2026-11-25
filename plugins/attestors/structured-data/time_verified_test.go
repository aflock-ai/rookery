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

package structureddata

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/producttest"
	"github.com/stretchr/testify/require"
)

func attestOne(t *testing.T, timeVerified bool) (*Attestor, map[string]any) {
	t.Helper()
	ctx := producttest.Context(t, "application/json", map[string][]byte{
		"r.json": []byte(`{"subject":"goal/c1","n":20}`),
	})
	a := New()
	WithSubjectQuery("$.subject")(a)
	WithEmbedData(true)(a)
	WithTimeVerified(timeVerified)(a)
	require.NoError(t, a.Attest(ctx))
	raw, err := json.Marshal(a)
	require.NoError(t, err)
	var pred map[string]any
	require.NoError(t, json.Unmarshal(raw, &pred))
	return a, pred
}

// v0.1 is unchanged by default: the same type and no timeVerified key, so a gate bound to v0.1 keeps matching.
func TestTimeVerifiedOffSignsV01Unchanged(t *testing.T) {
	a, pred := attestOne(t, false)
	require.Equal(t, Type, a.Type())
	require.NotContains(t, pred, "timeVerified")
	require.Contains(t, pred, "predicate")
}

// v0.2 carries timeVerified at the predicate's top level, the exact path the nested external reads
// (attestation/policy/external_latest.go: signedString(payload, "predicate", "timeVerified")), as RFC 3339 that
// is the collection time to the second and never in the future.
func TestTimeVerifiedSignsV02WithTheCollectionTime(t *testing.T) {
	before := time.Now().UTC().Truncate(time.Second)
	a, pred := attestOne(t, true)
	require.Equal(t, TypeV02, a.Type())
	tv, ok := pred["timeVerified"].(string)
	require.True(t, ok, "timeVerified is a top-level string: %v", pred)
	got, err := time.Parse(time.RFC3339, tv)
	require.NoError(t, err)
	require.Equal(t, a.Predicate.CollectedAt.Truncate(time.Second), got)
	require.False(t, got.Before(before))
	require.False(t, got.After(time.Now().UTC()))
	require.Equal(t, "goal/c1", pred["predicate"].(map[string]any)["data"].(map[string]any)["subject"],
		"the record still sits at predicate.data")
}

// A reused attestor that is switched off signs no stale timeVerified.
func TestTimeVerifiedDoesNotLeakIntoAV01Run(t *testing.T) {
	a, _ := attestOne(t, true)
	WithTimeVerified(false)(a)
	ctx := producttest.Context(t, "application/json", map[string][]byte{"r.json": []byte(`{"subject":"x"}`)})
	require.NoError(t, a.Attest(ctx))
	require.Empty(t, a.TimeVerified)
	require.Equal(t, Type, a.Type())
}

// Both predicate types are registered, so a v0.2 envelope decodes into this attestor and reads back as v0.2.
func TestBothTypesAreRegisteredAndADecodedV02StaysV02(t *testing.T) {
	require.Equal(t, []string{Type, TypeV02}, attestation.RegisteredTypes(Name))
	_, pred := attestOne(t, true)
	raw, err := json.Marshal(pred)
	require.NoError(t, err)
	decoded := New()
	require.NoError(t, json.Unmarshal(raw, decoded))
	require.Equal(t, TypeV02, decoded.Type())
	again, err := json.Marshal(decoded)
	require.NoError(t, err)
	require.JSONEq(t, string(raw), string(again), "a decoded v0.2 predicate re-encodes byte for byte (rego reads this)")
}
