// jade:ring local
// Copyright 2026 The Aflock Authors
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
	"bufio"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// D15-6 (docs/design/attestation-anchors.md, row D15-h): the anchor contract's
// Lean model (FedRAMP/Cilock/Anchors.lean, pinned in testdata/anchors_lean/PIN)
// is evaluated over a grid of subjects by testdata/anchors_lean/Export.lean,
// and every verdict it prints is replayed here against Canonical, the
// compiled registry, the per-kind allowlist and the hub list.
//
// rookery has no honour or land predicate yet (LA-3 adds them to the engine),
// so goHonoured, goAccepting and goLands below compose them from the pieces
// that do exist. What this pins is the DATA the proofs rest on: a registry
// row, a kind, an allowlist entry or a hub value that changes so that Go
// admits something the model refuses turns this red.
//
// The comparison is one-sided on purpose. Go admitting what the model refuses
// is always a failure. Go refusing what the model admits is allowed only for a
// named, still-occurring divergence (knownStricter), each of which must match
// at least one vector, so a divergence that stops occurring is removed here
// rather than left as dead tolerance.

type leanSubject struct {
	Attestor string `json:"attestor"`
	Prefix   string `json:"prefix"`
	Kind     string `json:"kind"`
	Alg      string `json:"alg"`
	Value    string `json:"value"`
}

type leanVector struct {
	Case      string       `json:"case"`
	Subject   leanSubject  `json:"subject"`
	Anchor    *leanSubject `json:"anchor"`
	Honoured  *bool        `json:"honoured"`
	Accepting *bool        `json:"accepting"`
	Lands     *bool        `json:"lands"`
}

// leanAttestors maps the model's short attestor names to the resolved types
// the registry keys rows by. A model attestor with no entry has no rookery
// row yet; its vectors are skipped by name (leanSkipped), never dropped.
var leanAttestors = map[string]string{
	"git": "https://aflock.ai/attestations/git/v0.1",
	"oci": "https://aflock.ai/attestations/oci/v0.1",
}

// leanSkipped is every model key rookery does not register yet: the
// api-snapshot rows of 3.7, blocked on the sha1 question that section names.
var leanSkipped = []string{
	"api-snapshot aws-account:",
	"api-snapshot cloudflare-account:",
	"api-snapshot github-head-commit:",
	"api-snapshot github-org:",
	"api-snapshot iac-commit:",
	"api-snapshot image:",
	"api-snapshot okta-org:",
}

// knownStricter names each way rookery refuses what the model admits.
var knownStricter = map[string]func(s leanSubject) bool{
	// A registry row names exactly one algorithm from its kind's allowlist
	// (A3, 3c.4); the model's rows carry none. Two cases fall here today:
	// the commithash: row is sha1 only, so a sha256 commit is refused until
	// the lane that attests sha256 object-format repositories adds its row
	// (3.3), while the model admits both; and the model's accepting ignores
	// the algorithm (its lands compares it, so it never lands such a
	// subject), where rookery refuses the subject itself.
	"subject of an algorithm its row does not name": func(s leanSubject) bool {
		row, ok := leanRow(s)
		return ok && s.Alg != row.Algorithm
	},
}

func leanRow(s leanSubject) (AnchorRegistryRow, bool) {
	typ, ok := leanAttestors[s.Attestor]
	if !ok {
		return AnchorRegistryRow{}, false
	}
	for _, r := range AnchorRegistryRows() {
		if r.Attestor == typ && r.Prefix == s.Prefix {
			return r, true
		}
	}
	return AnchorRegistryRow{}, false
}

// goIdentity reads s the way the verifier reads a subject of row r: through
// Canonical with the row's normalization, then the row's one algorithm.
func goIdentity(s leanSubject) (Identity, bool) {
	row, ok := leanRow(s)
	if !ok || AnchorKind(s.Kind) != row.Kind {
		return Identity{}, false
	}
	id, err := Canonical(row.Kind, s.Value, row.Normalization)
	if err != nil || id.Algorithm != s.Alg || id.Algorithm != row.Algorithm {
		return Identity{}, false
	}
	return id, true
}

func goHonoured(s leanSubject) bool {
	row, ok := leanRow(s)
	if !ok || row.Class != ClassAnchor {
		return false
	}
	id, ok := goIdentity(s)
	return ok && slices.Contains(KindAlgorithms(id.Kind), id.Algorithm) && !IsHubValue(id.Value)
}

func goAccepting(s leanSubject) bool {
	row, ok := leanRow(s)
	if !ok || (row.Class != ClassAnchor && row.Class != ClassAcceptor) {
		return false
	}
	_, ok = goIdentity(s)
	return ok
}

func goLands(a, s leanSubject) bool {
	ai, aok := goIdentity(a)
	si, sok := goIdentity(s)
	return goHonoured(a) && goAccepting(s) && aok && sok && ai == si
}

func loadLeanVectors(t *testing.T) []leanVector {
	t.Helper()
	f, err := os.Open("testdata/anchors_lean/vectors.jsonl")
	require.NoError(t, err)
	defer f.Close()
	var out []leanVector
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var v leanVector
		require.NoError(t, json.Unmarshal(sc.Bytes(), &v), "vector %q", sc.Text())
		out = append(out, v)
	}
	require.NoError(t, sc.Err())
	return out
}

func TestAnchorLeanDifferential(t *testing.T) {
	t.Parallel()
	vectors := loadLeanVectors(t)
	require.NotEmpty(t, vectors)

	hit := map[string]int{}
	skipped := map[string]bool{}
	covered := map[string]bool{}
	var compared, landsTrue, goLandsTrue int

	// check records one verdict pair. key names the vector in a failure.
	check := func(key string, model, got bool, subjects ...leanSubject) {
		t.Helper()
		compared++
		if model == got {
			return
		}
		if got {
			t.Errorf("%s: rookery admits what the Lean model refuses", key)
			return
		}
		// Sorted, so a vector two divergences cover is counted under the same
		// one every run.
		names := make([]string, 0, len(knownStricter))
		for name := range knownStricter {
			names = append(names, name)
		}
		slices.Sort(names)
		for _, name := range names {
			if slices.ContainsFunc(subjects, knownStricter[name]) {
				hit[name]++
				return
			}
		}
		t.Errorf("%s: rookery refuses what the Lean model admits, and no named divergence covers it", key)
	}
	mapped := func(s leanSubject) bool {
		if _, ok := leanAttestors[s.Attestor]; ok {
			return true
		}
		skipped[s.Attestor+" "+s.Prefix] = true
		return false
	}

	for _, v := range vectors {
		s := v.Subject
		switch v.Case {
		case "subject":
			require.NotNil(t, v.Honoured)
			require.NotNil(t, v.Accepting)
			if !mapped(s) {
				continue
			}
			covered[leanAttestors[s.Attestor]+" "+s.Prefix] = true
			key := strings.Join([]string{s.Attestor, s.Prefix, s.Kind, s.Alg, s.Value}, " ")
			check("honoured "+key, *v.Honoured, goHonoured(s), s)
			check("accepting "+key, *v.Accepting, goAccepting(s), s)
		case "lands":
			require.NotNil(t, v.Anchor)
			require.NotNil(t, v.Lands)
			a := *v.Anchor
			if !mapped(a) || !mapped(s) {
				continue
			}
			if *v.Lands {
				landsTrue++
			}
			if goLands(a, s) {
				goLandsTrue++
			}
			key := strings.Join([]string{a.Attestor, a.Prefix, a.Kind, a.Alg, "->", s.Attestor, s.Prefix, s.Kind, s.Alg}, " ")
			check("lands "+key, *v.Lands, goLands(a, s), a, s)
		default:
			t.Fatalf("unknown vector case %q", v.Case)
		}
	}

	// Nothing is dropped silently: the skipped keys are exactly the named ones.
	gotSkipped := make([]string, 0, len(skipped))
	for k := range skipped {
		gotSkipped = append(gotSkipped, k)
	}
	slices.Sort(gotSkipped)
	require.Equal(t, leanSkipped, gotSkipped, "model keys with no rookery row")

	// Every rookery row is in the model: a row added here without a model row
	// has no proof behind it.
	for _, r := range AnchorRegistryRows() {
		require.True(t, covered[r.Attestor+" "+r.Prefix], "registry row %s %s has no Lean vector", r.Attestor, r.Prefix)
	}

	// Each named divergence still occurs; one that does not is stale tolerance.
	for name := range knownStricter {
		require.Positive(t, hit[name], "known divergence %q no longer occurs; remove it", name)
	}

	// Non-vacuity: the grid exercises admitting verdicts, not only refusals.
	require.Positive(t, landsTrue, "no vector lands; the grid proves only refusals")
	require.Positive(t, goLandsTrue, "rookery lands no vector; the comparison proves only refusals")
	t.Logf("compared %d verdicts; stricter-by-name %v; skipped %d model keys", compared, hit, len(gotSkipped))
}
