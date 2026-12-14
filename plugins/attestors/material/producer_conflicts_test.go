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
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	validation "github.com/santhosh-tekuri/jsonschema/v5"
	"github.com/stretchr/testify/require"
)

// material/v0.4 read conflicts, producer side, behind
// --attestor-material-sign-conflicts (#25501; design
// docs/design/planned/trace-material-read-conflicts.md 4.1, 10 and 11.7).

// syntheticConflictDigest stands in for command-run's conflictingReadsDigest:
// on main a disputed path is still in TraceInputs, with a value no producer
// matches.
const syntheticConflictDigest = "5555555555555555555555555555555555555555555555555555555555555555"

// conflictTraceProbe is a trace provider that also reports read conflicts.
// Like command-run, it lists every disputed path in TraceInputs too, with the
// synthetic digest.
type conflictTraceProbe struct {
	inventoryTraceProbe
	conflicts map[string][]attestation.CaptureEntry
}

func (p *conflictTraceProbe) TraceInputs() map[string]attestation.CaptureEntry {
	out := make(map[string]attestation.CaptureEntry, len(p.inputs)+len(p.conflicts))
	for k, v := range p.inputs {
		out[k] = v
	}
	for k := range p.conflicts {
		out[k] = attestation.CaptureEntry{Digest: map[string]string{"sha256": syntheticConflictDigest}, Source: "trace-readtap-conflict"}
	}
	return out
}

func (p *conflictTraceProbe) TraceInputConflicts() map[string][]attestation.CaptureEntry {
	return p.conflicts
}

func sha(d string) attestation.CaptureEntry {
	return attestation.CaptureEntry{Digest: map[string]string{"sha256": d}, Source: "trace-readtap"}
}

func sourced(d, source string) attestation.CaptureEntry {
	return attestation.CaptureEntry{Digest: map[string]string{"sha256": d}, Source: source}
}

func finalizeTrace(t *testing.T, a *Attestor, probe *conflictTraceProbe) {
	t.Helper()
	ctx, err := attestation.NewContext("conflicts", []attestation.Attestor{a, probe},
		attestation.WithWorkingDir(t.TempDir()), attestation.WithCaptureMode(attestation.CaptureTrace))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NoError(t, a.Finalize(ctx))
}

func signing(opts ...Option) *Attestor {
	return New(append([]Option{WithSignConflicts(true)}, opts...)...)
}

// Without the option nothing changes: the body is material/v0.3, the disputed
// path is a leaf carrying the synthetic digest, and no conflict is signed.
func TestConflictsUnsignedByDefault(t *testing.T) {
	a := New()
	finalizeTrace(t, a, &conflictTraceProbe{
		inventoryTraceProbe: inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{"/w/a": sha(digestC)}},
		conflicts:           map[string][]attestation.CaptureEntry{"/w/p": {sha(digestB), sha(digestA)}},
	})
	require.Equal(t, Type, a.Type())
	require.Equal(t, cryptoutil.DigestSet{{Hash: crypto.SHA256}: syntheticConflictDigest}, a.Materials()["/w/p"])
	require.Empty(t, a.conflicts)
	body, err := json.Marshal(a)
	require.NoError(t, err)
	require.NotContains(t, string(body), "conflicts")
}

// The option is a cilock flag, off unless asked for.
func TestSignConflictsIsAnOffByDefaultOption(t *testing.T) {
	var found bool
	for _, c := range configOptions() {
		if c.Name() == optSignConflicts {
			found = true
		}
	}
	require.True(t, found, "sign-conflicts must be registered as --attestor-material-%s", optSignConflicts)
	require.False(t, New().signConflicts)
}

// With the option, a path read with two contents is signed as a conflict under
// material/v0.4: no leaf (the synthetic one is gone), every content listed
// sorted, and the predicate decodes and validates against the published
// schema, inline and compact.
func TestTraceConflictsAreSignedAsV04(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	require.NoError(t, err)
	schema, err := validation.CompileString("material.json", string(raw))
	require.NoError(t, err)

	for _, compact := range []bool{false, true} {
		var opts []Option
		if compact {
			opts = append(opts, WithCompactInventory(true))
		}
		a := signing(opts...)
		finalizeTrace(t, a, &conflictTraceProbe{
			inventoryTraceProbe: inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{"/w/a": sha(digestC)}},
			conflicts:           map[string][]attestation.CaptureEntry{"/w/p": {sha(digestB), sha(digestA)}},
		})
		require.Equal(t, TypeV04, a.Type(), "compact=%v", compact)
		require.NotContains(t, a.Materials(), "/w/p", "a disputed path has no leaf")
		require.Equal(t, uint64(1), a.TreeSize)

		body, err := json.Marshal(a)
		require.NoError(t, err)
		require.NotContains(t, string(body), syntheticConflictDigest)
		var v map[string]any
		require.NoError(t, json.Unmarshal(body, &v))
		require.NoError(t, schema.Validate(v), "compact=%v", compact)
		require.Equal(t, []any{map[string]any{"path": "/w/p", "fileDigests": []any{digestA, digestB}, "source": "trace-readtap"}}, v["conflicts"])

		decoded := New()
		require.NoError(t, json.Unmarshal(body, decoded), "compact=%v: the signed body must pass the verifier's own conflict checks", compact)
		require.Equal(t, map[string][]cryptoutil.DigestSet{"/w/p": {
			{{Hash: crypto.SHA256}: digestA}, {{Hash: crypto.SHA256}: digestB},
		}}, decoded.MaterialConflicts())
	}
}

// With the option a conflict-free body is material/v0.4 too: a release that
// pins v0.4 to require a conflict-aware producer must not refuse that
// producer's clean runs (section 10 Decided 2's undo; GA cilock v4.15.0
// carries the #22656 alias, so a v0.3 pin still reads it).
func TestSigningConflictFreeBodyIsV04(t *testing.T) {
	for _, conflicts := range []map[string][]attestation.CaptureEntry{nil, {}} {
		a := signing()
		finalizeTrace(t, a, &conflictTraceProbe{
			inventoryTraceProbe: inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{"/w/a": sha(digestC)}},
			conflicts:           conflicts,
		})
		require.Equal(t, TypeV04, a.Type())
		body, err := json.Marshal(a)
		require.NoError(t, err)
		require.NotContains(t, string(body), "conflicts")
	}
}

// A step whose every read is disputed still signs its conflicts, with zero
// leaves kept inline (design 8.2, 8.3 rule 2).
func TestEveryReadConflictedStillSigns(t *testing.T) {
	a := signing(WithCompactInventory(true))
	finalizeTrace(t, a, &conflictTraceProbe{
		conflicts: map[string][]attestation.CaptureEntry{"/w/p": {sha(digestA), sha(digestB)}},
	})
	require.Equal(t, TypeV04, a.Type())
	require.Equal(t, uint64(0), a.TreeSize)
	body, err := json.Marshal(a)
	require.NoError(t, err)
	var v map[string]any
	require.NoError(t, json.Unmarshal(body, &v))
	require.Equal(t, []any{}, v["leaves"], "zero leaves stay inline: the compact form refuses treeSize 0")
	require.Len(t, v["conflicts"], 1)
	require.NoError(t, json.Unmarshal(body, New()))
}

// Entries that differ only outside sha256 do not dispute the content the
// material tree commits to: one material with its real digest, no conflict,
// and no synthetic leaf left behind.
func TestConflictAgreeingOnSHA256IsOneMaterial(t *testing.T) {
	a := signing()
	finalizeTrace(t, a, &conflictTraceProbe{conflicts: map[string][]attestation.CaptureEntry{
		"/w/p": {
			{Digest: map[string]string{"sha256": digestA, "sha1": "1"}},
			{Digest: map[string]string{"sha256": digestA, "sha1": "2"}},
		},
	}})
	require.Empty(t, a.conflicts)
	require.Equal(t, map[string]cryptoutil.DigestSet{"/w/p": {{Hash: crypto.SHA256}: digestA}}, a.Materials())
}

// A disputed read the tree cannot commit to refuses signing: a read with no
// sha256 cannot be shown to agree with the others, and a disputed path with no
// read listed would otherwise vanish from the predicate.
func TestDisputedReadWithoutSHA256RefusesSigning(t *testing.T) {
	for name, es := range map[string][]attestation.CaptureEntry{
		"one read lacks sha256": {{Digest: map[string]string{"sha256": digestB}}, {Digest: map[string]string{"sha1": "3"}}},
		"every read lacks it":   {{Digest: map[string]string{"sha1": "4"}}, {Digest: map[string]string{"sha1": "5"}}},
		"an empty sha256 value": {{Digest: map[string]string{"sha256": digestB}}, {Digest: map[string]string{"sha256": ""}}},
		"no read listed at all": {},
		"a nil entry list":      nil,
	} {
		t.Run(name, func(t *testing.T) {
			a := signing()
			ctx, err := attestation.NewContext("conflicts", []attestation.Attestor{a, &conflictTraceProbe{conflicts: map[string][]attestation.CaptureEntry{"/w/q": es}}},
				attestation.WithWorkingDir(t.TempDir()), attestation.WithCaptureMode(attestation.CaptureTrace))
			require.NoError(t, err)
			require.NoError(t, ctx.RunAttestors())
			require.ErrorContains(t, a.Finalize(ctx), "/w/q")
		})
	}
}

// Entries of one conflict that disagree on source explain nothing, in either
// order.
func TestMixedConflictSourcesAreUnexplained(t *testing.T) {
	own, open := attestation.MaterialConflictSourceOwnWrite, attestation.MaterialConflictSourceWriteOpen
	for _, es := range [][]attestation.CaptureEntry{
		{sourced(digestA, own), sourced(digestB, "trace-readtap")},
		{sourced(digestA, "trace-readtap"), sourced(digestB, own)},
		{sourced(digestA, own), sourced(digestB, open)},
		{sourced(digestA, own), sourced(digestB, own), sourced(digestC, "")},
	} {
		a := signing()
		finalizeTrace(t, a, &conflictTraceProbe{conflicts: map[string][]attestation.CaptureEntry{"/w/p": es}})
		require.Len(t, a.conflicts, 1)
		require.Equal(t, "trace-readtap", a.conflicts[0].Source, "%+v", es)
	}
}

// The signed collection carries material/v0.4 under the option, conflicts or
// not, and keeps it through a round trip: a verifier reads the collection's
// type, not a freshly decoded attestor's Type().
func TestSigningCollectionRecordsV04(t *testing.T) {
	for _, conflicts := range []map[string][]attestation.CaptureEntry{nil, {"/w/p": {sha(digestA), sha(digestB)}}} {
		a := signing()
		finalizeTrace(t, a, &conflictTraceProbe{
			inventoryTraceProbe: inventoryTraceProbe{inputs: map[string]attestation.CaptureEntry{"/w/a": sha(digestC)}},
			conflicts:           conflicts,
		})
		body, err := json.Marshal(attestation.NewCollectionAttestation(attestation.CompletedAttestor{Attestor: a}))
		require.NoError(t, err)
		var back attestation.CollectionAttestation
		require.NoError(t, json.Unmarshal(body, &back))
		require.Equal(t, TypeV04, back.Type, "the collection keeps the URI the producer signed")
		_, decoded := back.Attestation.(*Attestor)
		require.True(t, decoded, "a v0.4 collection entry decodes through the material factory")
	}
}

// A conflict the trace explains is signed with its source, and stays a
// conflict for every rule that names a path (section 11 Decided 1 and 3).
func TestExplainedConflictIsSignedWithItsSource(t *testing.T) {
	for _, source := range []string{attestation.MaterialConflictSourceOwnWrite, attestation.MaterialConflictSourceWriteOpen} {
		a := signing()
		finalizeTrace(t, a, &conflictTraceProbe{conflicts: map[string][]attestation.CaptureEntry{
			"/tmp/go-build1/b002/_pkg_.a": {sourced(digestA, source), sourced(digestB, source)},
			"/w/HealthServlet.java":       {sha(digestA), sha(digestC)},
		}})
		require.Equal(t, TypeV04, a.Type())
		require.Empty(t, a.Materials())
		body, err := json.Marshal(a)
		require.NoError(t, err)
		decoded := New()
		require.NoError(t, json.Unmarshal(body, decoded))
		require.Len(t, decoded.MaterialConflicts(), 2)
		require.Equal(t, source, decoded.conflicts[0].Source)
		require.Equal(t, "trace-readtap", decoded.conflicts[1].Source)
	}
}

// A bound file (--attestor-material-bind) was hashed before the run: at a
// disputed path it is one more observed content, never a leaf beside the
// conflict, and the conflict is never one of the step's own writes
// (section 11 Decided 4).
func TestBoundPathThatIsAConflictJoinsIt(t *testing.T) {
	for _, bound := range []string{digestA, digestC} {
		for _, source := range []string{"trace-readtap", attestation.MaterialConflictSourceOwnWrite, attestation.MaterialConflictSourceWriteOpen} {
			a := signing()
			a.bound = map[string]cryptoutil.DigestSet{"/w/p": {{Hash: crypto.SHA256}: bound}}
			finalizeTrace(t, a, &conflictTraceProbe{conflicts: map[string][]attestation.CaptureEntry{
				"/w/p": {sourced(digestA, source), sourced(digestB, source)},
			}})
			require.NotContains(t, a.Materials(), "/w/p")
			want := []string{digestA, digestB}
			if bound == digestC {
				want = append(want, digestC)
			}
			require.Equal(t, []attestation.MaterialConflict{{Path: "/w/p", FileDigests: want, Source: "trace-readtap"}}, a.conflicts)
			body, err := json.Marshal(a)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(body, New()))
		}
	}
}
