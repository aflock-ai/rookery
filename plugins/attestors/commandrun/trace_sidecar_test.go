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

package commandrun

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// busyboxShape is the process tree a `make -j8` of busybox signed under the
// ptrace backend: 5,865 processes, each opening a long list of files, most of
// them shared headers (cmdlines and paths intern; the open lists do not).
const (
	busyboxProcesses = 5865
	busyboxOpens     = 100
)

func syntheticDigest(s string) cryptoutil.DigestSet {
	sum := sha256.Sum256([]byte(s))
	return cryptoutil.DigestSet{{Hash: crypto.SHA256}: hex.EncodeToString(sum[:])}
}

// syntheticTrace builds a finished run with n processes opening `opens` files
// each: 60% from a shared header set, the rest private to the process.
func syntheticTrace(n, opens int, exit int, extraOpen string) *CommandRun {
	rc := New(WithCommand([]string{"make", "-j8"}))
	rc.ExitCode = exit
	rc.Stdout = "built"
	rc.Processes = make([]ProcessInfo, n)
	for i := range rc.Processes {
		files := make(map[string]cryptoutil.DigestSet, opens)
		for j := 0; j < opens; j++ {
			var path string
			if j*10 < opens*6 {
				path = fmt.Sprintf("/usr/include/shared/h%04d.h", j)
			} else {
				path = fmt.Sprintf("/work/obj/p%05d/f%03d.o", i, j)
			}
			files[path] = syntheticDigest(path)
		}
		if i == 1 && extraOpen != "" {
			files[extraOpen] = syntheticDigest(extraOpen)
		}
		rc.Processes[i] = ProcessInfo{
			ProcessID: 1000 + i, ParentPID: 1, Comm: "cc1", Program: "/usr/libexec/gcc/cc1",
			Cmdline: fmt.Sprintf("cc1 -quiet f%05d.c", i), OpenedFiles: files,
		}
	}
	return rc
}

// finish runs the end-of-Attest decision the way Attest does.
func finish(t *testing.T, rc *CommandRun) *CommandRun {
	t.Helper()
	require.NoError(t, rc.splitTraceIfLarge())
	return rc
}

func marshalled(t *testing.T, a attestation.Attestor) []byte {
	t.Helper()
	b, err := json.Marshal(a)
	require.NoError(t, err)
	return b
}

func TestSmallTraceStaysInlineV02(t *testing.T) {
	rc := finish(t, syntheticTrace(20, 10, 0, ""))
	require.Equal(t, Type, rc.Type())
	require.Empty(t, rc.Companions())
	require.NotContains(t, string(marshalled(t, rc)), `"trace"`)
}

// The goal: a statement the 4 MiB limit refuses today fits, with the whole tree
// in the companion.
func TestBusyboxSizedTraceSplitsUnderTheLimit(t *testing.T) {
	t.Parallel()
	inline := syntheticTrace(busyboxProcesses, busyboxOpens, 0, "")
	inline.traceSplitThreshold = 0
	require.NoError(t, inline.splitTraceIfLarge())
	inlineBytes := marshalled(t, inline)
	require.Greater(t, len(inlineBytes), 4<<20, "the inline v0.2 form must be over the 4 MiB limit, or this test proves nothing")

	rc := finish(t, syntheticTrace(busyboxProcesses, busyboxOpens, 0, ""))
	require.Equal(t, SkeletonType, rc.Type())
	skeleton := marshalled(t, rc)
	require.Less(t, len(skeleton), 64<<10, "the skeleton is what goes in the commit-keyed statement")

	companions := rc.Companions()
	require.Len(t, companions, 1)
	require.Equal(t, TraceCompanionType, companions[0].Type())
	body := marshalled(t, companions[0])
	require.Greater(t, len(body), 4<<20, "the companion carries the whole tree")

	var meta struct {
		Meta struct {
			Version string       `json:"version"`
			Trace   *V02TraceRef `json:"trace"`
		} `json:"_meta"`
	}
	require.NoError(t, json.Unmarshal(skeleton, &meta))
	require.Equal(t, "v0.3", meta.Meta.Version)
	sum := sha256.Sum256(body)
	require.Equal(t, hex.EncodeToString(sum[:]), meta.Meta.Trace.SHA256)
	require.Equal(t, len(body), meta.Meta.Trace.Bytes)
	require.Equal(t, busyboxProcesses, meta.Meta.Trace.Processes)

	subjects := companions[0].(attestation.Subjecter).Subjects()
	require.Equal(t, map[string]cryptoutil.DigestSet{TraceCompanionName: {{Hash: crypto.SHA256}: meta.Meta.Trace.SHA256}}, subjects,
		"the companion is findable by the digest the skeleton signs, and by nothing else")
}

func splitPair(t *testing.T, bad string) (inline *CommandRun, skeleton []byte, companion []byte) {
	t.Helper()
	inline = syntheticTrace(300, 40, 0, bad)
	inline.traceSplitThreshold = 0
	require.NoError(t, inline.splitTraceIfLarge())
	split := syntheticTrace(300, 40, 0, bad)
	split.traceSplitThreshold = 1024
	require.NoError(t, split.splitTraceIfLarge())
	require.NotNil(t, split.traceOut)
	return inline, marshalled(t, split), marshalled(t, split.Companions()[0])
}

func decodeSkeleton(t *testing.T, skeleton []byte) *SkeletonDecoder {
	t.Helper()
	d := newSkeletonDecoder()
	require.NoError(t, json.Unmarshal(skeleton, d))
	return d
}

// The hydrated v0.3 and the v0.2 the producer would have signed inline reach
// Rego as the same document.
func TestHydratedSkeletonReadsAsTheInlineV02(t *testing.T) {
	inline, skeleton, companion := splitPair(t, "")
	d := decodeSkeleton(t, skeleton)
	view, err := d.HydrateTrace(companion)
	require.NoError(t, err)
	require.IsType(t, &CommandRun{}, view)
	require.Equal(t, Type, view.Type(), "the hydrated view is the v0.2 document it marshals")

	viaInline := New()
	require.NoError(t, json.Unmarshal(marshalled(t, inline), viaInline))
	require.JSONEq(t, string(marshalled(t, viaInline)), string(marshalled(t, view)))

	require.Equal(t, string(skeleton), string(marshalled(t, d)), "hydration leaves the skeleton as signed")
}

func TestUnhydratedSkeletonMarshalsAsTheSkeleton(t *testing.T) {
	_, skeleton, _ := splitPair(t, "")
	d := decodeSkeleton(t, skeleton)
	require.Equal(t, string(skeleton), string(marshalled(t, d)))
}

func TestHydrateRefusesAnythingButTheSignedCompanion(t *testing.T) {
	_, skeleton, companion := splitPair(t, "")
	_, _, otherCompanion := splitPair(t, "/etc/shadow")

	flipped := append([]byte(nil), companion...)
	flipped[len(flipped)/2] ^= 0x01

	cases := map[string][]byte{
		"a flipped byte":              flipped,
		"truncated":                   companion[:len(companion)-1],
		"empty":                       nil,
		"another run's companion":     otherCompanion,
		"a v0.3-looking body":         []byte(`{"_meta":{"version":"v0.3"}}`),
		"the skeleton fed back in":    skeleton,
		"valid JSON, wrong content":   []byte(`{}`),
		"the right bytes plus a tail": append(append([]byte(nil), companion...), ' '),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			d := decodeSkeleton(t, skeleton)
			view, err := d.HydrateTrace(body)
			require.ErrorIs(t, err, attestation.ErrTraceMismatch)
			require.Nil(t, view, "nothing is returned on a refusal")
			require.Equal(t, string(skeleton), string(marshalled(t, d)), "the skeleton is unchanged")
		})
	}
}

// A skeleton claiming a clean exit over a trace whose run failed is refused
// even if the companion's own digest is right: the digest binds the companion
// to the skeleton, and the skeleton's claims must agree with it.
func TestHydrateRefusesACompanionThatDisagreesWithTheSkeleton(t *testing.T) {
	_, skeleton, companion := splitPair(t, "")
	var s map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(skeleton, &s))
	s["exitcode"] = json.RawMessage("0")
	s["stdout"] = json.RawMessage(`"something else"`)
	forged, err := json.Marshal(s)
	require.NoError(t, err)
	d := decodeSkeleton(t, forged)
	_, err = d.HydrateTrace(companion)
	require.ErrorIs(t, err, attestation.ErrTraceMismatch)
	require.Contains(t, err.Error(), "disagrees")
}

// The skeleton keeps every claim the run made except the trace tables: program,
// scripts, summary, key guard, counts, capture mode. Hydration replaces what
// Rego reads with the companion, so a skeleton that says anything the companion
// does not is two different claims under one signature. Every claim the
// skeleton carries is perturbed in turn, at the first leaf, with the companion
// left valid; each must be refused. Only _meta.version (checked at decode) and
// _meta.sections (byte offsets the collection's re-encoding may move) are out.
func TestHydrateRefusesASkeletonThatDisagreesWithItsCompanionAnywhere(t *testing.T) {
	rc := syntheticTrace(300, 40, 0, "")
	rc.Program = &ProgramRef{Lookup: ProgramLookupAbsolute, Path: "/usr/bin/make", RealPath: "/usr/bin/make"}
	rc.Scripts = []ScriptRef{{Path: "/work/Makefile"}}
	rc.Summary = &TraceSummary{CaptureMode: "ptrace", TraceModeDetail: "ptrace+seccomp"}
	rc.keyGuard = &V02KeyGuard{Applied: true, YamaPtraceScope: 1}
	rc.traceSplitThreshold = 1024
	require.NoError(t, rc.splitTraceIfLarge())
	require.NotNil(t, rc.traceOut)
	skeleton, companion := rc.traceOut.skeleton, rc.traceOut.body
	_, err := decodeSkeleton(t, skeleton).HydrateTrace(companion)
	require.NoError(t, err, "the honest pair hydrates")

	var top map[string]any
	require.NoError(t, json.Unmarshal(skeleton, &top))
	for _, k := range []string{"program", "scripts", "summary"} {
		require.Contains(t, top, k, "the fixture must carry %s or this test proves nothing about it", k)
	}
	paths := [][]string{{"forged-claim"}}
	for k := range top {
		if k != "_meta" {
			paths = append(paths, []string{k})
		}
	}
	for k := range top["_meta"].(map[string]any) {
		if k != "version" && k != "sections" {
			paths = append(paths, []string{"_meta", k})
		}
	}
	require.Contains(t, paths, []string{"_meta", "keyGuard"})
	// One verdict over every path, so a failure names all the claims accepted.
	var accepted []string
	for _, path := range paths {
		var m map[string]any
		require.NoError(t, json.Unmarshal(skeleton, &m))
		parent := m
		for _, k := range path[:len(path)-1] {
			parent = parent[k].(map[string]any)
		}
		last := path[len(path)-1]
		parent[last] = perturb(parent[last])
		forged, err := json.Marshal(m)
		require.NoError(t, err)
		d := newSkeletonDecoder()
		if err := json.Unmarshal(forged, d); err != nil {
			require.Equal(t, []string{"_meta", "trace"}, path, "only the pointer is checked at decode: %v", err)
			continue
		}
		if _, err := d.HydrateTrace(companion); !errors.Is(err, attestation.ErrTraceMismatch) {
			accepted = append(accepted, fmt.Sprintf("%v (%v)", path, err))
		}
	}
	sort.Strings(accepted)
	require.Empty(t, accepted, "a skeleton contradicting its companion here was hydrated")
}

// perturb changes a JSON value at its first leaf, keeping its shape where it can.
func perturb(v any) any {
	switch x := v.(type) {
	case nil:
		return "forged"
	case string:
		return x + "-forged"
	case float64:
		return x + 1
	case bool:
		return !x
	case []any:
		if len(x) == 0 {
			return []any{"forged"}
		}
		x[0] = perturb(x[0])
		return x
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		if len(keys) == 0 {
			return map[string]any{"forged": true}
		}
		sort.Strings(keys)
		x[keys[0]] = perturb(x[keys[0]])
		return x
	}
	return "forged"
}

func TestSkeletonWithAnUnusablePointerIsRefusedAtDecode(t *testing.T) {
	_, skeleton, _ := splitPair(t, "")
	for name, mutate := range map[string]func(m map[string]any){
		"no trace":       func(m map[string]any) { delete(m["_meta"].(map[string]any), "trace") },
		"short sha":      func(m map[string]any) { m["_meta"].(map[string]any)["trace"].(map[string]any)["sha256"] = "abc" },
		"upper-case sha": func(m map[string]any) { m["_meta"].(map[string]any)["trace"].(map[string]any)["sha256"] = "ABCDEF" },
		"huge": func(m map[string]any) {
			m["_meta"].(map[string]any)["trace"].(map[string]any)["bytes"] = MaxTraceCompanionBytes + 1
		},
		"v0.2 version": func(m map[string]any) { m["_meta"].(map[string]any)["version"] = "v0.2" },
	} {
		t.Run(name, func(t *testing.T) {
			var m map[string]any
			require.NoError(t, json.Unmarshal(skeleton, &m))
			mutate(m)
			b, err := json.Marshal(m)
			require.NoError(t, err)
			require.Error(t, json.Unmarshal(b, newSkeletonDecoder()))
		})
	}
}

// The producer and the decoder share one companion ceiling. A producer that
// signs a skeleton pointing at a companion the decoder refuses has signed
// evidence no verifier can accept, even with the exact companion in hand. The
// ceiling is lowered to this run's companion size so the boundary is exercised
// without allocating 512 MiB: at the limit the pair is produced and decodes, one
// byte over it nothing is produced and the run fails.
func TestProducerNeverSignsASkeletonTheDecoderRefuses(t *testing.T) {
	probe := syntheticTrace(300, 40, 0, "")
	probe.traceSplitThreshold = 1024
	require.NoError(t, probe.splitTraceIfLarge())
	require.NotNil(t, probe.traceOut)
	size := len(probe.traceOut.body)

	saved := maxTraceCompanionBytes
	t.Cleanup(func() { maxTraceCompanionBytes = saved })

	maxTraceCompanionBytes = size
	at := syntheticTrace(300, 40, 0, "")
	at.traceSplitThreshold = 1024
	require.NoError(t, at.splitTraceIfLarge(), "a companion exactly at the ceiling is produced")
	d := decodeSkeleton(t, marshalled(t, at))
	_, err := d.HydrateTrace(marshalled(t, at.Companions()[0]))
	require.NoError(t, err, "and the decoder accepts it")

	maxTraceCompanionBytes = size - 1
	over := syntheticTrace(300, 40, 0, "")
	over.traceSplitThreshold = 1024
	err = over.splitTraceIfLarge()
	require.Error(t, err, "a companion one byte over the ceiling must not be signed")
	require.Contains(t, err.Error(), "ceiling")
	require.Nil(t, over.traceOut)
	require.Empty(t, over.Companions())
}

// Hydration is pure, so serialization has one answer per object. The signed
// collection serializes as the signed entries, byte for byte, and decodes back
// through the registered v0.3 decoder however often it was resolved. The
// resolved copy a policy reads is typed as the v0.2 document it marshals and
// decodes back through the v0.2 decoder with the whole trace. Before, the
// hydrated decoder marshalled a v0.2 body under the v0.3 type, an entry the
// v0.3 decoder refuses (Codex review, round 6 of #13478).
func TestHydratedCollectionRoundTripsThroughTheRealDecoders(t *testing.T) {
	inline, skeleton, companion := splitPair(t, "")
	sum := sha256.Sum256(companion)
	digest := hex.EncodeToString(sum[:])
	lookup := func(d string) ([]byte, bool) {
		if d == digest {
			return companion, true
		}
		return nil, false
	}

	signedJSON := collectionJSON(t, SkeletonType, skeleton)
	var signed attestation.Collection
	require.NoError(t, json.Unmarshal(signedJSON, &signed), "the signed collection decodes through the registered v0.3 decoder")
	before, err := json.Marshal(signed)
	require.NoError(t, err)

	for i := 0; i < 3; i++ {
		hydrated, bodies, err := signed.ResolveTraces(lookup)
		require.NoError(t, err, "resolution %d", i)
		require.Equal(t, map[string][]byte{digest: companion}, bodies, "resolution %d returns the companion it used", i)
		require.Equal(t, Type, hydrated.Attestations[0].Type, "the copy's entry is typed as the document it marshals")

		again, err := json.Marshal(signed)
		require.NoError(t, err)
		require.Equal(t, string(before), string(again), "resolution %d left the signed collection as it was", i)
		var redecoded attestation.Collection
		require.NoError(t, json.Unmarshal(again, &redecoded), "the signed collection re-decodes")
		require.IsType(t, &SkeletonDecoder{}, redecoded.Attestations[0].Attestation)

		view, err := json.Marshal(hydrated)
		require.NoError(t, err)
		var policyView attestation.Collection
		require.NoError(t, json.Unmarshal(view, &policyView), "the resolved copy re-decodes")
		run, ok := policyView.Attestations[0].Attestation.(*CommandRun)
		require.True(t, ok, "as the v0.2 run, got %T", policyView.Attestations[0].Attestation)
		require.Len(t, run.Processes, len(inline.Processes), "with the whole trace, not the skeleton")
		require.JSONEq(t, string(marshalled(t, inline)), string(marshalled(t, run)))
	}

	_, _, err = signed.ResolveTraces(nil)
	require.ErrorIs(t, err, attestation.ErrTraceNotResolved, "nothing an earlier resolution did stands in for the companion")
}

func collectionJSON(t *testing.T, typ string, predicate []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"name": "build",
		"attestations": []map[string]any{{
			"type":        typ,
			"attestation": json.RawMessage(predicate),
			"starttime":   "2026-10-17T00:00:00Z",
			"endtime":     "2026-10-17T00:00:01Z",
		}},
	})
	require.NoError(t, err)
	return b
}

// The verifier reads a skeleton through attestation.TraceViewer: the type it
// reports must be the type of what HydrateTrace returns, and the view bytes
// must be what that run marshals to.
func TestSkeletonDecoderIsATraceViewer(t *testing.T) {
	_, skeleton, companion := splitPair(t, "")
	d := decodeSkeleton(t, skeleton)
	var v attestation.TraceViewer = d
	run, err := d.HydrateTrace(companion)
	require.NoError(t, err)
	require.Equal(t, run.Type(), v.HydratedType())
	view, err := v.HydrateTraceView(companion)
	require.NoError(t, err)
	require.Equal(t, string(marshalled(t, run)), string(view))
	again, err := v.HydrateTraceView(companion)
	require.NoError(t, err)
	require.Equal(t, string(view), string(again), "the verifier produces a body twice and needs the same bytes")
}
