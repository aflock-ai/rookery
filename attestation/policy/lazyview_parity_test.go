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

package policy

// Invariant I4 for the lazy input: lazy-then-fully-forced equals today's eager
// input, for the context build and for the evaluation over it. These tests set
// lazyViewThreshold to 0 so every member of every body is a placeholder; the
// production threshold only moves work between "decoded now" and "decoded on
// touch" and cannot change a value.
//
// What these tests cannot see, and the Lean oracle cannot either (Rego.lean does
// not model OPA's value representation, header): a bug in how stock OPA walks a
// lazy object. That class is covered by the differential over policies below
// and by the fuzz targets, not by inspection.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

// lvAllLazy makes every member a placeholder for the test's duration.
func lvAllLazy(t *testing.T) {
	t.Helper()
	saved := lazyViewThreshold
	lazyViewThreshold = 0
	t.Cleanup(func() { lazyViewThreshold = saved })
}

// lvPassed builds a passed collection named name holding atts, with the given
// companions retained as the gate retains them.
func lvPassed(ref, name string, atts []attestation.CollectionAttestation, companions ...[]byte) PassedCollection {
	traces := map[string][]byte{}
	for _, c := range companions {
		sum := lvDigest(c)
		traces[sum] = c
	}
	cvr := source.CollectionVerificationResult{
		CollectionEnvelope: source.CollectionEnvelope{Collection: attestation.Collection{Name: name, Attestations: atts}},
	}
	cvr.Reference = ref
	pc := PassedCollection{Collection: cvr}
	if len(traces) > 0 {
		pc.traces = forgeVerifiedTraces(traces)
	}
	return pc
}

func lvDigest(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func lvRaw(typ, body string) attestation.CollectionAttestation {
	return attestation.CollectionAttestation{Type: typ, Attestation: attestation.NewRawAttestation(typ, json.RawMessage(body))}
}

func lvSkelAtt(d string, light bool, claims string) attestation.CollectionAttestation {
	sk := lvSkeleton{Digest: d}
	if claims != "" {
		sk.Claims = json.RawMessage(claims)
	}
	if light {
		return attestation.CollectionAttestation{Type: lvV03, Attestation: &lvSkeletonLight{lvSkeleton: sk}}
	}
	return attestation.CollectionAttestation{Type: lvV03, Attestation: &sk}
}

// lvStrict forces a context into the value eager evaluation sees.
func lvStrict(t *testing.T, ctx interface{}) ast.Value {
	t.Helper()
	// json round trip first, exactly as rego.Input does with a native map.
	v, err := ast.InterfaceToValue(ctx)
	require.NoError(t, err)
	return v
}

func lvJSON(t *testing.T, v ast.Value) string {
	t.Helper()
	x, err := ast.JSON(v)
	require.NoError(t, err)
	b, err := json.Marshal(x)
	require.NoError(t, err)
	return string(b)
}

// lvWrap is buildRegoInput's wrapping for a step context and an attestor body.
func lvWrap(attestor interface{}, stepCtx map[string]interface{}) interface{} {
	return buildRegoInput(attestor, []map[string]interface{}{stepCtx})
}

func TestPageFaultContextParity(t *testing.T) {
	lvAllLazy(t)
	big, bigDigest := lvCompanion(400, "[INFO] Building\nSuccessfully built 0123456789ab\n")
	small, smallDigest := lvCompanion(3, "x")
	require.Equal(t, bigDigest, lvDigest(big))

	cases := map[string]map[string]StepResult{
		"raw attestors only": {"build": {Passed: []PassedCollection{lvPassed("a", "build", []attestation.CollectionAttestation{
			lvRaw("image", `{"id":"sha256:abc","tags":["a:1","b:2"],"size":123456789012345678,"f":1.50,"e":1e2}`),
			lvRaw("environment", `{"os":"linux","variables":{"A":"1","B":"2"},"s":"<>& é\n"}`),
		})}}},
		"skeleton without light view": {"build": {Passed: []PassedCollection{lvPassed("a", "build",
			[]attestation.CollectionAttestation{lvSkelAtt(bigDigest, false, `{"k":1}`), lvRaw("image", `{"id":"x"}`)}, big)}}},
		"skeleton with light view": {"build": {Passed: []PassedCollection{lvPassed("a", "build",
			[]attestation.CollectionAttestation{lvSkelAtt(bigDigest, true, `{"k":1}`), lvRaw("image", `{"id":"x"}`)}, big)}}},
		"two collections, first wins the legacy key": {"build": {Passed: []PassedCollection{
			lvPassed("b", "build", []attestation.CollectionAttestation{lvSkelAtt(smallDigest, true, "")}, small),
			lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(bigDigest, true, "")}, big),
		}}},
		"two steps": {
			"build": {Passed: []PassedCollection{lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(bigDigest, true, "")}, big)}},
			"test":  {Passed: []PassedCollection{lvPassed("t", "test", []attestation.CollectionAttestation{lvRaw("junit", `{"tests":[1,2,3]}`)})}},
		},
		"non-object bodies": {"build": {Passed: []PassedCollection{lvPassed("a", "build", []attestation.CollectionAttestation{
			lvRaw("arr", `[1,2,{"a":null}]`), lvRaw("nul", `null`), lvRaw("str", `"hi"`), lvRaw("num", `7`), lvRaw("empty", `{}`),
		})}}},
		"duplicate top-level key": {"build": {Passed: []PassedCollection{lvPassed("a", "build", []attestation.CollectionAttestation{
			lvRaw("dup", `{"a":1,"b":{"x":1},"a":2}`),
		})}}},
		"hydration refused skips the collection": {"build": {Passed: []PassedCollection{
			lvPassed("a", "build", []attestation.CollectionAttestation{lvRaw("image", `{"id":"dropped"}`), {Type: lvV03, Attestation: &lvSkeleton{Digest: bigDigest, Fail: true}}}, big),
			lvPassed("b", "build", []attestation.CollectionAttestation{lvRaw("image", `{"id":"kept"}`)}),
		}}},
		"missing companion skips the collection": {"build": {Passed: []PassedCollection{
			lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(bigDigest, true, "")}),
		}}},
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		results := cases[name]
		t.Run(name, func(t *testing.T) {
			var deps []string
			for k := range results {
				deps = append(deps, k)
			}
			sort.Strings(deps)
			eager, lazy, eerr, lerr := lvBuild(t, deps, results, nil)
			require.Equal(t, eerr == nil, lerr == nil)
			if eerr != nil {
				require.Equal(t, eerr.Error(), lerr.Error())
				return
			}
			attestor := map[string]interface{}{"own": json.Number("1")}
			ew, lw := lvWrap(attestor, eager), lvWrap(attestor, lazy)

			// Forced through the strict conversion (what a whole-document read does).
			ev, lv := lvStrict(t, ew), lvStrict(t, lw)
			require.Zero(t, ast.Compare(ev, lv), "strict conversion differs:\n eager %s\n lazy  %s", lvJSON(t, ev), lvJSON(t, lv))
			require.JSONEq(t, lvJSON(t, ev), lvJSON(t, lv))

			// Forced through the lazy object (what OPA gets).
			lo, err := lazyInputValue(lw)
			require.NoError(t, err)
			require.Zero(t, ast.Compare(ev, lo), "lazy object differs from eager input")
			require.JSONEq(t, lvJSON(t, ev), lvJSON(t, lo))
		})
	}
}

// A light view that is wrong must fail the same comparison, or the test above
// proves nothing about the contract.
func TestPageFaultContextParityDetectsALyingLightView(t *testing.T) {
	lvAllLazy(t)
	body, d := lvCompanion(50, "out")
	sk := &lvSkeletonLight{lvSkeleton: lvSkeleton{Digest: d}, LieAbout: true}
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{{Type: lvV03, Attestation: sk}}, body)}}}
	eager, _ := buildStepContextChecked([]string{"build"}, results)
	lazy, _ := lvLazyOnly([]string{"build"}, results, nil)
	require.NotZero(t, ast.Compare(lvStrict(t, eager), lvStrict(t, lazy)))
}

func TestPageFaultContextRenamedSpellingsKeyBothWays(t *testing.T) {
	lvAllLazy(t)
	body, d := lvCompanion(20, "out")
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, true, "")}, body)}}}
	lazy, err := lvLazyOnly([]string{"build"}, results, nil)
	require.NoError(t, err)
	step := lazy["build"].(map[string]interface{})
	spellings := attestation.RenamedSpellings(lvV02)
	require.GreaterOrEqual(t, len(spellings), 2, "the fixture must exercise a renamed type")
	for _, s := range spellings {
		require.Contains(t, step, s)
	}
	// The key the hydrated view is filed under is the view's type, not the skeleton's.
	require.NotNil(t, step[lvV02])
}

func TestPageFaultContextAmbiguousCollectionRefusesLikeEager(t *testing.T) {
	lvAllLazy(t)
	b1, d1 := lvCompanion(10, "one")
	b2, d2 := lvCompanion(11, "two")
	for name, atts := range map[string][]attestation.CollectionAttestation{
		"two different skeletons":                        {lvSkelAtt(d1, true, ""), lvSkelAtt(d2, true, "")},
		"two different skeletons, no light view":         {lvSkelAtt(d1, false, ""), lvSkelAtt(d2, false, "")},
		"same skeleton twice does not conflict":          {lvSkelAtt(d1, true, ""), lvSkelAtt(d1, true, "")},
		"different raw bodies":                           {lvRaw("image", `{"id":"a"}`), lvRaw("image", `{"id":"b"}`)},
		"identical raw bodies do not conflict":           {lvRaw("image", `{"id":"a"}`), lvRaw("image", `{"id":"a"}`)},
		"a raw v0.2 body against an equal skeleton view": {lvRaw(lvV02, string(lvViewBytes(t, b1, d1))), lvSkelAtt(d1, true, "")},
		"a raw v0.2 body against a different skeleton":   {lvRaw(lvV02, string(lvViewBytes(t, b1, d1))), lvSkelAtt(d2, true, "")},
	} {
		t.Run(name, func(t *testing.T) {
			results := map[string]StepResult{"build": {Passed: []PassedCollection{lvPassed("a", "build", atts, b1, b2)}}}
			_, eerr := buildStepContextChecked([]string{"build"}, results)
			_, lerr := lvLazyOnly([]string{"build"}, results, nil)
			require.Equal(t, eerr == nil, lerr == nil, "eager %v lazy %v", eerr, lerr)
			if eerr != nil {
				require.Equal(t, eerr.Error(), lerr.Error())
			}
		})
	}
}

// lvViewBytes is what the typed marshal of the hydrated companion is.
func lvViewBytes(t *testing.T, body []byte, digest string) []byte {
	t.Helper()
	v, err := (&lvSkeleton{Digest: digest}).HydrateTrace(body)
	require.NoError(t, err)
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

// Hydration is deferred: with a light view nothing is hydrated until a policy
// reads a heavy member, and a read of a light member never faults.
func TestPageFaultFaultsFollowTheMemberTouched(t *testing.T) {
	lvAllLazy(t)
	body, d := lvCompanion(200, "[INFO] Building\nSuccessfully built 0123456789ab\n")
	for _, light := range []bool{true, false} {
		t.Run(fmt.Sprintf("light=%v", light), func(t *testing.T) {
			// Claims are decoded and the trace is deferred by size, as in production.
			lazyViewThreshold = 1 << 10
			results := map[string]StepResult{"build": {Passed: []PassedCollection{
				lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, light, "")}, body)}}}
			read := func(t *testing.T, rule string) (denies []string, faults int64) {
				stats := &lazyStats{}
				ctx, err := lvLazyOnly([]string{"build"}, results, stats)
				require.NoError(t, err)
				in, err := lazyInputValue(lvWrap(map[string]interface{}{}, ctx))
				require.NoError(t, err)
				res := lvEval(t, in, rule)
				return res.denies, stats.Faults()
			}
			stdoutRule := `package p
deny[msg] { input.steps.build["` + lvV02 + `"].stdout == "x"; msg := "no" }
`
			d1, f1 := read(t, stdoutRule)
			require.Empty(t, d1)
			require.Zero(t, f1, "a read of stdout must not fault the trace")

			procRule := `package p
deny[msg] { input.steps.build["` + lvV02 + `"].processes[_].pid == 1005; msg := "found" }
`
			d2, f2 := read(t, procRule)
			require.Equal(t, []string{`"found"`}, d2)
			require.Positive(t, f2)
		})
	}
}

// Adobe's push.rego reads the build through bare `input` handed to object.get
// with constant keys. That must stay lazy: the stdout read faults nothing, and a
// read of a heavy member faults exactly that member. A key computed at run time
// is still correct (it faults only what it reaches).
func TestPageFaultAdobeObjectGetShapeStaysLazy(t *testing.T) {
	lvAllLazy(t)
	lazyViewThreshold = 1 << 10
	body, d := lvCompanion(200, "[INFO] Building\nSuccessfully built 0123456789ab\n")
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, true, "")}, body)}}}
	adobe := `package p
build_stdout := object.get(object.get(object.get(object.get(input, "steps", {}), "build", {}),
    "` + lvV02 + `", {}), "stdout", "")
ids := {id | m := regex.find_all_string_submatch_n("Successfully built ([0-9a-f]{12})", build_stdout, -1)[_]; id := m[1]}
deny[msg] { count(ids) > 0; msg := sprintf("%v", [ids]) }
`
	pols := []RegoPolicy{{Name: "adobe", Module: []byte(adobe)}}
	require.False(t, modulesUseInputWith(pols), "a bare input argument is not a `with` override: no strict fallback")
	stats := &lazyStats{}
	ctx, err := lvLazyOnly([]string{"build"}, results, stats)
	require.NoError(t, err)
	in, err := lazyInputValue(lvWrap(map[string]interface{}{}, ctx))
	require.NoError(t, err)
	got := lvEval(t, in, adobe)
	require.Equal(t, []string{`"{\"0123456789ab\"}"`}, got.denies)
	require.Zero(t, stats.Faults(), "the stdout read must not fault the trace")

	// A non-constant key reaches the same member and is still correct.
	dyn := `package p
deny[msg] { k := concat("", ["std", "out"]); s := input.steps.build["` + lvV02 + `"][k]; contains(s, "built"); msg := "dyn" }
`
	in2, err := lazyInputValue(lvWrap(map[string]interface{}{}, ctx))
	require.NoError(t, err)
	require.Equal(t, []string{`"dyn"`}, lvEval(t, in2, dyn).denies)
	require.Zero(t, stats.Faults())
}

// collections[] reads fault everything under collections and must stay correct.
func TestPageFaultCollectionsViewFaultsAndStaysCorrect(t *testing.T) {
	lvAllLazy(t)
	body, d := lvCompanion(60, "out")
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, true, ""), lvRaw("image", `{"id":"sha256:abc"}`)}, body)}}}
	rule := `package p
deny[msg] { c := input.steps.build.collections[_]; c.attestations["` + lvV02 + `"].processes[_].pid == 1003; msg := "hit" }
deny[msg] { c := input.steps.build.collections[_]; c.attestations.image.id == "sha256:abc"; msg := "img" }
`
	eager, err := buildStepContextChecked([]string{"build"}, results)
	require.NoError(t, err)
	stats := &lazyStats{}
	lazy, err := lvLazyOnly([]string{"build"}, results, stats)
	require.NoError(t, err)
	lo, err := lazyInputValue(lvWrap(map[string]interface{}{}, lazy))
	require.NoError(t, err)
	got := lvEval(t, lo, rule)
	want := lvEval(t, lvStrict(t, lvWrap(map[string]interface{}{}, eager)), rule)
	require.Equal(t, want, got)
	require.ElementsMatch(t, []string{`"hit"`, `"img"`}, got.denies)
	require.Positive(t, stats.Faults())
}

func TestPageFaultFaultErrorIsAnErrorNeverAnAdmit(t *testing.T) {
	lvAllLazy(t)
	body, d := lvCompanion(30, "out")
	calls := 0
	sk := &lvSkeletonLight{lvSkeleton: lvSkeleton{Digest: d}, SecondCallErr: true, calls: &calls}
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{{Type: lvV03, Attestation: sk}}, body)}}}
	ctx, err := lvLazyOnly([]string{"build"}, results, nil)
	require.NoError(t, err)
	rule := `package p
deny[msg] { input.steps.build["` + lvV02 + `"].processes[_].pid == 1; msg := "x" }
`
	in, err := lazyInputValue(lvWrap(map[string]interface{}{}, ctx))
	require.NoError(t, err)

	err = lazyGuard(context.Background(), func() error {
		lvEval(t, in, rule)
		return nil
	})
	require.Error(t, err, "a failed fault must not read as a pass")
	require.Contains(t, err.Error(), "page fault")
	var refused ErrRegoEvaluationRefused
	require.NotErrorAs(t, err, &refused, "a fault under a live context is an error, not a refusal")

	// Under a done context the same fault is a refusal, as an engine error is.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	in2, err := lazyInputValue(lvWrap(map[string]interface{}{}, ctx))
	require.NoError(t, err)
	err = lazyGuard(cctx, func() error {
		lvEval(t, in2, rule)
		return nil
	})
	require.ErrorAs(t, err, &refused)
	require.Equal(t, "cancelled", refused.Code)
}

// The step context (its cells) is shared by every evaluation of a round; each
// evaluation owns its lazy object. Run under -race: eight goroutines forcing
// the same cells through their own objects must be clean, which is the property
// a shared ast.LazyObject lacks (17 races, OPA-DEEP-DIVE.md 1.2).
func TestPageFaultSharedCellsAreRaceFree(t *testing.T) {
	lvAllLazy(t)
	lazyViewThreshold = 1 << 10
	body, d := lvCompanion(80, "out")
	results := map[string]StepResult{"build": {Passed: []PassedCollection{
		lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, true, "")}, body)}}}
	stats := &lazyStats{}
	ctx, err := lvLazyOnly([]string{"build"}, results, stats)
	require.NoError(t, err)
	rule := `package p
deny[msg] { input.steps.build["` + lvV02 + `"].processes[_].pid == 1005; msg := "found" }
deny[msg] { c := input.steps.build.collections[_]; c.attestations["` + lvV02 + `"].paths[_] == "/work/obj/p00003.o"; msg := "path" }
`
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			in, err := lazyInputValue(lvWrap(map[string]interface{}{}, ctx))
			if err != nil {
				errs <- err.Error()
				return
			}
			if got := lvEval(t, in, rule); len(got.denies) != 2 || got.err != "" {
				errs <- fmt.Sprintf("%+v", got)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
	// One production of each big member (paths, processes), however many
	// evaluations touched it.
	require.LessOrEqual(t, stats.Faults(), int64(2))
}

// lvBuild builds the step context both ways from one result set: eager with the
// page-fault switch off (today's path), lazy with it on. The pair is what every
// differential compares.
func lvBuild(t testing.TB, deps []string, results map[string]StepResult, stats *lazyStats) (eager, lazy map[string]interface{}, eerr, lerr error) {
	t.Helper()
	lazyInputEnabled.Store(false)
	eager, eerr = buildStepContextChecked(deps, results)
	lazyInputEnabled.Store(true)
	lazyStatsSink = stats
	defer func() { lazyInputEnabled.Store(false); lazyStatsSink = nil }()
	lazy, lerr = buildStepContextChecked(deps, results)
	return
}

// lvLazyOnly is the context built with page-fault input on.
func lvLazyOnly(deps []string, results map[string]StepResult, stats *lazyStats) (map[string]interface{}, error) {
	lazyInputEnabled.Store(true)
	lazyStatsSink = stats
	defer func() { lazyInputEnabled.Store(false); lazyStatsSink = nil }()
	return buildStepContextChecked(deps, results)
}

// The eager build hydrates a whole collection and skips it when any skeleton
// cannot be resolved. The lazy build must skip the same collections when the
// step's rego reads only another attestor (a restricted need).
func TestPageFaultUnreadSkeletonStillExcludesTheCollection(t *testing.T) {
	lvAllLazy(t)
	body, d := lvCompanion(20, "out")
	need := analyzeStepsNeed([]RegoPolicy{{Name: "p", Module: []byte(`package p
deny[m] { input.steps.build.image.id == "x"; m := "x" }
`)}})
	require.False(t, need.wantsType("build", lvV03))
	require.False(t, need.wantsType("build", lvV02))

	cases := map[string]struct {
		companion []byte
		fail      bool
	}{
		"companion present": {body, false},
		"companion missing": {nil, true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			for _, light := range []bool{true, false} {
				pc := lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(d, light, ""), lvRaw("image", `{"id":"x"}`)}, tc.companion)
				pc2 := lvPassed("b", "build", []attestation.CollectionAttestation{lvRaw("image", `{"id":"y"}`)})
				results := map[string]StepResult{"build": {Passed: []PassedCollection{pc, pc2}}}
				lazyInputEnabled.Store(false)
				eager, eerr := buildStepContextNeeded([]string{"build"}, results, need)
				lazyInputEnabled.Store(true)
				lazy, lerr := buildStepContextNeeded([]string{"build"}, results, need)
				lazyInputEnabled.Store(false)
				require.Equal(t, eerr == nil, lerr == nil)
				require.Zero(t, ast.Compare(lvStrict(t, eager), lvStrict(t, lazy)), "restricted need, light=%v:\n eager %v\n lazy  %v", light, eager, lazy)
				if tc.fail {
					// The first collection is excluded, so the legacy view shows the second.
					require.Equal(t, "y", eager["build"].(map[string]interface{})["image"].(map[string]interface{})["id"])
				}
			}
		})
	}
}

// A terminal placeholder that cannot be produced must fail the evaluation, not
// read as resolved: the static reads of the missing-field probe run inside
// lazyGuard and force the placeholder they end on.
func TestPageFaultFailedTerminalFieldFailsTheStaticRead(t *testing.T) {
	boom := newDeferredBody("test/boom", func() ([]byte, error) { return nil, errors.New("hydration failed") }, nil)
	in := map[string]interface{}{"steps": map[string]interface{}{"build": map[string]interface{}{"trace": boom}}}
	ref := ast.Ref{ast.StringTerm("steps"), ast.StringTerm("build"), ast.StringTerm("trace")}
	err := lazyGuard(context.Background(), func() error {
		if everyBindingResolves(in, ref) {
			return nil // would be the admit
		}
		return errors.New("unresolved")
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "page fault")

	// A placeholder that produces resolves, as the eager value does.
	ok := newLazyBody([]byte(`{"x":1}`), nil)
	in["steps"].(map[string]interface{})["build"].(map[string]interface{})["trace"] = ok
	require.True(t, everyBindingResolves(in, ref))
}
