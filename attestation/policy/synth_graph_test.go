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

import "fmt"

// The step-graph axis: artifactsFrom chains, attestationsFrom context for
// Rego, and the subject fan-out guard. Expected verdicts follow
// verifyCollectionArtifacts (policy.go) and filterHubOnlyPassed
// (subject_fanout.go): materials and products match by path, a digest
// mismatch or a non-empty material set with no shared path is refused, an
// empty set is a signed "consumed nothing" only when the collection inlines
// its leaves, and a closure digest named by more than maxFanout candidates
// that carry the step's required types is a hub.

func synthStepNamed(name string, rego ...string) synthStep {
	return synthStep{Name: name, Funcs: []synthFunc{{Key: 0}}, Atts: []synthAttReq{{Type: synthT0, Rego: rego}}}
}

func synthEnvBody(step, body string, mats, prods map[string]string) synthEnv {
	e := synthEnvFor(step, body)
	e.Mats, e.Prods = mats, prods
	return e
}

func synthGraphCase(id, family string, expect bool, tag, why string, steps []synthStep, ev []synthEnv) synthCase {
	return synthCase{ID: id, Family: family, Axis: "step-graph", Split: "train", Expect: expect, Tag: tag, Why: why,
		Steps: steps, Evidence: ev, Seeds: []string{synthSeed}}
}

var (
	synthD1 = synthHex(0xd1)
	synthD2 = synthHex(0xd2)
	synthD3 = synthHex(0xd3)
)

func init() { synthFamilies = append(synthFamilies, synthGraphCases) }

func synthGraphCases() []synthCase {
	var out []synthCase
	add := func(c synthCase) { out = append(out, c) }
	build := synthStepNamed("build")
	test := func(af ...string) synthStep { s := synthStepNamed("test"); s.ArtifactsFrom = af; return s }
	m := func(kv ...string) map[string]string {
		r := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			r[kv[i]] = kv[i+1]
		}
		return r
	}

	// artifactsFrom, one hop.
	add(synthGraphCase("graph/chain/match", "graph/chain", true, tagDocumented, "downstream material equals upstream product at the same path",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1)), synthEnvBody("test", `{}`, m("out/app", synthD1), nil)}))
	add(synthGraphCase("graph/chain/digest-mismatch", "graph/chain", false, tagDocumented, "same path, different digest",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1)), synthEnvBody("test", `{}`, m("out/app", synthD2), nil)}))
	add(synthGraphCase("graph/chain/no-overlap", "graph/chain", false, tagDocumented, "materials exist but share no path with the upstream (GHSA-vmvj-p3hw-39q3)",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1)), synthEnvBody("test", `{}`, m("other/file", synthD1), nil)}))
	add(synthGraphCase("graph/chain/empty-materials-inline", "graph/chain", true, tagDocumented, "an inlined empty material set is a signed claim of consuming nothing",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1)), synthEnvBody("test", `{}`, nil, nil)}))
	noInline := synthEnvBody("test", `{}`, nil, nil)
	noInline.Inline = false
	add(synthGraphCase("graph/chain/empty-materials-leafless", "graph/chain", false, tagDocumented, "a leaf-less empty set is unknown, not a claim",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1)), noInline}))
	add(synthGraphCase("graph/chain/upstream-absent", "graph/chain", false, tagDocumented, "the upstream step has no evidence",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("test", `{}`, m("out/app", synthD1), nil)}))
	badSig := synthEnvBody("build", `{}`, nil, m("out/app", synthD1))
	badSig.Sigs = []synthSig{{Key: 0, Corrupt: true}}
	add(synthGraphCase("graph/chain/upstream-bad-signature", "graph/chain", false, tagDocumented, "the upstream's signature does not verify, so it has no passed collection",
		[]synthStep{build, test("build")}, []synthEnv{badSig, synthEnvBody("test", `{}`, m("out/app", synthD1), nil)}))
	wrongKey := synthEnvBody("build", `{}`, nil, m("out/app", synthD1))
	wrongKey.Sigs = []synthSig{{Key: 1}}
	add(synthGraphCase("graph/chain/upstream-wrong-functionary", "graph/chain", false, tagDocumented, "the upstream is signed by a key that is not its step's functionary",
		[]synthStep{build, test("build")}, []synthEnv{wrongKey, synthEnvBody("test", `{}`, m("out/app", synthD1), nil)}))
	two := synthEnvBody("test", `{}`, m("out/app", synthD1, "out/lib", synthD2), nil)
	add(synthGraphCase("graph/chain/two-paths-one-mismatch", "graph/chain", false, tagDocumented, "one of two shared paths differs",
		[]synthStep{build, test("build")}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1, "out/lib", synthD3)), two}))

	// requireAll: an upstream product nothing downstream consumes.
	extra := []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1, "out/extra", synthD3)), synthEnvBody("test", `{}`, m("out/app", synthD1), nil)}
	add(synthGraphCase("graph/require-all/off", "graph/require-all", true, tagDocumented, "an unconsumed upstream artifact only logs by default",
		[]synthStep{build, test("build")}, extra))
	c := synthGraphCase("graph/require-all/on", "graph/require-all", false, tagDocumented, "WithRequireAllArtifacts refuses an unconsumed upstream artifact",
		[]synthStep{build, test("build")}, extra)
	c.RequireAll = true
	add(c)

	// allowedUntracked: a material no upstream step produced.
	untracked := func(au ...string) synthCase {
		s := test("build")
		s.AllowedUntracked = au
		return synthGraphCase("", "graph/untracked", false, tagDocumented, "",
			[]synthStep{build, s}, []synthEnv{synthEnvBody("build", `{}`, nil, m("out/app", synthD1)), synthEnvBody("test", `{}`, m("out/app", synthD1, "vendor/dep.go", synthD2), nil)})
	}
	u := untracked()
	u.ID, u.Why = "graph/untracked/unlisted", "a material no upstream produced, in no allowedUntracked glob (EnforceAllowedUntracked is in EnforcedHardening)"
	add(u)
	u = untracked("vendor/**")
	u.ID, u.Expect, u.Why = "graph/untracked/listed", true, "the glob vendor/** covers the untracked material"
	add(u)
	u = untracked("other/**")
	u.ID, u.Why = "graph/untracked/wrong-glob", "the listed glob does not cover vendor/dep.go"
	add(u)

	// Three hops: build -> test -> deploy.
	deploy := synthStepNamed("deploy")
	deploy.ArtifactsFrom = []string{"test"}
	hop := func(id string, expect bool, why string, testMats, testProds, depMats map[string]string) {
		add(synthGraphCase(id, "graph/hops", expect, tagDocumented, why, []synthStep{build, test("build"), deploy},
			[]synthEnv{synthEnvBody("build", `{}`, nil, m("a", synthD1)), synthEnvBody("test", `{}`, testMats, testProds), synthEnvBody("deploy", `{}`, depMats, nil)}))
	}
	hop("graph/hops/three-ok", true, "each hop matches", m("a", synthD1), m("b", synthD2), m("b", synthD2))
	hop("graph/hops/second-hop-mismatch", false, "the second hop's digest differs", m("a", synthD1), m("b", synthD2), m("b", synthD3))
	hop("graph/hops/first-hop-mismatch", false, "the first hop's digest differs, though the second matches", m("a", synthD3), m("b", synthD2), m("b", synthD2))
	hop("graph/hops/consumes-upstream-material", true, "an upstream's artifacts are its materials and its products, so deploy may name a path test consumed", m("a", synthD1), m("b", synthD2), m("a", synthD1))
	hop("graph/hops/no-shared-path", false, "deploy's material is a path test neither consumed nor produced", m("a", synthD1), m("b", synthD2), m("c", synthD1))

	// attestationsFrom: Rego reads another step's evidence.
	const t0 = `["` + synthT0 + `"]`
	crossRego := "package synth\ndeny[msg] { c := input.steps.build.collections[_]; c.attestations" + t0 + ".status != \"ok\"; msg := \"build status is not ok\" }"
	crossStep := func(rego string) synthStep {
		s := synthStepNamed("test", rego)
		s.AttestationsFrom = []string{"build"}
		return s
	}
	cross := func(id string, expect bool, tag, why, rego, buildBody, testBody string) {
		add(synthGraphCase(id, "graph/attestations-from", expect, tag, why, []synthStep{build, crossStep(rego)},
			[]synthEnv{synthEnvBody("build", buildBody, nil, nil), synthEnvBody("test", testBody, nil, nil)}))
	}
	cross("graph/cross/build-ok", true, tagControl, "the build's status is ok", crossRego, `{"status":"ok"}`, `{}`)
	cross("graph/cross/build-bad", false, tagControl, "the build's status is not ok", crossRego, `{"status":"bad"}`, `{}`)
	cross("graph/cross/build-missing-field", false, tagDocumented, "the read of the build's status is undefined, so the deny would be silent", crossRego, `{}`, `{}`)
	own := "package synth\ndeny[msg] { input.attestation.status != \"ok\"; msg := \"own status is not ok\" }"
	cross("graph/cross/own-ok", true, tagControl, "input.attestation is the step's own evidence", own, `{}`, `{"status":"ok"}`)
	cross("graph/cross/own-missing", false, tagDocumented, "the step's own field is missing under the wrapped input", own, `{}`, `{}`)
	legacy := "package synth\ndeny[msg] { input.status != \"ok\"; msg := \"legacy shape\" }"
	cross("graph/cross/legacy-top-level-read", false, tagDocumented, "with attestationsFrom the input is wrapped; input.status no longer exists, so the deny is silent (R3_201)", legacy, `{}`, `{"status":"ok"}`)

	// Multi-hop attestationsFrom: not transitive.
	hopStep := func(name string, from []string, rego string) synthStep {
		s := synthStepNamed(name, rego)
		s.AttestationsFrom = from
		return s
	}
	readStep := func(step string) string {
		return "package synth\ndeny[msg] { c := input.steps." + step + ".collections[_]; c.attestations" + t0 + ".status != \"ok\"; msg := \"upstream not ok\" }"
	}
	chain := func(id string, expect bool, why, deployRego string, buildStatus, testStatus string) {
		add(synthGraphCase(id, "graph/attestations-from-hops", expect, tagDocumented, why,
			[]synthStep{build, hopStep("test", []string{"build"}, readStep("build")), hopStep("deploy", []string{"test"}, deployRego)},
			[]synthEnv{synthEnvBody("build", `{"status":"`+buildStatus+`"}`, nil, nil), synthEnvBody("test", `{"status":"`+testStatus+`"}`, nil, nil), synthEnvBody("deploy", `{}`, nil, nil)}))
	}
	chain("graph/cross-hops/all-ok", true, "each step reads its direct dependency", readStep("test"), "ok", "ok")
	chain("graph/cross-hops/direct-bad", false, "deploy reads test, which is bad", readStep("test"), "ok", "bad")
	chain("graph/cross-hops/not-transitive", false, "deploy reads build, which its attestationsFrom does not list: the read is undefined", readStep("build"), "ok", "ok")
	chain("graph/cross-hops/upstream-bad-fails-middle", false, "build is bad so test's own deny fires and test fails", readStep("test"), "bad", "ok")

	// Subject fan-out near the cap.
	fan := func(id string, expect bool, tag, why string, max, hub, otherType int, uniqueOnFirst bool) {
		var ev []synthEnv
		for i := 0; i < hub; i++ {
			e := synthEnvFor("s0", fmt.Sprintf(`{"n":%d}`, i))
			e.Ref = fmt.Sprintf("hub-%d", i)
			if uniqueOnFirst && i == 0 {
				e.Subjects = append(e.Subjects, synthD1)
			}
			ev = append(ev, e)
		}
		for i := 0; i < otherType; i++ {
			e := synthEnvFor("s0", fmt.Sprintf(`{"other":%d}`, i))
			e.Atts[0].Type = synthT1
			e.Ref = fmt.Sprintf("other-%d", i)
			ev = append(ev, e)
		}
		cs := synthGraphCase(id, "graph/fanout", expect, tag, why, []synthStep{synthStepNamed("s0")}, ev)
		cs.MaxFanout = max
		cs.Seeds = []string{synthSeed, synthD1}
		add(cs)
	}
	fan("graph/fanout/under-cap", true, tagControl, "two candidates name the seed, the cap is 3", 3, 2, 0, false)
	fan("graph/fanout/at-cap", true, tagControl, "three candidates name the seed, the cap is 3: not more than the cap", 3, 3, 0, false)
	fan("graph/fanout/over-cap-hub", false, tagDocumented, "four candidates name the seed digest, so it is a hub; none is anchored elsewhere and all are rejected", 3, 4, 0, false)
	fan("graph/fanout/over-cap-anchored", true, tagDocumented, "the hub digest is over the cap but one candidate also names a non-hub closure digest", 3, 4, 0, true)
	fan("graph/fanout/other-types-uncounted", true, tagControl, "three candidates carry the required type, three more carry another type: only the first three count (#19560)", 3, 3, 3, false)
	fan("graph/fanout/other-types-over", false, tagDocumented, "four candidates carry the required type", 3, 4, 3, false)
	fan("graph/fanout/guard-off", true, tagControl, "no cap, many candidates", 0, 6, 0, false)
	return out
}
