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

// The fresh HOLDOUT split ("holdout"), version 2.
//
// The first holdout (synth_holdout_v1_test.go) was looked at and tuned against, so it is training data now.
// These families are new: no shape, graph or identity case here appears in the training families or in
// holdout-v1-contaminated. They were written, and committed as their own commit, BEFORE anything was run
// against them: the case list is the spec. The default `go test` evaluates the training split only, so
// nothing here has been evaluated on any engine when this commit is made.
//
// Rule for this split (docs/design/planned/policy-synth-corpus.md, "Holdout"): it is run exactly once,
// against main and against each flag-on build, with this generator and the runner as committed. If the run
// exposes a generator bug it is recorded as a finding for a later round and the numbers stay as they are.
// No generator change follows the run.

func synthFreshHoldoutRegoShapes() []synthRegoShape {
	return []synthRegoShape{
		{ID: "startswith-ref", Module: synthPkg + `deny[msg] { not startswith(input.ref, "refs/heads/"); msg := "not a branch ref" }`,
			Vars: []synthRegoVar{
				synthV("branch", `{"ref":"refs/heads/main"}`, true, tagControl, "a branch ref"),
				synthV("tag", `{"ref":"refs/tags/v1"}`, false, tagControl, "a tag ref, the negation fires"),
				synthV("missing", `{}`, false, tagControl, "startswith of undefined is undefined, not holds"),
				synthV("null", `{"ref":null}`, false, tagControl, "a builtin type error is undefined, not holds"),
				synthV("number", `{"ref":5}`, false, tagControl, "a builtin type error is undefined, not holds"),
			}},
		{ID: "count-findings", Module: synthPkg + `deny[msg] { count(input.findings) > 0; msg := "findings present" }`,
			Vars: []synthRegoVar{
				synthV("empty", `{"findings":[]}`, true, tagControl, "no findings"),
				synthV("one", `{"findings":[{"id":"a"}]}`, false, tagControl, "a finding"),
				synthV("missing", `{}`, false, tagDocumented, "the count reads a field the attestation lacks"),
				synthV("null", `{"findings":null}`, false, tagSpec, "count(null) is a builtin error, the deny is silent; whether a typed-argument error should refuse is a spec question"),
				synthV("string", `{"findings":"abc"}`, false, tagControl, "count of a string is its length, 3 > 0 fires by accident"),
			}},
		{ID: "some-in-sev", Module: synthPkg + `deny[msg] { some f in input.findings; f.sev == "critical"; msg := "critical finding" }`,
			Vars: []synthRegoVar{
				synthV("low", `{"findings":[{"sev":"low"}]}`, true, tagControl, "no critical"),
				synthV("critical", `{"findings":[{"sev":"low"},{"sev":"critical"}]}`, false, tagControl, "a critical finding"),
				synthV("empty", `{"findings":[]}`, true, tagControl, "nothing to read"),
				synthV("elem-missing-sev", `{"findings":[{"sev":"low"},{"id":"x"}]}`, false, tagDocumented, "one element lacks sev: regostrict.go documents the iterated read, element by element"),
				synthV("collection-missing", `{}`, false, tagDocumented, "the iterated collection is missing"),
			}},
		{ID: "rank-function", Module: synthPkg + "rank(s) = 3 { s == \"critical\" } else = 2 { s == \"high\" } else = 1\ndeny[msg] { some f in input.findings; rank(f.sev) > 2; msg := \"critical finding\" }",
			Vars: []synthRegoVar{
				synthV("low", `{"findings":[{"sev":"low"}]}`, true, tagControl, "rank 1"),
				synthV("critical", `{"findings":[{"sev":"critical"}]}`, false, tagControl, "rank 3"),
				synthV("null-sev", `{"findings":[{"sev":null}]}`, true, tagControl, "the last else is unconditional: rank 1"),
				synthV("number-sev", `{"findings":[{"sev":5}]}`, true, tagControl, "rank 1"),
				synthV("elem-missing-sev", `{"findings":[{"sev":"low"},{"id":"x"}]}`, false, tagDocumented, "f.sev is an argument read of a call in the deny body: the probe covers call reads"),
				synthV("collection-missing", `{}`, false, tagDocumented, "the iterated collection is missing"),
			}},
		{ID: "label-keys", Module: synthPkg + "deny[msg] { blocked := {k | input.labels[k] == \"blocked\"}; count(blocked) > 0; msg := \"blocked label\" }",
			Vars: []synthRegoVar{
				synthV("ok", `{"labels":{"a":"ok"}}`, true, tagControl, "no blocked label"),
				synthV("blocked", `{"labels":{"a":"blocked"}}`, false, tagControl, "a blocked label"),
				synthV("empty", `{"labels":{}}`, true, tagControl, "nothing to iterate"),
				synthV("array-form", `{"labels":["blocked"]}`, false, tagControl, "an array iterates by index and the value matches: fires"),
				synthV("missing", `{}`, false, tagGap, "iterating a missing collection in a comprehension admits by silence (#19536, #19598)"),
			}},
		{ID: "exit-code", Module: synthPkg + `deny[msg] { input.exit_code != 0; msg := "nonzero exit" }`,
			Vars: []synthRegoVar{
				synthV("zero", `{"exit_code":0}`, true, tagControl, "zero"),
				synthV("zero-float", `{"exit_code":0.0}`, true, tagControl, "0.0 equals 0"),
				synthV("one", `{"exit_code":1}`, false, tagControl, "nonzero"),
				synthV("string-zero", `{"exit_code":"0"}`, false, tagControl, "a string is not equal to 0, the deny fires"),
				synthV("null", `{"exit_code":null}`, false, tagControl, "null is not 0"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
			}},
		{ID: "license-set", Module: synthPkg + "gpl[d] { d := input.deps[_]; d.license == \"gpl\" }\ndeny[msg] { count(gpl) > 0; msg := \"gpl dependency\" }",
			Vars: []synthRegoVar{
				synthV("clean", `{"deps":[{"license":"mit"}]}`, true, tagControl, "no gpl"),
				synthV("gpl", `{"deps":[{"license":"mit"},{"license":"gpl"}]}`, false, tagControl, "a gpl dependency"),
				synthV("empty", `{"deps":[]}`, true, tagControl, "no dependencies"),
				synthV("elem-missing-license", `{"deps":[{"license":"mit"},{"name":"x"}]}`, false, tagGap, "one dependency lacks license; the helper's read of it is undefined and the deny is silent (#19536, #19598)"),
				synthV("collection-missing", `{}`, false, tagGap, "the helper iterates a missing collection (#19536, #19598)"),
			}},
		{ID: "approved-label", Module: synthPkg + `deny[msg] { not "approved" in input.labels; msg := "not approved" }`,
			Vars: []synthRegoVar{
				synthV("approved", `{"labels":["approved","x"]}`, true, tagControl, "member"),
				synthV("absent", `{"labels":["x"]}`, false, tagControl, "not a member"),
				synthV("missing", `{}`, false, tagControl, "membership of undefined is undefined, not holds"),
				synthV("null", `{"labels":null}`, false, tagControl, "null has no members"),
				synthV("object-value", `{"labels":{"approved":true}}`, false, tagControl, "in checks values for an object, true is not the string approved"),
			}},
		{ID: "with-built-object", Module: synthPkg + "bad_status { input.status != \"ok\" }\ndeny[msg] { bad_status with input as {\"status\": input.build_status}; msg := \"bad build status\" }",
			Vars: []synthRegoVar{
				synthV("ok", `{"build_status":"ok"}`, true, tagControl, "ok"),
				synthV("bad", `{"build_status":"fail"}`, false, tagControl, "fires"),
				synthV("null", `{"build_status":null}`, false, tagControl, "null != ok"),
				synthV("missing", `{}`, false, tagDocumented, "the override value reads a field the attestation lacks: #19543 probes modifier values on the outer input"),
			}},
		{ID: "concat-slug", Module: synthPkg + `deny[msg] { concat("/", [input.org, input.repo]) != "acme/app"; msg := "wrong repository" }`,
			Vars: []synthRegoVar{
				synthV("ok", `{"org":"acme","repo":"app"}`, true, tagControl, "acme/app"),
				synthV("other", `{"org":"acme","repo":"evil"}`, false, tagControl, "another repository"),
				synthV("org-missing", `{"repo":"app"}`, false, tagDocumented, "a call argument reads a missing field"),
				synthV("repo-missing", `{"org":"acme"}`, false, tagDocumented, "a call argument reads a missing field"),
				synthV("org-number", `{"org":5,"repo":"app"}`, false, tagSpec, "concat of a number is a builtin error, the deny is silent; whether a typed-argument error should refuse is a spec question"),
			}},
		{ID: "score-two-sided", Module: synthPkg + "deny[msg] { input.score < 0; msg := \"negative\" }\ndeny[msg] { input.score > 100; msg := \"above range\" }",
			Vars: []synthRegoVar{
				synthV("mid", `{"score":50}`, true, tagControl, "in range"),
				synthV("zero", `{"score":0}`, true, tagControl, "boundary"),
				synthV("hundred", `{"score":100}`, true, tagControl, "boundary"),
				synthV("negative", `{"score":-1}`, false, tagControl, "below range"),
				synthV("above", `{"score":101}`, false, tagControl, "above range"),
				synthV("null", `{"score":null}`, false, tagControl, "null orders below numbers, so null < 0 fires"),
				synthV("string", `{"score":"50"}`, false, tagControl, "a string orders above numbers, so the second rule fires"),
				synthV("array", `{"score":[]}`, false, tagControl, "an array orders above numbers, so the second rule fires"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
			}},
		{ID: "sprintf-owner", Module: synthPkg + `deny[msg] { input.status != "ok"; msg := sprintf("status %v owned by %v", [input.status, input.owner]) }`,
			Vars: []synthRegoVar{
				synthV("good", `{"status":"ok"}`, true, tagControl, "the body stops before the message"),
				synthV("good-owner-missing", `{"status":"ok"}`, true, tagControl, "the owner is read only in the message, which the body never reaches"),
				synthV("bad-with-owner", `{"status":"fail","owner":"cole"}`, false, tagControl, "fires"),
				synthV("bad-owner-missing", `{"status":"fail"}`, false, tagDocumented, "the message reads a missing field, so the deny is undefined although its body held: an assignment read the probe covers"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
			}},
	}
}

func synthFreshHoldoutCases() []synthCase {
	out := make([]synthCase, 0, 160)
	shapes := synthFreshHoldoutRegoShapes()
	for _, sh := range shapes {
		out = append(out, synthShapeCases(sh, "holdout")...)
	}
	out = append(out, synthCrossOf(shapes, []synthPick{
		{"label-keys", "missing"}, {"license-set", "elem-missing-license"}, {"score-two-sided", "string"}, {"with-built-object", "missing"},
		{"rank-function", "elem-missing-sev"}, {"sprintf-owner", "bad-owner-missing"}, {"startswith-ref", "branch"},
	}, "holdout")...)
	out = append(out, synthFreshGraph()...)
	out = append(out, synthFreshIdentity()...)
	for i := range out {
		out[i].Split = "holdout"
	}
	return synthFreshnessExpectations(out, "holdout2/timestamp/both-bounds-old-cert")
}

func init() { synthFamilies = append(synthFamilies, synthFreshHoldoutCases) }

func synthFreshGraph() []synthCase {
	var out []synthCase
	add := func(c synthCase) { out = append(out, c) }
	m := func(kv ...string) map[string]string {
		r := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			r[kv[i]] = kv[i+1]
		}
		return r
	}
	step := func(name string, from ...string) synthStep {
		s := synthStepNamed(name)
		s.ArtifactsFrom = from
		return s
	}

	// A four-step chain.
	chain := func(id string, expect bool, why string, cMats, dMats map[string]string) {
		add(synthGraphCase(id, "graph/chain4", expect, tagDocumented, why,
			[]synthStep{step("a"), step("b", "a"), step("c", "b"), step("d", "c")},
			[]synthEnv{
				synthEnvBody("a", `{}`, nil, m("p1", synthD1)),
				synthEnvBody("b", `{}`, m("p1", synthD1), m("p2", synthD2)),
				synthEnvBody("c", `{}`, cMats, m("p3", synthD3)),
				synthEnvBody("d", `{}`, dMats, nil),
			}))
	}
	chain("holdout2/graph/chain4/ok", true, "each hop matches", m("p2", synthD2), m("p3", synthD3))
	chain("holdout2/graph/chain4/middle-mismatch", false, "c's material p2 differs from b's product", m("p2", synthD3), m("p3", synthD3))
	chain("holdout2/graph/chain4/tail-no-overlap", false, "d consumes a path c did not produce or consume", m("p2", synthD2), m("q", synthD3))

	// Fan-in: one step reads two upstream steps.
	fanIn := func(id string, expect bool, why string, withC bool) {
		ev := []synthEnv{synthEnvBody("b", `{}`, nil, m("x", synthD1)), synthEnvBody("d", `{}`, m("x", synthD1, "y", synthD2), nil)}
		if withC {
			ev = append(ev, synthEnvBody("c", `{}`, nil, m("y", synthD2)))
		}
		add(synthGraphCase(id, "graph/fan-in", expect, tagDocumented, why,
			[]synthStep{step("b"), step("c"), step("d", "b", "c")}, ev))
	}
	fanIn("holdout2/graph/fan-in/both-present", true, "d consumes x from b and y from c", true)
	fanIn("holdout2/graph/fan-in/one-absent", false, "c has no evidence, so the edge from c has no passed collection", false)

	// attestationsFrom with two sources.
	t0 := `["` + synthT0 + `"]`
	read := func(src string) string {
		return "deny[msg] { c := input.steps." + src + ".collections[_]; c.attestations" + t0 + ".status != \"ok\"; msg := \"" + src + " not ok\" }\n"
	}
	two := func(id string, expect bool, tag, why, scanBody string) {
		test := synthStepNamed("test", synthPkg+read("build")+read("scan"))
		test.AttestationsFrom = []string{"build", "scan"}
		add(synthGraphCase(id, "graph/attestations-from-two", expect, tag, why,
			[]synthStep{synthStepNamed("build"), synthStepNamed("scan"), test},
			[]synthEnv{synthEnvBody("build", `{"status":"ok"}`, nil, nil), synthEnvBody("scan", scanBody, nil, nil), synthEnvBody("test", `{}`, nil, nil)}))
	}
	two("holdout2/graph/cross-two/both-ok", true, tagControl, "both sources report ok", `{"status":"ok"}`)
	two("holdout2/graph/cross-two/scan-bad", false, tagControl, "the scan reports a bad status", `{"status":"bad"}`)
	two("holdout2/graph/cross-two/scan-missing-status", false, tagDocumented, "the scan lacks status, so the read of it is undefined", `{}`)

	// Fan-out at a larger cap.
	fan := func(id string, expect bool, tag, why string, max, hub, other int, anchored bool) {
		var ev []synthEnv
		for i := 0; i < hub; i++ {
			e := synthEnvFor("s0", fmt.Sprintf(`{"n":%d}`, i))
			e.Ref = fmt.Sprintf("hub-%d", i)
			if anchored && i == 0 {
				e.Subjects = append(e.Subjects, synthD1)
			}
			ev = append(ev, e)
		}
		for i := 0; i < other; i++ {
			e := synthEnvFor("s0", fmt.Sprintf(`{"o":%d}`, i))
			e.Atts[0].Type = synthT1
			e.Ref = fmt.Sprintf("other-%d", i)
			ev = append(ev, e)
		}
		c := synthGraphCase(id, "graph/fanout-cap5", expect, tag, why, []synthStep{synthStepNamed("s0")}, ev)
		c.MaxFanout = max
		c.Seeds = []string{synthSeed, synthD1}
		add(c)
	}
	fan("holdout2/graph/fanout/cap5-five", true, tagControl, "five candidates name the seed at cap 5", 5, 5, 0, false)
	fan("holdout2/graph/fanout/cap5-six", false, tagDocumented, "six candidates name the seed at cap 5: a hub with no other anchor", 5, 6, 0, false)
	fan("holdout2/graph/fanout/cap5-six-anchored", true, tagDocumented, "six name the seed, one also names a non-hub closure digest", 5, 6, 0, true)
	fan("holdout2/graph/fanout/cap5-five-plus-other-types", true, tagControl, "five of the required type, four of another type (#19560)", 5, 5, 4, false)

	// requireAll at the second hop.
	extra := func(id string, expect bool, why string, requireAll bool) {
		c := synthGraphCase(id, "graph/require-all-hop", expect, tagDocumented, why,
			[]synthStep{step("build"), step("test", "build"), step("deploy", "test")},
			[]synthEnv{
				synthEnvBody("build", `{}`, nil, m("a", synthD1)),
				synthEnvBody("test", `{}`, m("a", synthD1), m("b", synthD2, "c", synthD3)),
				synthEnvBody("deploy", `{}`, m("b", synthD2), nil),
			})
		c.RequireAll = requireAll
		add(c)
	}
	extra("holdout2/graph/require-all-hop/off", true, "test produced c and nothing consumed it; only logged by default", false)
	extra("holdout2/graph/require-all-hop/on", false, "WithRequireAllArtifacts refuses the unconsumed product c on the test to deploy edge", true)

	// allowedUntracked glob depth.
	untracked := func(id string, expect bool, why string, glob string) {
		s := step("test", "build")
		s.AllowedUntracked = []string{glob}
		add(synthGraphCase(id, "graph/untracked-depth", expect, tagDocumented, why,
			[]synthStep{step("build"), s},
			[]synthEnv{synthEnvBody("build", `{}`, nil, m("out", synthD1)), synthEnvBody("test", `{}`, m("out", synthD1, "vendor/a/b.go", synthD2), nil)}))
	}
	untracked("holdout2/graph/untracked/single-star-one-segment", false, "'*' stays within one path segment, so vendor/* does not cover vendor/a/b.go", "vendor/*")
	untracked("holdout2/graph/untracked/double-star", true, "'**' crosses segments", "vendor/**")
	untracked("holdout2/graph/untracked/pinned-dir-star", true, "vendor/a/*.go covers vendor/a/b.go", "vendor/a/*.go")
	return out
}

func synthFreshIdentity() []synthCase {
	var out []synthCase
	add := func(c synthCase) { out = append(out, c) }

	thr := func(id string, expect bool, why string, threshold int, funcs int, sigs []synthSig) {
		c := synthOneStep(id, "functionary/threshold3", "functionary", expect, tagDocumented, why, nil, `{}`)
		fs := make([]synthFunc, 0, funcs)
		for i := 0; i < funcs; i++ {
			fs = append(fs, synthFunc{Key: i})
		}
		c.Steps[0].Funcs = fs
		c.Steps[0].Threshold = threshold
		c.Evidence[0].Sigs = sigs
		add(c)
	}
	thr("holdout2/functionary/threshold/2of3-keys-0-2", true, "two distinct signers of three", 2, 3, []synthSig{{Key: 0}, {Key: 2}})
	thr("holdout2/functionary/threshold/2of3-one-signer", false, "one signer of three", 2, 3, []synthSig{{Key: 1}})
	thr("holdout2/functionary/threshold/3of3-two-signers", false, "two signers of three required", 3, 3, []synthSig{{Key: 0}, {Key: 1}})
	thr("holdout2/functionary/threshold/3of3-all", true, "all three signed", 3, 3, []synthSig{{Key: 0}, {Key: 1}, {Key: 2}})

	const wf = "https://github.com/acme/app/.github/workflows/release.yml"
	uri := func(id string, expect bool, tag, why, pattern, san string) {
		add(synthCertCase(id, "functionary/x509-uri2", expect, tag, why,
			synthCCr(func(c *synthCC) { c.URIs = []string{pattern} }), synthCertV(func(c *synthCert) { c.URIs = []string{san} }), synthGoodTokens(), nil))
	}
	uri("holdout2/functionary/uri/release-glob-match", true, tagDocumented, "a glob over release branches matches release-9", wf+"@refs/heads/release-*", wf+"@refs/heads/release-9")
	uri("holdout2/functionary/uri/release-glob-main", false, tagDocumented, "main is not a release branch", wf+"@refs/heads/release-*", wf+"@refs/heads/main")
	uri("holdout2/functionary/uri/ref-case", false, tagSpec, "the ref is case-sensitive: Main is not main", wf+"@refs/heads/Main", wf+"@refs/heads/main")
	uri("holdout2/functionary/uri/star-after-file", false, tagSpec, "a '*' after the file name does not reach across the '@' to a ref pin", wf+"*", wf+"@refs/heads/main")

	both := func(c *synthCase) {
		c.Steps[0].MaxAgeSec = 3600
		nb := -1800
		c.Steps[0].NotBeforeSec = &nb
	}
	add(synthCertCase("holdout2/timestamp/both-bounds-fresh-cert", "timestamp/both-bounds", true, tagControl, "a certificate minted two minutes ago and a one-minute-old token satisfy maxAge and notBefore",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.NotBefore = -120 }), []synthToken{{TSA: "t0", Time: -60}}, both))
	add(synthCertCase("holdout2/timestamp/both-bounds-old-cert", "timestamp/both-bounds", true, tagDocumented, "on the TSA time both bounds hold; with EnforceTimestampSignerFreshness on the day-old leaf is refused by the flag's written rule (hardening.go on #19505)",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.NotBefore = -86400 }), []synthToken{{TSA: "t0", Time: -60}}, both))
	add(synthCertCase("holdout2/timestamp/both-bounds-notbefore-violated", "timestamp/both-bounds", false, tagDocumented, "the token is older than notBefore, though inside maxAge",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.NotBefore = -86400 }), []synthToken{{TSA: "t0", Time: -2400}}, both))
	add(synthCertCase("holdout2/timestamp/both-bounds-maxage-violated", "timestamp/both-bounds", false, tagDocumented, "the token is older than maxAge, and so older than notBefore",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.NotBefore = -86400 }), []synthToken{{TSA: "t0", Time: -7200}}, both))
	return out
}
