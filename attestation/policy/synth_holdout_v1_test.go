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

// holdout-v1-contaminated. These families were meant as the holdout, but the
// first run exposed two generator bugs that were fixed afterwards and the split
// was run again, so it was looked at and tuned against. It is training data
// now and is reported as such. The fresh holdout is synth_holdout_test.go
// (split "holdout"); see docs/design/planned/policy-synth-corpus.md.

// synthSplitV1 names the contaminated split so the history stays visible.
const synthSplitV1 = "holdout-v1-contaminated"

func synthHoldoutRegoShapes() []synthRegoShape {
	return []synthRegoShape{
		{ID: "regex-version", Module: synthPkg + `deny[msg] { not regex.match("^v[0-9]+$", input.version); msg := "bad version" }`,
			Vars: []synthRegoVar{
				synthV("good", `{"version":"v12"}`, true, tagControl, "matches"),
				synthV("bad", `{"version":"x1"}`, false, tagControl, "does not match, the negation fires"),
				synthV("missing", `{}`, false, tagControl, "regex.match of undefined is undefined, not holds"),
				synthV("null", `{"version":null}`, false, tagControl, "a builtin error is undefined, not holds"),
				synthV("number", `{"version":5}`, false, tagControl, "a builtin error is undefined, not holds"),
			}},
		{ID: "two-input", Module: synthPkg + `deny[msg] { input.expected != input.actual; msg := "digest drift" }`,
			Vars: []synthRegoVar{
				synthV("same", `{"expected":"a","actual":"a"}`, true, tagControl, "equal"),
				synthV("differ", `{"expected":"a","actual":"b"}`, false, tagControl, "unequal"),
				synthV("actual-missing", `{"expected":"a"}`, false, tagDocumented, "the right-hand read is undefined"),
				synthV("both-missing", `{}`, false, tagDocumented, "both reads undefined"),
				synthV("both-null", `{"expected":null,"actual":null}`, true, tagControl, "null equals null"),
			}},
		{ID: "count-reviewers", Module: synthPkg + `deny[msg] { count(input.reviewers) < 2; msg := "need two reviewers" }`,
			Vars: []synthRegoVar{
				synthV("two", `{"reviewers":["a","b"]}`, true, tagControl, "enough"),
				synthV("one", `{"reviewers":["a"]}`, false, tagControl, "too few"),
				synthV("empty", `{"reviewers":[]}`, false, tagControl, "none"),
				synthV("missing", `{}`, false, tagDocumented, "count of undefined"),
				synthV("null", `{"reviewers":null}`, false, tagSpec, "count(null) is a builtin error, the deny is silent; whether a typed-argument error should refuse is a spec question"),
			}},
		{ID: "helper-chain", Module: synthPkg + "bad_item(x) { x.sev != \"low\" }\nany_bad { some x in input.vulns; bad_item(x) }\ndeny[msg] { any_bad; msg := \"a vuln is not low\" }",
			Vars: synthVulns},
		{ID: "negated-helper", Module: synthPkg + "clean { input.scan.vulns == 0 }\ndeny[msg] { not clean; msg := \"dirty\" }",
			Vars: []synthRegoVar{
				synthV("clean", `{"scan":{"vulns":0}}`, true, tagControl, "clean"),
				synthV("dirty", `{"scan":{"vulns":4}}`, false, tagControl, "dirty"),
				synthV("missing", `{}`, false, tagControl, "clean is undefined, not clean holds"),
				synthV("null", `{"scan":{"vulns":null}}`, false, tagControl, "null is not 0"),
				synthV("string", `{"scan":{"vulns":"0"}}`, false, tagControl, "\"0\" is not 0"),
			}},
		{ID: "sum-head", Module: synthPkg + "deny[msg] { sum([x.n | x := input.items[_]]) > 10; msg := \"too many\" }",
			Vars: []synthRegoVar{
				synthV("small", `{"items":[{"n":1},{"n":2}]}`, true, tagControl, "sum 3"),
				synthV("big", `{"items":[{"n":9},{"n":9}]}`, false, tagControl, "sum 18"),
				synthV("empty", `{"items":[]}`, true, tagControl, "nothing to sum"),
				synthV("elem-missing-n", `{"items":[{"n":1},{"id":"b"}]}`, false, tagGap, "the element lacking n drops out of the sum silently; a comprehension head is a read (#19536)"),
				synthV("collection-missing", `{}`, false, tagGap, "iterating a missing collection in a comprehension (#19536)"),
			}},
		{ID: "else-function", Module: synthPkg + "rank(s) = 1 { s == \"low\" } else = 2 { s == \"med\" } else = 3\ndeny[msg] { rank(input.sev) > 2; msg := \"severity too high\" }",
			Vars: []synthRegoVar{
				synthV("low", `{"sev":"low"}`, true, tagControl, "rank 1"),
				synthV("med", `{"sev":"med"}`, true, tagControl, "rank 2"),
				synthV("high", `{"sev":"high"}`, false, tagControl, "rank 3"),
				synthV("null", `{"sev":null}`, false, tagControl, "the last else is unconditional: rank 3"),
				synthV("number", `{"sev":5}`, false, tagControl, "rank 3"),
				synthV("missing", `{}`, false, tagDocumented, "a call argument read of a missing field"),
			}},
		{ID: "cidr", Module: synthPkg + `deny[msg] { not net.cidr_contains("10.0.0.0/8", input.ip); msg := "ip outside network" }`,
			Vars: []synthRegoVar{
				synthV("inside", `{"ip":"10.1.2.3"}`, false, tagControl, "net.* builtins are removed by restrictedCapabilities, so the module does not compile and the step is refused (generator bug in the first holdout run: this was expected PASSED)"),
				synthV("outside", `{"ip":"8.8.8.8"}`, false, tagControl, "outside"),
				synthV("missing", `{}`, false, tagControl, "undefined, not holds"),
				synthV("null", `{"ip":null}`, false, tagControl, "builtin error is undefined, not holds"),
				synthV("garbage", `{"ip":"garbage"}`, false, tagControl, "builtin error is undefined, not holds"),
			}},
		{ID: "self-approval", Module: synthPkg + "deny[msg] { count([r | r := input.reviewers[_]; r == input.author]) > 0; msg := \"self approval\" }",
			Vars: []synthRegoVar{
				synthV("ok", `{"author":"c","reviewers":["a","b"]}`, true, tagControl, "author is not a reviewer"),
				synthV("self", `{"author":"a","reviewers":["a","b"]}`, false, tagControl, "author reviews"),
				synthV("author-missing", `{"reviewers":["a"]}`, false, tagGap, "the comparison reads input.author inside a comprehension; undefined, nothing matches and the deny is silent (#19536)"),
				synthV("reviewers-missing", `{"author":"a"}`, false, tagGap, "iterating a missing collection in a comprehension (#19536)"),
			}},
		{ID: "strict-bool", Module: synthPkg + `deny[msg] { input.signed != true; msg := "not signed" }`,
			Vars: []synthRegoVar{
				synthV("true", `{"signed":true}`, true, tagControl, "signed"),
				synthV("false", `{"signed":false}`, false, tagControl, "unsigned"),
				synthV("string", `{"signed":"true"}`, false, tagControl, "a string is not true"),
				synthV("one", `{"signed":1}`, false, tagControl, "1 is not true"),
				synthV("null", `{"signed":null}`, false, tagControl, "null is not true"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
			}},
		{ID: "ordering-gte", Module: synthPkg + `deny[msg] { input.defects >= 1; msg := "defects" }`,
			Vars: []synthRegoVar{
				synthV("zero", `{"defects":0}`, true, tagControl, "none"),
				synthV("one", `{"defects":1}`, false, tagControl, "boundary fires"),
				synthV("three", `{"defects":3}`, false, tagControl, "fires"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
				synthV("null", `{"defects":null}`, false, tagGap, "null orders below numbers, so null >= 1 is false and the deny is silent (#19524)"),
				synthV("true", `{"defects":true}`, false, tagGap, "a boolean orders below numbers (#19524)"),
				synthV("string", `{"defects":"x"}`, false, tagControl, "a string orders above numbers, so the deny fires by accident"),
			}},
		{ID: "ordering-lte", Module: synthPkg + `deny[msg] { input.coverage <= 50; msg := "low coverage" }`,
			Vars: []synthRegoVar{
				synthV("high", `{"coverage":80}`, true, tagControl, "above"),
				synthV("boundary", `{"coverage":50}`, false, tagControl, "boundary fires"),
				synthV("low", `{"coverage":40}`, false, tagControl, "below"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
				synthV("string", `{"coverage":"80"}`, false, tagGap, "a string orders above 50, so <= is false and the deny is silent (#19524)"),
				synthV("object", `{"coverage":{}}`, false, tagGap, "an object orders above a number (#19524)"),
				synthV("null", `{"coverage":null}`, false, tagControl, "null orders below, so the deny fires"),
			}},
		{ID: "with-helper", Module: synthPkg + "scan_bad { input.level > 3 }\ndeny[msg] { scan_bad with input as input.scan; msg := \"scan bad\" }",
			Vars: []synthRegoVar{
				synthV("ok", `{"scan":{"level":1}}`, true, tagControl, "level 1"),
				synthV("bad", `{"scan":{"level":5}}`, false, tagControl, "level 5"),
				synthV("scan-lacks-level", `{"scan":{}}`, false, tagGap, "the helper reads level under the override; missing, the deny is silent (#19543, #19536)"),
				synthV("scan-missing", `{}`, false, tagGap, "the override value is undefined (#19543)"),
				synthV("root-level-only", `{"level":9,"scan":{"level":1}}`, true, tagControl, "the helper reads the override, not the root"),
			}},
		{ID: "default-tier", Module: synthPkg + "tier = \"gold\" { input.score > 90 } else = \"silver\" { input.score > 70 } else = \"none\"\ndeny[msg] { tier == \"none\"; msg := \"no tier\" }",
			Vars: []synthRegoVar{
				synthV("gold", `{"score":95}`, true, tagControl, "gold"),
				synthV("silver", `{"score":75}`, true, tagControl, "silver"),
				synthV("none", `{"score":10}`, false, tagControl, "no tier"),
				synthV("missing", `{}`, false, tagControl, "the default holds, tier is none"),
				synthV("string", `{"score":"99"}`, false, tagSpec, "a string orders above 90, so the helper grants gold; ordering in a helper is out of #19524's scope, so whether this should refuse is a spec question"),
			}},
	}
}

func init() { synthFamilies = append(synthFamilies, synthHoldoutV1Cases) }

func synthHoldoutV1Cases() []synthCase {
	out := make([]synthCase, 0, 128)
	for _, sh := range synthHoldoutRegoShapes() {
		out = append(out, synthShapeCases(sh, synthSplitV1)...)
	}
	out = append(out, synthCrossOf(synthHoldoutRegoShapes(), []synthPick{
		{"regex-version", "good"}, {"self-approval", "author-missing"}, {"ordering-gte", "null"}, {"sum-head", "elem-missing-n"}, {"with-helper", "scan-lacks-level"},
	}, synthSplitV1)...)
	out = append(out, synthHoldoutGraph()...)
	out = append(out, synthHoldoutIdentity()...)
	for i := range out {
		out[i].Split = synthSplitV1
	}
	return synthFreshnessExpectations(out, "holdout/timestamp/maxage-just-inside")
}

func synthHoldoutGraph() []synthCase {
	var out []synthCase
	add := func(c synthCase) { out = append(out, c) }
	step := func(name string, from ...string) synthStep {
		s := synthStepNamed(name)
		s.ArtifactsFrom = from
		return s
	}
	m := func(kv ...string) map[string]string {
		r := map[string]string{}
		for i := 0; i+1 < len(kv); i += 2 {
			r[kv[i]] = kv[i+1]
		}
		return r
	}
	diamond := func(id string, expect bool, why string, dMats map[string]string) {
		add(synthGraphCase(id, "graph/diamond", expect, tagDocumented, why,
			[]synthStep{step("a"), step("b", "a"), step("c", "a"), step("d", "b", "c")},
			[]synthEnv{
				synthEnvBody("a", `{}`, nil, m("p", synthD1)),
				synthEnvBody("b", `{}`, m("p", synthD1), m("q", synthD2)),
				synthEnvBody("c", `{}`, m("p", synthD1), m("r", synthD3)),
				synthEnvBody("d", `{}`, dMats, nil),
			}))
	}
	diamond("holdout/graph/diamond/ok", true, "d consumes b's q and c's r", m("q", synthD2, "r", synthD3))
	diamond("holdout/graph/diamond/one-edge-mismatch", false, "d's r differs from c's product", m("q", synthD2, "r", synthD1))
	diamond("holdout/graph/diamond/one-edge-no-overlap", false, "every artifactsFrom edge needs a shared path; d shares none with c", m("q", synthD2))
	diamond("holdout/graph/diamond/shared-root-path", true, "p is in both b's and c's artifacts (their materials), q is b's product", m("q", synthD2, "p", synthD1))

	two := func(id string, expect bool, why string, testMats map[string]string) {
		build1 := synthEnvBody("build", `{"run":1}`, nil, m("out", synthD1))
		build1.Ref = "build-1"
		build2 := synthEnvBody("build", `{"run":2}`, nil, m("out", synthD2))
		build2.Ref = "build-2"
		add(synthGraphCase(id, "graph/two-upstream", expect, tagDocumented, why,
			[]synthStep{synthStepNamed("build"), step("test", "build")}, []synthEnv{build1, build2, synthEnvBody("test", `{}`, testMats, nil)}))
	}
	two("holdout/graph/two-upstream/matches-one", true, "the edge is satisfied when any one passed upstream collection matches", m("out", synthD1))
	two("holdout/graph/two-upstream/matches-none", false, "no upstream collection matches", m("out", synthD3))

	both := func(id string, expect bool, why string, s1, s2 string) {
		b1 := synthEnvBody("build", s1, nil, nil)
		b1.Ref = "build-1"
		b2 := synthEnvBody("build", s2, nil, nil)
		b2.Ref = "build-2"
		rego := "package synth\ndeny[msg] { c := input.steps.build.collections[_]; c.attestations[\"" + synthT0 + "\"].status != \"ok\"; msg := \"a build is not ok\" }"
		st := synthStepNamed("test", rego)
		st.AttestationsFrom = []string{"build"}
		add(synthGraphCase(id, "graph/attestations-from-many", expect, tagDocumented, why,
			[]synthStep{synthStepNamed("build"), st}, []synthEnv{b1, b2, synthEnvBody("test", `{}`, nil, nil)}))
	}
	both("holdout/graph/many-collections/both-ok", true, "both builds report ok", `{"status":"ok"}`, `{"status":"ok"}`)
	both("holdout/graph/many-collections/one-bad", false, "one of two builds is bad: the deny fires on it", `{"status":"ok"}`, `{"status":"bad"}`)
	both("holdout/graph/many-collections/one-missing", false, "one of two builds lacks status: the read of it is undefined", `{"status":"ok"}`, `{}`)

	fan := func(id string, expect bool, tag, why string, max, t0n, t1n int) {
		var ev []synthEnv
		for i := 0; i < t0n; i++ {
			e := synthEnvFor("s0", fmt.Sprintf(`{"n":%d}`, i))
			e.Ref = fmt.Sprintf("a-%d", i)
			ev = append(ev, e)
		}
		for i := 0; i < t1n; i++ {
			e := synthEnvFor("s0", fmt.Sprintf(`{"o":%d}`, i))
			e.Atts[0].Type = synthT1
			e.Ref = fmt.Sprintf("b-%d", i)
			ev = append(ev, e)
		}
		c := synthGraphCase(id, "graph/fanout-small", expect, tag, why, []synthStep{synthStepNamed("s0")}, ev)
		c.MaxFanout = max
		add(c)
	}
	fan("holdout/graph/fanout/cap1-one", true, tagControl, "one candidate, cap 1", 1, 1, 0)
	fan("holdout/graph/fanout/cap1-two", false, tagDocumented, "two candidates name the seed, cap 1: a hub with no other anchor", 1, 2, 0)
	fan("holdout/graph/fanout/cap1-one-plus-others", true, tagControl, "one candidate of the required type, three of another type: only the first counts (#19560)", 1, 1, 3)
	fan("holdout/graph/fanout/cap2-two-plus-others", true, tagControl, "two of the required type at cap 2, five of another type (#19560)", 2, 2, 5)
	return out
}

func synthHoldoutIdentity() []synthCase {
	var out []synthCase
	add := func(c synthCase) { out = append(out, c) }
	add(synthCertCase("holdout/functionary/org/match", "functionary/x509-org", true, tagDocumented, "the organization is constrained and equal",
		synthCCr(func(c *synthCC) { c.Orgs = []string{"TestifySec"} }), synthCertV(func(c *synthCert) { c.Orgs = []string{"TestifySec"} }), synthGoodTokens(), nil))
	add(synthCertCase("holdout/functionary/org/wrong", "functionary/x509-org", false, tagDocumented, "the organization differs",
		synthCCr(func(c *synthCC) { c.Orgs = []string{"TestifySec"} }), synthCertV(func(c *synthCert) { c.Orgs = []string{"Evil"} }), synthGoodTokens(), nil))
	add(synthCertCase("holdout/functionary/org/unconstrained", "functionary/x509-org", false, tagDocumented, "the cert carries an organization, the constraint lists none",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.Orgs = []string{"TestifySec"} }), synthGoodTokens(), nil))
	add(synthCertCase("holdout/functionary/dns/glob", "functionary/x509-dns", true, tagDocumented, "a wildcard DNS constraint",
		synthCCr(func(c *synthCC) { c.DNS = []string{"*.example.com"} }), synthCertV(func(c *synthCert) { c.DNS = []string{"build.example.com"} }), synthGoodTokens(), nil))
	add(synthCertCase("holdout/functionary/dns/other-domain", "functionary/x509-dns", false, tagDocumented, "another domain",
		synthCCr(func(c *synthCC) { c.DNS = []string{"*.example.com"} }), synthCertV(func(c *synthCert) { c.DNS = []string{"build.example.org"} }), synthGoodTokens(), nil))
	tagURI := func(name string, expect bool, why, san string) {
		add(synthCertCase("holdout/functionary/uri-tag/"+name, "functionary/x509-uri", expect, tagDocumented, why,
			synthCCr(func(c *synthCC) {
				c.URIs = []string{"https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v*"}
			}), synthCertV(func(c *synthCert) { c.URIs = []string{san} }), synthGoodTokens(), nil))
	}
	tagURI("semver", true, "a v-prefixed tag", "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/v1.2.3")
	tagURI("unprefixed", false, "a tag without the v", "https://github.com/acme/app/.github/workflows/release.yml@refs/tags/1.2")
	tagURI("branch", false, "a branch ref", "https://github.com/acme/app/.github/workflows/release.yml@refs/heads/v1")

	mixed := func(id string, expect bool, why string, sigs []synthSig) {
		c := synthOneStep(id, "functionary/mixed", "functionary", expect, tagDocumented, why, nil, `{}`)
		c.Steps[0].Funcs = []synthFunc{{Key: 0}, {CC: synthCCr(nil)}}
		c.Steps[0].Threshold = 2
		c.Evidence[0].Sigs = sigs
		c.Roots, c.TSAs = []string{"r0"}, []string{"t0"}
		add(c)
	}
	mixed("holdout/functionary/mixed/key-and-cert", true, "a key signer and a certificate signer fill both slots", []synthSig{{Key: 0}, {Cert: synthGoodCert(), Tokens: synthGoodTokens()}})
	mixed("holdout/functionary/mixed/key-only", false, "only the key signed", []synthSig{{Key: 0}})
	mixed("holdout/functionary/mixed/cert-only", false, "only the certificate signed", []synthSig{{Cert: synthGoodCert(), Tokens: synthGoodTokens()}})

	maxAge := func(c *synthCase) { c.Steps[0].MaxAgeSec = 3600 }
	old := func(c *synthCert) { c.NotBefore = -86400 }
	add(synthCertCase("holdout/timestamp/maxage-just-inside", "timestamp", true, tagDocumented, "a token 3500s old under an hour",
		synthCCr(nil), synthCertV(old), []synthToken{{TSA: "t0", Time: -3500}}, maxAge))
	add(synthCertCase("holdout/timestamp/maxage-just-outside", "timestamp", false, tagDocumented, "a token 3700s old under an hour",
		synthCCr(nil), synthCertV(old), []synthToken{{TSA: "t0", Time: -3700}}, maxAge))
	nb := -86400 * 30
	add(synthCertCase("holdout/timestamp/freshness/old-cert-fresh-token-notbefore", "timestamp", false, tagGap, "a 400-day-old leaf with a fresh token passes a thirty-day notBefore on main (#19505)",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.NotBefore, c.NotAfter = -86400*400, 86400*30 }), synthGoodTokens(), func(c *synthCase) { c.Steps[0].NotBeforeSec = &nb }))
	add(synthCertCase("holdout/timestamp/freshness/recent-cert-maxage-intermediate", "timestamp", true, tagControl, "a leaf minted two minutes ago through a presented intermediate",
		synthCCr(nil), synthCertV(func(c *synthCert) { c.NotBefore, c.Inter, c.EmbedInter = -120, true, true }), synthGoodTokens(), maxAge))
	return out
}

// synthHoldoutKnown: holdout cases on main that differ from the expected verdict. The ratchet checks
// them only when the holdout split is selected.
func init() {
	synthKnown(map[string]string{
		"rego/default-tier/string":                                   "spec: a helper-level ordering across types is outside #19524's scope; not counted as an engine bug",
		"rego/helper-chain/elem-missing-sev":                         "gap, meant to be closed by #19536 and #19598",
		"rego/helper-chain/collection-missing":                       "gap, meant to be closed by #19536 and #19598",
		"rego/sum-head/elem-missing-n":                               "gap, meant to be closed by #19536 and #19598",
		"rego/sum-head/collection-missing":                           "gap, meant to be closed by #19536 and #19598",
		"rego/self-approval/author-missing":                          "gap, meant to be closed by #19536 and #19598",
		"rego/self-approval/reviewers-missing":                       "gap, meant to be closed by #19536 and #19598",
		"rego/ordering-gte/null":                                     "gap, meant to be closed by #19524",
		"rego/ordering-gte/true":                                     "gap, meant to be closed by #19524",
		"rego/ordering-lte/string":                                   "gap, meant to be closed by #19524",
		"rego/ordering-lte/object":                                   "gap, meant to be closed by #19524",
		"rego/with-helper/scan-lacks-level":                          "gap, meant to be closed by #19536 and #19598 (#19543 alone does not reach a helper read under with)",
		"cross/self-approval/author-missing/raw":                     "gap, meant to be closed by #19536 and #19598",
		"cross/self-approval/author-missing/x509":                    "gap, meant to be closed by #19536 and #19598",
		"cross/self-approval/author-missing/x509-maxage":             "gap, meant to be closed by #19536 and #19598",
		"cross/ordering-gte/null/raw":                                "gap, meant to be closed by #19524",
		"cross/ordering-gte/null/x509":                               "gap, meant to be closed by #19524",
		"cross/ordering-gte/null/x509-maxage":                        "gap, meant to be closed by #19524",
		"cross/sum-head/elem-missing-n/raw":                          "gap, meant to be closed by #19536 and #19598",
		"cross/sum-head/elem-missing-n/x509":                         "gap, meant to be closed by #19536 and #19598",
		"cross/sum-head/elem-missing-n/x509-maxage":                  "gap, meant to be closed by #19536 and #19598",
		"cross/with-helper/scan-lacks-level/raw":                     "gap, meant to be closed by #19536 and #19598",
		"cross/with-helper/scan-lacks-level/x509":                    "gap, meant to be closed by #19536 and #19598",
		"cross/with-helper/scan-lacks-level/x509-maxage":             "gap, meant to be closed by #19536 and #19598",
		"holdout/timestamp/freshness/old-cert-fresh-token-notbefore": "gap, meant to be closed by #19505",
	})
}
