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

// The Rego axis of the synthetic corpus: each shape is a deny module and a
// table of evidence variants (present and good, present and bad, field
// missing, null, wrong type), each with the verdict its construction fixes.
//
// The expected verdict is the Rego semantics of the module as written, plus
// the refusals the engine documents (regostrict.go: a deny that reads a field
// the attestation lacks must not admit by silence). A variant whose expected
// verdict rests on an intent the engine on main does not yet reach is tagged
// tagGap, so a hardening change that closes it shows as a flip toward the
// expectation and not as a surprise.

// statusVars is the table for a deny that fires when `status` is not "ok".
// missingTag says what the missing-field verdict stands on.
func statusVars(path func(string) string, missingTag string) []synthRegoVar {
	return []synthRegoVar{
		synthV("good", path(`"ok"`), true, tagControl, "status is ok, the deny does not fire"),
		synthV("bad", path(`"fail"`), false, tagControl, "status is fail, the deny fires"),
		synthV("missing", path(``), false, missingTag, "the deny reads a field the attestation lacks and would admit by silence (#9820)"),
		synthV("null", path(`null`), false, tagControl, "null != \"ok\" holds, the deny fires"),
		synthV("wrongtype", path(`5`), false, tagControl, "5 != \"ok\" holds, the deny fires"),
	}
}

func synthFlat(val string) string {
	if val == "" {
		return `{}`
	}
	return `{"status":` + val + `}`
}

func synthNested(val string) string {
	if val == "" {
		return `{"build":{}}`
	}
	return `{"build":{"status":` + val + `}}`
}

var synthVulns = []synthRegoVar{
	synthV("all-low", `{"vulns":[{"id":"a","sev":"low"},{"id":"b","sev":"low"}]}`, true, tagControl, "every element is low"),
	synthV("one-high", `{"vulns":[{"id":"a","sev":"low"},{"id":"b","sev":"high"}]}`, false, tagControl, "one element is not low, the deny fires"),
	synthV("empty", `{"vulns":[]}`, true, tagControl, "no elements, nothing to read"),
	synthV("elem-missing-sev", `{"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`, false, tagGap, "one element lacks sev; the read of it is undefined and the deny is silent (#19536)"),
	synthV("collection-missing", `{}`, false, tagGap, "the iterated collection is missing; refused as a missing read (#19536)"),
}

func synthRegoShapes() []synthRegoShape {
	return []synthRegoShape{
		{ID: "direct", Module: synthPkg + `deny[msg] { input.status != "ok"; msg := "status is not ok" }`,
			Vars: statusVars(synthFlat, tagDocumented)},
		{ID: "alias", Module: synthPkg + `deny[msg] { s := input.status; s != "ok"; msg := "status is not ok" }`,
			Vars: statusVars(synthFlat, tagDocumented)},
		{ID: "alias-bound-later", Module: synthPkg + `deny[msg] { s != "ok"; s = input.status; msg := "status is not ok" }`,
			Vars: statusVars(synthFlat, tagDocumented)},
		{ID: "synthNested-path", Module: synthPkg + `deny[msg] { input.build.status != "ok"; msg := "build status is not ok" }`,
			Vars: append(statusVars(synthNested, tagDocumented),
				synthV("object-missing", `{}`, false, tagDocumented, "the whole build object is missing"),
				synthV("object-null", `{"build":null}`, false, tagDocumented, "build is null, so build.status is undefined"),
				synthV("object-string", `{"build":"x"}`, false, tagDocumented, "build is a string, so build.status is undefined"))},
		{ID: "object-get-default", Module: synthPkg + `deny[msg] { object.get(input, "status", "ok") != "ok"; msg := "status is not ok" }`,
			Vars: []synthRegoVar{
				synthV("good", `{"status":"ok"}`, true, tagControl, "ok"),
				synthV("bad", `{"status":"fail"}`, false, tagControl, "fires"),
				synthV("missing", `{}`, true, tagDocumented, "object.get is the optional spelling; the default is ok"),
				synthV("null", `{"status":null}`, false, tagControl, "object.get returns the stored null, which is not ok"),
				synthV("wrongtype", `{"status":5}`, false, tagControl, "5 is not ok"),
			}},
		{ID: "bare-guard", Module: synthPkg + `deny[msg] { not input.waiver; input.status != "ok"; msg := "status is not ok and no waiver" }`,
			Vars: []synthRegoVar{
				synthV("good", `{"status":"ok"}`, true, tagControl, "ok"),
				synthV("bad", `{"status":"fail"}`, false, tagControl, "no waiver, fires"),
				synthV("waived-missing", `{"waiver":true}`, true, tagDocumented, "a waiver stops the body before the read; the probe copies the guard"),
				synthV("both-missing", `{}`, false, tagDocumented, "no waiver, and the read of status is undefined"),
				synthV("waived-bad", `{"waiver":true,"status":"fail"}`, true, tagControl, "the waiver stops the body"),
			}},
		{ID: "negation-absent", Module: synthPkg + `deny[msg] { not input.approved; msg := "not approved" }`,
			Vars: []synthRegoVar{
				synthV("approved", `{"approved":true}`, true, tagControl, "approved"),
				synthV("missing", `{}`, false, tagControl, "not of an undefined value holds, the deny fires"),
				synthV("false", `{"approved":false}`, false, tagControl, "not false holds"),
				synthV("null", `{"approved":null}`, true, tagControl, "null is defined and not false, so `not` is false: Rego as written admits it"),
			}},
		{ID: "default-helper", Module: synthPkg + "default is_ok = false\nis_ok { input.status == \"ok\" }\ndeny[msg] { not is_ok; msg := \"not ok\" }",
			Vars: statusVars(synthFlat, tagControl)},
		{ID: "helper-rule", Module: synthPkg + "bad[x] { x := input.vulns[_]; x.sev != \"low\" }\ndeny[msg] { bad[_]; msg := \"a vuln is not low\" }",
			Vars: synthVulns},
		{ID: "function", Module: synthPkg + "nonlow(x) { x.sev != \"low\" }\ndeny[msg] { x := input.vulns[_]; nonlow(x); msg := \"a vuln is not low\" }",
			Vars: synthVulns},
		{ID: "comprehension-count", Module: synthPkg + "deny[msg] { count([x | x := input.vulns[_]; x.sev != \"low\"]) > 0; msg := \"a vuln is not low\" }",
			Vars: synthVulns},
		{ID: "comprehension-optional", Module: synthPkg + "deny[msg] { count([x | x := input.vulns[_]; object.get(x, \"sev\", \"low\") != \"low\"]) > 0; msg := \"a vuln is not low\" }",
			Vars: []synthRegoVar{
				synthV("all-low", `{"vulns":[{"sev":"low"}]}`, true, tagControl, "low"),
				synthV("one-high", `{"vulns":[{"sev":"low"},{"sev":"high"}]}`, false, tagControl, "fires"),
				synthV("elem-missing-sev", `{"vulns":[{"sev":"low"},{}]}`, true, tagDocumented, "object.get with a default is the optional spelling"),
				synthV("collection-missing", `{}`, false, tagGap, "iterating a missing collection in a comprehension is refused (#19536)"),
			}},
		{ID: "every-fail-closed", Module: synthPkg + "all_low { every x in input.vulns { x.sev == \"low\" } }\ndeny[msg] { not all_low; msg := \"not every vuln is low\" }",
			Vars: []synthRegoVar{
				synthV("all-low", `{"vulns":[{"sev":"low"}]}`, true, tagControl, "every holds"),
				synthV("empty", `{"vulns":[]}`, true, tagControl, "every over nothing holds"),
				synthV("one-high", `{"vulns":[{"sev":"low"},{"sev":"high"}]}`, false, tagControl, "every fails"),
				synthV("elem-missing-sev", `{"vulns":[{"sev":"low"},{}]}`, false, tagControl, "x.sev is undefined, every fails, not all_low holds"),
				synthV("collection-missing", `{}`, false, tagControl, "every over an undefined collection is undefined, not all_low holds"),
			}},
		{ID: "set-membership-negated", Module: synthPkg + `deny[msg] { not input.env in {"prod", "stage"}; msg := "env is not releasable" }`,
			Vars: []synthRegoVar{
				synthV("prod", `{"env":"prod"}`, true, tagControl, "member"),
				synthV("dev", `{"env":"dev"}`, false, tagControl, "not a member"),
				synthV("missing", `{}`, false, tagControl, "membership of undefined is undefined, not holds"),
				synthV("null", `{"env":null}`, false, tagControl, "null is not a member"),
			}},
		{ID: "set-membership-positive", Module: synthPkg + `deny[msg] { input.env in {"dev", "test"}; msg := "env is not releasable" }`,
			Vars: []synthRegoVar{
				synthV("prod", `{"env":"prod"}`, true, tagControl, "not in the deny set"),
				synthV("dev", `{"env":"dev"}`, false, tagControl, "in the deny set"),
				synthV("missing", `{}`, false, tagSpec, "a positive read of a missing field under `in`; whether this counts as a read the check covers is a spec question"),
			}},
		{ID: "ordering-gt", Module: synthPkg + `deny[msg] { input.critical > 0; msg := "criticals found" }`,
			Vars: []synthRegoVar{
				synthV("zero", `{"critical":0}`, true, tagControl, "0 > 0 is false"),
				synthV("three", `{"critical":3}`, false, tagControl, "fires"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
				synthV("null", `{"critical":null}`, false, tagGap, "null orders below numbers so null > 0 is false and the deny is silent (#19524)"),
				synthV("false", `{"critical":false}`, false, tagGap, "false orders below numbers (#19524)"),
				synthV("string", `{"critical":"2"}`, false, tagControl, "strings order above numbers, so the deny fires by accident"),
				synthV("object", `{"critical":{}}`, false, tagControl, "objects order above numbers, so the deny fires by accident"),
			}},
		{ID: "ordering-lt", Module: synthPkg + `deny[msg] { input.approvals < 2; msg := "not enough approvals" }`,
			Vars: []synthRegoVar{
				synthV("three", `{"approvals":3}`, true, tagControl, "enough"),
				synthV("two", `{"approvals":2}`, true, tagControl, "boundary"),
				synthV("two-float", `{"approvals":2.0}`, true, tagControl, "2.0 equals 2"),
				synthV("one", `{"approvals":1}`, false, tagControl, "fires"),
				synthV("missing", `{}`, false, tagDocumented, "missing field"),
				synthV("string", `{"approvals":"1"}`, false, tagGap, "a string orders above 2, so `<` is false and the deny is silent (#19524)"),
				synthV("object", `{"approvals":{}}`, false, tagGap, "an object orders above a number (#19524)"),
				synthV("array", `{"approvals":[]}`, false, tagGap, "an array orders above a number (#19524)"),
				synthV("null", `{"approvals":null}`, false, tagControl, "null orders below, so null < 2 holds and the deny fires"),
			}},
		{ID: "ordering-coerced", Module: synthPkg + `deny[msg] { to_number(input.approvals) < 2; msg := "not enough approvals" }`,
			Vars: []synthRegoVar{
				synthV("three", `{"approvals":3}`, true, tagControl, "enough"),
				synthV("string-three", `{"approvals":"3"}`, true, tagControl, "coerced, enough"),
				synthV("string-one", `{"approvals":"1"}`, false, tagControl, "coerced, fires"),
			}},
		{ID: "ordering-guarded", Module: synthPkg + `deny[msg] { is_number(input.approvals); input.approvals < 2; msg := "not enough approvals" }`,
			Vars: []synthRegoVar{
				synthV("three", `{"approvals":3}`, true, tagControl, "enough"),
				synthV("one", `{"approvals":1}`, false, tagControl, "fires"),
				synthV("string", `{"approvals":"1"}`, true, tagControl, "the guard stops the body; a typed guard is the author's choice"),
			}},
		{ID: "with-input", Module: synthPkg + `deny[msg] { input.reftype != "tag" with input as input.scan; msg := "not a tag" }`,
			Vars: []synthRegoVar{
				synthV("override-tag", `{"scan":{"reftype":"tag"}}`, true, tagGap, "the comparison reads scan.reftype, which is tag (#19543)"),
				synthV("override-branch", `{"scan":{"reftype":"branch"}}`, false, tagControl, "the comparison reads scan.reftype, which is branch"),
				synthV("override-lacks-field", `{"reftype":"tag","scan":{}}`, false, tagGap, "the comparison reads scan.reftype, which is missing; the root's reftype is not what it read (#19543)"),
				synthV("override-missing", `{}`, false, tagGap, "with input as input.scan: scan is missing (#19543)"),
				synthV("both-tag", `{"reftype":"tag","scan":{"reftype":"tag"}}`, true, tagControl, "both carry tag"),
			}},
		{ID: "else-chain", Module: synthPkg + "deny = {\"strict mode\"} { input.mode == \"strict\" } else = {\"untagged\"} { input.reftype != \"tag\" } else = set() { true }",
			Vars: []synthRegoVar{
				synthV("strict", `{"mode":"strict"}`, false, tagControl, "the first branch holds, deny is non-empty"),
				synthV("lax-tag", `{"mode":"lax","reftype":"tag"}`, true, tagControl, "second branch runs, reftype is tag, falls to empty"),
				synthV("lax-branch", `{"mode":"lax","reftype":"branch"}`, false, tagControl, "second branch fires"),
				synthV("lax-no-reftype", `{"mode":"lax"}`, false, tagGap, "the second branch reads reftype, which is missing; the chain falls through and admits (fix/rego-strict-else-branches)"),
				synthV("mode-missing", `{}`, false, tagGap, "the first body is undefined, the second branch reads a missing reftype"),
			}},
		{ID: "else-undefined-head", Module: synthPkg + "prior = {\"blocked\"} { false }\ndeny = prior { true } else = {\"untagged\"} { input.reftype != \"tag\" } else = set() { true }",
			Vars: []synthRegoVar{
				synthV("tag", `{"reftype":"tag"}`, true, tagControl, "the second branch runs and is empty"),
				synthV("branch", `{"reftype":"branch"}`, false, tagControl, "the second branch fires"),
				synthV("missing", `{}`, false, tagGap, "the first branch's head is undefined, so the second runs and reads a missing reftype (7e4b08d642b)"),
			}},
		{ID: "predicate-type-gate", Module: synthPkg + `deny[msg] { data.rookery.predicateType == "` + synthT0 + `"; input.buildType != "good"; msg := "bad build" }`,
			Vars: []synthRegoVar{
				synthV("good", `{"buildType":"good"}`, true, tagControl, "good"),
				synthV("bad", `{"buildType":"evil"}`, false, tagControl, "gate holds, fires"),
				synthV("missing", `{}`, false, tagGap, "the gate holds on this predicate type and the read is missing; the probe did not get the data document (#19497)"),
			}},
		{ID: "predicate-type-other", Module: synthPkg + `deny[msg] { data.rookery.predicateType == "https://example.com/other/v1"; input.buildType != "good"; msg := "bad build" }`,
			Vars: []synthRegoVar{
				synthV("missing", `{}`, true, tagDocumented, "the gate is false for this predicate type, the body never reads the field"),
				synthV("evil", `{"buildType":"evil"}`, true, tagControl, "the gate is false"),
			}},
		{ID: "multi-module", Module: synthPkg + `deny[msg] { input.status != "ok"; msg := "status" }`,
			Vars: []synthRegoVar{
				synthV("good", `{"status":"ok"}`, true, tagControl, "ok"),
				synthV("bad", `{"status":"fail"}`, false, tagControl, "fires"),
			}},
	}
}

func init() { synthFamilies = append(synthFamilies, synthRegoCases) }

func synthRegoCases() []synthCase {
	var out []synthCase
	for _, sh := range synthRegoShapes() {
		if sh.Holdout {
			continue
		}
		out = append(out, synthShapeCases(sh, "train")...)
	}
	return out
}

// synthRegoKnown: cases on main that differ from the expected verdict, with triage.
func init() {
	synthKnown(map[string]string{
		"rego/alias-bound-later/good":                    "engine bug: the missing-field probe copies the body prefix without reordering, so a policy that binds an alias after its use is refused as unsafe even when the field is present (false refusal, fail closed)",
		"rego/helper-rule/elem-missing-sev":              "gap, meant to be closed by #19536 (EnforceRegoStrictHelpers) and #19598 (EnforceRegoTraceUndefined)",
		"rego/helper-rule/collection-missing":            "gap, meant to be closed by #19536 (EnforceRegoStrictHelpers) and #19598 (EnforceRegoTraceUndefined)",
		"rego/function/elem-missing-sev":                 "gap, meant to be closed by #19536 and #19598",
		"rego/comprehension-count/elem-missing-sev":      "gap, meant to be closed by #19536 and #19598",
		"rego/comprehension-count/collection-missing":    "gap, meant to be closed by #19536 and #19598",
		"rego/comprehension-optional/collection-missing": "gap, meant to be closed by #19536 and #19598",
		"rego/ordering-gt/null":                          "gap, meant to be closed by #19524 (EnforceRegoComparableTypes)",
		"rego/ordering-gt/false":                         "gap, meant to be closed by #19524 (EnforceRegoComparableTypes)",
		"rego/ordering-lt/string":                        "gap, meant to be closed by #19524 (EnforceRegoComparableTypes)",
		"rego/ordering-lt/object":                        "gap, meant to be closed by #19524 (EnforceRegoComparableTypes)",
		"rego/ordering-lt/array":                         "gap, meant to be closed by #19524 (EnforceRegoComparableTypes)",
	})
}
