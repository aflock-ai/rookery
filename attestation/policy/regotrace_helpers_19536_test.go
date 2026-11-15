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

// The regression cases of #19536 (EnforceRegoStrictHelpers, rounds 1 to 6),
// run against the trace observer that replaced it. #19536 probed reads one
// step from the deny body (helper rules, functions, comprehensions) by walking
// the policy's syntax; every review round found a construct the walk missed.
// The observer (EnforceRegoTraceUndefined) sees the same reads at evaluation
// time and refuses every case #19536 refused. One expectation differs and is
// stated in its row: a partial set with two bodies, one reading a field the
// input lacks, is refused (the bodies add up, so the absent one could have
// supplied the element that fires the deny), where #19536 forgave it.

import (
	"strings"
	"testing"
)

func helperRegressionCases() []traceCase {
	var cs []traceCase
	add := func(name, pred, want, path string, mods ...string) {
		cs = append(cs, traceCase{name: "19536/" + name, predicate: pred, modules: mods, mode: reachedMode, want: want, path: path})
	}
	allLow2 := `{"vulns":[{"id":"a","sev":"low"},{"id":"b","sev":"low"}]}`
	oneHigh := `{"vulns":[{"id":"a","sev":"low"},{"id":"b","sev":"high"}]}`
	for _, c := range reachedReads {
		add("reached/"+c.name, c.predicate, vRefuse, c.path, c.modules...)
		if c.predicate == vulnsOneMissingSev {
			add("complete/"+c.name, allLow2, vAdmit, "", c.modules...)
			add("one high/"+c.name, oneHigh, vDeny, "", c.modules...)
		}
	}

	// Optional spellings are not refused.
	add("optional/object.get in a helper", vulnsOneMissingSev, vDeny, "", "package p\ndeny[msg] { nonlow; msg := \"non-low\" }\nnonlow { v := input.vulns[_]; object.get(v, \"sev\", \"\") != \"low\" }")
	add("optional/object.get in a function", `{}`, vDeny, "", "package p\ndeny[msg] { chk(input); msg := \"m\" }\nchk(x) { object.get(x, \"a\", \"\") != \"ok\" }")
	add("optional/absence test in a helper", `{}`, vDeny, "", "package p\ndeny[msg] { missing; msg := \"x required\" }\nmissing { not input.x }")
	add("optional/optional collection", `{}`, vAdmit, "", "package p\ndeny[msg] { count([x | x := object.get(input, \"items\", [])[_]]) > 3; msg := \"too many\" }")
	add("optional/presence guard in a comprehension", vulnsOneMissingSev, vAdmit, "", "package p\ndeny[msg] { count([v | v := input.vulns[_]; v.sev; v.sev != \"low\"]) > 0; msg := \"non-low\" }")
	add("optional/helper as not", `{}`, vDeny, "", "package p\ndeny[msg] { not tagged; msg := \"untagged\" }\ntagged { startswith(input.reftype, \"tag\") }")
	add("optional/shape detection", `{}`, vAdmit, "", "package shapes\nruns := input.report.runs { input.report.runs }\nruns := input.runs { not input.report; input.runs }\ndeny[msg] { some i; runs[i].bad == true; msg := \"bad run\" }")
	add("optional/helper behind a false deny condition", `{"mode":"lax","vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`, vAdmit, "", "package p\ndeny[msg] { input.mode == \"strict\"; nonlow; msg := \"non-low\" }\nnonlow { v := input.vulns[_]; v.sev != \"low\" }")

	// A helper another body, an else or a default defines.
	guarded := `{"applied":true,"dumpable":false}`
	add("keyguard/standalone", `{"_meta":{"keyGuard":`+guarded+`}}`, vAdmit, "", keyguardModule)
	add("keyguard/cross-step", `{"attestation":{"_meta":{"keyGuard":`+guarded+`}}}`, vAdmit, "", keyguardModule)
	add("keyguard/applied false", `{"_meta":{"keyGuard":{"applied":false,"dumpable":false}}}`, vDeny, "", keyguardModule)
	add("keyguard/none, own deny", `{}`, vDeny, "", keyguardModule)
	add("keyguard/none, no own deny", `{}`, vRefuse, "keyGuard", keyguardDenies)
	add("keyguard/present, no own deny", `{"_meta":{"keyGuard":`+guarded+`}}`, vAdmit, "", keyguardDenies)
	add("fallback/default", `{}`, vAdmit, "", "package p\ndefault level := \"low\"\nlevel := input.level\ndeny[msg] { level == \"high\"; msg := \"high\" }")
	add("fallback/else", `{}`, vAdmit, "", "package p\nlevel = v { v := input.level } else = \"low\" { true }\ndeny[msg] { level == \"high\"; msg := \"high\" }")
	// #19536 admitted this (one body defined the set). The bodies add up:
	// input.b, absent, could have supplied the second element.
	add("fallback/several set bodies", `{"a":{"vulns":[{"id":"x","sev":"high"}]}}`, vRefuse, "input.b", "package p\nbad[v] { v := input.a.vulns[_]; v.sev != \"low\" }\nbad[v] { v := input.b.vulns[_]; v.sev != \"low\" }\ndeny[msg] { count(bad) > 1; msg := \"two non-low\" }")

	// Reads under `with input as ...` are judged on the overridden input.
	scanMissing := `{"vulns":[{"id":"a","sev":"low"}],"scan":{"vulns":[{"id":"b"}]}}`
	scanComplete := `{"scan":{"vulns":[{"id":"a","sev":"low"}]}}`
	for _, w := range []struct{ name, module string }{
		{"helper", "package p\ndeny[msg] { nonlow with input as input.scan; msg := \"non-low\" }\nnonlow { v := input.vulns[_]; v.sev != \"low\" }"},
		{"comprehension", "package p\ndeny[msg] { count([v | v := input.vulns[_]; v.sev != \"low\"]) > 0 with input as input.scan; msg := \"non-low\" }"},
		{"function", "package p\ndeny[msg] { some_nonlow(input) with input as input.scan; msg := \"non-low\" }\nsome_nonlow(x) { v := x.vulns[_]; v.sev != \"low\" }"},
	} {
		add("with/"+w.name+" missing", scanMissing, vRefuse, "sev", w.module)
		add("with/"+w.name+" complete", scanComplete, vAdmit, "", w.module)
	}
	add("with/override supplies the field", `{}`, vAdmit, "", "package p\ndeny[msg] { bad with input as {\"a\": \"ok\"}; msg := \"bad\" }\nbad { input.a != \"ok\" }")

	scope := "package p\ndeny[msg] { x := \"outer\"; count([x | some x; x = input.items[_]]) > 0; msg := x }"
	add("scope/empty", `{"items":[]}`, vAdmit, "", scope)
	add("scope/one", `{"items":["a"]}`, vDeny, "", scope)
	add("scope/missing", `{}`, vRefuse, "input.items", scope)
	add("later-bound call", `{}`, vAdmit, "", "package p\ndeny[msg] { nonlow(v.details); v = {\"details\": {\"sev\": \"low\"}}; msg := \"bad\" }\nnonlow(x) { x.sev != \"low\" }")
	add("inline control", vulnsOneMissingSev, vRefuse, "sev", "package p\ndeny[msg] { v := input.vulns[_]; v.sev != \"low\"; msg := \"non-low\" }")
	add("shape/N34 input alias function", `{}`, vRefuse, "a", "package p\ndeny[msg] { chk(input); msg := \"m\" }\nchk(x) { x.a != \"ok\" }")

	// Round 2.
	add("r2/collection helper", vulnsOneMissingSev, vRefuse, "sev", "package p\ndeny[msg] { count(bad) > 0; msg := \"non-low\" }\nbad := [v | v := input.vulns[_]; v.sev != \"low\"]")
	add("r2/capture bound later", `{"items":[{"sev":"low"},{}]}`, vAdmit, "", "package p\ndeny[msg] { count([v | v := input.items[i]; v.sev != \"low\"]) > 0; i = 0; msg := \"non-low\" }")
	add("r2/mocked builtin", vulnsOneMissingSev, vRefuse, "sev", "package p\nmock_count(_) = 1 { true }\ndeny[msg] { nonlow with count as mock_count; msg := \"non-low\" }\nnonlow { v := input.vulns[_]; v.sev != \"low\" }")
	allLow := `{"vulns":[{"id":"a","sev":"low"}]}`
	sub := "package p\n__cilock_strict_sub_0 = \"taken\" { true }\ndeny[msg] { nonlow; msg := \"non-low\" }\nnonlow { v := input.vulns[_]; v.sev != \"low\" }"
	add("r2/rule named like a sub-probe, complete", allLow, vAdmit, "", sub)
	add("r2/rule named like a sub-probe, missing", vulnsOneMissingSev, vRefuse, "sev", sub)
	loc := "package p\ndeny[msg] { __cilock_strict_local_0 := \"x\"; count([v | v := input.vulns[_]; v.sev != \"low\"]) > 0; msg := __cilock_strict_local_0 }"
	add("r2/variable named like a local, complete", allLow, vAdmit, "", loc)
	add("r2/variable named like a local, missing", vulnsOneMissingSev, vRefuse, "sev", loc)

	// Round 3.
	withValue := "package p\ncfg := input.scan\nbad { input.sev != \"low\" }\ndeny[msg] { bad with input as cfg; msg := \"bad\" }"
	add("r3/helper in a with value, missing", `{}`, vRefuse, "input.scan", withValue)
	add("r3/helper in a with value, present", `{"scan":{"sev":"low"}}`, vAdmit, "", withValue)
	add("r3/overridden helper", `{}`, vAdmit, "", "package p\nbad := [v | v := input.items[_]; v.sev != \"low\"]\ndeny[msg] { count(bad) > 0 with data.p.bad as []; msg := \"bad\" }")
	add("r3/helper reached through an overridden one", `{}`, vAdmit, "", "package p\ninner := [v | v := input.items[_]; v.sev != \"low\"]\nouter := inner\ndeny[msg] { count(outer) > 0 with data.p.inner as []; msg := \"bad\" }")
	multi := "package p\nbad { some x, y; x = input.items[_]; y = input.limit; x > y }\ndeny[msg] { bad; msg := \"bad\" }"
	add("r3/some x, y complete", `{"items":[0],"limit":1}`, vAdmit, "", multi)
	add("r3/some x, y missing", `{"items":[0]}`, vRefuse, "limit", multi)

	// Round 4.
	add("r4/defined wrapper", vulnsOneMissingSev, vRefuse, "sev", "package p\ndeny[msg] { count(outer) > 0; msg := \"non-low\" }\nouter := bad\nbad := [v | v := input.vulns[_]; v.sev != \"low\"]")
	lib := "package helpers\nenabled := true\ndeny[msg] { false; msg := \"never\" }\n"
	imported := "package p\nimport data.helpers\ndeny[msg] { count([v | v := input.vulns[_]; helpers.enabled; v.sev != \"low\"]) > 0; msg := \"x\" }\n"
	add("r4/imported package, complete", allLow, vAdmit, "", imported, lib)
	add("r4/imported package, missing", vulnsOneMissingSev, vRefuse, "sev", imported, lib)
	prefix := "package p\ncfg.enabled := true\ndeny[msg] { count([v | v := input.vulns[_]; cfg.enabled; v.sev != \"low\"]) > 0; msg := \"x\" }\n"
	add("r4/rule path prefix, complete", allLow, vAdmit, "", prefix)
	add("r4/rule path prefix, missing", vulnsOneMissingSev, vRefuse, "sev", prefix)

	// Round 5.
	for _, s := range []struct{ name, body string }{
		{"some in", `some x in [1]; x > 2`}, {"bare some", `some x; x = 1; x > 2`}, {"assign", `x := 1; x > 2`},
	} {
		add("r5/local "+s.name+" shadows a rule", `{}`, vAdmit, "", "package p\nimport future.keywords.in\nx := input.unused\ndeny[msg] { "+s.body+"; msg := \"bad\" }\n")
	}
	add("r5/some-in collection", vulnsOneMissingSev, vRefuse, "sev", "package p\nimport future.keywords.in\nitems := [v | v := input.vulns[_]; v.sev != \"low\"]\ndeny[msg] { some x in items; msg := x.id }\n")
	obj := "package p\nbad[v.id] = v { v := input.vulns[_]; v.sev != \"low\" }\ndeny[msg] { count(bad) > 0; msg := \"non-low\" }"
	add("r5/partial object, missing", `{"vulns":[{"id":"a"}]}`, vRefuse, "sev", obj)
	add("r5/partial object, complete", `{"vulns":[{"id":"a","sev":"low"}]}`, vAdmit, "", obj)

	// Round 6.
	nested := "package p\nbad[v.id] = {w.id: w.sev | w := v.children[_]} { v := input.vulns[_] }\ndeny[msg] { bad.a.b != \"low\"; msg := \"bad\" }"
	add("r6/nested head, missing", `{"vulns":[{"id":"a","children":[{"id":"b"}]}]}`, vRefuse, "sev", nested)
	add("r6/nested head, complete", `{"vulns":[{"id":"a","children":[{"id":"b","sev":"low"}]}]}`, vAdmit, "", nested)
	ref := "package p\nimport rego.v1\nbad[v.id].sev := v.sev if { v := input.vulns[_] }\ndeny contains \"bad\" if { count(bad) > 0 }"
	add("r6/reference head, missing id", `{"vulns":[{"sev":"high"}]}`, vRefuse, "id", ref)
	add("r6/reference head, empty", `{"vulns":[]}`, vAdmit, "", ref)
	return cs
}

func TestTraceHelperRegressions19536(t *testing.T) {
	cases := helperRegressionCases()
	pass, fail := runTraceCases(t, cases)
	t.Logf("#19536 regressions: %d/%d pass", len(pass), len(cases))
	for _, f := range fail {
		t.Error(f)
	}
	if !strings.HasPrefix(cases[0].name, "19536/") {
		t.Fatal("case names carry their origin")
	}
}
