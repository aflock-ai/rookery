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

// TRAINING: the regression cases the four syntactic-check branches committed,
// replayed against the trace observer (docs/design/planned/rego-trace-undefined.md).
// Each case names the verdict measured on the round 6 head. The type-mode rows
// are not here: they return with #19524.
// A case the observer is known to miss stays in the table with want set to
// what the branch asserts and is listed in traceKnownGaps.

import (
	"strings"
	"testing"
)

// traceVerdict runs the engine (no missing-field check) and, when it admits,
// the trace check. wrap, when set, is the cross-step context.
type traceCase struct {
	name      string
	predicate string
	modules   []string
	mode      traceMode
	want      string
	path      string // substring of the refusal message
	wrap      map[string]interface{}
}

func v0d(body string, extra ...string) string { return v0Deny(body, extra...) }

const (
	trainDenyNeqTag = "package p\ndeny[msg] { input.reftype != \"tag\"; msg := \"not a tag\" }\n"
	trainKeyguard   = keyguardDenies
)

func trainingMainCases() []traceCase {
	itemsNeq := "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"bad\" }\n"
	itemsSome := "package p\nimport rego.v1\ndeny contains \"bad\" if { some it in input.items; it.status != \"ok\" }\n"
	dynInline := "package p\ndeny[msg] { input.values[input.required] != \"tag\"; msg := \"bad\" }\n"
	dynBound := "package p\ndeny[msg] { k := input.required; input.values[k] != \"ok\"; msg := \"bad\" }\n"
	hoisted := v0d(`	not startswith(input.reftype, "tag")`)
	alias := "package p\ndeny[msg] { r := input.reftype; r != \"tag\"; msg := \"not a tag\" }\n"
	return []traceCase{
		// regostrict_test.go on main
		{name: "main/positive missing", predicate: `{}`, modules: []string{trainDenyNeqTag}, want: vRefuse, path: "input.reftype"},
		{name: "main/positive present", predicate: `{"reftype":"tag"}`, modules: []string{trainDenyNeqTag}, want: vAdmit},
		{name: "main/positive denied", predicate: `{"reftype":"branch"}`, modules: []string{trainDenyNeqTag}, want: vDeny},
		{name: "main/hoisted missing", predicate: `{}`, modules: []string{hoisted}, want: vRefuse, path: "input.reftype"},
		{name: "main/hoisted present", predicate: `{"reftype":"tag"}`, modules: []string{hoisted}, want: vAdmit},
		{name: "main/hoisted denied", predicate: `{"reftype":"branch"}`, modules: []string{hoisted}, want: vDeny},
		{name: "main/alias missing", predicate: `{}`, modules: []string{alias}, want: vRefuse, path: "input.reftype"},
		{name: "main/alias present", predicate: `{"reftype":"tag"}`, modules: []string{alias}, want: vAdmit},
		{name: "main/helper negation finding", predicate: `{"reftype":"tag"}`, modules: []string{
			"package caller\n\ndeny[msg] {\n\tnot data.helpers.tagged(input.ref)\n\tmsg := \"untagged\"\n}\n",
			"package helpers\n\ntagged(r) { startswith(r, \"refs/tags/\") }\n\ndeny[msg] {\n\tinput.never == true\n\tmsg := \"never\"\n}\n"},
			want: vRefuse, path: "input.ref"},
		{name: "main/wrapped missing", predicate: `{}`, wrap: map[string]interface{}{"build": map[string]interface{}{}},
			modules: []string{"package p\ndeny[msg] { input.attestation.reftype != \"tag\"; msg := \"x\" }\n"}, want: vRefuse, path: "input.attestation.reftype"},
		{name: "main/wrapped present", predicate: `{"reftype":"tag"}`, wrap: map[string]interface{}{"build": map[string]interface{}{}},
			modules: []string{"package p\ndeny[msg] { input.attestation.reftype != \"tag\"; msg := \"x\" }\n"}, want: vAdmit},
		{name: "main/object.get default", predicate: `{}`, modules: []string{"package p\ndeny[msg] { object.get(input, \"reftype\", \"\") != \"tag\"; msg := \"x\" }\n"}, want: vDeny},
		{name: "main/absence test", predicate: `{}`, modules: []string{"package p\ndeny[msg] { not input.reftype; msg := \"reftype required\" }\n"}, want: vDeny},
		{name: "main/helper as not", predicate: `{}`, modules: []string{v0d(`	not tagged`, `tagged { startswith(input.reftype, "tag") }`)}, want: vDeny},
		{name: "main/comprehension count", predicate: `{}`, modules: []string{"package p\ndeny[msg] { count([x | x := input.items[_]]) > 3; msg := \"x\" }\n"}, want: vAdmit},
		{name: "main/existence test", predicate: `{}`, modules: []string{"package p\ndeny[msg] { input.debug; msg := \"debug build\" }\n"}, want: vAdmit},
		{name: "main/explicit guard", predicate: `{}`, modules: []string{"package p\ndeny[msg] { input.reftype; input.reftype != \"tag\"; msg := \"x\" }\n"}, want: vAdmit},
		{name: "main/helper shape detection", predicate: `{}`, modules: []string{`package shapes
runs := input.report.runs { input.report.runs }
runs := input.runs { not input.report; input.runs }
deny[msg] { some i; runs[i].bad == true; msg := "bad run" }
`}, want: vAdmit},
		{name: "main/one complete element masks: _ form", predicate: `{"items":[{"status":"ok"},{}]}`, modules: []string{itemsNeq}, want: vRefuse, path: "input.items"},
		{name: "main/all complete", predicate: `{"items":[{"status":"ok"},{"status":"ok"}]}`, modules: []string{itemsNeq}, want: vAdmit},
		{name: "main/empty list", predicate: `{"items":[]}`, modules: []string{itemsNeq}, want: vAdmit},
		{name: "main/items absent", predicate: `{}`, modules: []string{itemsNeq}, want: vRefuse, path: "input.items"},
		{name: "main/some-in alias missing", predicate: `{"items":[{"status":"ok"},{}]}`, modules: []string{itemsSome}, want: vRefuse, path: "status"},
		{name: "main/some-in alias complete", predicate: `{"items":[{"status":"ok"}]}`, modules: []string{itemsSome}, want: vAdmit},
		{name: "main/dynamic inline missing key", predicate: `{"required":"release","values":{"other":"tag"}}`, modules: []string{dynInline}, want: vRefuse, path: "input.values"},
		{name: "main/dynamic inline ok", predicate: `{"required":"release","values":{"release":"tag"}}`, modules: []string{dynInline}, want: vAdmit},
		{name: "main/dynamic bound missing key", predicate: `{"required":"signature","values":{"other":"ok"}}`, modules: []string{dynBound}, want: vRefuse, path: "input.values"},
		{name: "main/dynamic bound ok", predicate: `{"required":"signature","values":{"signature":"ok"}}`, modules: []string{dynBound}, want: vAdmit},
		{name: "main/dynamic bound key itself missing", predicate: `{"values":{"signature":"ok"}}`, modules: []string{dynBound}, want: vRefuse, path: "input.required"},
		{name: "main/a deny is not replaced", predicate: `{"items":[{"status":"bad"},{}]}`, modules: []string{itemsNeq}, want: vDeny},

		// with-modifier branch
		{name: "with/root has field, override lacks", predicate: `{"reftype":"tag","scan":{}}`, modules: []string{withMod}, want: vRefuse, path: "input.reftype"},
		{name: "with/override has field", predicate: `{"scan":{"reftype":"tag"}}`, modules: []string{withMod}, want: vAdmit},
		{name: "with/override denies", predicate: `{"reftype":"tag","scan":{"reftype":"branch"}}`, modules: []string{withMod}, want: vDeny},
		{name: "with/override value read on root", predicate: `{"reftype":"tag"}`, modules: []string{withMod}, want: vRefuse, path: "input.scan"},
		{name: "with/iterated, element lacks", predicate: `{"items":[{"status":"ok"}],"scan":{"items":[{"status":"ok"},{}]}}`, modules: []string{withItems}, want: vRefuse, path: "input.items"},
		{name: "with/iterated, complete", predicate: `{"scan":{"items":[{"status":"ok"}]}}`, modules: []string{withItems}, want: vAdmit},

		// else-branches branch
		{name: "else/taken branch reads missing", predicate: `{"mode":"lax"}`, modules: []string{elseChain}, want: vRefuse, path: "input.reftype"},
		{name: "else/taken branch complete", predicate: `{"mode":"lax","reftype":"tag"}`, modules: []string{elseChain}, want: vAdmit},
		{name: "else/taken branch denies", predicate: `{"mode":"lax","reftype":"branch"}`, modules: []string{elseChain}, want: vDeny},
		{name: "else/first branch denies", predicate: `{"mode":"strict"}`, modules: []string{elseChain}, want: vDeny},
		{name: "else/never ran", predicate: `{"mode":"lax"}`, modules: []string{elseHeld}, want: vAdmit},
		{name: "else/undefined head falls on, missing", predicate: `{}`, modules: []string{elseUndefHead}, want: vRefuse, path: "input.reftype"},
		{name: "else/undefined head falls on, present", predicate: `{"reftype":"tag"}`, modules: []string{elseUndefHead}, want: vAdmit},
	}
}

const (
	withItems = "package p\ndeny[msg] { input.items[_].status != \"ok\" with input as input.scan; msg := \"bad\" }\n"
	elseChain = "package p\n" +
		"deny = {\"strict mode\"} { input.mode == \"strict\" } " +
		"else = {\"untagged\"} { input.reftype != \"tag\" } " +
		"else = set() { true }\n"
	elseHeld = "package p\n" +
		"deny = set() { input.mode == \"lax\" } else = {\"untagged\"} { input.reftype != \"tag\" }\n"
	elseUndefHead = "package p\n" +
		"prior = {\"blocked\"} { false }\n" +
		"deny = prior { true } else = {\"untagged\"} { input.reftype != \"tag\" } else = set() { true }\n"
)

func trainingHelperCases() []traceCase {
	var cs []traceCase
	for _, c := range reachedReads {
		cs = append(cs,
			traceCase{name: "helpers/" + c.name + "/flag off", predicate: c.predicate, modules: c.modules, mode: baseMode, want: vAdmit},
			traceCase{name: "helpers/" + c.name + "/flag on", predicate: c.predicate, modules: c.modules, mode: reachedMode, want: vRefuse, path: c.path})
		if c.predicate == vulnsOneMissingSev {
			cs = append(cs,
				traceCase{name: "helpers/" + c.name + "/complete", predicate: `{"vulns":[{"id":"a","sev":"low"},{"id":"b","sev":"low"}]}`, modules: c.modules, mode: reachedMode, want: vAdmit},
				traceCase{name: "helpers/" + c.name + "/one high", predicate: `{"vulns":[{"id":"a","sev":"low"},{"id":"b","sev":"high"}]}`, modules: c.modules, mode: reachedMode, want: vDeny})
		}
	}
	opt := []struct {
		name, predicate, module, want string
	}{
		{"object.get in a helper", vulnsOneMissingSev, `package p
deny[msg] { nonlow; msg := "non-low" }
nonlow { v := input.vulns[_]; object.get(v, "sev", "") != "low" }`, vDeny},
		{"object.get in a function", `{}`, `package p
deny[msg] { chk(input); msg := "m" }
chk(x) { object.get(x, "a", "") != "ok" }`, vDeny},
		{"absence test in a helper", `{}`, `package p
deny[msg] { missing; msg := "x required" }
missing { not input.x }`, vDeny},
		{"optional collection", `{}`, `package p
deny[msg] { count([x | x := object.get(input, "items", [])[_]]) > 3; msg := "too many" }`, vAdmit},
		{"presence guard in a comprehension", vulnsOneMissingSev, `package p
deny[msg] { count([v | v := input.vulns[_]; v.sev; v.sev != "low"]) > 0; msg := "non-low" }`, vAdmit},
		{"helper as not", `{}`, `package p
deny[msg] { not tagged; msg := "untagged" }
tagged { startswith(input.reftype, "tag") }`, vDeny},
		{"shape detection", `{}`, `package shapes
runs := input.report.runs { input.report.runs }
runs := input.runs { not input.report; input.runs }
deny[msg] { some i; runs[i].bad == true; msg := "bad run" }`, vAdmit},
		{"helper behind a deny condition that did not hold", `{"mode":"lax","vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`, `package p
deny[msg] { input.mode == "strict"; nonlow; msg := "non-low" }
nonlow { v := input.vulns[_]; v.sev != "low" }`, vAdmit},
	}
	for _, o := range opt {
		cs = append(cs, traceCase{name: "helpers/optional/" + o.name, predicate: o.predicate, modules: []string{o.module}, mode: reachedMode, want: o.want})
	}

	guarded := `{"applied":true,"dumpable":false}`
	cs = append(cs,
		traceCase{name: "helpers/keyguard/standalone", predicate: `{"_meta":{"keyGuard":` + guarded + `}}`, modules: []string{keyguardModule}, mode: reachedMode, want: vAdmit},
		traceCase{name: "helpers/keyguard/cross-step", predicate: `{"attestation":{"_meta":{"keyGuard":` + guarded + `}}}`, modules: []string{keyguardModule}, mode: reachedMode, want: vAdmit},
		traceCase{name: "helpers/keyguard/applied false", predicate: `{"_meta":{"keyGuard":{"applied":false,"dumpable":false}}}`, modules: []string{keyguardModule}, mode: reachedMode, want: vDeny},
		traceCase{name: "helpers/keyguard/none, own deny", predicate: `{}`, modules: []string{keyguardModule}, mode: reachedMode, want: vDeny},
		traceCase{name: "helpers/keyguard/none, no own deny", predicate: `{}`, modules: []string{keyguardDenies}, mode: reachedMode, want: vRefuse, path: "keyGuard"},
		traceCase{name: "helpers/keyguard/present, no own deny", predicate: `{"_meta":{"keyGuard":` + guarded + `}}`, modules: []string{keyguardDenies}, mode: reachedMode, want: vAdmit},
		traceCase{name: "helpers/fallback/default", predicate: `{}`, mode: reachedMode, want: vAdmit, modules: []string{`package p
default level := "low"
level := input.level
deny[msg] { level == "high"; msg := "high" }`}},
		traceCase{name: "helpers/fallback/else", predicate: `{}`, mode: reachedMode, want: vAdmit, modules: []string{`package p
level = v { v := input.level } else = "low" { true }
deny[msg] { level == "high"; msg := "high" }`}},
		traceCase{name: "helpers/fallback/several set bodies", predicate: `{"a":{"vulns":[{"id":"x","sev":"high"}]}}`, mode: reachedMode, want: vRefuse, path: "input.b", modules: []string{`package p
bad[v] { v := input.a.vulns[_]; v.sev != "low" }
bad[v] { v := input.b.vulns[_]; v.sev != "low" }
deny[msg] { count(bad) > 1; msg := "two non-low" }`}},
	)

	scanMissing := `{"vulns":[{"id":"a","sev":"low"}],"scan":{"vulns":[{"id":"b"}]}}`
	scanComplete := `{"scan":{"vulns":[{"id":"a","sev":"low"}]}}`
	for name, module := range map[string]string{
		"helper": `package p
deny[msg] { nonlow with input as input.scan; msg := "non-low" }
nonlow { v := input.vulns[_]; v.sev != "low" }`,
		"comprehension": `package p
deny[msg] { count([v | v := input.vulns[_]; v.sev != "low"]) > 0 with input as input.scan; msg := "non-low" }`,
		"function": `package p
deny[msg] { some_nonlow(input) with input as input.scan; msg := "non-low" }
some_nonlow(x) { v := x.vulns[_]; v.sev != "low" }`,
	} {
		cs = append(cs,
			traceCase{name: "helpers/with/" + name + "/flag off", predicate: scanMissing, modules: []string{module}, mode: baseMode, want: vAdmit},
			traceCase{name: "helpers/with/" + name + "/missing", predicate: scanMissing, modules: []string{module}, mode: reachedMode, want: vRefuse, path: "sev"},
			traceCase{name: "helpers/with/" + name + "/complete", predicate: scanComplete, modules: []string{module}, mode: reachedMode, want: vAdmit})
	}
	cs = append(cs,
		traceCase{name: "helpers/with/override supplies the field", predicate: `{}`, mode: reachedMode, want: vAdmit, modules: []string{`package p
deny[msg] { bad with input as {"a": "ok"}; msg := "bad" }
bad { input.a != "ok" }`}},
		traceCase{name: "helpers/comprehension own scope: empty", predicate: `{"items":[]}`, mode: reachedMode, want: vAdmit, modules: []string{scopeModule}},
		traceCase{name: "helpers/comprehension own scope: denies", predicate: `{"items":["a"]}`, mode: reachedMode, want: vDeny, modules: []string{scopeModule}},
		traceCase{name: "helpers/comprehension own scope: missing", predicate: `{}`, mode: reachedMode, want: vRefuse, path: "input.items", modules: []string{scopeModule}},
		traceCase{name: "helpers/call on later-bound reference", predicate: `{}`, mode: reachedMode, want: vAdmit, modules: []string{`package p
deny[msg] { nonlow(v.details); v = {"details": {"sev": "low"}}; msg := "bad" }
nonlow(x) { x.sev != "low" }`}},
		traceCase{name: "helpers/inline control off", predicate: vulnsOneMissingSev, mode: baseMode, want: vRefuse, path: "sev", modules: []string{inlineVulns}},
		traceCase{name: "helpers/inline control on", predicate: vulnsOneMissingSev, mode: reachedMode, want: vRefuse, path: "sev", modules: []string{inlineVulns}},
	)
	return cs
}

const (
	scopeModule = `package p
deny[msg] { x := "outer"; count([x | some x; x = input.items[_]]) > 0; msg := x }`
	inlineVulns = `package p
deny[msg] { v := input.vulns[_]; v.sev != "low"; msg := "non-low" }`
)

// traceKnownGaps lists training cases the prototype does not satisfy. Each
// is a counterexample documented in the design note.
var traceKnownGaps = map[string]string{}

func runTraceCases(t *testing.T, cases []traceCase) (pass, fail []string) {
	t.Helper()
	for _, c := range cases {
		got, msg := traceVerdict(t, c.predicate, c.mode, c.wrap, c.modules...)
		ok := got == c.want
		if ok && c.want == vRefuse && c.path != "" && !strings.Contains(msg, c.path) {
			ok = false
			got += " (message lacks " + c.path + "): " + msg
		}
		if ok {
			pass = append(pass, c.name)
		} else {
			fail = append(fail, c.name+": got "+got+", want "+c.want)
		}
	}
	return pass, fail
}

func allTrainingCases() []traceCase {
	return append(trainingMainCases(), trainingHelperCases()...)
}

func TestTraceTraining(t *testing.T) {
	cases := allTrainingCases()
	pass, fail := runTraceCases(t, cases)
	t.Logf("training: %d/%d pass", len(pass), len(cases))
	for _, f := range fail {
		name := f[:strings.Index(f, ": got")]
		if _, known := traceKnownGaps[name]; known {
			t.Logf("KNOWN GAP %s", f)
			continue
		}
		t.Errorf("%s", f)
	}
}
