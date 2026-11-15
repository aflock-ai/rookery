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

// STUDY: attempts to refute the hypothesis that a trace observer replaces the
// syntactic family. Each row gives the verdict the policy author would want
// (want), what the trace observer says (checked), and what today's syntactic
// check says (logged, never asserted, so a later fix to main does not turn
// this study red).

import (
	"testing"

	"github.com/stretchr/testify/require"
)

type refuteCase struct {
	name      string
	predicate string
	module    string
	mode      traceMode
	want      string // what the author wants
	gap       bool   // the observer is expected to get this wrong
}

func refuteCases() []refuteCase {
	return []refuteCase{
		// 1. Legitimate absence: none of these may be refused.
		{name: "legit/not input.x", predicate: `{}`, module: "package p\ndeny[msg] { not input.x; msg := \"x required\" }", mode: reachedMode, want: vDeny},
		{name: "legit/not input.x.y present", predicate: `{"x":{"y":1}}`, module: "package p\ndeny[msg] { not input.x.y; msg := \"y required\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/object.get default", predicate: `{}`, module: "package p\ndeny[msg] { object.get(input, \"x\", \"d\") == \"d\"; msg := \"unset\" }", mode: reachedMode, want: vDeny},
		{name: "legit/object.get nested default", predicate: `{}`, module: "package p\ndeny[msg] { object.get(object.get(input, \"a\", {}), \"b\", 0) < 1; msg := \"low\" }", mode: reachedMode, want: vDeny},
		{name: "legit/null guard, null present", predicate: `{"x":null}`, module: "package p\ndeny[msg] { input.x != null; input.x.sev == \"high\"; msg := \"bad\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/null guard via object.get", predicate: `{}`, module: "package p\ndeny[msg] { object.get(input, \"x\", null) == null; msg := \"x is null or absent\" }", mode: reachedMode, want: vDeny},
		{name: "legit/default rule, absent", predicate: `{}`, module: "package p\ndefault allowed := false\nallowed { input.ok == true }\ndeny[msg] { not allowed; msg := \"not allowed\" }", mode: reachedMode, want: vDeny},
		{name: "legit/default rule, positive use", predicate: `{}`, module: "package p\ndefault level := \"low\"\nlevel := input.level\ndeny[msg] { level == \"high\"; msg := \"high\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/else fallback", predicate: `{}`, module: "package p\nlevel = v { v := input.level } else = \"low\" { true }\ndeny[msg] { level == \"high\"; msg := \"high\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/membership test on optional list", predicate: `{}`, module: "package p\ndeny[msg] { count(object.get(input, \"waivers\", [])) > 0; msg := \"waived\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/two shapes, either one", predicate: `{"b":{"v":"ok"}}`, module: "package p\nv := input.a.v\nv := input.b.v\ndeny[msg] { v != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/some in object.get", predicate: `{}`, module: "package p\nimport future.keywords.in\ndeny[msg] { some w in object.get(input, \"waivers\", []); w.id == \"x\"; msg := \"waived\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/every over optional", predicate: `{}`, module: "package p\nimport future.keywords.every\ngood { every v in object.get(input, \"items\", []) { v.ok == true } }\ndeny[msg] { not good; msg := \"x\" }", mode: reachedMode, want: vAdmit},
		{name: "legit/negated helper over absent field", predicate: `{}`, module: "package p\nhas_x { input.x.y == 1 }\ndeny[msg] { not has_x; msg := \"x.y must be 1\" }", mode: reachedMode, want: vDeny},

		// 2. An undefined reference that is not why the body failed.
		{name: "irrelevant/earlier false comparison stops the body", predicate: `{"kind":"a","a":{"x":2}}`, module: "package p\ndeny[msg] { input.kind == \"b\"; input.b.y == 2; msg := \"b\" }\ndeny[msg] { input.kind == \"a\"; input.a.x == 1; msg := \"a\" }", mode: reachedMode, want: vAdmit},
		{name: "irrelevant/helper never called", predicate: `{}`, module: "package p\nunused { input.q.r == 1 }\ndeny[msg] { input.sev == \"high\"; msg := \"x\" }", mode: reachedMode, want: vRefuse}, // input.sev is the real miss
		{name: "irrelevant/helper never called, sev present", predicate: `{"sev":"low"}`, module: "package p\nunused { input.q.r == 1 }\ndeny[msg] { input.sev == \"high\"; msg := \"x\" }", mode: reachedMode, want: vAdmit},
		{name: "irrelevant/rule indexed away", predicate: `{"mode":"lax"}`, module: "package p\ndeny[msg] { input.mode == \"strict\"; input.x.y == 1; msg := \"x\" }", mode: reachedMode, want: vAdmit},
		{name: "irrelevant/rule indexed on a missing selector", predicate: `{}`, module: "package p\ndeny[msg] { input.mode == \"strict\"; msg := \"x\" }", mode: reachedMode, want: vRefuse},

		// 3. Iteration.
		{name: "iter/A fires deny, B lacks the field", predicate: `{"items":[{"status":"bad"},{}]}`, module: "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vDeny},
		{name: "iter/B lacks the field, nothing else fires", predicate: `{"items":[{"status":"ok"},{}]}`, module: "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vRefuse},
		{name: "iter/B lacks, B is behind a selector that excludes it", predicate: `{"items":[{"kind":"a","status":"ok"},{"kind":"b"}]}`, module: "package p\ndeny[msg] { it := input.items[_]; it.kind == \"a\"; it.status != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vAdmit},
		{name: "iter/B lacks, selector missing too", predicate: `{"items":[{"kind":"a","status":"ok"},{}]}`, module: "package p\ndeny[msg] { it := input.items[_]; it.kind == \"a\"; it.status != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vRefuse},
		{name: "iter/object keys", predicate: `{"m":{"a":{"state":"ok"},"b":{}}}`, module: "package p\ndeny[msg] { input.m[_].state != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vRefuse},
		{name: "iter/empty object", predicate: `{"m":{}}`, module: "package p\ndeny[msg] { input.m[_].state != \"ok\"; msg := \"bad\" }", mode: reachedMode, want: vAdmit},
		{name: "iter/nested", predicate: `{"a":[{"b":[{"c":1},{}]}]}`, module: "package p\ndeny[msg] { input.a[_].b[_].c != 1; msg := \"bad\" }", mode: reachedMode, want: vRefuse},

		// Where the observer sees more than the syntactic walk.
		{name: "better/alias through object.get", predicate: `{"vulns":[{"sev":"low"},{}]}`, module: "package p\ndeny[msg] { v := object.get(input, \"vulns\", [])[_]; v.sev != \"low\"; msg := \"bad\" }", mode: reachedMode, want: vRefuse},
		{name: "better/alias through a with-less function return", predicate: `{"vulns":[{"sev":"low"},{}]}`, module: "package p\nall(x) := x.vulns\ndeny[msg] { v := all(input)[_]; v.sev != \"low\"; msg := \"bad\" }", mode: reachedMode, want: vRefuse},
		{name: "better/generated-name collision", predicate: `{}`, module: "package p\ndeny[msg] { __cilock_strict_value := 1; __cilock_strict_guard := 2; input.sev == \"high\"; msg := \"x\" }", mode: reachedMode, want: vRefuse},
		{name: "better/alias chain", predicate: `{"a":{"b":{}}}`, module: "package p\ndeny[msg] { x := input.a; y := x.b; y.sev == \"high\"; msg := \"bad\" }", mode: reachedMode, want: vRefuse},
		{name: "better/head value reads a missing field", predicate: `{"sev":"high"}`, module: "package p\ndeny[sprintf(\"bad %s\", [input.name])] { input.sev == \"high\" }", mode: reachedMode, want: vRefuse},
		{name: "better/read through walk", predicate: `{"a":{"b":{}}}`, module: "package p\ndeny[msg] { walk(input, [p, v]); is_object(v); v.sev == \"x\"; msg := \"x\" }", mode: reachedMode, want: vRefuse},
		{name: "better/every domain", predicate: `{}`, module: "package p\nimport future.keywords.every\ndeny[msg] { every v in input.items { v == \"bad\" }; msg := \"all bad\" }", mode: reachedMode, want: vRefuse},
		{name: "better/scalar root", predicate: `{"tags":["a"]}`, module: "package p\ndeny[msg] { t := input.tags[_]; t.sev == \"x\"; msg := \"x\" }", mode: reachedMode, want: vRefuse},
		{name: "better/partial with target", predicate: `{"scan":{}}`, module: "package p\ndeny[msg] { input.scan.sev == \"x\" with input.scan as input.scan; msg := \"x\" }", mode: reachedMode, want: vRefuse},
		{name: "better/message reads a missing field", predicate: `{"sev":"high"}`, module: "package p\ndeny[msg] { input.sev == \"high\"; msg := sprintf(\"bad %s\", [input.name]) }", mode: reachedMode, want: vRefuse},

		// Where the observer is blind. These are the counterexamples.
		{name: "blind/union copy", predicate: `{"a":{"x":1}}`, module: "package p\ndeny[msg] { o := object.union(input.a, {\"z\": 1}); o.sev == \"x\"; msg := \"x\" }", mode: reachedMode, want: vRefuse, gap: true},
	}
}

func TestTraceRefutation(t *testing.T) {
	for _, c := range refuteCases() {
		t.Run(c.name, func(t *testing.T) {
			forgetStrictCaches(t)
			today := strictVerdict(EvaluateRegoPolicyForPredicateType(rawAttestationFor(c.predicate), tracePT, []RegoPolicy{{Name: "m0", Module: []byte(c.module)}}))
			got, msg := traceVerdict(t, c.predicate, c.mode, nil, c.module)
			t.Logf("author wants %-8s trace=%-8s today=%-8s %s", c.want, got, today, msg)
			if c.gap {
				require.NotEqual(t, c.want, got, "a documented blind spot closed; move it out of the gap list")
				return
			}
			require.Equal(t, c.want, got, msg)
		})
	}
}
