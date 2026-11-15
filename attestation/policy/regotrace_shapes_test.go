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

import (
	"errors"
	"strings"
	"testing"
)

func strictVerdict(err error) string {
	var denied ErrPolicyDenied
	switch {
	case err == nil:
		return "admitted"
	case errors.As(err, &denied):
		return "denied"
	case strings.Contains(err.Error(), "#9820"):
		return "refused"
	}
	return "error: " + err.Error()
}

// The adversarial review's shapes, each evaluated on a predicate missing the
// fields it reads. Only the ones the flag is for change verdict; the
// negations, the type-confusion shapes (a different flag) and the
// data.rookery.predicateType gates (N32/N33, fixed separately) keep today's.

func reviewShapes() []struct{ name, predicate, body, extra string } {
	return []struct{ name, predicate, body, extra string }{
		{"N1-startswith", `{}`, `not startswith(input.a, "x")`, ""},
		{"N2-nested-call", `{}`, `not contains(lower(input.a), "x")`, ""},
		{"N3-count-gt", `{}`, `not count(input.a) > 0`, ""},
		{"N4-eq", `{}`, `not input.a == "x"`, ""},
		{"N5-regex", `{}`, `not regex.match("^x$", input.a)`, ""},
		{"N6-glob", `{}`, `not glob.match("x*", [], input.a)`, ""},
		{"N7-userfunc", `{}`, `not ok(input.a)`, `ok(v) { v == "x" }`},
		{"N9-helper-neg", `{}`, `not ok`, `ok { startswith(input.a, "x") }`},
		{"N10-comprehension-count", `{}`, `count([x | x := input.items[_]; x == "ok"]) == 0`, ""},
		{"N14-objget", `{}`, `not object.get(input, "a", "") == "x"`, ""},
		{"N15-deep", `{}`, `not input.a.b.c == "x"`, ""},
		{"N16-sum", `{}`, `not sum(input.nums) > 3`, ""},
		{"N17-to_number", `{}`, `not to_number(input.a) >= 5`, ""},
		{"N20-arith", `{}`, `not input.a + 1 > 2`, ""},
		{"N21-index", `{}`, `not input.a[0] == "x"`, ""},
		{"N22-negation-in-func", `{}`, `f(1)`, `f(_) { not startswith(input.a, "x") }`},
		{"N23-partial-set", `{}`, `bad[_]`, `bad[x] { x := "k"; not startswith(input.a, "x") }`},
		{"N24-count-helper", `{}`, `not valid`, `valid { count(input.sigs) >= 2 }`},
		{"N26-in-set", `{}`, `not input.a in {"x", "y"}`, ""},
		{"N27-every", `{}`, `not good`, `good { every v in input.items { v == "ok" } }`},
		{"N28-set-minus", `{}`, `count({"a"} - {x | x := input.have[_]}) > 0`, ""},
		{"N29-else", `{}`, `r`, "default r = false\nr { not startswith(input.a, \"x\") } else = false { true }"},
		{"N30-eq-default", `{}`, `ok == false`, "default ok = false\nok { startswith(input.a, \"x\") }"},
		{"N31-sprintf", `{}`, `not sprintf("%v", [input.a]) == "x"`, ""},
		{"N32-with-data", `{}`, `data.rookery.predicateType == "` + tracePT + `"; input.a != "x"`, ""},
		{"N33-pt-dollar", `{}`, `data.rookery.predicateType != ""; not startswith(input.a, "x")`, ""},
		{"N34-input-alias-fn", `{}`, `chk(input)`, `chk(x) { x.a != "ok" }`},
		{"N35-obj-iter", `{}`, `some k; input.map[k].state != "ok"`, ""},
		{"N36-walk", `{}`, `walk(input, [p, v]); v == "bad"`, ""},
		{"null-number", `{"critical":null}`, `input.critical > 0`, ""},
		{"bool-number", `{"critical":false}`, `input.critical > 0`, ""},
		{"array-number", `{"critical":[]}`, `input.critical > 0`, ""},
		{"lt-string", `{"approvals":"1"}`, `input.approvals < 2`, ""},
		{"lt-null", `{"approvals":null}`, `input.approvals < 2`, ""},
		{"eq-null", `{"state":null}`, `input.state != "ok"`, ""},
	}
}

// The adversarial-review shapes of PR #19536 (TRAINING): each is evaluated by
// today's engine (the syntactic check on main) and by the trace observer in
// Reached mode. Only N34 is meant to change verdict; every other shape keeps
// today's.
func TestTraceTrainingReviewShapesKeepTheirVerdict(t *testing.T) {
	changes := map[string]string{"N34-input-alias-fn": vRefuse}
	// Two shapes where the observer differs from the branch's stated
	// expectation. The expectation is "today's verdict"; these are recorded
	// as differences (not passes) in the design note.
	//   N32/N33: today admits because the probe copies the
	//   data.rookery.predicateType gate into a rule evaluated without that
	//   store (the branch says "fixed separately"). The observer refuses
	//   them, which is what the policy author wants.
	//   (N29, a negation in a helper with an else fallback, differed until
	//   the observer learned to tell a read lifted out of a `not` from a
	//   positive one; regotrace.go hoistedFor.)
	differs := map[string]string{"N32-with-data": vRefuse, "N33-pt-dollar": vRefuse}
	pass, total := 0, 0
	for _, s := range reviewShapes() {
		module := "package p\nimport future.keywords.in\nimport future.keywords.every\ndeny[msg] { " + s.body + "; msg := \"m\" }\n" + s.extra + "\n"
		forgetStrictCaches(t)
		att := rawAttestationFor(s.predicate)
		today := strictVerdict(EvaluateRegoPolicyForPredicateType(att, tracePT, []RegoPolicy{{Name: "m0", Module: []byte(module)}}))
		want := today
		if w, ok := changes[s.name]; ok {
			want = w
		}
		got, msg := traceVerdict(t, s.predicate, reachedMode, nil, module)
		total++
		if got == want {
			pass++
			continue
		}
		if d, ok := differs[s.name]; ok && got == d {
			t.Logf("DIFFERS %s: trace=%s today=%s", s.name, got, today)
			continue
		}
		t.Errorf("%s: trace=%s today=%s want=%s %s\n%s", s.name, got, today, want, msg, module)
	}
	t.Logf("review shapes: %d/%d", pass, total)
}
