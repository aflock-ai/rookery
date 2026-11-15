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

import "testing"

// A `with` the observer cannot resolve is a read it cannot judge. It refuses,
// naming the reason, rather than skipping the expression.
func TestTraceFailClosed_UnresolvableWithRefuses(t *testing.T) {
	for name, c := range map[string]struct{ predicate, module string }{
		"non-object target": {`{"a":1}`, "package p\ndeny[msg] { input.a.b == 2 with input.a.b as 3; msg := \"x\" }\n"},
	} {
		t.Run(name, func(t *testing.T) {
			got, msg := traceVerdict(t, c.predicate, reachedMode, nil, c.module)
			if got != vRefuse {
				t.Fatalf("got %s, want refusal naming the with", got)
			}
			if !containsAll(msg, "with", "cannot be resolved") {
				t.Fatalf("refusal does not name its reason: %s", msg)
			}
		})
	}
}

// A with the observer resolves is judged, not refused for being a with.
func TestTraceFailClosed_ResolvableWithIsJudged(t *testing.T) {
	got, _ := traceVerdict(t, `{"scan":{"reftype":"tag"}}`, baseMode, nil, withMod)
	if got != vAdmit {
		t.Fatalf("got %s", got)
	}
}

// A set is only reachable through `with`, since JSON has none. Membership of
// a present element is a defined read; an absent element is not.
func TestTraceFailClosed_SetMembership(t *testing.T) {
	module := "package p\ndeny[msg] { input.s[\"a\"] == \"q\" with input as {\"s\": {\"a\", \"b\"}}; msg := \"x\" }\n"
	if got, msg := traceVerdict(t, `{}`, reachedMode, nil, module); got != vAdmit {
		t.Fatalf("present set element: got %s %s", got, msg)
	}
	missing := "package p\ndeny[msg] { input.s[\"z\"] == \"q\" with input as {\"s\": {\"a\", \"b\"}}; msg := \"x\" }\n"
	if got, _ := traceVerdict(t, `{}`, reachedMode, nil, missing); got != vRefuse {
		t.Fatalf("absent set element: got %s", got)
	}
}

func containsAll(s string, parts ...string) bool {
	for _, p := range parts {
		found := false
		for i := 0; i+len(p) <= len(s); i++ {
			if s[i:i+len(p)] == p {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
