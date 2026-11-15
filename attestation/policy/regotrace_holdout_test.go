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

// holdout-v1-contaminated. These cases were written as the holdout: the latest
// Codex review of each of #19524, #19536 and #19543 as regression cases, before
// the observer was changed in response. They were then looked at and tuned
// against, so they are training data now and are reported as such (the synth
// corpus names its own contaminated split the same way, synth_holdout_v1_test.go).
// The #19524 type-mode rows return with that PR. A fresh holdout is a separate
// piece of work.

import "testing"

func holdoutCases() []traceCase {
	const vulns = `{"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`
	return []traceCase{
		// #19536 round 2 (helpers).
		{name: "19536/collection helper: off", predicate: vulns, mode: baseMode, want: vAdmit, modules: []string{holdoutCollection}},
		{name: "19536/collection helper: on", predicate: vulns, mode: reachedMode, want: vRefuse, path: "sev", modules: []string{holdoutCollection}},
		{name: "19536/capture bound later", predicate: `{"items":[{"sev":"low"},{}]}`, mode: reachedMode, want: vAdmit, modules: []string{holdoutLater}},
		{name: "19536/mocked builtin reaches a helper", predicate: vulns, mode: reachedMode, want: vRefuse, path: "sev", modules: []string{holdoutMockedHelper}},

		// #19543 (with).
		{name: "19543/mocked builtin, items absent", predicate: `{}`, mode: baseMode, want: vRefuse, path: "input.items", modules: []string{holdoutMockedCount}},
		{name: "19543/mocked builtin, items empty", predicate: `{"items":[]}`, mode: baseMode, want: vDeny, modules: []string{holdoutMockedCount}},
	}
}

const (
	holdoutCollection = `package p
deny[msg] { count(bad) > 0; msg := "non-low" }
bad := [v | v := input.vulns[_]; v.sev != "low"]`
	holdoutLater = `package p
deny[msg] { count([v | v := input.items[i]; v.sev != "low"]) > 0; i = 0; msg := "non-low" }`
	holdoutMockedHelper = `package p
mock_count(_) = 1 { true }
deny[msg] { nonlow with count as mock_count; msg := "non-low" }
nonlow { v := input.vulns[_]; v.sev != "low" }`
	holdoutMockedCount = "package p\nmock_count(_) = 1 { true }\n" +
		"deny[msg] { count(input.items) > 0 with count as mock_count; msg := \"bad\" }\n"
)

func TestTraceHoldoutV1Contaminated(t *testing.T) {
	cases := holdoutCases()
	pass, fail := runTraceCases(t, cases)
	t.Logf("holdout-v1-contaminated (training): %d/%d pass", len(pass), len(cases))
	for _, p := range pass {
		t.Logf("PASS %s", p)
	}
	for _, f := range fail {
		t.Errorf("FAIL %s", f)
	}
}
