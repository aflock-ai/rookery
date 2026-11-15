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

// The tracer study's type-mode rows (study/rego-trace-undefined,
// regotrace_test.go trainingTypeCases and regotrace_holdout_test.go), held
// out of #20055 and #20109 to come back with the check they test. Rows are
// verbatim; "off" rows run with EnforceRegoComparableTypes off, "on" rows
// with it on. A row whose expectation the evaluation-time check changes is
// listed in typeExpectationChanges with the reason, never edited in place.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type typeCase struct {
	name      string
	predicate string
	modules   []string
	on        bool
	want      string
	path      string // substring of the refusal message
}

// typeExpectationChanges are the study rows whose verdict the evaluation-time
// check changes, with why. The study's syntactic prototype needed a literal
// operand; evaluation sees both values, so two input values of different
// types are the same confusion.
var typeExpectationChanges = map[string]struct{ was, now, why string }{
	"types/two input values": {was: vAdmit, now: vRefuse,
		why: "input.a (null) > input.b (1) orders by type; the syntactic check skipped it only because neither operand was a literal"},
}

func typeVerdict(t *testing.T, c typeCase) (string, string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(c.predicate)))
	dec.UseNumber()
	var input interface{}
	require.NoError(t, dec.Decode(&input))
	policies := make([]RegoPolicy, 0, len(c.modules))
	for i, m := range c.modules {
		policies = append(policies, RegoPolicy{Name: "m" + string(rune('0'+i)), Module: []byte(m)})
	}
	ctx := context.Background()
	err := evaluateRegoInput(ctx, input, policies, "x", tracePT)
	var denied ErrPolicyDenied
	if errors.As(err, &denied) {
		return vDeny, ""
	}
	require.NoError(t, err, "engine error")
	if !c.on {
		return vAdmit, ""
	}
	if err := refuseMistypedComparisons(ctx, policies, input, tracePT, nil); err != nil {
		return vRefuse, err.Error()
	}
	return vAdmit, ""
}

func studyTypeTrainingCases() []typeCase {
	critical := "package p\ndeny[msg] { input.critical > 0; msg := \"critical findings\" }\n"
	approvals := "package p\ndeny[msg] { input.approvals < 2; msg := \"need two approvals\" }\n"
	var cs []typeCase
	typed := []struct{ name, predicate, module, part string }{
		{"null against a number", `{"critical":null}`, critical, "null"},
		{"boolean against a number", `{"critical":false}`, critical, "boolean"},
		{"object against a number", `{"approvals":{}}`, approvals, "object"},
		{"string against a number", `{"approvals":"1"}`, approvals, "string"},
		{"number against a string", `{"version":3}`, "package p\ndeny[msg] { input.version > \"2\"; msg := \"too new\" }\n", "number"},
		{"literal on the left", `{"critical":null}`, "package p\ndeny[msg] { 0 < input.critical; msg := \"critical\" }\n", "null"},
		{"through an alias", `{"critical":null}`, "package p\ndeny[msg] { c := input.critical; c > 0; msg := \"critical\" }\n", "null"},
		{"negated comparison", `{"approvals":"1"}`, "package p\ndeny[msg] { not input.approvals >= 2; msg := \"need two\" }\n", "string"},
		{"with modifier", `{"critical":0,"scan":{"critical":null}}`, "package p\ndeny[msg] { input.critical > 0 with input as input.scan; msg := \"critical\" }\n", "null"},
		{"one element of many", `{"vulns":[{"score":1},{"score":null}]}`, "package p\ndeny[msg] { v := input.vulns[_]; v.score >= 7; msg := \"high\" }\n", "null"},
		{"else branch", `{"critical":0,"approvals":"1"}`, "package p\ndeny = {\"critical\"} { input.critical > 0 } else = {\"approvals\"} { input.approvals < 2 } else = set() { true }\n", "string"},
	}
	for _, c := range typed {
		cs = append(cs,
			typeCase{name: "types/" + c.name + "/off", predicate: c.predicate, modules: []string{c.module}, want: vAdmit},
			typeCase{name: "types/" + c.name + "/on", predicate: c.predicate, modules: []string{c.module}, on: true, want: vRefuse, path: c.part})
	}
	return append(cs,
		typeCase{name: "types/numbers admit", predicate: `{"critical":0}`, modules: []string{critical}, on: true, want: vAdmit},
		typeCase{name: "types/numbers deny", predicate: `{"critical":3}`, modules: []string{critical}, on: true, want: vDeny},
		typeCase{name: "types/approvals 2", predicate: `{"approvals":2}`, modules: []string{approvals}, on: true, want: vAdmit},
		typeCase{name: "types/approvals 1", predicate: `{"approvals":1}`, modules: []string{approvals}, on: true, want: vDeny},
		typeCase{name: "types/floats", predicate: `{"vulns":[{"score":1},{"score":2.5}]}`, on: true, want: vAdmit, modules: []string{"package p\ndeny[msg] { v := input.vulns[_]; v.score >= 7; msg := \"high\" }\n"}},
		typeCase{name: "types/to_number", predicate: `{"approvals":"1"}`, on: true, want: vDeny, modules: []string{"package p\ndeny[msg] { to_number(input.approvals) < 2; msg := \"need two\" }\n"}},
		typeCase{name: "types/is_number guard null", predicate: `{"critical":null}`, on: true, want: vDeny, modules: []string{"package p\ndeny[msg] { is_number(input.critical); input.critical > 0; msg := \"critical\" }\n" +
			"deny[msg] { not is_number(input.critical); msg := \"critical is not a number\" }\n"}},
		typeCase{name: "types/is_number guard number", predicate: `{"critical":0}`, on: true, want: vAdmit, modules: []string{"package p\ndeny[msg] { is_number(input.critical); input.critical > 0; msg := \"critical\" }\n"}},
		typeCase{name: "types/equality is out of scope", predicate: `{"state":null}`, on: true, want: vAdmit, modules: []string{"package p\ndeny[msg] { input.state == \"bad\"; msg := \"bad\" }\n"}},
		typeCase{name: "types/two input values", predicate: `{"a":null,"b":1}`, on: true, want: vAdmit, modules: []string{"package p\ndeny[msg] { input.a > input.b; msg := \"x\" }\n"}},
		typeCase{name: "types/missing is not this check", predicate: `{}`, on: true, want: vAdmit, modules: []string{"package p\ndeny[msg] { object.get(input, \"critical\", 0) > 0; msg := \"critical\" }\n"}},
		typeCase{name: "types/a deny is not replaced", predicate: `{"vulns":[{"score":9},{"score":"x"}]}`, on: true, want: vDeny, modules: []string{"package p\ndeny[msg] { v := input.vulns[_]; v.score >= 7; msg := \"high\" }\n"}},
		typeCase{name: "types/else not run", predicate: `{"ok":true,"approvals":"1"}`, on: true, want: vAdmit, modules: []string{"package p\ndeny = set() { input.ok == true } else = {\"approvals\"} { input.approvals < 2 }\n"}},
		typeCase{name: "types/else first denies", predicate: `{"critical":5,"approvals":"1"}`, on: true, want: vDeny, modules: []string{"package p\ndeny = {\"critical\"} { input.critical > 0 } else = {\"approvals\"} { input.approvals < 2 } else = set() { true }\n"}},
	)
}

func studyTypeHoldoutCases() []typeCase {
	const (
		elseHead = "package p\nprior = {\"blocked\"} { false }\n" +
			"deny = prior { true } else = {\"need two\"} { input.approvals < 2 } else = set() { true }\n"
		capture = "package p\ndeny[msg] { __cilock_type_value := 0; __cilock_type_value == 0; input.critical > 0; msg := \"x\" }\n"
		later   = "package p\ndeny[msg] { n < 2; n = input.approvals; msg := \"need two\" }\n"
	)
	return []typeCase{
		{name: "19524/alias bound later: off", predicate: `{"approvals":"1"}`, want: vAdmit, modules: []string{later}},
		{name: "19524/alias bound later: on", predicate: `{"approvals":"1"}`, on: true, want: vRefuse, path: "string", modules: []string{later}},
		{name: "19524/else after an undefined head: off", predicate: `{"approvals":"1"}`, want: vAdmit, modules: []string{elseHead}},
		{name: "19524/else after an undefined head: on", predicate: `{"approvals":"1"}`, on: true, want: vRefuse, path: "string", modules: []string{elseHead}},
		{name: "19524/policy uses the probe's variable name: off", predicate: `{"critical":null}`, want: vAdmit, modules: []string{capture}},
		{name: "19524/policy uses the probe's variable name: on", predicate: `{"critical":null}`, on: true, want: vRefuse, path: "null", modules: []string{capture}},
	}
}

func TestComparableTypes_StudyCorpus(t *testing.T) {
	for _, set := range []struct {
		label string
		cases []typeCase
	}{{"training", studyTypeTrainingCases()}, {"holdout", studyTypeHoldoutCases()}} {
		pass := 0
		for _, c := range set.cases {
			want := c.want
			if ch, ok := typeExpectationChanges[c.name]; ok {
				require.Equal(t, ch.was, c.want, "%s: the recorded study expectation", c.name)
				want = ch.now
				t.Logf("EXPECTATION CHANGED %s: %s -> %s (%s)", c.name, ch.was, ch.now, ch.why)
			}
			got, msg := typeVerdict(t, c)
			if got == want && (want != vRefuse || c.path == "" || strings.Contains(msg, c.path)) {
				pass++
				continue
			}
			t.Errorf("%s %s: got %s, want %s: %s", set.label, c.name, got, want, msg)
		}
		t.Logf("%s: %d/%d pass", set.label, pass, len(set.cases))
	}
}
