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

// EnforceRegoComparableTypes: an ordering comparison of an input value with a
// number or string literal, where the value is of another type, orders by
// type and silently does not fire. With the flag on, an admit that rests on
// one is refused; off, the verdicts are today's.

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

func forgetTypeCaches(t *testing.T) {
	t.Helper()
	forgetStrictCaches(t)
	forget := func() {
		typeCheckMu.Lock()
		defer typeCheckMu.Unlock()
		clear(typeCheckCache)
	}
	forget()
	t.Cleanup(forget)
}

func typesOn(t *testing.T, on bool) {
	t.Helper()
	h := Hardening()
	h.EnforceRegoComparableTypes = on
	withHardening(t, h)
}

func evalTyped(t *testing.T, predicate, module string) error {
	t.Helper()
	forgetTypeCaches(t)
	att := attestation.NewRawAttestation("https://example.com/types/v1", json.RawMessage(predicate))
	return EvaluateRegoPolicy(att, []RegoPolicy{{Name: "m", Module: []byte(module)}})
}

func requireTypeRefusal(t *testing.T, err error, parts ...string) {
	t.Helper()
	require.Error(t, err)
	require.ErrorContains(t, err, "orders values of different types")
	for _, p := range parts {
		require.ErrorContains(t, err, p)
	}
	var denied ErrPolicyDenied
	require.False(t, errors.As(err, &denied), "a refusal, not a deny the policy made: %v", err)
}

const (
	criticalAboveZero = "package p\ndeny[msg] { input.critical > 0; msg := \"critical findings\" }\n"
	approvalsBelowTwo = "package p\ndeny[msg] { input.approvals < 2; msg := \"need two approvals\" }\n"
)

func TestComparableTypes_MistypedValueRefusedOnlyWithTheFlag(t *testing.T) {
	for name, c := range map[string]struct {
		predicate, module string
		parts             []string
	}{
		"null against a number":    {`{"critical":null}`, criticalAboveZero, []string{"input.critical", "of type null", "the number 0", ">"}},
		"boolean against a number": {`{"critical":false}`, criticalAboveZero, []string{"input.critical", "of type boolean", "the number 0"}},
		"object against a number":  {`{"approvals":{}}`, approvalsBelowTwo, []string{"input.approvals", "of type object", "the number 2"}},
		"string against a number":  {`{"approvals":"1"}`, approvalsBelowTwo, []string{"input.approvals", "of type string", "the number 2", "<"}},
		// Numbers order below strings, so 3 > "2" is false.
		"number against a string": {`{"version":3}`, "package p\ndeny[msg] { input.version > \"2\"; msg := \"too new\" }\n",
			[]string{"input.version", "of type number", "the string \"2\""}},
		"literal on the left": {`{"critical":null}`, "package p\ndeny[msg] { 0 < input.critical; msg := \"critical\" }\n",
			[]string{"input.critical", "of type null"}},
		"through an alias": {`{"critical":null}`, "package p\ndeny[msg] { c := input.critical; c > 0; msg := \"critical\" }\n",
			[]string{"c", "of type null"}},
		// Review #19524: a negated comparison orders by type too.
		"negated comparison": {`{"approvals":"1"}`, "package p\ndeny[msg] { not input.approvals >= 2; msg := \"need two\" }\n",
			[]string{"input.approvals", "of type string", ">="}},
		// Review #19524: the probe reads the value the comparison saw.
		"with modifier": {`{"critical":0,"scan":{"critical":null}}`, "package p\ndeny[msg] { input.critical > 0 with input as input.scan; msg := \"critical\" }\n",
			[]string{"input.critical", "of type null"}},
		"one element of many": {`{"vulns":[{"score":1},{"score":null}]}`, "package p\ndeny[msg] { v := input.vulns[_]; v.score >= 7; msg := \"high\" }\n",
			[]string{"v.score", "of type null"}},
	} {
		t.Run(name, func(t *testing.T) {
			typesOn(t, false)
			require.NoError(t, evalTyped(t, c.predicate, c.module), "flag off: today's admit")
			typesOn(t, true)
			requireTypeRefusal(t, evalTyped(t, c.predicate, c.module), c.parts...)
		})
	}
}

// Numbers compare as today in both modes.
func TestComparableTypes_NumbersKeepTheEngineVerdict(t *testing.T) {
	for _, on := range []bool{false, true} {
		typesOn(t, on)
		require.NoError(t, evalTyped(t, `{"critical":0}`, criticalAboveZero))
		requireDenied(t, evalTyped(t, `{"critical":3}`, criticalAboveZero))
		require.NoError(t, evalTyped(t, `{"approvals":2}`, approvalsBelowTwo))
		requireDenied(t, evalTyped(t, `{"approvals":1}`, approvalsBelowTwo))
		require.NoError(t, evalTyped(t, `{"vulns":[{"score":1},{"score":2.5}]}`, "package p\ndeny[msg] { v := input.vulns[_]; v.score >= 7; msg := \"high\" }\n"))
	}
}

// A policy that converts or checks the type is not refused.
func TestComparableTypes_ExplicitCoercionIsNotRefused(t *testing.T) {
	typesOn(t, true)
	for name, c := range map[string]struct {
		predicate, module string
		denies            bool
	}{
		"to_number": {`{"approvals":"1"}`, "package p\ndeny[msg] { to_number(input.approvals) < 2; msg := \"need two\" }\n", true},
		"is_number guard": {`{"critical":null}`, "package p\ndeny[msg] { is_number(input.critical); input.critical > 0; msg := \"critical\" }\n" +
			"deny[msg] { not is_number(input.critical); msg := \"critical is not a number\" }\n", true},
		"is_number guard, number":  {`{"critical":0}`, "package p\ndeny[msg] { is_number(input.critical); input.critical > 0; msg := \"critical\" }\n", false},
		"equality is out of scope": {`{"state":null}`, "package p\ndeny[msg] { input.state == \"bad\"; msg := \"bad\" }\n", false},
		// Two input values of the same type compare as today. (Of different
		// types they are refused since the check moved to evaluation time:
		// TestComparableTypes_EveryScope "two input values".)
		"two input values": {`{"a":2,"b":1}`, "package p\ndeny[msg] { input.a < input.b; msg := \"x\" }\n", false},
		// A missing value is the missing-field check's refusal, not this one's.
		"missing": {`{}`, "package p\ndeny[msg] { object.get(input, \"critical\", 0) > 0; msg := \"critical\" }\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := evalTyped(t, c.predicate, c.module)
			if c.denies {
				requireDenied(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// A deny the policy fires is the verdict; the type check runs only on an
// admit.
func TestComparableTypes_ADenyIsNotReplaced(t *testing.T) {
	typesOn(t, true)
	module := "package p\ndeny[msg] { v := input.vulns[_]; v.score >= 7; msg := \"high\" }\n"
	requireDenied(t, evalTyped(t, `{"vulns":[{"score":9},{"score":"x"}]}`, module))
}

// Review #19524: a comparison in an `else` branch of a deny rule is checked
// when that branch runs, that is when every earlier branch was undefined.
func TestComparableTypes_ElseBranchIsChecked(t *testing.T) {
	chain := "package p\n" +
		"deny = {\"critical\"} { input.critical > 0 } else = {\"approvals\"} { input.approvals < 2 } else = set() { true }\n"
	typesOn(t, false)
	require.NoError(t, evalTyped(t, `{"critical":0,"approvals":"1"}`, chain), "flag off: today's admit")
	typesOn(t, true)
	requireTypeRefusal(t, evalTyped(t, `{"critical":0,"approvals":"1"}`, chain), "input.approvals", "of type string")
	requireDenied(t, evalTyped(t, `{"critical":5,"approvals":"1"}`, chain))

	// The else branch never ran: the first body held, so its comparison is
	// not what decided the admit.
	held := "package p\n" +
		"deny = set() { input.ok == true } else = {\"approvals\"} { input.approvals < 2 }\n"
	require.NoError(t, evalTyped(t, `{"ok":true,"approvals":"1"}`, held))
}

// Review #19524, round 3: three ways the probe missed or misjudged a
// comparison.
func TestComparableTypes_ReviewRound3(t *testing.T) {
	for name, c := range map[string]struct {
		predicate, module string
		parts             []string
	}{
		// Rego resolves a unification written after the comparison.
		"alias bound later": {`{"approvals":"1"}`, "package p\ndeny[msg] { n < 2; n = input.approvals; msg := \"need two\" }\n",
			[]string{"of type string"}},
		// A body that holds with an undefined value does not take its branch.
		"else after an undefined head": {`{"approvals":"1"}`, "package p\nprior = {\"blocked\"} { false }\n" +
			"deny = prior { true } else = {\"need two\"} { input.approvals < 2 } else = set() { true }\n",
			[]string{"input.approvals", "of type string"}},
		// The probe's own variable must not be one the policy already binds.
		"policy uses the probe's variable name": {`{"critical":null}`, "package p\ndeny[msg] { __cilock_type_value := 0; __cilock_type_value == 0; input.critical > 0; msg := \"x\" }\n",
			[]string{"input.critical", "of type null"}},
	} {
		t.Run(name, func(t *testing.T) {
			typesOn(t, false)
			require.NoError(t, evalTyped(t, c.predicate, c.module), "flag off: today's admit")
			typesOn(t, true)
			requireTypeRefusal(t, evalTyped(t, c.predicate, c.module), c.parts...)
		})
	}
}

// Review #19524, round 4: a generated branch rule must not share a name with
// a policy rule. If it did, the two would merge, `not` the generated rule
// would be false, and the else branch's comparison would go unchecked.
func TestComparableTypes_GeneratedBranchNamesAvoidPolicyRules(t *testing.T) {
	typesOn(t, true)
	chain := "deny = {\"critical\"} { input.critical > 0 } else = {\"approvals\"} { input.approvals < 2 } else = set() { true }\n"
	same := "package p\n__cilock_type_branch_0 { true }\n" + chain
	requireTypeRefusal(t, evalTyped(t, `{"critical":0,"approvals":"1"}`, same), "input.approvals", "of type string")

	// The same name in another module of the package merges too.
	forgetTypeCaches(t)
	att := attestation.NewRawAttestation("https://example.com/types/v1", json.RawMessage(`{"critical":0,"approvals":"1"}`))
	err := EvaluateRegoPolicy(att, []RegoPolicy{
		{Name: "m", Module: []byte("package p\n" + chain)},
		{Name: "other", Module: []byte("package p\n__cilock_type_branch_0 { true }\n")},
	})
	requireTypeRefusal(t, err, "input.approvals", "of type string")
}

// Review #19524, round 5. Both cases came from re-deriving OPA's safety
// order by hand; the probes now take the compiler's own (regoorder.go).
func TestComparableTypes_ReviewRound5(t *testing.T) {
	// `c.enabled = true` runs only once c is bound, so `c = input.scan` runs
	// first and c.score is an input value.
	t.Run("reference into a variable bound later", func(t *testing.T) {
		module := "package p\ndeny[msg] { c.enabled = true; c.score > 0; c = input.scan; msg := \"bad\" }\n"
		typesOn(t, false)
		require.NoError(t, evalTyped(t, `{"scan":{"enabled":true,"score":null}}`, module), "flag off: today's admit")
		typesOn(t, true)
		requireTypeRefusal(t, evalTyped(t, `{"scan":{"enabled":true,"score":null}}`, module), "of type null")
		require.NoError(t, evalTyped(t, `{"scan":{"enabled":true,"score":0}}`, module))
	})

	// An imported function's output is bound by the call, so the false guard
	// `n > 5` runs before input.status is read, and {} is not refused.
	t.Run("imported function alias", func(t *testing.T) {
		typesOn(t, true)
		forgetTypeCaches(t)
		att := attestation.NewRawAttestation("https://example.com/types/v1", json.RawMessage(`{}`))
		err := EvaluateRegoPolicy(att, []RegoPolicy{
			{Name: "lib", Module: []byte("package lib\nf(x) = x { true }\ndeny[msg] { false; msg := \"never\" }\n")},
			{Name: "m", Module: []byte("package p\nimport data.lib.f as g\ndeny[msg] { g(2, n); n > 5; s = input.status; msg := \"bad\" }\n")},
		})
		require.NoError(t, err)
	})
}

// Review #19524, round 6: a comparison is a comparison in every form Rego
// spells it, not only as a body expression of two operands. The output
// argument form and a comparison nested in another term each read the
// value the same way.
func TestComparableTypes_EveryComparisonForm(t *testing.T) {
	for name, module := range map[string]string{
		"output argument":     "package p\ndeny[msg] { lt(input.approvals, 2, low); low; msg := \"need two\" }\n",
		"assigned result":     "package p\ndeny[msg] { low := input.approvals < 2; low; msg := \"need two\" }\n",
		"argument of a call":  "package p\ndeny[msg] { true == (input.approvals < 2); msg := \"need two\" }\n",
		"negated output form": "package p\ndeny[msg] { not lt(input.approvals, 2, false); msg := \"need two\" }\n",
		"inside a collection": "package p\ndeny[msg] { [true] = [input.approvals < 2]; msg := \"need two\" }\n",
	} {
		t.Run(name, func(t *testing.T) {
			typesOn(t, false)
			require.NoError(t, evalTyped(t, `{"approvals":"1"}`, module), "flag off: today's admit")
			typesOn(t, true)
			requireTypeRefusal(t, evalTyped(t, `{"approvals":"1"}`, module), "input.approvals", "of type string")
			require.NoError(t, evalTyped(t, `{"approvals":3}`, module))
		})
	}
}

// Review #19524, round 7: a comparison is checked in every scope it can sit
// in, reading input under every name input can have: an import alias, the
// body of an `every`, and a comprehension's body and head, whose own
// variables keep their own scope.
func TestComparableTypes_EveryScope(t *testing.T) {
	kw := "import future.keywords.every\nimport future.keywords.in\n"
	for name, c := range map[string]struct{ module, bad, good string }{
		"import alias": {"package p\nimport input.approvals as a\ndeny[msg] { a < 2; msg := \"need two\" }\n",
			`{"approvals":"1"}`, `{"approvals":3}`},
		// Round 8 (red against the syntactic walk) and its siblings.
		"input root alias": {"package p\nimport input as i\ndeny[msg] { i.approvals < 2; msg := \"need two\" }\n",
			`{"approvals":"1"}`, `{"approvals":3}`},
		"some-in domain": {"package p\n" + kw + "deny[msg] { some low in [input.approvals < 2]; low; msg := \"need two\" }\n",
			`{"approvals":"1"}`, `{"approvals":3}`},
		"every domain": {"package p\n" + kw + "deny[msg] { every x in [input.approvals < 2] { x }; msg := \"need two\" }\n",
			`{"approvals":"1"}`, `{"approvals":3}`},
		"variable bound to a number": {"package p\ndeny[msg] { two := 2; input.approvals < two; msg := \"need two\" }\n",
			`{"approvals":"1"}`, `{"approvals":3}`},
		"two input values": {"package p\ndeny[msg] { input.approvals < input.min; msg := \"need more\" }\n",
			`{"approvals":"1","min":2}`, `{"approvals":3,"min":2}`},
		"every body": {"package p\n" + kw + "deny[msg] { every x in [0] { x == 0; input.approvals < 2 }; msg := \"need two\" }\n",
			`{"approvals":"1"}`, `{"approvals":3}`},
		"every over input": {"package p\n" + kw + "deny[msg] { every v in input.items { v < 2 }; msg := \"low\" }\n",
			`{"items":["1"]}`, `{"items":[3]}`},
		"comprehension body": {"package p\ndeny[msg] { count([x | x := input.items[_]; x < 2]) > 0; msg := \"low\" }\n",
			`{"items":["1"]}`, `{"items":[3]}`},
		"comprehension head": {"package p\ndeny[msg] { [true] = [(x < 2) | x := input.items[_]]; msg := \"low\" }\n",
			`{"items":["1"]}`, `{"items":[3]}`},
		"comprehension shadowing an outer variable": {"package p\ndeny[msg] { x := \"outer\"; count([x | some x; x = input.items[_]; x < 2]) > 0; msg := x }\n",
			`{"items":["1"]}`, `{"items":[3]}`},
	} {
		t.Run(name, func(t *testing.T) {
			typesOn(t, false)
			require.NoError(t, evalTyped(t, c.bad, c.module), "flag off: today's admit")
			typesOn(t, true)
			requireTypeRefusal(t, evalTyped(t, c.bad, c.module), "of type string")
			require.NoError(t, evalTyped(t, c.good, c.module))
		})
	}
}

// Every path that admits runs the check: the strict input path through the
// evaluation backend, and the lazy (page-fault) input path, which skips the
// backend.
func TestComparableTypes_EveryEvaluationPath(t *testing.T) {
	defer lazyInputEnabled.Store(false)
	module := "package p\ndeny[msg] { input.approvals < 2; msg := \"need two\" }\n"
	for _, lazy := range []bool{false, true} {
		t.Run(fmt.Sprintf("lazy=%t", lazy), func(t *testing.T) {
			lazyInputEnabled.Store(lazy)
			typesOn(t, true)
			requireTypeRefusal(t, evalTyped(t, `{"approvals":"1"}`, module), "input.approvals", "of type string")
			require.NoError(t, evalTyped(t, `{"approvals":3}`, module))
		})
	}
}
