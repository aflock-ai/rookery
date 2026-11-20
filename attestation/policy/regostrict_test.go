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

// A deny body that reads a field the attestor did not emit never
// fires, so the step passed. An admit that rests on such a read is refused,
// with no warn mode, under every hardening setting.

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

func forgetStrictCaches(t *testing.T) {
	t.Helper()
	forgetFailOpenLint(t)
	forget := func() {
		strictProbesMu.Lock()
		defer strictProbesMu.Unlock()
		clear(strictProbesCache)
	}
	forget()
	t.Cleanup(forget)
}

func requireRefusal(t *testing.T, err error, path string) {
	t.Helper()
	require.Error(t, err)
	require.ErrorContains(t, err, "#9820")
	require.ErrorContains(t, err, path)
	var denied ErrPolicyDenied
	require.False(t, errors.As(err, &denied), "a refusal, not a deny the policy made: %v", err)
}

func requireDenied(t *testing.T, err error) {
	t.Helper()
	var denied ErrPolicyDenied
	require.True(t, errors.As(err, &denied), "want the policy's own deny, got %v", err)
}

func evalModule(t *testing.T, att *lintAttestor, module string, ctx ...map[string]interface{}) error {
	t.Helper()
	return EvaluateRegoPolicy(att, []RegoPolicy{{Name: "m", Module: []byte(module)}}, ctx...)
}

// The shape the issue names: a comparison in the deny body over a field the
// attestor did not emit.
func TestStrictDeny_PositiveReadOfMissingFieldIsRefused(t *testing.T) {
	forgetStrictCaches(t)
	module := "package p\ndeny[msg] { input.reftype != \"tag\"; msg := \"not a tag\" }\n"

	requireRefusal(t, evalModule(t, &lintAttestor{}, module), "input.reftype")
	require.NoError(t, evalModule(t, &lintAttestor{Reftype: "tag"}, module))
	requireDenied(t, evalModule(t, &lintAttestor{Reftype: "branch"}, module))

	// The same under every hardening option, and under none: no warn mode.
	withHardening(t, HardeningOptions{})
	requireRefusal(t, evalModule(t, &lintAttestor{}, module), "input.reftype")
	withHardening(t, everyHardening())
	requireRefusal(t, evalModule(t, &lintAttestor{}, module), "input.reftype")
}

// The lint's shape: a negation whose read the compiler hoists.
func TestStrictDeny_HoistedNegationOfMissingFieldIsRefused(t *testing.T) {
	forgetStrictCaches(t)
	module := v0Deny(`	not startswith(input.reftype, "tag")`)

	requireRefusal(t, evalModule(t, &lintAttestor{}, module), "input.reftype")
	require.NoError(t, evalModule(t, &lintAttestor{Reftype: "tag"}, module))
	requireDenied(t, evalModule(t, &lintAttestor{Reftype: "branch"}, module))
}

// A read through an alias resolves to the input path under it.
func TestStrictDeny_AliasedReadIsFollowed(t *testing.T) {
	forgetStrictCaches(t)
	module := "package p\ndeny[msg] { r := input.reftype; r != \"tag\"; msg := \"not a tag\" }\n"
	requireRefusal(t, evalModule(t, &lintAttestor{}, module), "input.reftype")
	require.NoError(t, evalModule(t, &lintAttestor{Reftype: "tag"}, module))
}

// A negation in a helper rule deny reaches is the lint's finding; it is
// refused on a missing field too.
func TestStrictDeny_HelperNegationFindingIsRefused(t *testing.T) {
	forgetStrictCaches(t)
	requireRefusal(t, EvaluateRegoPolicy(&lintAttestor{Reftype: "tag"}, siblingModules()), "input.ref")
}

// Under cross-step context the input is wrapped; the check follows the path
// the policy wrote.
func TestStrictDeny_WrappedInput(t *testing.T) {
	forgetStrictCaches(t)
	module := "package p\ndeny[msg] { input.attestation.reftype != \"tag\"; msg := \"x\" }\n"
	ctx := map[string]interface{}{"build": map[string]interface{}{}}
	requireRefusal(t, evalModule(t, &lintAttestor{}, module, ctx), "input.attestation.reftype")
	require.NoError(t, evalModule(t, &lintAttestor{Reftype: "tag"}, module, ctx))
}

// The spellings that handle a missing field are not refused: object.get with
// a default, `not input.x` as an absence test, a helper consumed as
// `not helper`, and a read inside a comprehension (empty, not undefined).
func TestStrictDeny_FailClosedSpellingsAreUnaffected(t *testing.T) {
	forgetStrictCaches(t)
	for name, c := range map[string]struct {
		module string
		denies bool
	}{
		"object.get default":  {"package p\ndeny[msg] { object.get(input, \"reftype\", \"\") != \"tag\"; msg := \"x\" }\n", true},
		"absence test":        {"package p\ndeny[msg] { not input.reftype; msg := \"reftype required\" }\n", true},
		"helper as not":       {v0Deny(`	not tagged`, `tagged { startswith(input.reftype, "tag") }`), true},
		"comprehension count": {"package p\ndeny[msg] { count([x | x := input.items[_]]) > 3; msg := \"x\" }\n", false},
		// "Deny if present": the bare reference is the condition, and
		// missing means it does not hold.
		"existence test": {"package p\ndeny[msg] { input.debug; msg := \"debug build\" }\n", false},
		// An explicit presence guard opts a later read into "only when
		// present".
		"explicit guard": {"package p\ndeny[msg] { input.reftype; input.reftype != \"tag\"; msg := \"x\" }\n", false},
	} {
		forgetStrictCaches(t)
		err := evalModule(t, &lintAttestor{}, c.module)
		if c.denies {
			requireDenied(t, err)
		} else {
			require.NoError(t, err, name)
		}
	}
}

// Helper rules may read optional fields positively; the shipped vuln-scan and
// dev-security policies tell SARIF shapes apart that way. Only deny bodies are
// held to the rule.
func TestStrictDeny_HelperShapeDetectionIsUnaffected(t *testing.T) {
	forgetStrictCaches(t)
	module := `package shapes
runs := input.report.runs { input.report.runs }
runs := input.runs { not input.report; input.runs }
deny[msg] { some i; runs[i].bad == true; msg := "bad run" }
`
	require.NoError(t, evalModule(t, &lintAttestor{}, module))
}

func evalRaw(t *testing.T, predicate string, module string) error {
	t.Helper()
	forgetStrictCaches(t)
	att := attestation.NewRawAttestation("https://example.com/raw/v1", json.RawMessage(predicate))
	return EvaluateRegoPolicy(att, []RegoPolicy{{Name: "m", Module: []byte(module)}})
}

// Review: a static "does some child have the field" check let one
// complete element hide another element's missing field, and ignored which
// key a dynamic lookup actually used. The probes ask Rego for the bindings
// the deny body had.
func TestStrictDeny_OneCompleteElementDoesNotMaskAnother(t *testing.T) {
	module := "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"bad\" }\n"
	requireRefusal(t, evalRaw(t, `{"items":[{"status":"ok"},{}]}`, module), "input.items")
	require.NoError(t, evalRaw(t, `{"items":[{"status":"ok"},{"status":"ok"}]}`, module))
	require.NoError(t, evalRaw(t, `{"items":[]}`, module), "an empty list is nothing to deny")
	requireRefusal(t, evalRaw(t, `{}`, module), "input.items")

	// The same through a `some ... in` alias.
	alias := "package p\nimport rego.v1\ndeny contains \"bad\" if { some it in input.items; it.status != \"ok\" }\n"
	requireRefusal(t, evalRaw(t, `{"items":[{"status":"ok"},{}]}`, alias), "status")
	require.NoError(t, evalRaw(t, `{"items":[{"status":"ok"}]}`, alias))
}

func TestStrictDeny_DynamicKeyIsJudgedForTheKeyUsed(t *testing.T) {
	inline := "package p\ndeny[msg] { input.values[input.required] != \"tag\"; msg := \"bad\" }\n"
	requireRefusal(t, evalRaw(t, `{"required":"release","values":{"other":"tag"}}`, inline), "input.values")
	require.NoError(t, evalRaw(t, `{"required":"release","values":{"release":"tag"}}`, inline))

	bound := "package p\ndeny[msg] { k := input.required; input.values[k] != \"ok\"; msg := \"bad\" }\n"
	requireRefusal(t, evalRaw(t, `{"required":"signature","values":{"other":"ok"}}`, bound), "input.values[k]")
	require.NoError(t, evalRaw(t, `{"required":"signature","values":{"signature":"ok"}}`, bound))
	requireRefusal(t, evalRaw(t, `{"values":{"signature":"ok"}}`, bound), "input.required")
}

// A deny the policy itself fires is the verdict; the probes run only on an
// admit.
func TestStrictDeny_ADenyIsNotReplacedByARefusal(t *testing.T) {
	module := "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"bad\" }\n"
	requireDenied(t, evalRaw(t, `{"items":[{"status":"bad"},{}]}`, module))
}

// A complete deny with `else` branches takes the first branch whose body
// holds. When the taken branch reads a missing field, the chain falls through
// to the empty set and admits; that branch's reads are checked like the first
// body's, but only when it would run: every earlier body undefined.
func TestStrictDeny_ElseBranchReadIsChecked(t *testing.T) {
	chain := "package p\n" +
		"deny = {\"strict mode\"} { input.mode == \"strict\" } " +
		"else = {\"untagged\"} { input.reftype != \"tag\" } " +
		"else = set() { true }\n"
	requireRefusal(t, evalRaw(t, `{"mode":"lax"}`, chain), "input.reftype")
	require.NoError(t, evalRaw(t, `{"mode":"lax","reftype":"tag"}`, chain))
	requireDenied(t, evalRaw(t, `{"mode":"lax","reftype":"branch"}`, chain))
	requireDenied(t, evalRaw(t, `{"mode":"strict"}`, chain))

	// The else branch never ran: the first body held (to the empty set), so
	// a field only that branch reads is not what decided the admit.
	held := "package p\n" +
		"deny = set() { input.mode == \"lax\" } else = {\"untagged\"} { input.reftype != \"tag\" }\n"
	require.NoError(t, evalRaw(t, `{"mode":"lax"}`, held))

	// A body that holds with an undefined head value does not take its branch:
	// evaluation goes on to the next one.
	undefinedHead := "package p\n" +
		"prior = {\"blocked\"} { false }\n" +
		"deny = prior { true } else = {\"untagged\"} { input.reftype != \"tag\" } else = set() { true }\n"
	requireRefusal(t, evalRaw(t, `{}`, undefinedHead), "input.reftype")
	require.NoError(t, evalRaw(t, `{"reftype":"tag"}`, undefinedHead))
}

// A read under `with input as ...` is judged on the input the expression
// sees, not the root: the root carrying the field must not hide a missing one
// in the override, and the override carrying it must not be refused for the
// root lacking it.
func TestStrictDeny_ReadUnderWithIsJudgedOnTheOverriddenInput(t *testing.T) {
	module := "package p\ndeny[msg] { input.reftype != \"tag\" with input as input.scan; msg := \"not a tag\" }\n"
	requireRefusal(t, evalRaw(t, `{"reftype":"tag","scan":{}}`, module), "input.reftype")
	require.NoError(t, evalRaw(t, `{"scan":{"reftype":"tag"}}`, module))
	requireDenied(t, evalRaw(t, `{"reftype":"tag","scan":{"reftype":"branch"}}`, module))
	// The override's own value is read on the root input.
	requireRefusal(t, evalRaw(t, `{"reftype":"tag"}`, module), "input.scan")

	// The iterated form: the guard binds over the overridden collection.
	items := "package p\ndeny[msg] { input.items[_].status != \"ok\" with input as input.scan; msg := \"bad\" }\n"
	requireRefusal(t, evalRaw(t, `{"items":[{"status":"ok"}],"scan":{"items":[{"status":"ok"},{}]}}`, items), "input.items")
	require.NoError(t, evalRaw(t, `{"scan":{"items":[{"status":"ok"}]}}`, items))
}

// Review #19543: a `with` that replaces a builtin must not reach the probe's
// own logic, or `with count as mock_count` makes "undefined" read as defined.
// The probe's logic is unification only, which `with` cannot replace.
func TestStrictDeny_MockedBuiltinDoesNotSilenceTheProbe(t *testing.T) {
	module := "package p\nmock_count(_) = 1 { true }\n" +
		"deny[msg] { count(input.items) > 0 with count as mock_count; msg := \"bad\" }\n"
	requireRefusal(t, evalRaw(t, `{}`, module), "input.items")
	requireDenied(t, evalRaw(t, `{"items":[]}`, module))
}

// OPA binds a variable wherever the body unifies it, not where it is first
// written: `s != "ok"; s = input.status` reads input.status first. The probes
// follow that order. In source order the probe for the read copied
// `s != "ok"` without what binds s, did not compile, and refused a complete
// attestation.
func TestStrictDeny_AliasBoundAfterUseIsResolved(t *testing.T) {
	module := "package p\ndeny[msg] { s != \"ok\"; s = input.status; msg := \"bad status\" }\n"
	require.NoError(t, evalRaw(t, `{"status":"ok"}`, module))
	requireDenied(t, evalRaw(t, `{"status":"broken"}`, module))
	requireRefusal(t, evalRaw(t, `{}`, module), "input.status")

	// A read through the alias, and an element bound later by iteration.
	through := "package p\ndeny[msg] { c.ref != \"main\"; c = input.claims; msg := \"not main\" }\n"
	require.NoError(t, evalRaw(t, `{"claims":{"ref":"main"}}`, through))
	requireRefusal(t, evalRaw(t, `{"claims":{}}`, through), "ref")
	iterated := "package p\ndeny[msg] { it.status != \"ok\"; it = input.items[_]; msg := \"bad\" }\n"
	require.NoError(t, evalRaw(t, `{"items":[{"status":"ok"}]}`, iterated))
	requireRefusal(t, evalRaw(t, `{"items":[{"status":"ok"},{}]}`, iterated), "status")
}

// The order must never put a read ahead of a guard OPA evaluates first:
// that read's probe would then run without the guard and refuse an input the
// deny never read. Reviews #19710 and #19524: two guards OPA can evaluate in
// place that the ordering first took for unready.
func TestStrictDeny_GuardsOPACanEvaluateKeepTheirPlace(t *testing.T) {
	for name, module := range map[string]string{
		// Unification binds structurally: x from the right, y from the left.
		"structural unification": "package p\ndeny[msg] { [x, 1] = [2, y]; x == y; s = input.status; msg := \"bad\" }\n",
		"object pattern":         "package p\ndeny[msg] { {\"a\": x, \"b\": 1} = {\"a\": 2, \"b\": y}; x == y; s = input.status; msg := \"bad\" }\n",
		// A user function's trailing argument is its output, as for a builtin.
		"user function output": "package p\nf(x) = x { true }\ndeny[msg] { f(2, n); n > 5; s = input.status; msg := \"bad\" }\n",
		// Review #19710 round 3: bindings flow between the element pairs of
		// one unification (x from the left binds y on the right).
		"binding within a unification": "package p\ndeny[msg] { [x, y] = [1, x]; x != y; s = input.status; msg := \"bad\" }\n",
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, evalRaw(t, `{}`, module), "the guard is false: the deny never reads input.status")
		})
	}

	// Review #19524: with the user function's output resolved, the required
	// read stays ahead of the later guard and is still refused when missing.
	required := "package p\nf(x) = x { true }\ndeny[msg] { f(input.required, n); input.optional; n > 0; msg := \"bad\" }\n"
	requireRefusal(t, evalRaw(t, `{}`, required), "input.required")

	// Reviews #19710/#19524 round 3: a function imported under an alias from
	// another module of the set; its trailing argument is still an output.
	forgetStrictCaches(t)
	att := attestation.NewRawAttestation("https://example.com/raw/v1", json.RawMessage(`{}`))
	require.NoError(t, EvaluateRegoPolicy(att, []RegoPolicy{
		{Name: "m", Module: []byte("package p\nimport data.lib.f as g\ndeny[msg] { g(2, n); n > 5; s = input.status; msg := \"bad\" }\n")},
		{Name: "lib", Module: []byte("package lib\nf(x) = x { true }\ndeny[msg] { false; msg := \"never\" }\n")},
	}), "the imported guard is false: the deny never reads input.status")

	// Review #19524 round 3: a reference into a variable bound later is not
	// evaluable before the binding; the read through it is judged after it.
	later := "package p\ndeny[msg] { c.enabled = true; c.status != \"ok\"; c = input.scan; msg := \"bad\" }\n"
	require.NoError(t, evalRaw(t, `{"scan":{"enabled":true,"status":"ok"}}`, later))
	requireRefusal(t, evalRaw(t, `{"scan":{"enabled":true}}`, later), "status")
}

// listAttestor carries an array, so a deny can iterate it with a declared
// variable.
type listAttestor struct {
	lintAttestor
	A []int `json:"a,omitempty"`
}

// A `some v` declared before the read and used only by it is left out of the
// probe that checks the collection itself, which does not mention v. Copying
// the declaration made the probe module fail to compile ("declared var v1
// unused"), and an admitted policy was refused (#19750).
func TestStrictDeny_DeclaredVarUnusedByAProbeDoesNotRefuse(t *testing.T) {
	forgetStrictCaches(t)
	module := "package gen.p\ndeny[msg] { some v1; input.a[v1] > 100; msg := \"m\" }\n"
	eval := func(att attestation.Attestor) error {
		return EvaluateRegoPolicy(att, []RegoPolicy{{Name: "m", Module: []byte(module)}})
	}

	require.NoError(t, eval(&listAttestor{A: []int{1}}))
	requireDenied(t, eval(&listAttestor{A: []int{1, 101}}))
	requireRefusal(t, eval(&listAttestor{}), "input.a")

	// The same with a declared variable that only a later expression reads.
	forgetStrictCaches(t)
	module = "package gen.p\ndeny[msg] { some v1, w; input.a[v1] > 100; w = v1; msg := sprintf(\"%v\", [w]) }\n"
	require.NoError(t, eval(&listAttestor{A: []int{1}}))
	requireDenied(t, eval(&listAttestor{A: []int{101}}))
	requireRefusal(t, eval(&listAttestor{}), "input.a")
}

// A variable a membership declaration reads (`some item in input.groups[i]`)
// is used: dropping `some i` would let i resolve to a package rule of the
// same name and narrow the probe to the group that rule names.
func TestDropUnusedDeclarationsKeepsAVarAMembershipReads(t *testing.T) {
	mod, err := ast.ParseModuleWithOpts("m", "package p\nimport rego.v1\nr if { some i, unused; some item in input.groups[i]; item > 1 }\n", ast.ParserOptions{})
	require.NoError(t, err)
	body := dropUnusedDeclarations(mod.Rules[0].Body.Copy())
	require.Equal(t, "some i", body[0].String())
	require.Len(t, body, 3)
}
