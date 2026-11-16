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

// #19943: the strict probes add rules and variables to the policy's own
// package and bodies. A policy that spells one of those names itself must
// neither break the probe's compile nor change what the probe reports. Each
// case below names the generated identifier the probe used before the fix,
// and each would flip the verdict if the probe read the policy's binding.

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

func evalRawSet(t *testing.T, predicate string, modules ...string) error {
	t.Helper()
	forgetStrictCaches(t)
	att := attestation.NewRawAttestation("https://example.com/raw/v1", json.RawMessage(predicate))
	set := make([]RegoPolicy, len(modules))
	for i, m := range modules {
		set[i] = RegoPolicy{Name: "m" + string(rune('0'+i)), Module: []byte(m)}
	}
	return EvaluateRegoPolicy(att, set)
}

const strictElseChain = "deny = {\"strict mode\"} { input.mode == \"strict\" } " +
	"else = {\"untagged\"} { input.reftype != \"tag\" } " +
	"else = set() { true }\n"

// #19679's branch guard: the else branch's probe runs under `not` a generated
// rule that holds when the first body held. A policy rule of the same name
// that is always true would make `not` false and silence the else probe.
func TestStrictDeny_PolicyRuleNamedLikeABranchGuardIsNotRead(t *testing.T) {
	planted := "__cilock_strict_branch_1 { true }\n__cilock_strict_branch_2 { true }\n"
	for name, modules := range map[string][]string{
		"same module":    {"package p\n" + planted + strictElseChain},
		"another module": {"package p\n" + strictElseChain, "package p\n" + planted},
		// A value that cannot merge with the generated rule's: before the
		// fix the probe set did not compile.
		"conflicting value": {"package p\n__cilock_strict_branch_1 := \"taken\"\n" + strictElseChain},
	} {
		t.Run(name, func(t *testing.T) {
			requireRefusal(t, evalRawSet(t, `{"mode":"lax"}`, modules...), "input.reftype")
			require.NoError(t, evalRawSet(t, `{"mode":"lax","reftype":"tag"}`, modules...))
			requireDenied(t, evalRawSet(t, `{"mode":"lax","reftype":"branch"}`, modules...))
		})
	}
}

// #9820's probe rule: the probe query collects one generated partial set. A
// policy that adds to a set of that name would report a missing read on a
// complete attestation; one that declares it with another kind would stop
// the probe set compiling.
func TestStrictDeny_PolicyRuleNamedLikeTheProbeIsNotRead(t *testing.T) {
	deny := "deny[msg] { input.reftype != \"tag\"; msg := \"not a tag\" }\n"
	for name, module := range map[string]string{
		"adds to the set":   "package p\n__cilock_strict_probe[\"planted\"] { true }\n" + deny,
		"complete rule":     "package p\n__cilock_strict_probe := \"taken\"\n" + deny,
		"rule under a path": "package p\n__cilock_strict_probe.x := \"taken\"\n" + deny,
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, evalRaw(t, `{"reftype":"tag"}`, module))
			requireRefusal(t, evalRaw(t, `{}`, module), "input.reftype")
			requireDenied(t, evalRaw(t, `{"reftype":"branch"}`, module))
		})
	}
}

// #9820's probe variables: a probe body copies the deny body before the
// read, so a deny body that binds the probe's message or guard variable
// would make the probe's own unification fail and the probe never fire.
func TestStrictDeny_PolicyVariablesNamedLikeProbeVariablesAreNotRead(t *testing.T) {
	t.Run("message variable", func(t *testing.T) {
		module := "package p\ndeny[msg] { __cilock_strict_msg = \"a\"; input.reftype != \"tag\"; msg := __cilock_strict_msg }\n"
		requireRefusal(t, evalRaw(t, `{}`, module), "input.reftype")
		require.NoError(t, evalRaw(t, `{"reftype":"tag"}`, module))
	})
	t.Run("guard variable", func(t *testing.T) {
		module := "package p\ndeny[msg] { __cilock_strict_guard = 0; input.items[_].status != \"ok\"; msg := \"bad\" }\n"
		requireRefusal(t, evalRaw(t, `{"items":[{"status":"ok"},{}]}`, module), "input.items")
		require.NoError(t, evalRaw(t, `{"items":[{"status":"ok"}]}`, module))
	})
	t.Run("branch value variable", func(t *testing.T) {
		module := "package p\n__cilock_strict_branch_value := {\"other\"}\n" + strictElseChain
		requireRefusal(t, evalRaw(t, `{"mode":"lax"}`, module), "input.reftype")
		require.NoError(t, evalRaw(t, `{"mode":"lax","reftype":"tag"}`, module))
	})
}

// #19543's `with` probe: the read's own modifiers are copied onto the probe's
// check. A modifier value that names the probe's value variable would be
// compared against the read inside the check, which then reports the read
// missing on an attestation that carries it.
func TestStrictDeny_WithValueNamedLikeTheProbeVariableIsNotRead(t *testing.T) {
	module := "package p\ndeny[msg] { __cilock_strict_value = input.scan; " +
		"input.reftype != \"tag\" with input as __cilock_strict_value; msg := \"not a tag\" }\n"
	require.NoError(t, evalRaw(t, `{"scan":{"reftype":"tag"}}`, module))
	requireRefusal(t, evalRaw(t, `{"scan":{}}`, module), "input.reftype")
	requireDenied(t, evalRaw(t, `{"scan":{"reftype":"branch"}}`, module))
}

// The generated names are picked after reading the set, so a policy that
// takes the first choice and the next one still leaves a name free.
func TestStrictDeny_EveryPlantedPrefixIsAvoided(t *testing.T) {
	module := "package p\n" +
		"__cilock_strict_probe[\"planted\"] { true }\n" +
		"__cilock_strict1_probe[\"planted\"] { true }\n" +
		"__cilock_strict2_probe[\"planted\"] { true }\n" +
		"deny[msg] { input.reftype != \"tag\"; msg := \"not a tag\" }\n"
	require.NoError(t, evalRaw(t, `{"reftype":"tag"}`, module))
	requireRefusal(t, evalRaw(t, `{}`, module), "input.reftype")
}
