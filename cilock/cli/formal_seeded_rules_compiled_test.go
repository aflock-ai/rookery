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

// jade:ring local

package cli

// Three-way differential for the compiled Rego backend (workstream 3 of
// docs/design/planned/verifier-memory-architecture.md): every seeded rule, on
// the same generated cases TestFormalDifferentialSeededRules uses, judged by
//
//	(1) the Lean model of the rule (the oracle),
//	(2) OPA topdown through the verifier's own evaluator (policy topdown backend),
//	(3) the compiled backend (plan IR interpreter).
//
// Arms 2 and 3 must agree exactly (admit/deny, deny messages in order, error
// text), and both must agree with arm 1 on the verdict. This is three-way for
// the nineteen seeded rules only: the Lean model covers nothing else.
//
// Skips when the oracle is absent. CILOCK_EVALUATORS_ORACLE, FORMAL_DIFF_SEED
// and FORMAL_DIFF_N behave as in the seeded-rules test.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"os/exec"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/stretchr/testify/require"
)

func TestFormalDifferentialSeededRulesCompiled(t *testing.T) {
	t.Parallel()
	bin := seededOracle(t)
	seed := uint64(seededEnvInt("FORMAL_DIFF_SEED", 20260928))
	n := seededEnvInt("FORMAL_DIFF_N", 400)
	r := rand.New(rand.NewPCG(seed, seed^0x5eed))

	var cases []seededCase
	for _, id := range sortedRuleIDs() {
		param, base := seededBase(id)
		require.NotNil(t, base, "rule %s has no differential base", id)
		for i := 0; i < n; i++ {
			pred := seededMutateMap(r, seededClone(base).(map[string]any), min(i, 1+r.IntN(3)))
			c := seededCase{Kind: "seeded", Rule: id, Param: seededClone(param), Predicate: pred}
			if steps := seededStepsBase(id); steps != nil {
				if i%2 == 1 {
					steps = seededMutateMap(r, steps, 1+r.IntN(3))
				}
				c.Steps = steps
			} else if i%4 == 3 {
				c.Steps = map[string]any{"build": map[string]any{"collections": []any{}}}
			}
			cases = append(cases, c)
		}
	}

	var in strings.Builder
	for _, c := range cases {
		b, err := json.Marshal(c)
		require.NoError(t, err)
		in.Write(b)
		in.WriteByte('\n')
	}
	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader(in.String())
	out, err := cmd.Output()
	require.NoError(t, err, "oracle failed")
	lean := strings.Split(strings.TrimSpace(string(out)), "\n")
	require.Len(t, lean, len(cases), "oracle must answer every case")

	topdown := policy.NewRouter(policy.NewTopdownBackend())
	compiled := policy.NewCompiledBackend(64)
	ctx := context.Background()

	admitted := map[string]int{}
	var fellBackTopdownErr, fellBackTopdownOK int
	var unsupported, fellBack, bad = map[string]int{}, map[string]int{}, 0
	var examples []string
	for i, c := range cases {
		var raw json.RawMessage
		if c.Param != nil {
			b, err := json.Marshal(c.Param)
			require.NoError(t, err)
			raw = b
		}
		src, err := renderRule(c.Rule, raw)
		require.NoError(t, err)
		set := policy.NewPolicySet([]policy.RegoPolicy{{Name: c.Rule, Module: []byte(src)}})
		if !compiled.Supports(set) {
			unsupported[c.Rule]++
			continue
		}
		pj, err := json.Marshal(c.Predicate)
		require.NoError(t, err)
		var attestation any
		d := json.NewDecoder(bytes.NewReader(pj))
		d.UseNumber()
		require.NoError(t, d.Decode(&attestation))
		input := attestation
		if c.Steps != nil {
			sj, err := json.Marshal(c.Steps)
			require.NoError(t, err)
			var steps any
			ds := json.NewDecoder(bytes.NewReader(sj))
			ds.UseNumber()
			require.NoError(t, ds.Decode(&steps))
			input = map[string]any{"attestation": attestation, "steps": steps}
		}
		req := policy.EvalRequest{Set: set, AttestorType: "command-run", PredicateType: "https://aflock.ai/attestations/command-run/v0.2", Input: policy.NewMapInput(input, nil)}
		tres, terr := topdown.Eval(ctx, req)
		cres, cerr := policy.EvalChecked(ctx, compiled, req)
		handedBack := errors.Is(cerr, policy.ErrUnsupportedAtRuntime)
		if handedBack {
			// the interpreter met a builtin error and handed the case to
			// topdown (evalbackend_compiled.go mapErr): topdown answers.
			fellBack[c.Rule]++
			if terr != nil {
				fellBackTopdownErr++
			} else {
				fellBackTopdownOK++
			}
			cres, cerr = tres, terr
		}
		tapeWhy := tapeDisagrees(ctx, compiled, req, input, cres, cerr, handedBack)
		tv := verdictOf(tres, terr)
		if tv == "admit" {
			admitted[c.Rule]++
		}
		why := ""
		switch {
		case (terr == nil) != (cerr == nil):
			why = "error presence"
		case terr != nil && terr.Error() != cerr.Error():
			why = "error text"
		case terr == nil && (tres.Denied != cres.Denied || strings.Join(tres.Deny, "\x00") != strings.Join(cres.Deny, "\x00")):
			why = "deny list"
		case terr == nil && !sameSorted(tres.Missing, cres.Missing):
			why = "missing findings"
		case lean[i] != tv:
			why = "lean vs topdown"
		case tapeWhy != "":
			why = tapeWhy
		}
		if why != "" {
			bad++
			if len(examples) < 5 {
				b, _ := json.Marshal(c)
				examples = append(examples, why+": topdown="+tv+" lean="+lean[i]+" terr="+errStr(terr)+" cerr="+errStr(cerr)+" "+string(b))
			}
		}
	}
	for _, id := range sortedRuleIDs() {
		t.Logf("%s: %d cases, %d admitted, %d routed to topdown statically, %d fell back at run time (builtin error)", id, n, admitted[id], unsupported[id], fellBack[id])
	}
	t.Logf("run-time fallbacks: %d where topdown itself errors (a refusal either way), %d where topdown answered without error (index/early-exit hid the interpreter error)", fellBackTopdownErr, fellBackTopdownOK)
	for _, e := range examples {
		t.Log("  mismatch: " + e)
	}
	t.Logf("three-way (lean, topdown, compiled) over supported cases, compiled on a decoded map AND on an evidence tape; mismatches=%d (seed %d)", bad, seed)
	require.Zero(t, bad)
}

// tapeDisagrees runs the same case with the input as an evidence tape (the
// compiled backend reading the JSON in place, no decoded map) and returns what
// differs from the map-input answer, "" when nothing does. Where the map-input
// answer was a hand-back to topdown the tape one must be too.
func tapeDisagrees(ctx context.Context, compiled policy.EvalBackend, req policy.EvalRequest, input any, mres policy.EvalResult, merr error, mapHandedBack bool) string {
	raw, err := json.Marshal(input)
	if err != nil {
		return "tape: marshal"
	}
	tin, err := policy.NewTapeEvidence(raw)
	if err != nil {
		return "tape: build " + err.Error()
	}
	treq := req
	treq.Input = tin
	tres, terr := policy.EvalChecked(ctx, compiled, treq)
	switch {
	case mapHandedBack != errors.Is(terr, policy.ErrUnsupportedAtRuntime):
		return "tape: hand-back differs from map"
	case mapHandedBack:
		return ""
	case (merr == nil) != (terr == nil):
		return "tape: error presence differs from map"
	case merr != nil && merr.Error() != terr.Error():
		return "tape: error text differs from map"
	case merr == nil && (mres.Denied != tres.Denied || strings.Join(mres.Deny, "\x00") != strings.Join(tres.Deny, "\x00")):
		return "tape: deny list differs from map"
	}
	return ""
}

func verdictOf(res policy.EvalResult, err error) string {
	if err != nil || res.Err("x") != nil {
		return "deny"
	}
	return "admit"
}

func errStr(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

func sameSorted(a, b []string) bool {
	x, y := append([]string(nil), a...), append([]string(nil), b...)
	sortStrings(x)
	sortStrings(y)
	return strings.Join(x, "\x00") == strings.Join(y, "\x00")
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
