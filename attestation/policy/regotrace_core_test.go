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

// The minimum that proves the trace observer (regotrace.go): the verdict for
// each rule it applies (absence refused, absence the author tests allowed,
// fallbacks forgiven only where the design says). The training, holdout and
// real-policy corpora live in the follow-up PR.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

const (
	vAdmit  = "admitted"
	vDeny   = "denied"
	vRefuse = "refused"

	tracePT = "https://example.com/trace/v1"

	withMod = "package p\ndeny[msg] { input.reftype != \"tag\" with input as input.scan; msg := \"not a tag\" }\n"
)

var (
	baseMode    = traceMode{}
	reachedMode = traceMode{Reached: true}
)

func rawAttestationFor(predicate string) attestation.Attestor {
	return attestation.NewRawAttestation(tracePT, json.RawMessage(predicate))
}

// traceVerdict runs the engine (no missing-field check) and, when it admits,
// the trace check.
func traceVerdict(t *testing.T, predicate string, mode traceMode, wrap map[string]interface{}, modules ...string) (string, string) {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(predicate)))
	dec.UseNumber()
	var data interface{}
	require.NoError(t, dec.Decode(&data))
	input := data
	if wrap != nil {
		input = buildRegoInput(data, []map[string]interface{}{wrap})
	}
	policies := make([]RegoPolicy, 0, len(modules))
	for i, m := range modules {
		policies = append(policies, RegoPolicy{Name: "m" + string(rune('0'+i)), Module: []byte(m)})
	}
	ctx := context.Background()
	err := evaluateRegoInput(ctx, input, policies, "x", tracePT)
	var denied ErrPolicyDenied
	if errors.As(err, &denied) {
		return vDeny, ""
	}
	require.NoError(t, err, "engine error")
	if err := refuseUndefinedByTrace(ctx, policies, input, tracePT, mode); err != nil {
		return vRefuse, err.Error()
	}
	return vAdmit, ""
}

const keyguard = `package commandrun.keyguard
deny[msg] { _kg; not _kg.applied == true; msg := "not applied" }
_kg := input._meta.keyGuard
_kg := input.attestation._meta.keyGuard
`

func TestTraceCore_Verdicts(t *testing.T) {
	const vulns = `{"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`
	for _, c := range []struct {
		name, predicate, module string
		mode                    traceMode
		want, path              string
	}{
		{"positive read missing", `{}`, "package p\ndeny[msg] { input.reftype != \"tag\"; msg := \"x\" }", reachedMode, vRefuse, "input.reftype"},
		{"positive read present", `{"reftype":"tag"}`, "package p\ndeny[msg] { input.reftype != \"tag\"; msg := \"x\" }", reachedMode, vAdmit, ""},
		{"a deny is the verdict", `{"reftype":"branch"}`, "package p\ndeny[msg] { input.reftype != \"tag\"; msg := \"x\" }", reachedMode, vDeny, ""},
		{"absence test", `{}`, "package p\ndeny[msg] { not input.x; msg := \"x required\" }", reachedMode, vDeny, ""},
		{"object.get default", `{}`, "package p\ndeny[msg] { object.get(input, \"x\", \"d\") == \"d\"; msg := \"unset\" }", reachedMode, vDeny, ""},
		{"bare reference is a condition", `{}`, "package p\ndeny[msg] { input.debug; msg := \"debug\" }", reachedMode, vAdmit, ""},
		{"hoisted negation", `{}`, "package p\ndeny[msg] { not startswith(input.reftype, \"tag\"); msg := \"x\" }", reachedMode, vRefuse, "input.reftype"},
		{"helper negated by the caller", `{}`, "package p\ntagged { startswith(input.reftype, \"tag\") }\ndeny[msg] { not tagged; msg := \"untagged\" }", reachedMode, vDeny, ""},
		{"two bodies, one defined", `{"_meta":{"keyGuard":{"applied":true}}}`, keyguard, reachedMode, vAdmit, ""},
		{"two bodies, none defined", `{}`, keyguard, reachedMode, vRefuse, "keyGuard"},
		{"default fallback on a positive read", `{}`, "package p\ndefault level := \"low\"\nlevel := input.level\ndeny[msg] { level == \"high\"; msg := \"x\" }", reachedMode, vAdmit, ""},
		{"default does not excuse a hoisted negation", `{}`, "package p\ndefault ok = true\nok { not startswith(input.x, \"a\") }\ndeny[msg] { ok == false; msg := \"x\" }", reachedMode, vRefuse, "input.x"},
		{"else inside a deny is not forgiven", `{"mode":"lax"}`, "package p\ndeny = {\"s\"} { input.mode == \"strict\" } else = {\"u\"} { input.reftype != \"tag\" } else = set() { true }", reachedMode, vRefuse, "input.reftype"},
		{"helper read, flag off", vulns, "package p\ndeny[msg] { count(bad) > 0; msg := \"x\" }\nbad := [v | v := input.vulns[_]; v.sev != \"low\"]", baseMode, vAdmit, ""},
		{"helper read, flag on", vulns, "package p\ndeny[msg] { count(bad) > 0; msg := \"x\" }\nbad := [v | v := input.vulns[_]; v.sev != \"low\"]", reachedMode, vRefuse, "sev"},
		{"one element lacks the field", `{"items":[{"status":"ok"},{}]}`, "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"x\" }", reachedMode, vRefuse, "input.items"},
		{"one element fires, another lacks", `{"items":[{"status":"bad"},{}]}`, "package p\ndeny[msg] { input.items[_].status != \"ok\"; msg := \"x\" }", reachedMode, vDeny, ""},
		{"with: override lacks the field", `{"reftype":"tag","scan":{}}`, withMod, reachedMode, vRefuse, "input.reftype"},
		{"with: override has it", `{"scan":{"reftype":"tag"}}`, withMod, reachedMode, vAdmit, ""},
		{"with: mocked builtin", `{}`, "package p\nmock_count(_) = 1 { true }\ndeny[msg] { count(input.items) > 0 with count as mock_count; msg := \"x\" }", reachedMode, vRefuse, "input.items"},
		// Review: the same expression under a forgiven context must not
		// hide its unforgiven use (dedup was keyed on expression and path).
		{"same function, once under not and once not", `{}`, "package p\nf(n) { input.x == n }\ndeny[msg] { not f(1); f(2); msg := \"x\" }", reachedMode, vRefuse, "input.x"},
		// Review: one variable used twice in a path is one binding, so only the
		// diagonal is read and the off-diagonal gaps are not absent reads.
		{"repeated index variable, diagonal complete", `{"matrix":[[{"status":"ok"},{}],[{},{"status":"ok"}]]}`, "package p\ndeny[msg] { input.matrix[i][i].status != \"ok\"; msg := \"x\" }", reachedMode, vAdmit, ""},
		{"repeated index variable, diagonal gap", `{"matrix":[[{"status":"ok"},{}],[{},{}]]}`, "package p\ndeny[msg] { input.matrix[i][i].status != \"ok\"; msg := \"x\" }", reachedMode, vRefuse, "status"},
		{"repeated key variable over objects", `{"m":{"a":{"a":{"v":1},"b":{}},"b":{"a":{},"b":{"v":1}}}}`, "package p\ndeny[msg] { input.m[k][k].v != 1; msg := \"x\" }", reachedMode, vAdmit, ""},
		{"distinct index variables read every pair", `{"matrix":[[{"status":"ok"},{}]]}`, "package p\ndeny[msg] { input.matrix[i][j].status != \"ok\"; msg := \"x\" }", reachedMode, vRefuse, "status"},
		{"same function, other order", `{}`, "package p\nf(n) { input.x == n }\ndeny[msg] { f(2); not f(1); msg := \"x\" }", reachedMode, vRefuse, "input.x"},
		{"same function under not only", `{}`, "package p\nf(n) { input.x == n }\ndeny[msg] { not f(1); not f(2); msg := \"x\" }", reachedMode, vDeny, ""},
		// Review: sets are enumerated by an unbound variable, and the objects
		// inside them belong to the input.
		{"set enumerated", `{}`, "package p\ndeny[msg] { input.s[_] == \"q\" with input as {\"s\": {\"a\", \"b\"}}; msg := \"x\" }", reachedMode, vAdmit, ""},
		{"set of objects, one lacks the field", `{}`, "package p\ndeny[msg] { count([o | o := input.s[_]; o.k == \"q\"]) > 0 with input as {\"s\": {{\"k\": \"a\"}, {\"z\": 1}}}; msg := \"x\" }", reachedMode, vRefuse, "o.k"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, msg := traceVerdict(t, c.predicate, c.mode, nil, c.module)
			require.Equal(t, c.want, got, msg)
			if c.path != "" {
				require.True(t, strings.Contains(msg, c.path), "refusal %q lacks %q", msg, c.path)
			}
		})
	}
}
