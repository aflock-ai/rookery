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

// #19083: the verifier converted one decoded input to OPA terms twice per
// attestor (main deny pass, then the missing-field probe). It now converts once
// and passes the terms to both. These tests pin that the parsed path decides
// exactly like the raw path, and that a cancelled evaluation is never an admit.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

func parityInput() map[string]interface{} {
	trace := map[string]interface{}{"events": []interface{}{
		map[string]interface{}{"size": json.Number("4096"), "big": json.Number("9007199254740993"), "f": json.Number("1.5")},
		map[string]interface{}{"size": json.Number("4096"), "path": "/a"},
	}}
	return map[string]interface{}{
		"attestation": map[string]interface{}{"id": "ok"},
		"steps": map[string]interface{}{"build": map[string]interface{}{
			"trace":       trace,
			"collections": []interface{}{map[string]interface{}{"attestations": map[string]interface{}{"trace": trace}}},
		}},
	}
}

func TestParsedInputDecidesLikeRawInput(t *testing.T) {
	cases := []struct {
		name, body string
		wantErr    bool
	}{
		{"pass", `deny[msg] { input.attestation.id != "ok"; msg := "bad" }`, false},
		{"deny", `deny[msg] { input.attestation.id == "ok"; msg := "bad" }`, true},
		{"legacy view", `deny[msg] { input.steps.build.trace.events[0].size != 4096; msg := "bad" }`, false},
		{"collections view", `deny[msg] { x := input.steps.build.collections[_].attestations.trace.events[_]; x.size != 4096; msg := "bad" }`, false},
		{"large integer keeps precision", `deny[msg] { input.steps.build.trace.events[0].big != 9007199254740993; msg := "bad" }`, false},
		{"float", `deny[msg] { input.steps.build.trace.events[0].f != 1.5; msg := "bad" }`, false},
		{"dynamic key", `deny[msg] { k := "trace"; input.steps.build[k].events[0].size != 4096; msg := "bad" }`, false},
		{"views equal", `deny[msg] { input.steps.build.trace != input.steps.build.collections[0].attestations.trace; msg := "bad" }`, false},
		{"with override", `deny[msg] { x := input.attestation.id with input.attestation.id as "o"; x != "o"; msg := "bad" }`, false},
		{"missing field refused", `deny[msg] { input.steps.build.trace.events[0].nope != 0; msg := "bad" }`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ps := []RegoPolicy{{Name: "p.rego", Module: []byte("package parity\n" + tc.body)}}
			run := func(parsed bool) error {
				input := parityInput()
				var opts []ast.Value
				if parsed {
					v, err := ast.InterfaceToValue(input)
					require.NoError(t, err)
					opts = append(opts, v)
				}
				err := evaluateRegoInput(context.Background(), input, ps, "image", "image", opts...)
				if err == nil {
					err = refuseUndefinedDenyReads(context.Background(), ps, input, "image", opts...)
				}
				return err
			}
			raw, parsed := run(false), run(true)
			require.Equal(t, tc.wantErr, raw != nil, "raw path: %v", raw)
			require.Equal(t, raw == nil, parsed == nil, "raw=%v parsed=%v", raw, parsed)
			if raw != nil {
				require.Equal(t, raw.Error(), parsed.Error())
			}
		})
	}
}

// A cancelled context must never come back as an admit. The watchdog cancels
// with errRegoMemoryBudget while OPA is still converting input, and a short
// query then used to return success (admit while over budget).
func TestRegoCancelledContextIsNeverAnAdmit(t *testing.T) {
	ps := []RegoPolicy{{Name: "p.rego", Module: []byte("package cancel\ndeny[msg] { input.id != \"ok\"; msg := \"bad\" }")}}
	input := map[string]interface{}{"id": "ok"}
	v, err := ast.InterfaceToValue(input)
	require.NoError(t, err)

	newCtx := func(cause error) context.Context {
		ctx, cancel := context.WithCancelCause(context.Background())
		cancel(cause)
		return ctx
	}

	t.Run("main evaluation, memory cause", func(t *testing.T) {
		var refused ErrRegoEvaluationRefused
		err := evaluateRegoInput(newCtx(errRegoMemoryBudget), input, ps, "image", "image", v)
		require.ErrorAs(t, err, &refused)
		require.Equal(t, "memory", refused.Code)
	})
	t.Run("main evaluation, plain cancel", func(t *testing.T) {
		var refused ErrRegoEvaluationRefused
		err := evaluateRegoInput(newCtx(nil), input, ps, "image", "image", v)
		require.ErrorAs(t, err, &refused)
		require.Equal(t, "cancelled", refused.Code)
	})
	t.Run("missing-field probe return", func(t *testing.T) {
		var refused ErrRegoEvaluationRefused
		err := refuseUndefinedDenyReads(newCtx(errRegoMemoryBudget), ps, input, "image", v)
		require.ErrorAs(t, err, &refused, "a cancelled probe must not return nil")
		require.Equal(t, "memory", refused.Code)
	})
	t.Run("live context still admits", func(t *testing.T) {
		require.NoError(t, evaluateRegoInput(context.Background(), input, ps, "image", "image", v))
		require.NoError(t, refuseUndefinedDenyReads(context.Background(), ps, input, "image", v))
	})
}

// payloadContentKey, passedCollectionKey and passedCollectionFallbackKey now
// stream their framed bytes into the hash. The digests must equal the ones the
// buffered implementation produced, byte for byte.
func TestStreamedIdentityKeysMatchBufferedFraming(t *testing.T) {
	for _, n := range []int{0, 1, 255, 8193, 1 << 20} {
		payload := bytes.Repeat([]byte{'x'}, n)
		c := source.CollectionVerificationResult{CollectionEnvelope: source.CollectionEnvelope{
			Reference: "ref",
			Envelope: dsse.Envelope{
				Payload: payload, PayloadType: "type",
				Signatures: []dsse.Signature{{KeyID: "k", Signature: []byte{1, 2, 3}}},
			},
		}}
		sum := func(fields ...[]byte) string {
			var b bytes.Buffer
			for _, f := range fields {
				writeFramed(&b, f)
			}
			s := sha256.Sum256(b.Bytes())
			return hex.EncodeToString(s[:])
		}
		require.Equal(t, "fallback:"+sum(payload, []byte("type"), []byte("k"), []byte{1, 2, 3}), passedCollectionFallbackKey(c))
		stmt, err := json.Marshal(c.Statement)
		require.NoError(t, err)
		require.Equal(t, sum(stmt), passedCollectionKey(PassedCollection{Collection: c}))
		// payloadContentKey adds the verified signer key ids; with none it is
		// the framed payload alone.
		require.Equal(t, "payload:"+sum(payload), payloadContentKey(c))
	}
}
