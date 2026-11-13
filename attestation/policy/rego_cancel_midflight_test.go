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

// #19083 follow-up (#19677): the memory watchdog cancels the context while OPA
// is evaluating or preparing input, and a short query then returns success.
// These tests cancel only AFTER the entry check, in a way OPA itself cannot
// see (its cancellation follows ctx.Done(), which never closes here), so they
// fail if the checkpoint after r.Eval is removed (checked by deleting it). The
// probe case asserts the probe refuses a cancelled context, but OPA itself
// reads ctx.Err() on that path, so it does not isolate the probe's own
// checkpoint.

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/open-policy-agent/opa/ast"
	"github.com/stretchr/testify/require"
)

// lateCancelCtx reports Err() == nil for its first okCalls calls and
// context.Canceled after. Done() never closes.
type lateCancelCtx struct {
	context.Context
	okCalls int32
	calls   atomic.Int32
}

func (c *lateCancelCtx) Err() error {
	if c.calls.Add(1) <= c.okCalls {
		return nil
	}
	return context.Canceled
}

func TestRegoCancelledDuringEvaluationIsNotAnAdmit(t *testing.T) {
	ps := []RegoPolicy{{Name: "p.rego", Module: []byte("package late\ndeny[msg] { input.id != \"ok\"; msg := \"bad\" }")}}
	input := map[string]interface{}{"id": "ok"}
	v, err := ast.InterfaceToValue(input)
	require.NoError(t, err)

	t.Run("main evaluation", func(t *testing.T) {
		ctx := &lateCancelCtx{Context: context.Background(), okCalls: 1} // the entry check passes
		err := evaluateRegoInput(ctx, input, ps, "image", "image", v)
		var refused ErrRegoEvaluationRefused
		require.ErrorAs(t, err, &refused, "a context cancelled while OPA ran must not be an admit")
		require.Equal(t, "cancelled", refused.Code)
	})
	t.Run("missing-field probe refuses a cancelled context", func(t *testing.T) {
		ctx := &lateCancelCtx{Context: context.Background(), okCalls: 0}
		err := refuseUndefinedDenyReads(ctx, ps, input, "image", v)
		var refused ErrRegoEvaluationRefused
		require.ErrorAs(t, err, &refused, "a context cancelled while the probe ran must not be an admit")
	})
	t.Run("control: never cancelled admits", func(t *testing.T) {
		ctx := &lateCancelCtx{Context: context.Background(), okCalls: 1 << 20}
		require.NoError(t, evaluateRegoInput(ctx, input, ps, "image", "image", v))
		require.NoError(t, refuseUndefinedDenyReads(ctx, ps, input, "image", v))
	})
}
