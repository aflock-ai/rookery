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

import (
	"context"
	"errors"
	"testing"
)

// The trace check's refusal wraps the evaluation error, and the combined
// probe-plus-trace refusal keeps both chains, so a caller can name the cause
// with errors.Is / errors.As (#20013).
func TestRegoTraceRefusalKeepsBothErrorChains(t *testing.T) {
	withHardening(t, HardeningOptions{EnforceRegoTraceUndefined: true})
	unrenderable := func() interface{} { return make(chan int) } // json cannot encode it: the trace fails to evaluate
	ctx := context.Background()

	// ast.InterfaceToValue flattens the json error, so the cause cannot be
	// named; the trace refusal must still wrap what the engine returned.
	traceOnly := refuseUndefinedByTrace(ctx, nil, unrenderable(), "https://example.com/p", traceMode{Reached: true})
	if errors.Unwrap(traceOnly) == nil {
		t.Fatalf("trace failure lost its chain: %v", traceOnly)
	}

	probe := errors.New("probe: a deny read is missing")
	both := refuseUndefinedWithProbe(ctx, nil, unrenderable, "https://example.com/p", probe)
	if !errors.Is(both, probe) {
		t.Errorf("combined refusal lost the probe chain: %v", both)
	}
	multi, ok := both.(interface{ Unwrap() []error })
	if !ok || len(multi.Unwrap()) != 2 || errors.Unwrap(multi.Unwrap()[1]) == nil {
		t.Errorf("combined refusal lost the trace chain: %v", both)
	}
}
