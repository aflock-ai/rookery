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
	"fmt"
	"os"
	"sync/atomic"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/open-policy-agent/opa/ast"
)

// lazyInputEnabled is the off-by-default switch for page-fault input. Tests flip
// it; the EvalBackend seam (regoc) replaces it with the router's decision. While
// it is false none of this runs and every path is today's.
var lazyInputEnabled atomic.Bool

// lazyInputEnv turns the switch on for a process, for measurement until the
// EvalBackend router decides. Unset means off.
const lazyInputEnv = "CILOCK_PAGEFAULT_INPUT"

func init() {
	if os.Getenv(lazyInputEnv) == "1" {
		lazyInputEnabled.Store(true)
	}
}

// resolveTracesFor is Collection.ResolveTraces behind the page-fault switch: with
// it on, a skeleton that offers HydrateTraceLazy is hydrated into the verified
// document instead of typed structs. Every check and refusal is the typed
// path's (held by the commandrun differential and the call-site tests); only
// the concrete type behind a resolved entry changes. The gate (through
// verifyTraces) and hydratedCollection come through here; chainCollection (the artifact-chain and
// chain-reach readers) does only with the switch off, and with it on reads the
// signed collection without hydrating. The attest-time and trace-scoring
// consumers call HydrateTrace directly and stay eager.
func resolveTracesFor(c attestation.Collection, lookup func(string) ([]byte, bool)) (attestation.Collection, map[string][]byte, error) {
	end := hydrateSpan(c.Name)
	var (
		hydrated attestation.Collection
		bodies   map[string][]byte
		err      error
	)
	if lazyInputEnabled.Load() {
		hydrated, bodies, err = c.ResolveTracesLazy(lookup)
	} else {
		hydrated, bodies, err = c.ResolveTraces(lookup)
	}
	end(traceSizes(hydrated, bodies))
	return hydrated, bodies, err
}

// lazyInputValue converts a native input (the shape buildRegoInput returns,
// possibly holding lazyBody placeholders) into the OPA value an evaluation
// reads, lazily where stock OPA allows: down a pure map[string]interface{}
// chain. Call it once per evaluation and never share the result between
// evaluations or goroutines: ast.LazyObject keeps a per-object conversion cache
// that is not goroutine-safe (17 races measured, OPA-DEEP-DIVE.md 1.2), and a
// policy that uses `with input.<path>` mutates it. The deny pass and the
// missing-field probe of ONE evaluation may share it; they run in sequence.
//
// A native input that is not a map (an array, a scalar, null) converts
// strictly, which is what the eager path does with it.
func lazyInputValue(input interface{}) (ast.Value, error) {
	if m, ok := input.(map[string]interface{}); ok {
		return ast.LazyObject(m), nil
	}
	return ast.InterfaceToValue(input)
}

// evaluateLazyRego is the deny pass plus the missing-field probe over ONE lazy
// input object, built here and used by this evaluation only. A failed fault is
// an evaluation error (lazyGuard), and the static reads of the probe run over
// the same placeholders, forcing only what a static ref descends into.
func evaluateLazyRego(ctx context.Context, input interface{}, policies []RegoPolicy, attestorType, predicateType string) error {
	return lazyGuardDebug(ctx, lazyLabel(attestorType, policies), func() error {
		parsed, err := lazyInputValue(input)
		if err != nil {
			return err
		}
		if err := evaluateRegoInput(ctx, input, policies, attestorType, predicateType, parsed); err != nil {
			return err
		}
		if err := refuseUndefinedReads(ctx, policies, input, predicateType, parsed); err != nil {
			return err
		}
		return refuseMistypedIfEnforced(ctx, policies, input, predicateType, parsed)
	})
}

// forcePlaceholder returns the decoded value a placeholder stands for, so a
// static read that descends into one sees what the eager input held. A
// placeholder that cannot be produced panics with the fault, like a fault inside
// OPA does: it is only reachable under lazyGuard, which turns it into an
// evaluation error. Reading it as absent would let a terminal failed field count
// as resolved.
func forcePlaceholder(v interface{}) interface{} {
	lb, ok := v.(lazyBody)
	if !ok {
		return v
	}
	b, err := lb.cell.bytes()
	if err != nil {
		panic(fmt.Errorf("page fault: %w", err))
	}
	out, err := decodeJSONValue(b)
	if err != nil {
		panic(fmt.Errorf("page fault: %w", err))
	}
	return out
}

// lazyStatsSink counts page faults of the contexts built while it is set. Only
// tests write it.
var lazyStatsSink *lazyStats

func lazyGuardDebug(ctx context.Context, label string, eval func() error) error {
	faultedBefore := lazyFaulted.Load()
	err := lazyGuard(ctx, eval)
	lazyDebugEval(label, lazyFaulted.Load()-faultedBefore, err)
	return err
}

// lazyLabel names an evaluation for the debug output: the attestor type it
// evaluates and the policy modules it runs.
func lazyLabel(attestorType string, policies []RegoPolicy) string {
	names := make([]string, len(policies))
	for i, p := range policies {
		names[i] = p.Name
	}
	return fmt.Sprintf("attestor=%s modules=%v", attestorType, names)
}
