// Copyright 2026 The Aflock Authors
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/evidenceindex"
	"github.com/aflock-ai/rookery/attestation/internal/phasetrace"
	"github.com/aflock-ai/rookery/attestation/policy/regoc"
	"github.com/open-policy-agent/opa/ast"
)

// tapeChunkMinElems is the array length from which a tape stores one span per
// element and indexes an element only when a reader asks (evidenceindex
// Options.ChunkMinElems). A trace's process list is the array this is for.
const tapeChunkMinElems = 1024

// tapeMaterialized counts tapes materialized into a generic value, which only a
// topdown fallback or the trace observer needs (tests assert the build step
// never does).
var tapeMaterialized atomic.Int64

// tapeEvaluated counts evaluations that ran over a tape (tests assert the tape
// path, not just the compiled backend, answered: both bump compiledChosen).
var tapeEvaluated atomic.Int64

// tapeEvidence is an EvidenceInput over an evidence tape. Node reads the tape in
// place. Value, which only a topdown fallback or the trace observer needs,
// materializes the tape once and keeps it, equal to the generic value
// json.Decoder+UseNumber gives for the same bytes.
type tapeEvidence struct {
	in       evidenceindex.TapeInput
	once     sync.Once
	val      any
	panicked any // a panic out of Materialize, raised again on every call (sync.Once would otherwise hand back nil)
}

func newTapeEvidence(in evidenceindex.TapeInput) *tapeEvidence { return &tapeEvidence{in: in} }

// NewTapeEvidence indexes src, the policy-visible JSON, as an EvidenceInput the
// compiled backend reads in place (chunked as the product path chunks it). It
// is for differential harnesses; the product builds the tape from the attestor.
func NewTapeEvidence(src []byte) (EvidenceInput, error) {
	in, err := evidenceindex.NewTapeInputWith(src, evidenceindex.Options{ChunkMinElems: tapeChunkMinElems})
	if err != nil {
		return nil, err
	}
	return newTapeEvidence(in), nil
}

// Value implements EvidenceInput.
func (t *tapeEvidence) Value() any {
	t.once.Do(func() {
		defer func() { t.panicked = recover() }()
		tapeMaterialized.Add(1)
		t.val = t.in.Tape().Materialize()
	})
	if t.panicked != nil {
		panic(t.panicked)
	}
	return t.val
}

// Parsed implements EvidenceInput: a tape has no OPA terms until topdown asks.
func (t *tapeEvidence) Parsed() ast.Value { return nil }

// Node implements EvidenceInput.
func (t *tapeEvidence) Node() regoc.Node { return regoc.TapeInput(t.in.Tape()) }

// everyBindingResolvesNode is everyBindingResolves over a Node: a static read
// resolves only if the path exists for every binding of its variable terms. An
// empty array is nothing to iterate, so it resolves; an empty object has no key
// a computed lookup could find, so it does not.
func everyBindingResolvesNode(cur regoc.Node, rest ast.Ref) bool {
	if len(rest) == 0 {
		return true
	}
	if cur == nil {
		return false
	}
	switch key := rest[0].Value.(type) {
	case ast.String:
		if cur.Kind() != regoc.KindObject {
			return false
		}
		next, ok := cur.Get(string(key))
		return ok && everyBindingResolvesNode(next, rest[1:])
	case ast.Number:
		idx, isInt := key.Int()
		if cur.Kind() != regoc.KindArray || !isInt || idx < 0 || idx >= cur.Len() {
			return false
		}
		return everyBindingResolvesNode(cur.At(idx), rest[1:])
	default:
		return everyChildNode(cur, rest[1:])
	}
}

func everyChildNode(cur regoc.Node, rest ast.Ref) bool {
	switch cur.Kind() {
	case regoc.KindObject:
		if cur.Len() == 0 {
			return false
		}
		ok := true
		cur.Keys(func(k string) bool {
			child, found := cur.Get(k)
			ok = found && everyBindingResolvesNode(child, rest)
			return ok
		})
		return ok
	case regoc.KindArray:
		for i := 0; i < cur.Len(); i++ {
			if !everyBindingResolvesNode(cur.At(i), rest) {
				return false
			}
		}
		return true
	}
	return false
}

// root is the tape's root as a Ref, the allocation-free way to walk it.
func (t *tapeEvidence) root() evidenceindex.Ref { return t.in.Tape().Ref() }

// everyBindingResolvesRef is everyBindingResolvesNode over a tape Ref: the same
// answer without boxing a Node per step, which is the cost on a trace's
// process array (one element per process).
func everyBindingResolvesRef(cur evidenceindex.Ref, rest ast.Ref) bool {
	if len(rest) == 0 {
		return true
	}
	switch key := rest[0].Value.(type) {
	case ast.String:
		next, ok := cur.Field(string(key))
		return ok && everyBindingResolvesRef(next, rest[1:])
	case ast.Number:
		idx, isInt := key.Int()
		if !isInt || idx < 0 {
			return false
		}
		next, ok := cur.Index(idx)
		return ok && everyBindingResolvesRef(next, rest[1:])
	default:
		return everyChildRef(cur, rest[1:])
	}
}

func everyChildRef(cur evidenceindex.Ref, rest ast.Ref) bool {
	ok := true
	switch cur.Kind() {
	case evidenceindex.KindObject:
		if cur.Len() == 0 {
			return false
		}
		cur.EachField(func(_ []byte, child evidenceindex.Ref) bool {
			ok = everyBindingResolvesRef(child, rest)
			return ok
		})
		return ok
	case evidenceindex.KindArray:
		cur.Each(func(_ int, child evidenceindex.Ref) bool {
			ok = everyBindingResolvesRef(child, rest)
			return ok
		})
		return ok
	}
	return false
}

// tapeInputFor decides whether one evaluation reads its evidence from a tape:
// the compiled switch is on, the attestor already holds its policy-visible JSON
// (evidenceindex.Viewer, the lazily hydrated command-run), the evaluation has
// no cross-step context, the compiled backend supports the signed policy set,
// and the trace observer and the comparison type check are off (each builds an AST
// from the whole input, so the evaluation takes the ordinary path rather than
// build one silently). The
// reason string says why not, for the debug output.
func tapeInputFor(attestor attestation.Attestor, stepContext []map[string]interface{}, set PolicySet) (*tapeEvidence, string) {
	if !compiledEvalEnabled.Load() {
		return nil, ""
	}
	v, ok := attestor.(evidenceindex.Viewer)
	if !ok {
		return nil, "attestor holds no policy view"
	}
	if len(stepContext) > 0 && stepContext[0] != nil {
		return nil, "evaluation has cross-step context"
	}
	if Hardening().EnforceRegoTraceUndefined {
		return nil, "EnforceRegoTraceUndefined builds an AST: evaluating without the tape"
	}
	if Hardening().EnforceRegoComparableTypes {
		return nil, "EnforceRegoComparableTypes builds an AST: evaluating without the tape"
	}
	if !regoCompiled.Supports(set) {
		return nil, "compiled backend does not support the policy set: " + regoCompiled.programs(context.Background(), set).whyNot
	}
	endTape := phasetrace.Span("tape build", attestor.Type())
	in, err := evidenceindex.NewTapeInputFromViewWith(v, evidenceindex.Options{ChunkMinElems: tapeChunkMinElems})
	endTape("")
	if err != nil {
		return nil, "tape build failed: " + err.Error()
	}
	return newTapeEvidence(in), ""
}

// evaluateRegoTape is EvaluateRegoPolicyForPredicateType for an evaluation that
// reads a tape: no typed value, no marshal, no decoded map, no OPA terms of the
// trace. It runs through the compiled router like any evaluation, so the shared
// checks apply; a case the compiled backend hands back (a builtin error)
// materializes the tape once for topdown.
func evaluateRegoTape(attestor attestation.Attestor, predicateType string, policies []RegoPolicy, set PolicySet, ev *tapeEvidence) error {
	tapeEvaluated.Add(1)
	if err := CheckRegoAllowUsed(policies); err != nil {
		return err
	}
	warnRegoFailOpen(policies)
	ctx, cancel := context.WithTimeout(context.Background(), regoEvalTimeout)
	defer cancel()
	ctx, stop := withRegoMemoryBudget(ctx)
	defer stop()
	started := time.Now()
	compiledChosen.Add(1)
	res, route, err := compiledRouter.EvalTraced(ctx, EvalRequest{Set: set, AttestorType: attestor.Type(), PredicateType: predicateType, Input: ev})
	lazyRouteDebug(route.Backend+" (tape)", routeReason("", route), attestor.Type(), policies, started)
	if err != nil {
		return err
	}
	return res.Err(attestor.Type())
}
