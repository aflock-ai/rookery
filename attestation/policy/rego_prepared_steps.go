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
	"sync"

	"github.com/open-policy-agent/opa/ast"
)

// preparedStepsContextKey carries a *preparedSteps from verifySteps to
// EvaluateRegoPolicyForPredicateType. Like the other reserved context keys it
// is not a valid step name, so it cannot collide with a dependency, and
// splitStepAndExternalContext never lifts it into the Rego input.
const preparedStepsContextKey = "__prepared_steps__"

// preparedSteps holds input.steps as OPA terms, converted once for a step's
// context instead of once per attestor evaluation (#19083). A step with
// attestationsFrom evaluates its rego for every attestor of every collection
// it gates, and each evaluation used to convert the same dependency evidence
// again: ~64 MiB of conversion garbage per attestor on a 5.59 MiB trace.
//
// Sharing is safe because OPA does not write to an input it is given: a
// `with input... as` modifier copies the input before changing it
// (topdown.mergeTermWithValues), and an ast.Object's lazy key sort is guarded
// by a sync.Once, so concurrent readers are allowed. The shared value is only
// ever the steps subtree; each evaluation still builds its own top-level
// object around it.
//
// The value is derived from the first context it is asked about. It is
// attached only by verifySteps, to a context that is never edited afterwards
// (withCurrentCollection copies the map and leaves the steps entries alone).
// A context built any other way carries no *preparedSteps and converts per
// evaluation, as before.
type preparedSteps struct {
	once  sync.Once
	steps ast.Value
	err   error
}

// MarshalJSON keeps the gate memo's context digest independent of the cache's
// state: the value derives from the rest of the context, which the digest
// already covers.
func (*preparedSteps) MarshalJSON() ([]byte, error) { return []byte("null"), nil }

func (p *preparedSteps) value(stepsData map[string]interface{}) (ast.Value, error) {
	p.once.Do(func() { p.steps, p.err = ast.InterfaceToValue(stepsData) })
	return p.steps, p.err
}

// withPreparedSteps returns stepCtx with a conversion cache attached. A nil or
// step-less context is returned as is.
func withPreparedSteps(stepCtx map[string]interface{}) map[string]interface{} {
	if len(stepCtx) == 0 {
		return stepCtx
	}
	hasSteps := false
	for k := range stepCtx {
		if k != externalAttestationsContextKey && k != currentCollectionContextKey && k != preparedStepsContextKey {
			hasSteps = true
			break
		}
	}
	if !hasSteps {
		return stepCtx
	}
	out := make(map[string]interface{}, len(stepCtx)+1)
	for k, v := range stepCtx {
		out[k] = v
	}
	out[preparedStepsContextKey] = &preparedSteps{}
	return out
}

// regoInputValue converts the evaluation's input to OPA terms. input is what
// buildRegoInput returned for the same attestorData and stepContext. When the
// context carries a preparedSteps the steps subtree comes from it, and the
// result is term for term what ast.InterfaceToValue(input) builds.
func regoInputValue(attestorData interface{}, stepContext []map[string]interface{}, input interface{}) (ast.Value, error) {
	if len(stepContext) == 0 || stepContext[0] == nil {
		return ast.InterfaceToValue(input)
	}
	prepared, ok := stepContext[0][preparedStepsContextKey].(*preparedSteps)
	if !ok {
		return ast.InterfaceToValue(input)
	}
	wrapped, ok := input.(map[string]interface{})
	if !ok {
		return ast.InterfaceToValue(input)
	}
	steps, _ := wrapped["steps"].(map[string]interface{})
	stepsValue, err := prepared.value(steps)
	if err != nil {
		return nil, err
	}
	attestorValue, err := ast.InterfaceToValue(attestorData)
	if err != nil {
		return nil, err
	}
	pairs := [][2]*ast.Term{
		{ast.StringTerm("attestation"), ast.NewTerm(attestorValue)},
		{ast.StringTerm("steps"), ast.NewTerm(stepsValue)},
	}
	for _, key := range []string{"external", "collection"} {
		v, present := wrapped[key]
		if !present {
			continue
		}
		val, err := ast.InterfaceToValue(v)
		if err != nil {
			return nil, err
		}
		pairs = append(pairs, [2]*ast.Term{ast.StringTerm(key), ast.NewTerm(val)})
	}
	obj := ast.NewObject()
	for _, p := range pairs {
		obj.Insert(p[0], p[1])
	}
	return obj, nil
}
