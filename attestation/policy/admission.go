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
	"errors"
	"fmt"
	"math"
	"runtime"
	"runtime/debug"
)

// Admission control for the one operation that sets the verifier's memory
// peak: building the OPA AST of a step's Rego input (ast.InterfaceToValue).
// Measured on the Adobe-shaped twin (docs/design/planned/verifier-admission.md):
// that conversion alone is 91% of the live heap at the peak (2.17 GB of
// 2.38 GB for a 55 MiB trace), it runs synchronously for seconds, and the
// watchdog in regomemory.go cannot interrupt it, so a pod that cannot hold
// the AST is killed before the guard acts. Deciding before the conversion
// starts, from a size computed off the Go value, is the only point where
// "refuse" is still cheap.
//
// Admission never produces a verdict. "Admit" means "proceed exactly as before"
// and "refuse" is the existing typed refusal (ErrRegoEvaluationRefused, code
// "memory"), which Verify returns unsigned and NoVerdict reads as no-verdict.
// An estimate that cannot be made, or a limit that is known but whose usage
// cannot be read, takes the refusing branch; a process with no memory limit
// at all has nothing to protect and proceeds as before.

// The unit costs are bytes of AST per node, fitted from measurements of
// ast.InterfaceToValue on synthetic shapes (TestASTCostCalibration) and held
// to within [0.95, 1.35] of measured by TestASTEstimateWithinTolerance, which
// fails if an OPA upgrade changes the layout. They run 0 to 21% over the
// measurements on purpose: an under-estimate admits what then dies.
const (
	astCostObject   = 144 // object struct, term, empty tables
	astCostNonEmpty = 110 // first insert allocates the table
	astCostKey      = 100 // key term, element record, table slot
	astCostArray    = 64  // array struct and term
	astCostElem     = 8   // element pointer
	astCostScalar   = 48  // term plus boxed value; the bytes themselves are shared with the Go value
)

// estimateASTBytes is the extra heap ast.InterfaceToValue(v) allocates, beyond
// v itself. ok is false when v cannot be sized.
func estimateASTBytes(v any) (uint64, bool) {
	s, ok := shapeOf(v)
	if !ok {
		return 0, false
	}
	return s.bytes(), true
}

func (s astShape) bytes() uint64 {
	return s.Objects*astCostObject + s.NonEmpty*astCostNonEmpty + s.Keys*astCostKey +
		s.Arrays*astCostArray + s.Elems*astCostElem + s.Scalars*astCostScalar
}

// admissionRefusalCode is the existing refusal code for running out of memory
// (regoRefusalCode returns the same string), so nothing downstream sees a new one.
const admissionRefusalCode = "memory"

// errAdmission is the cause carried inside the refusal, for the operator.
var errAdmission = errors.New("rego input would not fit in memory")

// admissionInputs is everything the decision reads, so a test can state it.
type admissionInputs struct {
	Estimate     uint64 // estimateASTBytes of the input
	EstimateOK   bool   // the walk sized the input
	Live         uint64 // live heap now (the Go value being converted is in it)
	LiveOK       bool   // the reading is usable
	Ceiling      uint64 // heapCeiling(): refusal point for the heap
	CeilingKnown bool   // a memory limit exists
}

// admissionDecision returns nil to proceed, or the refusal. The rule: proceed
// when live + estimate stays under the ceiling the in-flight guard already
// uses, so admission refuses nothing the guard would have let finish, and
// refuses earlier, and without the kill, what it would have refused late.
func admissionDecision(in admissionInputs) error {
	if !in.CeilingKnown {
		return nil // no limit: nothing to protect, the status quo stands
	}
	if !in.EstimateOK {
		return refuseAdmission("the input could not be sized")
	}
	if !in.LiveOK {
		return refuseAdmission("the heap could not be read")
	}
	if in.Estimate > math.MaxUint64-in.Live || in.Live+in.Estimate > in.Ceiling {
		return refuseAdmission(fmt.Sprintf("estimated %d MiB for the input's AST on top of %d MiB live exceeds the %d MiB the heap may reach",
			in.Estimate>>20, in.Live>>20, in.Ceiling>>20))
	}
	return nil
}

func refuseAdmission(detail string) error {
	return ErrRegoEvaluationRefused{Code: admissionRefusalCode, cause: fmt.Errorf("%w: %s", errAdmission, detail)}
}

// admitRegoInput is the call site's one line: before converting input to an
// AST, ask whether it fits. The first pass uses the heap's current size, which
// includes garbage and so can only over-count live data (the last GC's "live"
// figure can be stale and low, which would admit what then dies); a pass that
// fits costs two metric reads. When it does not fit, free what can be freed (a
// GC and a scavenge: finished steps' garbage is real headroom) and decide once
// more on the exact live heap before refusing.
func admitRegoInput(input any) error {
	ceiling := heapCeiling()
	if ceiling == 0 {
		return nil
	}
	est, ok := estimateASTBytes(input)
	pass := func(live uint64) error {
		return admissionDecision(admissionInputs{Estimate: est, EstimateOK: ok, Live: live, LiveOK: live > 0, Ceiling: ceiling, CeilingKnown: true})
	}
	_, current := heapReading()
	err := pass(current)
	if err == nil || !ok {
		return err
	}
	runtime.GC()
	debug.FreeOSMemory()
	live, _ := heapReading()
	return pass(live)
}
