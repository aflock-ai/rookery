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
	"encoding/json"
	"errors"
	"math"
	"runtime"
	"runtime/debug"
	"strconv"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
)

func heapNow() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

func num(i int) json.Number { return json.Number(strconv.Itoa(100000 + i)) }

// calibShapes builds the synthetic values whose AST cost is measured.
func calibShapes() map[string]any {
	const n = 200000
	mk := func(f func(i int) any) []any {
		a := make([]any, n)
		for i := range a {
			a[i] = f(i)
		}
		return a
	}
	objK := func(k int) func(int) any {
		return func(i int) any {
			m := make(map[string]any, k)
			for j := 0; j < k; j++ {
				m["field"+strconv.Itoa(j)] = num(i + j)
			}
			return m
		}
	}
	big := make(map[string]any, n)
	for i := 0; i < n; i++ {
		big["key"+strconv.Itoa(i)] = num(i)
	}
	return map[string]any{
		"arrNum":   mk(func(i int) any { return num(i) }),
		"arrStr":   mk(func(i int) any { return "s" + strconv.Itoa(i) }),
		"arrObj0":  mk(func(i int) any { return map[string]any{} }),
		"arrObj1":  mk(objK(1)),
		"arrObj3":  mk(objK(3)),
		"arrObj8":  mk(objK(8)),
		"arrObj20": mk(objK(20)),
		"bigMap":   big,
		"nested": mk(func(i int) any {
			return map[string]any{"a": map[string]any{"b": map[string]any{"c": num(i)}}, "l": []any{num(i), num(i + 1), num(i + 2)}}
		}),
		"traceLike": mk(func(i int) any {
			return map[string]any{"pathId": num(i), "digestId": num(i + 7), "name": "p" + strconv.Itoa(i), "events": []any{num(i), num(i + 1)}}
		}),
	}
}

// TestASTCostCalibration measures, per synthetic shape, the bytes
// ast.InterfaceToValue adds beyond the Go value it converts (shared strings
// and numbers are not copied, so the Go value stays counted where it is).
// It logs one CAL row per shape; the unit costs in admission.go are fitted
// from them and TestASTEstimateWithinTolerance holds the fit.
func TestASTCostCalibration(t *testing.T) {
	for name, v := range calibShapes() {
		before := heapNow()
		val, err := ast.InterfaceToValue(v)
		if err != nil {
			t.Fatal(err)
		}
		after := heapNow()
		s, ok := shapeOf(v)
		if !ok {
			t.Fatalf("%s: shape not sized", name)
		}
		t.Logf("CAL %s objects=%d keys=%d arrays=%d elems=%d scalars=%d astBytes=%d", name, s.Objects, s.Keys, s.Arrays, s.Elems, s.Scalars, after-before)
		runtime.KeepAlive(val)
		runtime.KeepAlive(v)
	}
}

// TestASTEstimateWithinTolerance holds the fitted unit costs to the measured
// AST size. Under-estimating admits what then dies; over by more than 35% turns
// away what would have fit. It also fails when an OPA upgrade changes the AST
// layout, which is the cue to refit (TestASTCostCalibration prints the data).
func TestASTEstimateWithinTolerance(t *testing.T) {
	for name, v := range calibShapes() {
		before := heapNow()
		val, err := ast.InterfaceToValue(v)
		if err != nil {
			t.Fatal(err)
		}
		measured := heapNow() - before
		est, ok := estimateASTBytes(v)
		if !ok {
			t.Fatalf("%s: not sized", name)
		}
		ratio := float64(est) / float64(measured)
		t.Logf("%-9s estimated %4d MiB, measured %4d MiB, ratio %.2f", name, est>>20, measured>>20, ratio)
		if ratio < 0.95 || ratio > 1.35 {
			t.Errorf("%s: estimate/measured = %.2f, want within [0.95, 1.35]", name, ratio)
		}
		runtime.KeepAlive(val)
		runtime.KeepAlive(v)
	}
}

func TestShapeCountsSharedSubtreesPerView(t *testing.T) {
	leaf := map[string]any{"x": json.Number("1")}
	one, _ := shapeOf(map[string]any{"a": leaf})
	two, _ := shapeOf(map[string]any{"a": leaf, "collections": []any{leaf}}) // same leaf, second view
	if two.Objects != one.Objects+1 || two.Scalars != one.Scalars+1 || two.Keys != one.Keys+2 {
		t.Fatalf("a subtree reachable from two views must count twice (the conversion builds it twice): one=%+v two=%+v", one, two)
	}
}

func TestShapeRefusesWhatItCannotSize(t *testing.T) {
	deep := any(json.Number("1"))
	for i := 0; i < maxShapeDepth+5; i++ {
		deep = []any{deep}
	}
	if _, ok := shapeOf(deep); ok {
		t.Fatal("a value deeper than maxShapeDepth must not be sized")
	}
	type cyc struct{ Next *cyc }
	c := &cyc{}
	c.Next = c
	if _, ok := shapeOf(c); ok {
		t.Fatal("a pointer cycle must not be sized (it would never terminate)")
	}
}

func TestShapeTypedAndGenericAgree(t *testing.T) {
	type row struct {
		A int
		B string
		C []int
	}
	typed, ok := shapeOf([]row{{1, "x", []int{1, 2}}, {2, "y", nil}})
	if !ok || typed.Objects != 2 || typed.Keys != 6 || typed.Arrays != 3 {
		t.Fatalf("typed shape: %+v ok=%v", typed, ok)
	}
}

func TestAdmissionDecision(t *testing.T) {
	const mib = 1 << 20
	base := admissionInputs{Estimate: 1000 * mib, EstimateOK: true, Live: 500 * mib, LiveOK: true, Ceiling: 3000 * mib, CeilingKnown: true}
	cases := []struct {
		name   string
		mutate func(*admissionInputs)
		refuse bool
	}{
		{"fits", func(*admissionInputs) {}, false},
		{"exactly at the ceiling fits", func(i *admissionInputs) { i.Estimate = 2500 * mib }, false},
		{"one byte over refuses", func(i *admissionInputs) { i.Estimate = 2500*mib + 1 }, true},
		{"too big refuses", func(i *admissionInputs) { i.Estimate = 4000 * mib }, true},
		{"estimate failed refuses", func(i *admissionInputs) { i.EstimateOK = false }, true},
		{"heap unreadable refuses", func(i *admissionInputs) { i.LiveOK = false }, true},
		{"overflow refuses", func(i *admissionInputs) { i.Estimate = ^uint64(0) }, true},
		{"no limit proceeds as before", func(i *admissionInputs) { i.CeilingKnown = false; i.Estimate = ^uint64(0) }, false},
	}
	for _, c := range cases {
		in := base
		c.mutate(&in)
		err := admissionDecision(in)
		if c.refuse != (err != nil) {
			t.Errorf("%s: refuse=%v, got %v", c.name, c.refuse, err)
		}
		if err != nil {
			var r ErrRegoEvaluationRefused
			if !errors.As(err, &r) || r.Code != admissionRefusalCode {
				t.Errorf("%s: want ErrRegoEvaluationRefused{memory}, got %T %v", c.name, err, err)
			}
			if !NoVerdict(err) {
				t.Errorf("%s: a refusal must read as no-verdict, never as a denial", c.name)
			}
			if !errors.Is(err, errAdmission) {
				t.Errorf("%s: the cause must be recoverable for the operator", c.name)
			}
		}
	}
}

func TestEstimateVerifyPeakBytes(t *testing.T) {
	const mib = 1 << 20
	if got := EstimateVerifyPeakBytes(0, false); got != 0 {
		t.Fatalf("no evidence, no estimate: %d", got)
	}
	eager := EstimateVerifyPeakBytes(55*mib, false)
	lazy := EstimateVerifyPeakBytes(55*mib, true)
	if lazy >= eager {
		t.Fatalf("the lazy path must be estimated below the eager one: %d vs %d", lazy, eager)
	}
	// Never under what was measured for the 55.5 MiB twin: 3,555 MiB eager, 1,368 MiB lazy.
	if eager < 3555*mib*95/100 || lazy < 1368*mib {
		t.Fatalf("estimate under the measured peak: eager %d MiB lazy %d MiB", eager>>20, lazy>>20)
	}
	if got := EstimateVerifyPeakBytes(math.MaxUint64/2, false); got != math.MaxUint64 {
		t.Fatalf("must saturate, got %d", got)
	}
}

// admitRegoInput end to end, against a memory limit set for the test: a small
// input fits under a 1 GiB limit; one whose estimate alone is several times a
// 16 MiB limit is refused (with the refusal type the engine already has), and
// the limit is put back.
func TestAdmitRegoInputAgainstALimit(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(1 << 30))
	small := map[string]any{"a": json.Number("1")}
	if err := admitRegoInput(small); err != nil {
		t.Fatalf("a small input under a 1 GiB limit must proceed: %v", err)
	}

	debug.SetMemoryLimit(16 << 20)
	big := make([]any, 2_000_000) // 2M scalars: about 100 MB of AST
	for i := range big {
		big[i] = json.Number("1")
	}
	err := admitRegoInput(map[string]any{"big": big})
	var r ErrRegoEvaluationRefused
	if !errors.As(err, &r) || r.Code != admissionRefusalCode || !NoVerdict(err) {
		t.Fatalf("an input far over the limit must be refused as no-verdict memory, got %T %v", err, err)
	}
}

func TestAdmitRegoInputRefusesWhatItCannotSize(t *testing.T) {
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(1 << 30))
	type cyc struct{ Next *cyc }
	c := &cyc{}
	c.Next = c
	if err := admitRegoInput(c); err == nil {
		t.Fatal("an input that cannot be sized must be refused when a limit exists, never admitted")
	}
}
