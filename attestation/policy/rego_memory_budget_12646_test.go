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

// #12646: a Rego evaluation had a clock budget and no memory budget, so a
// policy could allocate until the deadline inside the shared verifier process.
// These tests mutate package-level budgets: no t.Parallel().

import (
	"errors"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// heapBomb retains a 5,000,000-element array: several hundred MiB as OPA
// terms, far past the lowered test budget. It is bounded on purpose, so the
// pre-fix evaluator (no budget) finishes and denies instead of exhausting the
// test machine, which is what makes the red run safe to perform.
const heapBomb = "package bomb\n\ndeny[msg] {\n\tx := numbers.range(1, 5000000)\n\tcount(x) > 0\n\tmsg := \"built it\"\n}\n"

// smallRange allocates a few KiB, well inside any budget.
const smallRange = "package small\n\ndeny[msg] {\n\tx := numbers.range(1, 1000)\n\tcount(x) > 0\n\tmsg := \"built it\"\n}\n"

func withRegoMemoryBudgetForTest(t *testing.T, budget uint64) {
	t.Helper()
	prevBudget, prevEval, prevProbe := regoMemoryBudget, regoEvalTimeout, regoProbeTimeout
	regoMemoryBudget = budget
	// A deadline the bomb cannot reach first, so only the memory budget can
	// stop it: on the pre-fix evaluator it runs to completion and denies.
	regoEvalTimeout, regoProbeTimeout = 2*time.Minute, 2*time.Minute
	t.Cleanup(func() {
		regoMemoryBudget, regoEvalTimeout, regoProbeTimeout = prevBudget, prevEval, prevProbe
	})
}

// Every entry point that evaluates a policy author's Rego, run against a module
// that allocates past the budget, must refuse with code "memory": no verdict,
// neither a deny nor an admit.
func TestRegoMemoryBudget_EveryEntryPointRefusesAHeapBomb(t *testing.T) {
	withRegoMemoryBudgetForTest(t, 16<<20)
	requireEveryEntryPointRefusesAHeapBomb(t)
}

// Review on #13709: the live-heap reading only moves when a GC completes, and
// on a process whose existing heap is already large the next GC can be past
// what the pod can hold. The headroom check reads the CURRENT heap against the
// process's memory limit, so it must refuse a bomb that the live-heap budget
// is set never to catch. On the evaluator without it, the bomb runs to its
// deny under a soft limit the runtime is free to overshoot.
func TestRegoMemoryBudget_ALargeHeapNearTheLimitRefusesBeforeAGCReports(t *testing.T) {
	withRegoMemoryBudgetForTest(t, 1<<40) // only the headroom check can fire

	// A pre-existing heap the bomb lands on top of, held for the whole test.
	ballast := make([]byte, 96<<20)
	for i := range ballast {
		ballast[i] = byte(i)
	}
	defer runtime.KeepAlive(ballast)

	// A limit 64 MiB above what the process holds now: the bomb's several
	// hundred MiB cannot fit under it.
	s := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(s)
	prevLimit := debug.SetMemoryLimit(int64(s[0].Value.Uint64()) + 64<<20)
	t.Cleanup(func() { debug.SetMemoryLimit(prevLimit) })

	requireEveryEntryPointRefusesAHeapBomb(t)
}

func requireEveryEntryPointRefusesAHeapBomb(t *testing.T) {
	t.Helper()
	// The growth check reads the live heap, which only moves when a GC
	// completes. With the default GOGC the next GC comes after the heap has
	// grown by its whole live size, so when earlier tests in the package left
	// a heap larger than the bomb, the bomb finished and denied before any GC
	// reported it and the entry point returned no refusal (the flake this
	// fixes: reproduced with a 640 MiB retained heap). Collect first so the
	// starting reading is true, and make GCs frequent enough that the bomb
	// crosses several of them inside the budget.
	prevGC := debug.SetGCPercent(5)
	t.Cleanup(func() { debug.SetGCPercent(prevGC) })
	bomb := []RegoPolicy{{Name: "bomb.rego", Module: []byte(heapBomb)}}

	entryPoints := map[string]func() error{
		"EvaluateRegoPolicy": func() error {
			return EvaluateRegoPolicy(&lintAttestor{}, bomb)
		},
		"EvaluateRegoPolicyForPredicateType": func() error {
			return EvaluateRegoPolicyForPredicateType(&lintAttestor{}, "https://example.com/lint/v1", bomb)
		},
		"ProbeRegoEmptyPredicate": func() error {
			admits, err := ProbeRegoEmptyPredicate(bomb)
			require.False(t, admits, "a probe that was stopped proves nothing")
			return err
		},
	}
	for name, run := range entryPoints {
		t.Run(name, func(t *testing.T) {
			runtime.GC()
			err := run()
			var refusal ErrRegoEvaluationRefused
			require.ErrorAs(t, err, &refusal, "an evaluation past its memory budget produced no verdict")
			require.Equal(t, "memory", refusal.Code)
			var denied ErrPolicyDenied
			require.False(t, errors.As(err, &denied), "running out of memory is not the policy denying")
		})
	}
}

// The budget changes nothing for an evaluation that stays inside it.
func TestRegoMemoryBudget_AnEvaluationInsideTheBudgetIsAnswered(t *testing.T) {
	withRegoMemoryBudgetForTest(t, 16<<20)
	err := EvaluateRegoPolicy(&lintAttestor{}, []RegoPolicy{{Name: "small.rego", Module: []byte(smallRange)}})
	var denied ErrPolicyDenied
	require.ErrorAs(t, err, &denied, "the module denies, and nothing stopped it")
	var refusal ErrRegoEvaluationRefused
	require.False(t, errors.As(err, &refusal))
}

// A timeout is still reported as a timeout, not as memory.
func TestRegoMemoryBudget_TimeoutKeepsItsCode(t *testing.T) {
	withRegoDeadline(t, time.Millisecond)
	err := EvaluateRegoPolicy(&lintAttestor{}, []RegoPolicy{{Name: "slow.rego", Module: []byte(slowRego)}})
	var refusal ErrRegoEvaluationRefused
	require.ErrorAs(t, err, &refusal)
	require.Equal(t, "timeout", refusal.Code)
}
