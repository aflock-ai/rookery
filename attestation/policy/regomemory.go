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
	"math"
	"os"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"time"
)

// A Rego evaluation has a clock budget (regoEvalTimeout) and, since #12646, a
// memory budget. OPA has neither a memory nor an output-size limit (v1.13.1
// rego and topdown options), so `x := numbers.range(1, 1e10)` allocated until
// the 30s deadline, inside whatever process runs the verifier: for Pushgate,
// the API process every tenant shares.
//
// Two checks, polled together, and either one cancels:
//
//   - Growth: the process's LIVE heap may grow at most regoMemoryBudget during
//     the evaluation, above the lowest reading taken in it. Live heap rather
//     than allocated bytes, because garbage awaiting collection is not growth:
//     on a 1 GiB heap, ordinary churn between two GCs is itself about 1 GiB.
//     But the live reading only moves when a GC completes, and on a process
//     whose heap is already large the next GC can come after the pod is full
//     (review on #13709).
//   - Headroom: the heap's CURRENT size (live plus not-yet-swept objects,
//     which moves as memory is allocated) may not pass regoHeadroomFraction of
//     the process's memory limit (GOMEMLIMIT; the judge chart sets it to the
//     container limit). This needs no GC to report. A process with no
//     GOMEMLIMIT measures against its cgroup memory limit instead
//     (containermem.go, #19084); one with neither has nothing to measure
//     headroom against, and only the growth check applies.
//
// Go cannot attribute allocations to a goroutine, so both measure the
// process, not the evaluation: a concurrent evaluation that blows the budget
// cancels its neighbours too, and a process already past its headroom refuses
// every Rego evaluation until a GC brings it back. That is the intended trade.
// The harm being bounded is the process being OOM-killed, and every evaluation
// it cancels is refused ("memory"), never answered, so a neighbour's push is
// retried rather than decided wrongly.
//
// What it cannot stop: one builtin call that allocates in a single step. The
// watchdog cancels between steps, and topdown checks the cancel inside
// numbers.range and between evaluation steps, so a value grows by at most one
// step past the budget. Go's fmt refuses widths over 1e6, so sprintf cannot
// make one step large.
var (
	// regoMemoryBudget is how many bytes the live heap may grow during one
	// evaluation. Honest policies read one attestation; the largest envelope
	// the platform admits is 200 MiB, and its predicate as Rego input is a few
	// times that. The API pods run with a 4-8 GiB limit. A var so a test can
	// lower it.
	regoMemoryBudget uint64 = 1 << 30
	// regoHeadroomFraction is how much of the process's memory limit the heap
	// may occupy while a Rego evaluation runs. GOMEMLIMIT is a soft limit, and
	// the pod's limit also has to hold stacks, runtime metadata and the
	// memory-backed /tmp (deploy/helm/charts/judge/templates/deployment.yaml),
	// so the refusal comes well before the heap reaches it.
	regoHeadroomFraction = 0.85
	// regoMemoryPoll is how often the watchdog reads the heap. Reading two
	// runtime metrics costs well under a microsecond.
	regoMemoryPoll = 10 * time.Millisecond
)

// RegoMemoryBudgetEnv names the environment variable that overrides how much
// the live heap may grow during one Rego evaluation (regoMemoryBudget, 1 GiB
// by default). The value is a byte count with an optional k, m or g suffix
// (powers of 1024; "512m", "2g"). Anything else, zero included, is ignored and
// the default applies: a typo must not turn the guard off.
const RegoMemoryBudgetEnv = "CILOCK_REGO_MEMORY_BUDGET"

// regoGrowthBudget is regoMemoryBudget unless RegoMemoryBudgetEnv sets a valid
// override. It is read per evaluation so a test or an embedder can change it.
func regoGrowthBudget() uint64 {
	if v, ok := parseByteSize(os.Getenv(RegoMemoryBudgetEnv)); ok {
		return v
	}
	return regoMemoryBudget
}

// parseByteSize reads "1073741824", "512m", "2G". It rejects empty, zero,
// negative, fractional and overflowing values.
func parseByteSize(s string) (uint64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return 0, false
	}
	mult := uint64(1)
	switch s[len(s)-1] {
	case 'k':
		mult, s = 1<<10, s[:len(s)-1]
	case 'm':
		mult, s = 1<<20, s[:len(s)-1]
	case 'g':
		mult, s = 1<<30, s[:len(s)-1]
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n == 0 || n > math.MaxUint64/mult {
		return 0, false
	}
	return n * mult, true
}

// errRegoMemoryBudget is the cancel cause the watchdog sets.
var errRegoMemoryBudget = errors.New("rego evaluation exceeded its memory budget")

const (
	liveHeapMetric    = "/gc/heap/live:bytes"
	heapObjectsMetric = "/memory/classes/heap/objects:bytes"
)

// heapReading returns the live heap as of the last GC, and the heap's current
// size including objects not yet swept.
func heapReading() (live, current uint64) {
	s := []metrics.Sample{{Name: liveHeapMetric}, {Name: heapObjectsMetric}}
	metrics.Read(s)
	if s[0].Value.Kind() == metrics.KindUint64 {
		live = s[0].Value.Uint64()
	}
	if s[1].Value.Kind() == metrics.KindUint64 {
		current = s[1].Value.Uint64()
	}
	return live, current
}

// heapCeiling is the current heap size past which the headroom check refuses,
// or 0 when the process has no memory limit to measure against.
func heapCeiling() uint64 {
	limit := debug.SetMemoryLimit(-1) // -1 reads the limit without changing it
	if limit <= 0 || limit == math.MaxInt64 {
		// No GOMEMLIMIT: fall back to the container's own limit (#19084), so
		// the guard acts before the kernel's OOM killer does.
		c := cachedContainerMemoryLimit()
		if c == 0 || c > math.MaxInt64 {
			return 0
		}
		limit = int64(c)
	}
	return uint64(float64(limit) * regoHeadroomFraction)
}

// withRegoMemoryBudget returns a context the watchdog cancels, with cause
// errRegoMemoryBudget, once the live heap has grown past regoMemoryBudget
// above the lowest reading since this call, or the current heap has passed
// heapCeiling. stop ends the watchdog; call it when the evaluation returns.
func withRegoMemoryBudget(parent context.Context) (ctx context.Context, stop func()) {
	ctx, cancel := context.WithCancelCause(parent)
	base, _ := heapReading()
	budget, ceiling := regoGrowthBudget(), heapCeiling()
	// Read the interval here, in the caller's goroutine: the watchdog goroutine
	// must not read the package variable (a test that lowers it would race).
	poll := regoMemoryPoll
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(poll)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-tick.C:
				h, current := heapReading()
				if ceiling > 0 && current > ceiling {
					cancel(errRegoMemoryBudget)
					return
				}
				if h < base {
					// The reading at the start was the last GC's, which can
					// still count something freed since: measured, a heap
					// bomb that finished just before this evaluation began
					// let the next one grow by that much unnoticed. Grow from
					// the lowest live heap seen instead.
					base = h
				}
				if h-base > budget {
					cancel(errRegoMemoryBudget)
					return
				}
			}
		}
	}()
	return ctx, func() {
		close(done)
		cancel(nil)
	}
}

// regoRefusalCode names why an evaluation whose context ended produced no
// answer: "memory" when the watchdog stopped it, else "timeout" or
// "cancelled".
func regoRefusalCode(ctx context.Context) string {
	switch {
	case errors.Is(context.Cause(ctx), errRegoMemoryBudget):
		return "memory"
	case errors.Is(ctx.Err(), context.Canceled):
		return "cancelled"
	default:
		return "timeout"
	}
}
