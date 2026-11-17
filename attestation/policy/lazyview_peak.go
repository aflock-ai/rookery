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

// Measurement aid, off unless CILOCK_PAGEFAULT_DEBUG=1 (stderr, nothing else
// changes): counts placeholders created and faulted per evaluation, and at each
// new heap peak (+128 MiB) prints the top in-use allocators by function, so a
// peak can be attributed without a profile file leaving the container.

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/internal/phasetrace"
)

const lazyDebugEnv = "CILOCK_PAGEFAULT_DEBUG"

var (
	lazyDebug      = phasetrace.HasToken(os.Getenv(lazyDebugEnv), "1")
	lazyCreated    atomic.Int64
	lazyFaulted    atomic.Int64
	lazyDebugEvals atomic.Int64
)

func init() {
	if lazyDebug {
		runtime.MemProfileRate = 64 << 10
		go lazyPeakWatch()
	}
}

func lazyDebugf(format string, a ...interface{}) {
	if lazyDebug {
		fmt.Fprintf(os.Stderr, "pagefault-debug: "+format+"\n", a...)
	}
}

// lazyDebugEval reports one lazy evaluation: what it ran, how many placeholders
// it faulted, and the process-wide counters.
func lazyDebugEval(label string, faulted int64, err error) {
	if !lazyDebug {
		return
	}
	n := lazyDebugEvals.Add(1)
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	lazyDebugf("evaluation %d mode=lazy (no strict fallback) %s faulted=%d err=%v | placeholders created=%d faulted=%d heapInuse=%dMiB", n, label, faulted, err, lazyCreated.Load(), lazyFaulted.Load(), m.HeapInuse>>20)
}

func lazyPeakWatch() {
	var peak uint64
	for {
		time.Sleep(20 * time.Millisecond)
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		if m.HeapAlloc > peak+128<<20 {
			peak = m.HeapAlloc
			lazyDebugf("heap peak %d MiB (sys %d MiB)\n%s", peak>>20, m.Sys>>20, lazyTopInuse(12))
		}
	}
}

// lazyTopInuse aggregates the sampled in-use bytes by the innermost frame
// outside the runtime ("self") and by every frame on the stack ("cum").
func lazyTopInuse(n int) string {
	recs := make([]runtime.MemProfileRecord, 4096)
	cnt, ok := runtime.MemProfile(recs, false)
	for !ok {
		recs = make([]runtime.MemProfileRecord, cnt+64)
		cnt, ok = runtime.MemProfile(recs, false)
	}
	self, cum := map[string]int64{}, map[string]int64{}
	for _, r := range recs[:cnt] {
		if b := r.InUseBytes(); b > 0 {
			lazyAttribute(r.Stack(), b, self, cum)
		}
	}
	return "  self:\n" + lazyTop(self, n) + "  cum:\n" + lazyTop(cum, n)
}

func lazyAttribute(stack []uintptr, b int64, self, cum map[string]int64) {
	first := true
	seen := map[string]bool{}
	for _, pc := range stack {
		fn := runtime.FuncForPC(pc)
		if fn == nil {
			continue
		}
		name := fn.Name()
		if strings.HasPrefix(name, "runtime.") || strings.HasPrefix(name, "reflect.") {
			continue
		}
		if first {
			self[name] += b
			first = false
		}
		if !seen[name] {
			seen[name] = true
			cum[name] += b
		}
	}
}

func lazyTop(m map[string]int64, n int) string {
	type kv struct {
		k string
		v int64
	}
	l := make([]kv, 0, len(m))
	for k, v := range m {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v })
	var sb strings.Builder
	for i, e := range l {
		if i >= n {
			break
		}
		fmt.Fprintf(&sb, "    %6d MiB  %s\n", e.v>>20, e.k)
	}
	return sb.String()
}

// lazyDebugHydrate names a typed trace hydration and the heap it ran at, so the
// callers that still hydrate show up next to the evaluations.
func lazyDebugHydrate(site, reference string) {
	if !lazyDebug {
		return
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	lazyDebugf("typed ResolveTraces at %s collection=%s heapInuse=%dMiB", site, reference, m.HeapInuse>>20)
}

// lazyDebugStepEval is the one line per gate evaluation that names the step, the
// attestor type and the modules, whether the evaluation ran lazy or strict and
// why, and how many placeholders it faulted. The evaluation's own attestor body
// is always decoded in full (the policy reads it as input.<fields>), so a step
// whose rego reads its own trace is strict about that body even with the switch
// on; only the cross-step context (input.steps) is lazy. cilock logs none of
// this otherwise.
func lazyDebugStepEval(step, attestorType string, policies []RegoPolicy, hasContext bool, faulted int64, err error) {
	if !lazyDebug || len(policies) == 0 {
		return
	}
	mode, reason := lazyStepMode(policies, hasContext)
	lazyDebugf("step=%s %s mode=%s reason=%q faulted=%d verdict=%v", step, lazyLabel(attestorType, policies), mode, reason, faulted, err == nil)
}

// lazyStepMode says how a gate evaluation runs with the current switch, and why.
func lazyStepMode(policies []RegoPolicy, hasContext bool) (mode, reason string) {
	switch {
	case !lazyInputEnabled.Load():
		return "strict", "switch off"
	case modulesUseInputWith(policies):
		return "strict", "the policy set uses `with input.<path>`"
	case !hasContext:
		return "lazy", "no cross-step context: the attestor's own body is decoded in full"
	}
	return "lazy", "cross-step context is placeholders; the attestor's own body is decoded in full"
}

// hydrateSpan is the phase trace's span around one hydration of a collection's
// trace companions, numbered per collection name so that a second hydration of
// the same collection shows as #2. With the trace off it is one atomic load and
// allocates nothing: the label is built only when it is on.
func hydrateSpan(name string) func(endDetail string) {
	if !phasetrace.Enabled() {
		return phasetrace.Span("", "")
	}
	return phasetrace.Span(fmt.Sprintf("hydrate collection %q (hydration #%d of this name)", name, phasetrace.Count("hydrate:"+name)), "")
}

// policyViewer is a hydrated run that holds its policy-visible document (the
// lazy command-run view).
type policyViewer interface{ PolicyView() []byte }

// traceSizes is the end detail of a hydration span: how many bytes of
// companions the collection's skeletons resolved against and how many bytes of
// policy-visible view the hydrated run holds, so a retained view can be put
// beside the companion it came from (the A2 retention bound). Empty when the
// trace is off, so nothing is walked.
func traceSizes(hydrated attestation.Collection, bodies map[string][]byte) string {
	if !phasetrace.Enabled() {
		return ""
	}
	companions, companionBytes := len(bodies), 0
	for _, b := range bodies {
		companionBytes += len(b)
	}
	views, viewBytes := 0, 0
	for _, a := range hydrated.Attestations {
		if v, ok := a.Attestation.(policyViewer); ok {
			views++
			viewBytes += len(v.PolicyView())
		}
	}
	return fmt.Sprintf("companions=%d(%dB) views=%d(%dB)", companions, companionBytes, views, viewBytes)
}
