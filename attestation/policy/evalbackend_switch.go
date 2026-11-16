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
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// compiledEvalEnabled is the off-by-default switch for the compiled rego
// backend (regoc). While it is false none of this runs and every evaluation is
// topdown's (or page-fault's), byte for byte. Tests flip it.
var compiledEvalEnabled atomic.Bool

// compiledEvalEnv turns the switch on for a process, for measurement until a
// rollout decision replaces it. Unset means off. It is deliberately not an
// env_registry entry, as lazyInputEnv (CILOCK_PAGEFAULT_INPUT) is not.
const compiledEvalEnv = "CILOCK_COMPILED_REGO"

func init() {
	if os.Getenv(compiledEvalEnv) == "1" {
		compiledEvalEnabled.Store(true)
	}
}

// compiledChosen and lazyChosen count evaluations routed to the compiled router
// and to the page-fault path (tests).
var compiledChosen, lazyChosen atomic.Int64

var (
	// regoCompiled compiles each signed policy set once (bounded LRU).
	regoCompiled = newCompiledBackend(32)
	// compiledRouter tries the compiled backend, then topdown. The router runs
	// the checks every backend is subject to (evalbackend.go).
	compiledRouter = NewRouter(regoCompiled, topdownBackend{})
)

// routerFor picks the router for one evaluation, and says why when it is not
// the compiled one. The compiled router is used when the switch is on, the
// compiled backend supports this signed policy set, and the evaluation holds no
// page-fault placeholders (an evaluation that carries them, a step with
// cross-step lazy context, stays on the lazy path, which the compiled input view
// does not understand). The two switches therefore compose per evaluation: a
// step with no lazy cross-step context (Adobe's build step) is compiled even
// with page-fault input on. Otherwise it is topdown's router, exactly as before.
// compiled reports which, so the caller skips converting the input to OPA terms
// for a backend that never reads them.
func routerFor(set PolicySet, lazyPlaceholders bool) (r *Router, compiled bool, why string) {
	switch {
	case !compiledEvalEnabled.Load():
		return regoBackends, false, "compiled switch off"
	case lazyPlaceholders:
		return regoBackends, false, "input carries page-fault placeholders"
	case !regoCompiled.Supports(set):
		return regoBackends, false, "compiled backend does not support the policy set: " + regoCompiled.programs(context.Background(), set).whyNot
	}
	compiledChosen.Add(1)
	return compiledRouter, true, ""
}

// hasLazyPlaceholders reports whether the cross-step context holds a page-fault
// placeholder anywhere. Only the context can: the attestor's own body is
// decoded JSON. It stops at the first one found.
func hasLazyPlaceholders(stepContext []map[string]interface{}) bool {
	for _, c := range stepContext {
		if containsLazyBody(c) {
			return true
		}
	}
	return false
}

func containsLazyBody(v interface{}) bool {
	switch x := v.(type) {
	case lazyBody:
		return true
	case map[string]interface{}:
		for _, e := range x {
			if containsLazyBody(e) {
				return true
			}
		}
	case []interface{}:
		for _, e := range x {
			if containsLazyBody(e) {
				return true
			}
		}
	}
	return false
}

// lazyRouteDebug prints, when CILOCK_PAGEFAULT_DEBUG is on (no new switch), the
// route one evaluation took: the backend that answered, why it was not the
// compiled one, the step (attestor type) and modules, and the wall time.
func lazyRouteDebug(backend, reason, attestorType string, policies []RegoPolicy, started time.Time) {
	if !lazyDebug {
		return
	}
	lazyDebugf("route backend=%s reason=%q %s wall=%dms", backend, reason, lazyLabel(attestorType, policies), time.Since(started).Milliseconds())
}

// routeReason joins why the compiled router was not chosen with what the router
// declined on the way to the backend that answered.
func routeReason(why string, tr RouteTrace) string {
	parts := make([]string, 0, 1+len(tr.Declined))
	if why != "" {
		parts = append(parts, why)
	}
	parts = append(parts, tr.Declined...)
	if len(parts) == 0 {
		return "ok"
	}
	return strings.Join(parts, "; ")
}
