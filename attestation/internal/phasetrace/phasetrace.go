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

// Package phasetrace prints one memory line per verifier stage when
// CILOCK_PAGEFAULT_DEBUG carries the token "phases" (a comma list; "1" keeps
// its older meaning in the policy package). It is a measurement aid for finding
// which stage of a verify pays the heap, and changes nothing else: unset, Mark
// and Begin do a bool test and return.
//
// Each line carries t (ms since package init, minus what earlier lines cost),
// dt (the stage clock since the previous line) and mark (what this line cost),
// so the wall per stage is dt, not inflated by the forced collections.
//
// A phase line forces a collection so that liveAfterGC is the retained set, not
// the pacer's headroom. That changes timing and the peak, so numbers from a run
// with "phases" on attribute memory to stages; they are never a peak figure.
package phasetrace

import "strings"

// Env is the existing switch the policy package's page-fault debugging reads.
const Env = "CILOCK_PAGEFAULT_DEBUG"

// Token selects phase lines inside Env.
const Token = "phases"

// HasToken reports whether the comma list v holds tok.
func HasToken(v, tok string) bool {
	for _, t := range strings.Split(v, ",") {
		if strings.TrimSpace(t) == tok {
			return true
		}
	}
	return false
}
