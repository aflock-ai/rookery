// Copyright 2026 The Rookery Contributors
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

package ebpf

// The type is untagged: TraceDiagnostics carries it on every platform.

// AdmissionCapture says how the kernel decided which tasks are the build's:
// by fork lineage, or only by pid numbers (legacy), and what the lineage
// hook counted.
type AdmissionCapture struct {
	// Mode is "lineage" when a fork hook that carries lineage attached,
	// else "legacy": every event is then matched by pid number.
	Mode string `json:"mode"`
	// ForkHooks are the lineage fork hooks that attached; TriedAndFailed
	// those that were tried and did not.
	ForkHooks      []string `json:"forkHooks,omitempty"`
	TriedAndFailed []string `json:"triedAndFailed,omitempty"`
	// LineageFail counts children of a lineage parent that got no task
	// storage, so their events carry no lineage bit.
	LineageFail uint64 `json:"lineageFail,omitempty"`
	// ForksMarked counts children given lineage at fork.
	ForksMarked uint64 `json:"forksMarked,omitempty"`
	// ForksHeuristic counts children of a watched parent that had no
	// lineage itself.
	ForksHeuristic uint64 `json:"forksHeuristic,omitempty"`
	// CountersUnread is why the counters above could not be read, when they
	// could not; they are then zero and mean nothing. A zero LineageFail is
	// a measurement only when this is empty.
	CountersUnread string `json:"countersUnread,omitempty"`
}
