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

package agentevent

// The capture client's decisions over heads and settings, written from the
// Lean model formal/agent-sessions (AgentSessions.context and
// AgentSessions.uploadStep); the model generates the test that checks them
// (agentsessions_leangen_test.go, SPEC.md).

// ContextRange is the records [from, to) between two checkpoints of this log:
// the context of the later action. ok is false unless prev is no larger than
// cur and both heads are prefixes of leaves (a head from another history, or a
// pair in the wrong order, has no context). Equal heads give an empty range.
func ContextRange(leaves []Hash, prev, cur Head) (from, to uint64, ok bool) {
	if prev.Size > cur.Size || cur.Size > uint64(len(leaves)) {
		return 0, 0, false
	}
	if HeadOf(leaves[:prev.Size]) != prev || HeadOf(leaves[:cur.Size]) != cur {
		return 0, 0, false
	}
	return prev.Size, cur.Size, true
}

// EffectiveCapture is the capture setting that applies to a repository: its
// own override when it has one, else the tenant's.
func EffectiveCapture(tenant bool, repo *bool) bool {
	if repo != nil {
		return *repo
	}
	return tenant
}

// UploadSegment reports whether a checkpoint from prev to cur uploads a
// segment: only when capture is effectively on and records were added. The
// local head advances either way; this decides only what leaves the machine.
func UploadSegment(tenant bool, repo *bool, prev, cur Head) bool {
	return EffectiveCapture(tenant, repo) && cur.Size > prev.Size
}
