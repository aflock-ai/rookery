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

package mcptools

// Class is whether the daemon serves a tool at launch.
type Class string

const (
	// Live tools run the command's own Go function in the daemon and return
	// what it wrote. A live command only reads, inspects or verifies.
	Live Class = "live"
	// Deferred tools exist with their full schema and answer every call with
	// the refusal for "arrives with daemon custody". A deferred command runs
	// caller code, signs, or reads, writes or uses a credential, or writes
	// the caller's filesystem.
	Deferred Class = "deferred"
)

// Entry is one reviewed classification: the class and the reason, which
// cites the code that decides it. A live entry also reviews every argument of
// its tool: Allow names the arguments a call may set, Refuse the ones that
// would sign, write, or use a credential, each with its reason. An argument in
// neither is refused, so a flag added after the review is never passed.
type Entry struct {
	Class  Class             `json:"class"`
	Reason string            `json:"reason"`
	Allow  []string          `json:"allow,omitempty"`
	Refuse map[string]string `json:"refuse,omitempty"`
}
