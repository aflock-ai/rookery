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
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// A set the policy builds is not the input's: a member missing from it is the
// policy's own test, not a field the attestation lacks. Sets reach the
// observer only through a `with` value or a literal, never from the input
// document, so ownership is by identity like objects and arrays.
func TestTraceRound5_PolicySetsAreNotTheInputs(t *testing.T) {
	ctx := context.Background()
	const policy = "package p\nblocked(s, x) { s[x] == \"bad\" }\ndeny[msg] { blocked({\"bad\"}, input.status); msg := \"blocked\" }\n"
	for _, c := range []struct {
		name  string
		input map[string]interface{}
	}{
		{"status not in the set", map[string]interface{}{"status": "ok"}},
		{"status in the set", map[string]interface{}{"status": "bad"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			require.NoError(t, refuseUndefinedByTrace(ctx, round4Policies(policy), c.input, tracePT, reachedMode))
		})
	}
}
