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

package git

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// A clean worktree is signed WITHOUT a "status" key: the field is omitempty,
// so an empty map is dropped on the wire. Policies (the laptop and worker
// tutorial's chain.rego, docs/design/agent-local-push-metadata.md) therefore
// read a missing status as a clean tree and any entry as dirty. Requiring an
// explicit empty object would refuse every clean tree, and a change to this
// encoding would silently change what those policies admit, so it is pinned.
func TestCleanTreeStatusIsOmittedAndDirtyStatusIsPresent(t *testing.T) {
	clean, err := json.Marshal(&Attestor{CommitHash: "115be760", CommitHashVerified: true, Status: map[string]Status{}})
	require.NoError(t, err)
	var c map[string]any
	require.NoError(t, json.Unmarshal(clean, &c))
	_, has := c["status"]
	require.False(t, has, "a clean tree must serialize with no status key: %s", clean)

	dirty, err := json.Marshal(&Attestor{CommitHash: "115be760", CommitHashVerified: true,
		Status: map[string]Status{"a.txt": {Worktree: "modified"}}})
	require.NoError(t, err)
	var d map[string]any
	require.NoError(t, json.Unmarshal(dirty, &d))
	st, ok := d["status"].(map[string]any)
	require.True(t, ok, "a dirty tree must serialize its status as an object: %s", dirty)
	require.Len(t, st, 1)

	// commithashverified is omitempty too: an unverified binding carries no
	// key, so a policy must test == true, never != false.
	unverified, err := json.Marshal(&Attestor{CommitHash: "115be760"})
	require.NoError(t, err)
	var u map[string]any
	require.NoError(t, json.Unmarshal(unverified, &u))
	_, has = u["commithashverified"]
	require.False(t, has, "an unverified commit binding must carry no commithashverified key: %s", unverified)
}
