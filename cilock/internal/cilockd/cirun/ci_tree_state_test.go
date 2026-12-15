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

package cirun_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// Design D-A5 (cilockd-agent-led-gates.md): ci_run may report a dirty tree
// instead of refusing it only if the signed collection records the tree
// itself. The git attestor's status is what a policy would read, and it asks
// git, which trusts the index: an edit hidden with assume-unchanged or
// skip-worktree is signed as a clean tree. So D-A5 reverts and ci_run keeps
// refusing a dirty tree (ci-tree-dirty), which VerifyCICheckout decides by
// hashing the files itself (ci_checkout_test.go). Should the git attestor
// learn to see these edits, this test fails and D-A5 can be decided again.
func TestCIGitAttestorStatusAgainstEachDirtyTree(t *testing.T) {
	for name, tc := range map[string]struct {
		hide  []string // git arguments run after the edit
		shown bool
	}{
		"edited":                   {nil, true},
		"edited and staged":        {[]string{"add", "a.txt"}, true},
		"edited, assume-unchanged": {[]string{"update-index", "--assume-unchanged", "a.txt"}, false},
		"edited, skip-worktree":    {[]string{"update-index", "--skip-worktree", "a.txt"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := ciCheckout(t)
			require.NoError(t, os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed"), 0o600))
			if tc.hide != nil {
				ciGit(t, dir, tc.hide...)
			}
			var p struct {
				Status map[string]any `json:"status"`
			}
			ciPredicate(t, ciAttestorRun(t, dir, ciRequest([]string{"true"}, "git", nil)), "git", &p)
			_, shown := p.Status["a.txt"]
			require.Equal(t, tc.shown, shown, "status %v", p.Status)
		})
	}
}
