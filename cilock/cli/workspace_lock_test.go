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

package cli

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkspaceLockIsRegistered(t *testing.T) {
	cmd, _, err := New().Find([]string{"workspace", "lock"})
	require.NoError(t, err)
	require.Equal(t, "lock", cmd.Name())
}

func TestWorkspaceLockNeedsAFlake(t *testing.T) {
	repoWith(t, map[string]string{"go.mod": goRepo})
	_, _, err := runCobra(t, WorkspaceCmd(), "lock")
	require.Error(t, err)
	require.NoFileExists(t, ".cilock-toolchain.lock")
}
