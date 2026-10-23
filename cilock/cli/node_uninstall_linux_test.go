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

//go:build linux

// jade:ring local

package cli

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// cilock node uninstall would end every cilockd process, the daemon's other roles included,
// so in this release it refuses with or without --purge, before it looks at the host.
func TestNodeUninstallIsDisabled(t *testing.T) {
	for _, args := range [][]string{{}, {"--purge"}} {
		cmd := nodeUninstallCmd()
		cmd.SetArgs(args)
		cmd.SilenceUsage = true
		err := cmd.Execute()
		require.ErrorIs(t, err, errUninstallDisabled, "%v", args)
		require.ErrorContains(t, err, "uninstall is disabled in this release; see https://github.com/testifysec/judge/issues/15222")
	}
}
