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

// jade:ring local

package cli

import (
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// TestRemovedFlagAliasesAreUnknownFlags: the pre-rename spellings
// --enable-archivist, --archivist-server and --policy-ca were deprecated
// aliases that warned from v4.7.0 (#14280, 2026-10-20) through v4.10.0 and
// were removed on 2026-11-30 (design CLI-10: warn, then remove). Each is now
// an unknown flag on every command that had it: a usage error (exit 64) whose
// suggestion names the current spelling, and the current spelling still works.
func TestRemovedFlagAliasesAreUnknownFlags(t *testing.T) {
	type alias struct {
		removed, current, value string
	}
	archivista := []alias{
		{"enable-archivist", "enable-archivista", "true"},
		{"archivist-server", "archivista-server", "https://archivista.example.test"},
	}
	cmds := map[string]struct {
		build   func() *cobra.Command
		aliases []alias
	}{
		"run":        {RunCmd, archivista},
		"attest":     {AttestCmd, archivista},
		"attest vex": {AttestVexCmd, archivista},
		"verify": {VerifyCmd, append(append([]alias{}, archivista...),
			alias{"policy-ca", "policy-ca-roots", "/tmp/root.pem"})},
	}
	for name, tc := range cmds {
		for _, a := range tc.aliases {
			t.Run(name+" --"+a.removed, func(t *testing.T) {
				cmd := tc.build()
				require.Nil(t, cmd.Flags().Lookup(a.removed), "the removed spelling is not registered, hidden or otherwise")
				require.ErrorContains(t, cmd.ParseFlags([]string{"--" + a.removed + "=" + a.value}), "unknown flag: --"+a.removed)

				err := executeCmd(append(strings.Fields(name), "--"+a.removed+"="+a.value)...)
				require.ErrorContains(t, err, "unknown flag: --"+a.removed)
				require.Equal(t, exitUsage, exitCodeFor(err))
				require.Contains(t, err.Error(), "\t--"+a.current, "the usage error suggests the current spelling")

				cmd = tc.build()
				require.Empty(t, parseFlagsCapturingNotices(t, cmd, "--"+a.current+"="+a.value),
					"the current spelling parses and prints no notice")
				require.Equal(t, a.value, strings.Trim(cmd.Flags().Lookup(a.current).Value.String(), "[]"))
			})
		}
	}
}
