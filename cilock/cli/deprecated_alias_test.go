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

// TestLegacyFlagsWarnAndStillWork: the pre-rename spellings --enable-archivist,
// --archivist-server and --policy-ca keep setting the same value as their
// current spelling, and now print one deprecation line naming it, where
// before they were hidden and silent (design CLI-10, CLI-12). The current
// spelling prints nothing.
func TestLegacyFlagsWarnAndStillWork(t *testing.T) {
	type alias struct {
		legacy, current, value string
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
			t.Run(name+" --"+a.legacy, func(t *testing.T) {
				cmd := tc.build()
				require.True(t, cmd.Flags().Lookup(a.legacy).Hidden, "a deprecated spelling stays out of help")

				notices := parseFlagsCapturingNotices(t, cmd, "--"+a.legacy+"="+a.value)
				require.Contains(t, notices, "--"+a.legacy+" has been deprecated")
				require.Contains(t, notices, "--"+a.current, "the notice names the spelling to use")
				require.Equal(t, 1, strings.Count(strings.TrimRight(notices, "\n"), "\n")+1, "the notice is one line")
				got := strings.Trim(cmd.Flags().Lookup(a.current).Value.String(), "[]")
				require.Equal(t, a.value, got, "the legacy spelling sets the current flag's value")

				cmd = tc.build()
				require.Empty(t, parseFlagsCapturingNotices(t, cmd, "--"+a.current+"="+a.value),
					"the current spelling prints no notice")
			})
		}
	}
}
