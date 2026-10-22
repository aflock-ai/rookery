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

package secretscan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/zricethezav/gitleaks/v8/detect"
)

// Finding.Line is a 1-based line number, as the env-value scan already
// records it. gitleaks counts lines from 0 for a fragment with no StartLine,
// so a key on the first line of a file was recorded as line 0 and every
// other key one line early. cilock run's findings line (#14622) prints
// file:line, which made the off-by-one visible.
func TestFindingLineIsOneBased(t *testing.T) {
	token := "ghp_" + "Zx8Qw2Lm9Rt4Vb7Np3Ks6Hd1Fg5Jc0Ty8Ue2W"
	detector, err := detect.NewDetectorDefaultConfig()
	require.NoError(t, err)
	for want, content := range map[int]string{
		1: "token = \"" + token + "\"\n",
		3: "a = 1\nb = 2\ntoken = \"" + token + "\"\nc = 3\n",
		2: "a = 1\ntoken = \"" + token + "\"", // last line, no trailing newline
	} {
		path := filepath.Join(t.TempDir(), "app.py")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		findings, err := New().ScanFile(path, detector)
		require.NoError(t, err)
		require.NotEmpty(t, findings, "the planted token must be found")
		for _, f := range findings {
			require.Equalf(t, want, f.Line, "rule %s in %q", f.RuleID, content)
		}
	}
}
