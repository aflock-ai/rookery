// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package workspaceinit

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// nixEnv gates the one test that needs Nix and the network: it evaluates every
// table row at NixpkgsRev and holds the table's versions to what nixpkgs
// builds. Run it after changing NixpkgsRev or a table:
//
//	CILOCK_WORKSPACE_INIT_NIX=1 go test ./internal/workspaceinit -run TestTablesMatchNixpkgs
const nixEnv = "CILOCK_WORKSPACE_INIT_NIX"

func TestTablesMatchNixpkgs(t *testing.T) {
	if os.Getenv(nixEnv) != "1" {
		t.Skipf("set %s=1 (needs nix and network) to check the tables against nixpkgs", nixEnv)
	}
	nix, err := exec.LookPath("nix")
	require.NoError(t, err)
	rows := map[string]string{"rustc": rustVersion, "cargo": rustVersion}
	for _, table := range []map[string]carried{goTable, nodeTable, pythonTable} {
		for _, row := range table {
			rows[row.attr] = row.version
		}
	}
	for attr, want := range rows {
		t.Run(attr, func(t *testing.T) {
			out, err := exec.Command(nix, "--extra-experimental-features", "nix-command flakes",
				"eval", "--raw", "github:NixOS/nixpkgs/"+NixpkgsRev+"#"+attr+".version").CombinedOutput()
			require.NoError(t, err, string(out))
			require.Equal(t, want, strings.TrimSpace(string(out)))
		})
	}
}
