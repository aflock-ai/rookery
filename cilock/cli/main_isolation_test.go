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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/require"
)

// A test that does not choose its own credential store must not see the
// machine's. A remote mint streams the lane's cilock agent credential into
// the worker's default store for the run; a test reading that store found a
// session, and cilock called platform.testifysec.com and sent telemetry to
// analytics.testifysec.com, which the egress guard (#12318) refused and then
// failed the package for, on a branch that did not touch this package.
func TestMainIsolatesTheAmbientCredentialStore(t *testing.T) {
	if isolatedHome == "" {
		t.Fatal("TestMain did not isolate HOME")
	}
	if _, set := os.LookupEnv("CILOCK_STATE_DIR"); set {
		t.Fatal("CILOCK_STATE_DIR from the environment reaches the tests; it names the machine's credential store")
	}
	for _, k := range []string{"HOME", "XDG_CONFIG_HOME"} {
		if v := os.Getenv(k); !strings.HasPrefix(v, isolatedHome) {
			t.Errorf("%s=%q is outside the isolated home %q", k, v, isolatedHome)
		}
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		t.Fatal(err)
	}
	// Companions of a run with no --outfile are written under evidence/ in the
	// store directory, so a test that runs cilock over a tree with duplicate
	// content creates that directory. It holds no credential; anything else here
	// is the machine's store.
	entries, err := os.ReadDir(filepath.Join(cfg, "cilock"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "evidence" {
			t.Fatalf("the default cilock store under %s already holds %q before any test wrote one", cfg, e.Name())
		}
	}
}

// Keep the macOS /var -> /private/var case live even when the local ring
// selects this package only on Linux (#25626).
func TestCLITempDirTraversesSymlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux simulates a symlinked temp root")
	}
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o700))
	t.Setenv("CILOCK_STATE_DIR", dir)
	_, err := auth.AgentStorePath()
	require.ErrorContains(t, err, "CILOCK_STATE_DIR must not traverse symlinks")
}

func TestSessionEnvSuppliesPrivateState(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	store, err := auth.AgentStorePath()
	require.NoError(t, err)
	require.Equal(t, os.Getenv("CILOCK_STATE_DIR"), filepath.Dir(store))
}
