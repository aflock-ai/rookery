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

package nix

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

func attest(t *testing.T, a *Attestor, workdir string) {
	t.Helper()
	ctx, err := attestation.NewContext("t", []attestation.Attestor{a}, attestation.WithWorkingDir(workdir))
	require.NoError(t, err)
	require.NoError(t, a.Attest(ctx))
}

// The attestor records the configuration it read and the gaps that reading
// had, whatever else it finds.
//
//nolint:misspell // Nix's own word
func TestAttestRecordsTheConfigurationAndItsGaps(t *testing.T) {
	a := New()
	a.getenv = quietEnv(t, map[string]string{"NIX_CONFIG": "extra-substituters = https://c.example.org"})
	a.confDir = t.TempDir()
	attest(t, a, t.TempDir())
	require.Equal(t, []string{"NIX_CONFIG"}, paths(a.Conf.Sources))
	require.Equal(t, []nv{{"extra-substituters", "https://c.example.org"}}, linesOf(a.Conf, "NIX_CONFIG"))
	require.Empty(t, a.StoreDir, "no store directory has been established, so none is claimed")
	for _, g := range a.Gaps {
		require.NotContains(t, g, "nix.conf", "the configuration was read whole: %v", a.Gaps)
	}

	// An input that cannot be read is a gap, not an error: the host still signs what it has.
	b := New()
	b.getenv = quietEnv(t, map[string]string{"NIX_CONF_DIR": "   "})
	attest(t, b, t.TempDir())
	require.Contains(t, strings.Join(b.Gaps, "\n"), "NIX_CONF_DIR")
}

// Running again on the same attestor leaves nothing of the first run behind.
func TestAttestIsRepeatable(t *testing.T) {
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "flake.lock"), []byte(`{"nodes":{"root":{}},"root":"root","version":7}`), 0o644))
	a := New()
	a.getenv = quietEnv(t, nil)
	a.confDir = t.TempDir()
	attest(t, a, work)
	require.NotNil(t, a.FlakeLock)
	require.Contains(t, a.Subjects(), SubjectFlakeLock)

	attest(t, a, t.TempDir())
	require.Nil(t, a.FlakeLock, "state from the first run does not leak into the second")
	require.NotContains(t, a.Subjects(), SubjectFlakeLock)
}

// The record names the store directory only when something says which it is: NIX_STORE_DIR, as the step had
// it. Absent that, /nix/store is an assumption, and an unverified assumption is not recorded.
func TestStoreDirIsDeclaredNotAssumed(t *testing.T) {
	a := New()
	a.getenv = quietEnv(t, map[string]string{"NIX_STORE_DIR": "/opt/nix/store"})
	a.confDir = t.TempDir()
	attest(t, a, t.TempDir())
	require.Equal(t, "/opt/nix/store", a.StoreDir)

	b := New()
	b.getenv = quietEnv(t, nil)
	b.confDir = t.TempDir()
	attest(t, b, t.TempDir())
	require.Empty(t, b.StoreDir)

	// Set to nothing is not a declaration either.
	c := New()
	c.getenv = quietEnv(t, map[string]string{"NIX_STORE_DIR": ""})
	c.confDir = t.TempDir()
	attest(t, c, t.TempDir())
	require.Empty(t, c.StoreDir)
}

// The record names the store directory the trusted nix-store was verified to lie under, and nothing it only
// assumed.
func TestEstablishedStoreDirIsWhereTheVerifiedBinaryLies(t *testing.T) {
	require.Equal(t, "/nix/store", establishedStoreDir("/nix/store/0123456789abcdfghijklmnpqrsvwxyz-nix-2.24/bin/nix", "/nix/store"))
	require.Equal(t, "/opt/nix/store", establishedStoreDir("/opt/nix/store/0123456789abcdfghijklmnpqrsvwxyz-nix/bin/nix", "/opt/nix/store"))
	require.Empty(t, establishedStoreDir("/usr/bin/nix-store", "/nix/store"))
	require.Empty(t, establishedStoreDir("/nix/store/", "/nix/store"))
}
