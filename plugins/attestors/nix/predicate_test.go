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
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection/detectiontest"
	"github.com/aflock-ai/rookery/attestation/testkit"
	"github.com/stretchr/testify/require"
)

func TestSchemaAndDetector(t *testing.T) {
	require.NotNil(t, New().Schema())
	require.Equal(t, "nix", New().Name())
	require.Equal(t, attestation.PreMaterialRunType, New().RunType())
	detectiontest.AssertParses(t, Name, detectorYAML)
	detectiontest.AssertPreGateFiresOnFile(t, Name, detectorYAML, "flake.lock")
}

// Mint failure: every predicate the attestor can emit must validate against
// the schema it publishes. A field the encoder leaves out when empty must not
// be required by the schema.
//
//nolint:misspell // Nix's own word
func TestPredicatesValidateAgainstTheirOwnSchema(t *testing.T) {
	check := func(name string, a *Attestor) {
		t.Helper()
		b, err := json.Marshal(a)
		require.NoError(t, err)
		testkit.AssertPredicateMatchesSchema(t, name, a.Schema(), b)
	}

	// No Nix at all: only the flake lock and configuration are recorded.
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "flake.lock"), []byte(`{"nodes":{"root":{}},"root":"root","version":7}`), 0o644))
	a := New()
	a.getenv = quietEnv(t, map[string]string{"NIX_REMOTE": "ssh://h.example.org"})
	a.confDir = t.TempDir()
	a.nixStoreBin = func() (string, error) { return "", os.ErrNotExist }
	attest(t, a, work)
	check("no closure, daemon unknown", a)

	// A full record: closure, daemon settings, explicit empty list, redactions, sources.
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqs[root] = nil
	f.claimTruth(root)
	b := withStore(f, nil)
	b.profileFlag = root
	writeConf(t, filepath.Join(b.confDir, "nix.conf"), "substituters =\ntrusted-users = root @b\nextra-trusted-substituters = https://u:p@c.example.org?x=1\nrequire-sigs = true\n")
	attest(t, b, work)
	require.NotEmpty(t, b.Conf.Sources)
	require.NotEmpty(t, b.Conf.Redactions, "the optional redactions field is present in the record that is validated")
	require.NotEmpty(t, b.ClosureDigest, "and so is the closure")
	check("full", b)

	// The conf alone, unset everything.
	c := New()
	c.getenv = quietEnv(t, nil)
	c.confDir = t.TempDir()
	c.nixStoreBin = func() (string, error) { return "", os.ErrNotExist }
	attest(t, c, t.TempDir())
	check("empty conf", c)
}
