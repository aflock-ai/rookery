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
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/ocibundle/bundletest"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/stretchr/testify/require"
)

// The re-verify path the Adobe POC needs: attach a timestamped VSA, pull it
// back from the registry, and the timestamp still satisfies timestampConstraint.
// `cosign attach attestation` + `cosign download attestation` lose it.
func TestAttachThenDownloadKeepsTheTimestamp(t *testing.T) {
	t.Setenv("DOCKER_CONFIG", t.TempDir()) // anonymous: no host credentials in the test
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(true), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	ref := tag.Context().Digest(h.String()).String()

	dir := t.TempDir()
	tsa := bundletest.NewTSA(t)
	env, key := bundletest.Signed(t, tsa, h.Hex, bundletest.VSAType, map[string]any{"verificationResult": "PASSED", "timeVerified": time.Now().Format(time.RFC3339Nano)})
	raw, err := json.Marshal(env)
	require.NoError(t, err)
	envPath := filepath.Join(dir, "vsa.json")
	require.NoError(t, os.WriteFile(envPath, raw, 0o600))

	err = executeCmd("download", ref)
	require.ErrorContains(t, err, "no attached attestations")

	stdout, _, err := executeCmdOutput("attach", ref, "--envelope", envPath, "--replace")
	require.NoError(t, err)
	require.Contains(t, stdout, "attached "+envPath)

	out := filepath.Join(dir, "out")
	require.NoError(t, os.Mkdir(out, 0o700))
	require.NoError(t, executeCmd("download", ref, "--predicate-type", bundletest.VSAType, "--outdir", out))
	files, err := os.ReadDir(out)
	require.NoError(t, err)
	require.Len(t, files, 1)
	got, err := os.ReadFile(filepath.Join(out, files[0].Name()))
	require.NoError(t, err)
	var back dsse.Envelope
	require.NoError(t, json.Unmarshal(got, &back))
	require.Equal(t, env, back)
	require.NoError(t, (&policy.TimestampConstraint{MaxAge: "1h"}).Check(bundletest.VerifiedTimes(t, back, key, tsa), time.Now()))

	err = executeCmd("attach", tag.String(), "--envelope", envPath)
	require.ErrorContains(t, err, "not pinned by digest")
}
