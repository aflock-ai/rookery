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
	"crypto/ecdsa"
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
	v1 "github.com/google/go-containerregistry/pkg/v1"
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

// pushTestImage starts an in-process registry, with or without the referrers
// API, and returns the digest reference of one random image in it.
func pushTestImage(t *testing.T, referrers bool) (string, v1.Hash) {
	t.Helper()
	t.Setenv("DOCKER_CONFIG", t.TempDir()) // anonymous: no host credentials in the test
	srv := httptest.NewServer(registry.New(registry.WithReferrersSupport(referrers), registry.Logger(log.New(io.Discard, "", 0))))
	t.Cleanup(srv.Close)
	img, err := random.Image(256, 1)
	require.NoError(t, err)
	tag, err := name.NewTag(strings.TrimPrefix(srv.URL, "http://") + "/app:1")
	require.NoError(t, err)
	require.NoError(t, remote.Write(tag, img))
	h, err := img.Digest()
	require.NoError(t, err)
	return tag.Context().Digest(h.String()).String(), h
}

func writeVSA(t *testing.T, h v1.Hash, result string) (string, dsse.Envelope, *bundletest.TSA, *ecdsa.PrivateKey) {
	t.Helper()
	tsa := bundletest.NewTSA(t)
	env, key := bundletest.Signed(t, tsa, h.Hex, bundletest.VSAType, map[string]any{"verificationResult": result, "timeVerified": time.Now().Format(time.RFC3339Nano)})
	raw, err := json.MarshalIndent(env, "", " ")
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "vsa.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path, env, tsa, key
}

// Without the referrers API, auto falls back to the cosign .att tag, says
// which route it took and why, and download gives the envelope back with its
// timestamp.
func TestAttachAutoFallsBackToCosignAtt(t *testing.T) {
	ref, h := pushTestImage(t, false)
	path, env, tsa, key := writeVSA(t, h, "PASSED")

	stdout, stderr, err := executeCmdOutput("attach", ref, "--envelope", path, "--replace", "--format", "json")
	require.NoError(t, err)
	var got []attachResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, 1)
	require.Equal(t, "cosign-att", got[0].Route)
	require.Equal(t, "Cosign", got[0].KyvernoType)
	require.True(t, got[0].Confirmed)
	require.True(t, got[0].SingleWriter)
	require.Contains(t, got[0].Reason, "answered 404")
	require.Contains(t, got[0].Ref, ":sha256-"+h.Hex+".att@sha256:")
	require.Contains(t, stderr, "one writer per image")

	out := t.TempDir()
	require.NoError(t, executeCmd("download", ref, "--outdir", out))
	files, err := os.ReadDir(out)
	require.NoError(t, err)
	require.Len(t, files, 1)
	b, err := os.ReadFile(filepath.Join(out, files[0].Name()))
	require.NoError(t, err)
	var back dsse.Envelope
	require.NoError(t, json.Unmarshal(b, &back))
	require.Equal(t, env, back)
	require.NoError(t, (&policy.TimestampConstraint{MaxAge: "1h"}).Check(bundletest.VerifiedTimes(t, back, key, tsa), time.Now()))
}

func TestAttachAutoUsesReferrersWhenTheAPIIsThere(t *testing.T) {
	ref, h := pushTestImage(t, true)
	path, _, _, _ := writeVSA(t, h, "PASSED")
	stdout, stderr, err := executeCmdOutput("attach", ref, "--envelope", path)
	require.NoError(t, err)
	require.Contains(t, stdout, "via referrers (GET ")
	require.NotContains(t, stderr, "cosign-att")
}

// An explicit --to never falls back, and a failure is still reported per route.
func TestAttachToReferrersDoesNotFallBack(t *testing.T) {
	ref, h := pushTestImage(t, false)
	path, _, _, _ := writeVSA(t, h, "PASSED")
	stdout, _, err := executeCmdOutput("attach", ref, "--envelope", path, "--to", "referrers", "--format", "json")
	require.ErrorContains(t, err, "referrers API")
	var got []attachResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, 1)
	require.False(t, got[0].Confirmed)
	require.Equal(t, "referrers", got[0].Route)
	require.Equal(t, "forced by --to referrers", got[0].Reason)
}

// A newer verdict goes to every route that already holds an older one, so a
// policy of either type sees it.
func TestAttachAutoAlsoWritesWhereAnOlderVerdictIs(t *testing.T) {
	ref, h := pushTestImage(t, true)
	older, _, _, _ := writeVSA(t, h, "PASSED")
	require.NoError(t, executeCmd("attach", ref, "--envelope", older, "--to", "cosign-att"))
	newer, _, _, _ := writeVSA(t, h, "FAILED")
	stdout, _, err := executeCmdOutput("attach", ref, "--envelope", newer, "--replace", "--format", "json")
	require.NoError(t, err)
	var got []attachResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, 2)
	require.Equal(t, []string{"referrers", "cosign-att"}, []string{got[0].Route, got[1].Route})
	require.True(t, got[0].Confirmed && got[1].Confirmed)
}

// A failure before any route is chosen (an unreadable file, a refused route
// detection) is still a --format json row, so the output never leaves out an
// envelope that made the command fail.
func TestAttachJSONReportsAFailureBeforeARouteIsChosen(t *testing.T) {
	ref, h := pushTestImage(t, true)
	good, _, _, _ := writeVSA(t, h, "PASSED")
	missing := filepath.Join(t.TempDir(), "missing.json")
	stdout, _, err := executeCmdOutput("attach", ref, "--envelope", missing, "--envelope", good, "--format", "json")
	require.Error(t, err)
	var got []attachResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	require.Len(t, got, 2)
	require.Equal(t, missing, got[0].Envelope)
	require.Equal(t, "auto", got[0].Route)
	require.False(t, got[0].Confirmed)
	require.NotEmpty(t, got[0].Error)
	require.True(t, got[1].Confirmed, "the other envelope is still attached")
}

func TestAttachRefusesAnUnknownTarget(t *testing.T) {
	ref, h := pushTestImage(t, true)
	path, _, _, _ := writeVSA(t, h, "PASSED")
	require.ErrorContains(t, executeCmd("attach", ref, "--envelope", path, "--to", "s3"), "want auto, referrers or cosign-att")
}
