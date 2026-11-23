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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #10647: `cilock verify --oci <repo>@sha256:<hex>` reads the attestations
// attached to the image from the registry and passes only when a passed step
// binds the image digest. Before it, a gate had to download the envelopes
// itself and pass them with -a.
func TestVerifyOCI(t *testing.T) {
	const gitType = "https://aflock.ai/attestations/git/v0.1"
	f := newOfflineVerifyFixture(t)
	policyPath := f.policy(t, "policy.dsse.json", map[string][]string{"build": {gitType}})
	imageSubject := func(hex string) string {
		return fmt.Sprintf(`{"name": "oci-image", "digest": {"sha256": %q}}`, hex)
	}
	attach := func(t *testing.T, ref, envelope string) {
		t.Helper()
		require.NoError(t, executeCmd("attach", ref, "--envelope", envelope, "--to", "cosign-att"))
	}

	t.Run("an attached collection that binds the image passes", func(t *testing.T) {
		ref, h := pushTestImage(t, true)
		attach(t, ref, f.collection(t, "bound.dsse.json", "build", []string{gitType}, imageSubject(h.Hex)))
		stdout, stderr, err := f.verify(t, policyPath, "--oci", ref)
		require.NoError(t, err, "%s", stderr)
		var verdict VerifyVerdict
		require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "%s", stdout)
		assert.True(t, verdict.Passed)
		assert.Contains(t, stderr, "sha256:"+h.Hex)
	})

	t.Run("an image with nothing attached is refused", func(t *testing.T) {
		ref, _ := pushTestImage(t, true)
		_, stderr, err := f.verify(t, policyPath, "--oci", ref)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no attached attestations")
		assert.NotContains(t, stderr, "Verification succeeded")
	})

	t.Run("a collection signed by a key the policy does not trust fails", func(t *testing.T) {
		ref, h := pushTestImage(t, true)
		other := newOfflineVerifyFixture(t)
		attach(t, ref, other.collection(t, "untrusted.dsse.json", "build", []string{gitType}, imageSubject(h.Hex)))
		stdout, stderr, err := f.verify(t, policyPath, "--oci", ref)
		require.Error(t, err, "an untrusted signer must never pass; stderr:\n%s", stderr)
		assert.NotContains(t, stderr, "Verification succeeded")
		if stdout != "" {
			var verdict VerifyVerdict
			require.NoError(t, json.Unmarshal([]byte(stdout), &verdict), "%s", stdout)
			assert.False(t, verdict.Passed)
		}
	})

	t.Run("an image no passed step binds fails even when the policy passes", func(t *testing.T) {
		ref, h := pushTestImage(t, true)
		// The attached collection names the image but is for a step the
		// policy does not ask for; the build step passes on a file about a
		// commit and some other artifact.
		attach(t, ref, f.collection(t, "lint.dsse.json", "lint", []string{gitType}, imageSubject(h.Hex)))
		build := f.collection(t, "build.dsse.json", "build", []string{gitType}, fmt.Sprintf(
			`{"name": "%s/commithash:%s", "digest": {"sha1": "%s"}}, %s`, gitType, gitSHA1Hex, gitSHA1Hex, imageSubject(strings.Repeat("b", 64))))
		_, stderr, err := f.verify(t, policyPath, "-a", build, "--subjects", "sha1:"+gitSHA1Hex, "--oci", ref)
		require.Error(t, err, "the image must be bound; stderr:\n%s", stderr)
		assert.Contains(t, err.Error(), "not bound")
		assert.NotContains(t, stderr, "Verification succeeded")
	})

	t.Run("an empty --oci is refused, not ignored", func(t *testing.T) {
		build := f.collection(t, "build2.dsse.json", "build", []string{gitType}, fmt.Sprintf(
			`{"name": "%s/commithash:%s", "digest": {"sha1": "%s"}}`, gitType, gitSHA1Hex, gitSHA1Hex))
		_, _, err := f.verify(t, policyPath, "-a", build, "--subjects", "sha1:"+gitSHA1Hex, "--oci", "")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "empty reference")
	})

	t.Run("--offline is refused before any registry request", func(t *testing.T) {
		var hits atomic.Int64
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			http.NotFound(w, nil)
		}))
		t.Cleanup(srv.Close)
		ref := strings.TrimPrefix(srv.URL, "http://") + "/app@sha256:" + strings.Repeat("c", 64)
		_, _, err := f.verify(t, policyPath, "--offline", "--oci", ref)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "--offline")
		assert.Zero(t, hits.Load(), "an --offline verify must not reach the registry")
	})

	t.Run("a reference not pinned by digest is refused", func(t *testing.T) {
		ref, _ := pushTestImage(t, true)
		tagged := strings.SplitN(ref, "@", 2)[0] + ":1"
		_, _, err := f.verify(t, policyPath, "--oci", tagged)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not pinned by digest")
	})
}

// The platform's verify door reads no registry, so --oci there is refused
// rather than silently ignored (#8743).
func TestPlatformModeConflictsNamesOCI(t *testing.T) {
	vo := options.VerifyOptions{OCIRef: "registry.example.com/app@sha256:" + strings.Repeat("a", 64)}
	assert.Contains(t, platformModeConflicts(&vo, func(string) bool { return false }), "--oci")
}
