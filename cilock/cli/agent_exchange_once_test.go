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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// saveCachedAgent stores the agent credential for platform in an isolated
// config and empties the process's exchange cache around the test.
func saveCachedAgent(t *testing.T, platform string) {
	t.Helper()
	isolateAgentConfig(t)
	if dir := os.Getenv("CILOCK_STATE_DIR"); dir != "" {
		require.NoError(t, os.Chmod(dir, 0o700)) // #nosec G302 -- the state dir must be 0700
	}
	auth.ResetAgentExchangeCache()
	t.Cleanup(auth.ResetAgentExchangeCache)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL:       platform,
		TenantID:          "t-1",
		AgentID:           "a-1",
		RefreshCredential: agentTestSecret,
		ExpiresAt:         time.Now().Add(4 * time.Hour),
	}))
}

// One push-metadata attest resolves its signer, re-mints the signing token
// before its certificate request, and reads the admitted head: all three ride
// one credential exchange.
func TestAnAttestExchangesTheAgentCredentialOnce(t *testing.T) {
	var exchanges atomic.Int64
	platform := clockedAgentPlatform(t, time.Now, &exchanges)
	fulcio := newFakeFulcio(t, nil)
	saveCachedAgent(t, platform.URL)

	cmd := &cobra.Command{Use: "attest"}
	o := &options.RunOptions{}
	o.AddFlags(cmd)
	require.NoError(t, cmd.ParseFlags([]string{"--platform-url", platform.URL}))
	o.ResolvePlatformDefaults(cmd)
	require.NoError(t, o.AgentIdentityError())

	tokenFlag := cmd.Flags().Lookup("signer-fulcio-token")
	o.SignerOptions = options.SignerOptions{"fulcio": {func(sp signer.SignerProvider) (signer.SignerProvider, error) {
		fsp, ok := sp.(fulciosigner.FulcioSignerProvider)
		if !ok {
			return nil, fmt.Errorf("not a fulcio signer provider")
		}
		fulciosigner.WithFulcioURL(fulcio.URL)(&fsp)
		fulciosigner.WithToken(tokenFlag.Value.String())(&fsp)
		fulciosigner.WithUseHTTP(true)(&fsp)
		return fsp, nil
	}}}
	signers, err := loadRunSigners(context.Background(), o, onlyFulcio)
	require.NoError(t, err)
	require.Len(t, signers, 1)
	_, err = signers[0].Sign(bytes.NewBufferString("payload"))
	require.NoError(t, err)
	require.Len(t, fulcio.Requests(), 1)

	head, _, err := fetchAdmittedHead(context.Background(), platform.URL, "00000000-0000-4000-8000-0000000000d1", 0)
	require.NoError(t, err)
	require.Nil(t, head, "the fake platform admits no head")
	require.Equal(t, int64(1), exchanges.Load(), "the signer, its signing-time refresh and the head read made more than one exchange")
}

// throttledPlatform answers the exchange and the admitted-head read with one
// 429 each before it answers them.
func throttledPlatform(t *testing.T, exchanges, reads *atomic.Int64) *httptest.Server {
	t.Helper()
	enc := base64.RawURLEncoding.EncodeToString
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/agent/credential-exchange":
			if exchanges.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			payload, _ := json.Marshal(map[string]any{"sub": agentTestSPIFFEID, "exp": time.Now().Add(5 * time.Minute).Unix()})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token":        enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc(payload) + "." + enc([]byte("unverified")),
				"token_type":   "oidc",
				"spiffe_id":    agentTestSPIFFEID,
				"upload_token": "test-upload-bearer",
			})
		case strings.HasPrefix(r.URL.Path, "/api/agent-sessions/"):
			if reads.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			http.NotFound(w, r) // no admitted head yet
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// pushOptions are the run options of the push signer's attest at platform:
// only a push reads the admitted head.
func pushOptions(platform string) options.RunOptions {
	return options.RunOptions{PlatformURL: platform, SessionAction: actionPush}
}

// pushSignerAttestorSet is the push signer's resolved attestor set.
func pushSignerAttestorSet(t *testing.T) []attestation.Attestor {
	t.Helper()
	names := []string{"git", "git-changes", "alps-evidence", "product", "material", "command-run"}
	out := make([]attestation.Attestor, 0, len(names))
	for _, n := range names {
		a, err := attestation.GetAttestor(n)
		require.NoError(t, err, n)
		out = append(out, a)
	}
	require.True(t, isPushSignerSet(out))
	return out
}

// A 429 from the exchange and then from the read, each followed by a 200,
// still produces the checkpoint, after backing off inside the budget.
func TestARateLimitedHeadReadStillCheckpoints(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	var exchanges, reads atomic.Int64
	platform := throttledPlatform(t, &exchanges, &reads)
	saveCachedAgent(t, platform.URL)

	var waits []time.Duration
	prevSleep, prevSigner, prevOut := admittedHeadSleep, sessionSigner, checkpointOut
	t.Cleanup(func() { admittedHeadSleep, sessionSigner, checkpointOut = prevSleep, prevSigner, prevOut })
	admittedHeadSleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return nil }
	sessionSigner = func(options.RunOptions) string { return sessionTestPrincipal }
	var out bytes.Buffer
	checkpointOut = &out

	p := sessionCheckpoint(context.Background(), pushOptions(platform.URL), pushSignerAttestorSet(t))
	require.NotNil(t, p.attestor(), "a 429 then a 200 dropped the checkpoint: %s", out.String())
	p.resolve(collectionWritten)
	require.Empty(t, out.String())
	require.Equal(t, int64(2), exchanges.Load())
	require.Equal(t, int64(2), reads.Load())
	require.Equal(t, []time.Duration{time.Second, time.Second}, waits, "each 429 waits its Retry-After, at least the backoff")
}

// A throttle the budget cannot outlast fails loudly in the command's output.
func TestACheckpointTheBudgetCannotSaveIsReported(t *testing.T) {
	sessionEnv(t, sessionTestPrincipal)
	_, _, err := startHooked(t)
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	saveCachedAgent(t, srv.URL)

	prevSigner, prevOut := sessionSigner, checkpointOut
	t.Cleanup(func() { sessionSigner, checkpointOut = prevSigner, prevOut })
	sessionSigner = func(options.RunOptions) string { return sessionTestPrincipal }
	var out bytes.Buffer
	checkpointOut = &out

	p := sessionCheckpoint(context.Background(), pushOptions(srv.URL), pushSignerAttestorSet(t))
	require.Nil(t, p.attestor())
	require.Contains(t, out.String(), "cilock: agent-session checkpoint failed")
	require.Contains(t, out.String(), "rate-limited")
	require.Contains(t, out.String(), "session.absent")
}
