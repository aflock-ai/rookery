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
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/signer"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock attest` signs AFTER its attestors run, exactly as `cilock run` signs
// after its wrapped command, and the cred-leak attestor alone took 404s on a
// mint worker (gov-16962, 2026-11-07). The platform's agent signing token
// lives 5 minutes (subtrees/fulcio/pkg/oidcserver idTokenTTL), so attest has
// to re-exchange it at signing time just as run does. It did not: attest
// called loadSigners without the refresher, the agent token was treated as a
// static --signer-fulcio-token, and a mint that passed every suite failed with
// "refusing to request a signing certificate after the wrapped command".

// clockedAgentPlatform answers the credential exchange with a 5-minute token
// whose exp is read off the test's clock, and counts the exchanges.
func clockedAgentPlatform(t *testing.T, now func() time.Time, exchanges *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/credential-exchange" {
			http.NotFound(w, r)
			return
		}
		exchanges.Add(1)
		payload, _ := json.Marshal(map[string]any{"sub": agentTestSPIFFEID, "exp": now().Add(5 * time.Minute).Unix()})
		enc := base64.RawURLEncoding.EncodeToString
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{
			"token":        enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." + enc(payload) + "." + enc([]byte("unverified")),
			"token_type":   "oidc",
			"spiffe_id":    agentTestSPIFFEID,
			"upload_token": "test-upload-bearer",
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestAttestReexchangesTheAgentTokenWhenAttestorsOutliveIt(t *testing.T) {
	isolateAgentConfig(t)
	start := time.Now()
	var mu sync.Mutex
	clock := start
	now := func() time.Time { mu.Lock(); defer mu.Unlock(); return clock }
	// The process's exchange cache reads the same clock, so the token it
	// holds runs out when the signer's does.
	prevNow := auth.ExchangeNow
	auth.ExchangeNow = now
	auth.ResetAgentExchangeCache()
	t.Cleanup(func() { auth.ExchangeNow = prevNow; auth.ResetAgentExchangeCache() })

	var exchanges atomic.Int64
	platform := clockedAgentPlatform(t, now, &exchanges)
	fulcio := newFakeFulcio(t, nil)
	require.NoError(t, auth.SaveAgent(auth.AgentCredential{
		PlatformURL:       platform.URL,
		TenantID:          "t-1",
		AgentID:           "a-1",
		RefreshCredential: agentTestSecret,
		ExpiresAt:         start.Add(4 * time.Hour),
	}))

	// attest's own option set, resolved the way AttestCmd resolves it.
	cmd := &cobra.Command{Use: "attest"}
	o := &options.RunOptions{}
	o.AddFlags(cmd)
	require.NoError(t, cmd.ParseFlags([]string{"--platform-url", platform.URL}))
	o.ResolvePlatformDefaults(cmd)
	require.NoError(t, o.AgentIdentityError())
	require.Equal(t, int64(1), exchanges.Load(), "one exchange before the attestors run")

	// Point the provider at the fake CA, reading --signer-fulcio-token LIVE
	// at provider construction, as the real flag setters do.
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

	signers, err := loadRunSigners(context.Background(), o, onlyFulcio, withFulcioClock(now))
	require.NoError(t, err, "the token is live before the attestors run")
	require.Len(t, signers, 1)

	// The cred-leak attestor runs for 7 minutes; the 5-minute token is dead.
	mu.Lock()
	clock = start.Add(7 * time.Minute)
	mu.Unlock()

	_, err = signers[0].Sign(bytes.NewBufferString("payload"))
	require.NoError(t, err, "attest must re-exchange the agent token at signing, not refuse it as static")
	assert.Equal(t, int64(2), exchanges.Load(), "exactly one re-exchange, at signing time")
	assert.Len(t, fulcio.Requests(), 1, "the fresh token bought the certificate")
}

// Every command that resolves RunOptions signs after its attestors and so
// owes the refresher; loadRunSigners is the one place that passes it. This
// sweep fails when a RunOptions-backed command calls loadSigners directly,
// which is how attest lost it.
func TestRunOptionsCommandsLoadSignersThroughLoadRunSigners(t *testing.T) {
	// Callers whose options are NOT RunOptions: they wrap nothing and sign in
	// the same window that minted their token (see options/sign.go).
	allowed := map[string]bool{
		"keyloader.go:loadRunSigners": true,
		"sign.go":                     true,
		// doctor's trust-pool row signs one probe at once and never loads
		// keyless Fulcio (doctor_trust.go checkLocalTrustPool).
		"doctor_trust.go:checkLocalTrustPool": true,
		"verify.go":                           true,
		"verify_slsa_level.go":                true,
	}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	var offenders []string
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f) //nolint:gosec // this package's own source
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, f, src, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "loadSigners" {
					if !allowed[f] && !allowed[f+":"+fn.Name.Name] {
						offenders = append(offenders, fmt.Sprintf("%s:%s (%s)", f, fn.Name.Name, fset.Position(call.Pos())))
					}
				}
				return true
			})
		}
	}
	sort.Strings(offenders)
	assert.Empty(t, offenders, "these call loadSigners directly; a RunOptions command must use loadRunSigners so its keyless token is re-minted at signing")
}
