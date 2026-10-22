// jade:ring local

// Copyright 2026 The Aflock Authors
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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	fulciosigner "github.com/aflock-ai/rookery/plugins/signers/fulcio"
	"github.com/sigstore/sigstore/pkg/oauthflow"
	"github.com/stretchr/testify/require"
)

// `cilock sign --human` runs the fulcio signer's interactive OIDC flow, whose
// localhost listener serves a fixed page after the browser login. This drives
// that flow end to end against a fake issuer and a fake browser, then loads the
// callback the way the browser would: the page must be cilock's, not
// sigstore's default "sigstore authentication successful!".
func TestSignHumanCallbackServesCilockPage(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake browser is a shell script")
	}

	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           issuer,
				"authorization_endpoint":           issuer + "/auth",
				"token_endpoint":                   issuer + "/token",
				"jwks_uri":                         issuer + "/keys",
				"code_challenge_methods_supported": []string{"S256"},
			})
		default:
			// The test needs only the callback page; the code exchange fails.
			http.Error(w, "no", http.StatusBadRequest)
		}
	}))
	t.Cleanup(idp.Close)
	issuer = idp.URL

	// The "browser" records the URL it was asked to open.
	bin := t.TempDir()
	opened := filepath.Join(t.TempDir(), "opened")
	script := "#!/bin/sh\nprintf '%s' \"$1\" > '" + opened + ".tmp' && mv '" + opened + ".tmp' '" + opened + "'\n"
	for _, name := range []string{"open", "xdg-open"} {
		require.NoError(t, os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755)) //nolint:gosec // test helper must be executable
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	done := make(chan error, 1)
	go func() {
		_, err := oauthflow.OIDConnect(issuer, "cilock", "", "", fulciosigner.InteractiveTokenGetter())
		done <- err
	}()

	var authURL string
	require.Eventually(t, func() bool {
		b, err := os.ReadFile(opened) //nolint:gosec // test temp file
		authURL = string(b)
		return err == nil && authURL != ""
	}, 10*time.Second, 10*time.Millisecond, "the flow never opened the browser")

	u, err := url.Parse(authURL)
	require.NoError(t, err)
	callback, err := url.Parse(u.Query().Get("redirect_uri"))
	require.NoError(t, err)
	q := callback.Query()
	q.Set("state", u.Query().Get("state"))
	q.Set("code", "test-code")
	callback.RawQuery = q.Encode()

	resp, err := http.Get(callback.String()) //nolint:gosec,noctx // loopback URL built above
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	require.NoError(t, err)

	page := string(body)
	require.Equal(t, auth.HumanSignCallbackHTML(), page, "sign --human callback must serve cilock's page")
	require.Contains(t, page, "<title>CI/lock sign-in complete</title>")
	require.NotContains(t, strings.ToLower(page), "sigstore")

	select {
	case err := <-done:
		require.Error(t, err, "the fake issuer refuses the code exchange")
	case <-time.After(10 * time.Second):
		t.Fatal("interactive flow did not return after the callback")
	}
}
