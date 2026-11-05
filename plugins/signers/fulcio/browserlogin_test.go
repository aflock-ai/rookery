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

package fulcio

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sigstore/sigstore/pkg/oauthflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	jose "gopkg.in/go-jose/go-jose.v2"
	"gopkg.in/go-jose/go-jose.v2/jwt"
)

// fakeIssuer is an OIDC issuer that hands out an id_token for any code. The
// test's "browser" supplies the nonce it saw in the auth URL.
type fakeIssuer struct {
	*httptest.Server
	key   *rsa.PrivateKey
	mu    sync.Mutex
	nonce string
}

func newFakeIssuer(t *testing.T) *fakeIssuer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	fi := &fakeIssuer{key: key}
	fi.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iss := fi.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           iss,
				"authorization_endpoint":           iss + "/auth",
				"token_endpoint":                   iss + "/token",
				"jwks_uri":                         iss + "/keys",
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k", Algorithm: "RS256", Use: "sig"}}})
		case "/token":
			fi.mu.Lock()
			nonce := fi.nonce
			fi.mu.Unlock()
			sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithHeader("kid", "k"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			now := time.Now()
			raw, err := jwt.Signed(sig).Claims(map[string]any{
				"iss": iss, "aud": "sigstore", "sub": "cole@example.com",
				"email": "cole@example.com", "email_verified": true, "nonce": nonce,
				"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(),
			}).CompactSerialize()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": raw})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fi.Close)
	return fi
}

// callbackFor builds the request the browser makes once the issuer redirects
// back. It runs on the fake browser's goroutine, so it reports with t.Errorf.
func callbackFor(t *testing.T, authURL string, mutate func(url.Values)) string {
	u, err := url.Parse(authURL)
	if err != nil {
		t.Errorf("parse auth URL: %v", err)
		return ""
	}
	cb, err := url.Parse(u.Query().Get("redirect_uri"))
	if err != nil {
		t.Errorf("parse redirect_uri: %v", err)
		return ""
	}
	q := cb.Query()
	q.Set("state", u.Query().Get("state"))
	q.Set("code", "the-code")
	if mutate != nil {
		mutate(q)
	}
	cb.RawQuery = q.Encode()
	return cb.String()
}

func getURL(t *testing.T, u string) (int, string) {
	resp, err := http.Get(u) //nolint:gosec,noctx // loopback URL built by the test
	if err != nil {
		t.Errorf("GET %s: %v", u, err)
		return 0, ""
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Errorf("read %s: %v", u, err)
	}
	return resp.StatusCode, string(b)
}

func runBrowserLogin(t *testing.T, g *BrowserLoginTokenGetter, issuer string) (*oauthflow.OIDCIDToken, error) {
	t.Helper()
	type result struct {
		tok *oauthflow.OIDCIDToken
		err error
	}
	done := make(chan result, 1)
	go func() {
		tok, err := oauthflow.OIDConnect(issuer, "sigstore", "", "", g)
		done <- result{tok, err}
	}()
	select {
	case r := <-done:
		return r.tok, r.err
	case <-time.After(20 * time.Second):
		t.Fatal("the browser login never returned")
		return nil, nil
	}
}

// The platform holds a login for the passkey step-up for 5 minutes; the
// browser login must wait at least as long (sigstore's getter waits 120 s).
func TestHumanBrowserLoginWaitCoversTheIssuersPendingLogin(t *testing.T) {
	assert.Equal(t, 5*time.Minute, HumanBrowserLoginWait)
}

// When nobody finishes the browser sign-in, the run fails with a message that
// says so, and never falls back to sigstore's out-of-band code prompt (whose
// urn: redirect the platform's issuer refuses, so the run hung on stdin).
func TestBrowserLoginTimesOutWithoutTheOutOfBandPrompt(t *testing.T) {
	fi := newFakeIssuer(t)
	var out bytes.Buffer
	g := &BrowserLoginTokenGetter{Wait: 50 * time.Millisecond, Output: &out, openBrowser: func(string) error { return nil }}

	_, err := runBrowserLogin(t, g, fi.URL)
	require.Error(t, err)
	assert.Equal(t, "the browser sign-in was not finished within 50ms; nothing was signed. Run the command again.", err.Error())
	assert.NotContains(t, out.String(), "verification code")
	assert.NotContains(t, out.String(), "urn:ietf:wg:oauth:2.0:oob")
}

// A machine with no browser to open still gets the URL printed and the same
// localhost wait; it never switches to the out-of-band prompt.
func TestBrowserLoginThatCannotOpenABrowserPrintsTheURLAndWaits(t *testing.T) {
	fi := newFakeIssuer(t)
	var out bytes.Buffer
	g := &BrowserLoginTokenGetter{Wait: 50 * time.Millisecond, Output: &out, openBrowser: func(string) error { return errors.New("no display") }}

	_, err := runBrowserLogin(t, g, fi.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not finished within 50ms")
	assert.Contains(t, out.String(), fi.URL+"/auth?")
	assert.NotContains(t, out.String(), "verification code")
}

// --human-signer reaches the issuer as the standard OIDC login_hint, and the
// whole login completes: state, PKCE and nonce all checked.
func TestBrowserLoginSendsTheLoginHintAndCompletes(t *testing.T) {
	fi := newFakeIssuer(t)
	var authURL string
	g := &BrowserLoginTokenGetter{
		Wait:      10 * time.Second,
		HTMLPage:  "<p>done</p>",
		LoginHint: "approver@example.com",
		Output:    io.Discard,
	}
	g.openBrowser = func(u string) error {
		authURL = u
		parsed, err := url.Parse(u)
		if err != nil {
			return err
		}
		fi.mu.Lock()
		fi.nonce = parsed.Query().Get("nonce")
		fi.mu.Unlock()
		go func() {
			// A forged callback with the wrong state is refused and does not
			// end the wait; the real one that follows completes the login.
			status, _ := getURL(t, callbackFor(t, u, func(q url.Values) { q.Set("state", "forged") }))
			assert.Equal(t, http.StatusBadRequest, status)
			status, page := getURL(t, callbackFor(t, u, nil))
			assert.Equal(t, http.StatusOK, status)
			assert.Equal(t, "<p>done</p>", page)
		}()
		return nil
	}

	tok, err := runBrowserLogin(t, g, fi.URL)
	require.NoError(t, err)
	assert.Equal(t, "cole@example.com", tok.Subject)
	q, err := url.Parse(authURL)
	require.NoError(t, err)
	assert.Equal(t, "approver@example.com", q.Query().Get("login_hint"))
	assert.Equal(t, "S256", q.Query().Get("code_challenge_method"))
	assert.True(t, strings.HasPrefix(q.Query().Get("redirect_uri"), "http://localhost:"))
}

// No hint, no parameter: an empty login_hint is not sent.
func TestBrowserLoginWithoutAHintSendsNone(t *testing.T) {
	fi := newFakeIssuer(t)
	var authURL string
	g := &BrowserLoginTokenGetter{Wait: 50 * time.Millisecond, Output: io.Discard, openBrowser: func(u string) error { authURL = u; return nil }}
	_, _ = runBrowserLogin(t, g, fi.URL)
	q, err := url.Parse(authURL)
	require.NoError(t, err)
	_, present := q.Query()["login_hint"]
	assert.False(t, present)
}

// --signer-fulcio-oidc-redirect-url documents http://localhost:0/auth/callback
// as its default. Port 0 asks for an ephemeral port, so the redirect the issuer
// is sent must carry the port actually bound, or the callback never arrives.
func TestBrowserLoginExplicitPortZeroRedirectAdvertisesTheBoundPort(t *testing.T) {
	fi := newFakeIssuer(t)
	g := &BrowserLoginTokenGetter{Wait: 10 * time.Second, HTMLPage: "ok", Output: io.Discard}
	var redirect string
	g.openBrowser = func(u string) error {
		parsed, err := url.Parse(u)
		if err != nil {
			return err
		}
		redirect = parsed.Query().Get("redirect_uri")
		fi.mu.Lock()
		fi.nonce = parsed.Query().Get("nonce")
		fi.mu.Unlock()
		go getURL(t, callbackFor(t, u, nil))
		return nil
	}
	done := make(chan struct{})
	var tok *oauthflow.OIDCIDToken
	var err error
	go func() {
		defer close(done)
		tok, err = oauthflow.OIDConnect(fi.URL, "sigstore", "", "http://localhost:0/auth/callback", g)
	}()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("the browser login never returned")
	}
	require.NoError(t, err)
	assert.Equal(t, "cole@example.com", tok.Subject)
	ru, err := url.Parse(redirect)
	require.NoError(t, err)
	assert.Equal(t, "localhost", ru.Hostname())
	assert.NotEqual(t, "0", ru.Port())
	assert.Equal(t, "/auth/callback", ru.Path)
}

// The issuer's own refusal (error=...) ends the wait with that reason.
func TestBrowserLoginReportsTheIssuersError(t *testing.T) {
	fi := newFakeIssuer(t)
	g := &BrowserLoginTokenGetter{Wait: 10 * time.Second, Output: io.Discard}
	g.openBrowser = func(u string) error {
		go getURL(t, callbackFor(t, u, func(q url.Values) {
			q.Del("code")
			q.Set("error", "access_denied")
			q.Set("error_description", "step-up refused")
		}))
		return nil
	}
	_, err := runBrowserLogin(t, g, fi.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "access_denied")
	assert.Contains(t, err.Error(), "step-up refused")
}

// Only a provider with a browser wait uses this getter; every other
// interactive caller keeps sigstore's (and its defaults), plus the hint.
func TestInteractiveTokenGetterSelection(t *testing.T) {
	g, ok := FulcioSignerProvider{OidcBrowserWait: time.Minute, OidcLoginHint: "a@example.com"}.interactiveTokenGetter().(*BrowserLoginTokenGetter)
	require.True(t, ok)
	assert.Equal(t, time.Minute, g.Wait)
	assert.Equal(t, "a@example.com", g.LoginHint)

	_, ok = FulcioSignerProvider{}.interactiveTokenGetter().(*BrowserLoginTokenGetter)
	assert.False(t, ok, "without a browser wait the sigstore flow is unchanged")

	sg, ok := FulcioSignerProvider{OidcLoginHint: "a@example.com"}.interactiveTokenGetter().(*oauthflow.InteractiveIDTokenGetter)
	require.True(t, ok)
	assert.Len(t, sg.ExtraAuthURLParams, 1, "the hint rides sigstore's ExtraAuthURLParams")
}
