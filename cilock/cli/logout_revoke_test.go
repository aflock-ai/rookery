// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock logout` ends the session on the platform too, as `jctl auth logout`
// does: it asks the platform to revoke the token cilock stored, then forgets it.

// stubSelfRevoke replaces the platform call for tests that are about the
// local store, recording each call.
func stubSelfRevoke(t *testing.T, answer error) *[]string {
	t.Helper()
	var calls []string
	was := selfRevoke
	selfRevoke = func(url, token string) error { calls = append(calls, url+" "+token); return answer }
	t.Cleanup(func() { selfRevoke = was })
	return &calls
}

func runLogout(t *testing.T, url string) (string, error) {
	t.Helper()
	cmd := LogoutCmd()
	cmd.SetArgs([]string{"--platform-url", url})
	var out bytes.Buffer
	cmd.SetOut(&out)
	err := cmd.Execute()
	return out.String(), err
}

func TestLogoutRevokesCilocksTokenOnThePlatform(t *testing.T) {
	isolateCLIConfig(t)
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"id":"c-1","revoked":true}`))
	}))
	t.Cleanup(srv.Close)
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: srv.URL, Token: "cilock-jwt", AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour)}))

	out, err := runLogout(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, []string{"POST /api/credential/self/revoke Bearer cilock-jwt"}, seen)
	assert.Contains(t, out, "revoked")
	gone, _ := auth.Resolve(srv.URL, auth.ForBearer)
	assert.Nil(t, gone)
}

// The local copy goes whatever the platform says; a failed revoke is a
// failure, since the token stays valid until it expires.
func TestLogoutThatCouldNotRevokeSaysSoAndStillForgets(t *testing.T) {
	isolateCLIConfig(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: srv.URL, Token: "cilock-jwt", AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour)}))

	_, err := runLogout(t, srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "did not confirm")
	gone, _ := auth.Resolve(srv.URL, auth.ForBearer)
	assert.Nil(t, gone, "the local token is removed either way")
}

// Nothing but the route's own answer confirms a revoke: a proxy's 401 or a
// login page's 200 leaves the token live, so logout says so and fails.
func TestLogoutNeedsTheRouteToConfirm(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"proxy 401": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
		"html 200":  func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>sign in</html>")) },
		"revoked false": func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"revoked":false}`))
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolateCLIConfig(t)
			srv := httptest.NewServer(h)
			t.Cleanup(srv.Close)
			require.NoError(t, auth.Save(auth.Credential{PlatformURL: srv.URL, Token: "cilock-jwt", AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour)}))

			_, err := runLogout(t, srv.URL)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "did not confirm")
		})
	}
}

// This machine's clock does not decide the token is dead: a token that looks
// expired here but that the platform still accepts is revoked, and a 401 is
// never confirmation (a proxy answers one too), whatever the expiry says.
func TestLogoutDoesNotTrustThisClock(t *testing.T) {
	isolateCLIConfig(t)
	var calls int
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"revoked":true}`))
		}
	}))
	t.Cleanup(srv.Close)
	save := func(exp time.Time) {
		require.NoError(t, auth.Save(auth.Credential{PlatformURL: srv.URL, Token: "cilock-jwt", AuthMode: auth.AuthModeBrowser, ExpiresAt: exp}))
	}

	save(time.Now().Add(-time.Minute))
	out, err := runLogout(t, srv.URL)
	require.NoError(t, err)
	assert.Equal(t, 1, calls, "an expired-looking token is still sent")
	assert.Contains(t, out, "revoked")

	status = http.StatusUnauthorized
	for _, exp := range []time.Time{time.Now().Add(-time.Minute), time.Now().Add(time.Hour)} {
		save(exp)
		_, err = runLogout(t, srv.URL)
		require.Error(t, err, "a 401 is unconfirmed")
	}
}

// A platform older than the route answers 404: logout does what it always
// did, says the token stays valid, and does not fail a scripted logout.
func TestLogoutOnAnOlderPlatformWarnsAndSucceeds(t *testing.T) {
	isolateCLIConfig(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: srv.URL, Token: "cilock-jwt", AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour)}))

	out, err := runLogout(t, srv.URL)
	require.NoError(t, err)
	assert.Contains(t, out, "stays valid")
	gone, _ := auth.Resolve(srv.URL, auth.ForBearer)
	assert.Nil(t, gone)
}

// cilock revokes only the token it stored: a jctl session it can read but
// never writes is jctl's to end.
func TestLogoutNeverRevokesJctlsToken(t *testing.T) {
	isolateCLIConfig(t)
	const url = "https://p.example.com"
	seedJctlSessionCLI(t, url)
	calls := stubSelfRevoke(t, nil)

	_, err := runLogout(t, url)
	require.NoError(t, err)
	assert.Empty(t, *calls)
}
