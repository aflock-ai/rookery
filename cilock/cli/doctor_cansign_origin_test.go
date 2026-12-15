// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// bearerRecorder is a platform that records every Authorization header it is
// sent and answers the sign-token check with status and body.
type bearerRecorder struct {
	srv     *httptest.Server
	mu      sync.Mutex
	bearers []string
}

func newBearerRecorder(t *testing.T, status int, body string) *bearerRecorder {
	t.Helper()
	b := &bearerRecorder{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.bearers = append(b.bearers, r.Header.Get("Authorization"))
		b.mu.Unlock()
		if r.URL.Path != "/oauth/sign-token/check" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func (b *bearerRecorder) seen() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.bearers...)
}

func saveSession(t *testing.T, platformURL, token string) {
	t.Helper()
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: platformURL, Token: token, AuthMode: auth.AuthModeBrowser,
		TenantName: "acme", ExpiresAt: time.Now().Add(time.Hour),
	}))
}

// seedJctlContext writes a jctl context for url carrying token inline, so the
// jctl read-through is a second place platform A's bearer lives.
func seedJctlContext(t *testing.T, url, token string) {
	t.Helper()
	home, err := os.UserHomeDir()
	require.NoError(t, err)
	dir := filepath.Join(home, ".jctl")
	require.NoError(t, os.MkdirAll(dir, 0o700))
	cfg := "contexts:\n  a:\n    judgeURL: " + url + "\n    token: " + token + "\n    tenant_name: Acme\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfg), 0o600))
}

func localIdentityReport(platformURL string) *DoctorReport {
	r := &DoctorReport{OK: true}
	checkLocalIdentity(r, platformURL, "", platformURL+"/archivista")
	return r
}

// #25123 (2): doctor pointed at platform B asks B's check route with B's own
// bearer or none, never platform A's, wherever A's session is stored. A and B
// differ only in port, the closest two origins can be.
func TestDoctorCanSignNeverSendsAnotherPlatformsBearer(t *testing.T) {
	const tokenA, tokenB = "bearer-of-platform-a", "bearer-of-platform-b"
	for _, tc := range []struct {
		name     string
		bSession bool
		jctlA    bool
	}{
		{"b has no session, a is in the cilock store", false, false},
		{"b has no session, a is in the cilock store and jctl", false, true},
		{"b has its own session", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCLIConfig(t)
			a := newBearerRecorder(t, http.StatusOK, `{"can_sign":true,"email":"a@acme.com","assurance_level":"aal2"}`)
			b := newBearerRecorder(t, http.StatusOK, `{"can_sign":true,"email":"b@acme.com","assurance_level":"aal2"}`)
			saveSession(t, a.srv.URL, tokenA)
			if tc.jctlA {
				seedJctlContext(t, a.srv.URL, tokenA)
			}
			if tc.bSession {
				saveSession(t, b.srv.URL, tokenB)
			}

			r := localIdentityReport(b.srv.URL)

			require.Empty(t, a.seen(), "doctor for platform B must not call platform A")
			for _, got := range b.seen() {
				require.NotContains(t, got, tokenA, "platform A's bearer reached platform B")
			}
			c := findCheck(r, checkNameCanSign)
			if !tc.bSession {
				require.Empty(t, b.seen(), "with no session for B there is nothing to ask B about")
				require.Nil(t, c, "no session for B: no can-sign row")
				return
			}
			require.Equal(t, []string{"Bearer " + tokenB}, b.seen())
			require.NotNil(t, c)
			require.Equal(t, doctorPass, c.Status, c.Detail)
			require.Contains(t, c.Detail, "b@acme.com")
		})
	}
}

// #25123 (1): the check route's 422 for a credential with no creator email is
// the platform refusing, not an unreachable platform: the row is a refusal that
// carries the platform's message and no connectivity hint.
func TestDoctorCanSignReadsAMissingEmail422AsARefusal(t *testing.T) {
	isolateCLIConfig(t)
	const msg = "credential has no associated email identity"
	p := newBearerRecorder(t, http.StatusUnprocessableEntity, msg+"\n")
	saveSession(t, p.srv.URL, "session-token")

	r := localIdentityReport(p.srv.URL)
	c := findCheck(r, checkNameCanSign)
	require.NotNil(t, c)
	require.Equal(t, doctorFail, c.Status)
	require.False(t, r.OK)
	require.True(t, strings.HasPrefix(c.Detail, "the platform refuses this session a signing token: "), c.Detail)
	require.Contains(t, c.Detail, msg)
	require.Empty(t, c.Hint, "a refusal is not a connectivity problem")
}
