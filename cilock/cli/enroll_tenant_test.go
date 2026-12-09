// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #8980: the expected tenant of an enrollment comes from --tenant, else from
// this machine's `cilock login` session. These tests are written from the side
// of a process that read the ceremony URL (another OS user reading the
// opener's argv, a transcript, a log) and holds a real principal it minted in
// its OWN organization.

const (
	enrollPlatform = "https://platform.example.com"
	victimTenant   = "11111111-1111-1111-1111-11111111aaaa"
	forgerTenant   = "33333333-3333-3333-3333-333333333333"
)

func saveLoginSession(t *testing.T, tenantID string) {
	t.Helper()
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: enrollPlatform, Token: "test-only", AuthMode: auth.AuthModeBrowser,
		TenantID: tenantID, TenantName: "Acme", ExpiresAt: time.Now().Add(time.Hour),
	}))
}

// forgerSeal is the forger's own sealer, written from the published wire
// format (P-256 ECDH, HKDF-SHA256 with info cilock/agent-enroll/v1,
// AES-256-GCM with state as AAD): nothing in it comes from this ceremony but
// the two URL parameters.
func forgerSeal(t *testing.T, sealPub, state, credential, tenantID, agentID string) url.Values {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(sealPub)
	require.NoError(t, err)
	peer, err := ecdh.P256().NewPublicKey(raw)
	require.NoError(t, err)
	eph, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	shared, err := eph.ECDH(peer)
	require.NoError(t, err)
	key, err := hkdf.Key(sha256.New, shared, nil, "cilock/agent-enroll/v1", 32)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	nonce := make([]byte, aead.NonceSize())
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	sealed := aead.Seal(nonce, nonce, []byte(credential), []byte(state))
	return url.Values{
		"state":             {state},
		"ephemeral_pub":     {base64.RawURLEncoding.EncodeToString(eph.PublicKey().Bytes())},
		"sealed_credential": {base64.RawURLEncoding.EncodeToString(sealed)},
		"tenant_id":         {tenantID},
		"agent_id":          {agentID},
	}
}

// captureCeremonyURL swaps os.Stdout for a pipe (BrowserEnroll prints its
// invitation there) and returns the first ceremony URL printed on it.
func captureCeremonyURL(t *testing.T) <-chan string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	prev := os.Stdout
	os.Stdout = w
	t.Cleanup(func() {
		os.Stdout = prev
		_ = w.Close()
	})
	urls := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		sent := false
		for sc.Scan() {
			for _, f := range strings.Fields(sc.Text()) {
				if !sent && strings.HasPrefix(f, "http") && strings.Contains(f, "/auth/agent-enroll?") {
					urls <- f
					sent = true
				}
			}
		}
		// Not t.Errorf: this goroutine can outlive the test.
		if err := sc.Err(); err != nil {
			fmt.Fprintln(os.Stderr, "reading the enroll ceremony output:", err)
		}
	}()
	return urls
}

func postCallback(t *testing.T, callback string, form url.Values) int {
	t.Helper()
	resp, err := http.PostForm(callback, form) //nolint:gosec,noctx // loopback callback of this test's own ceremony
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// The whole loopback ceremony runs for real: no --tenant, a login session in
// the victim's organization, BROWSER=none so the full URL is printed (the
// forger's channel). The forger's genuine principal from its own organization
// is refused and nothing is stored; the human's delivery then completes.
func TestEnrollAgentURLReaderCannotDeliverItsOwnTenantsPrincipal(t *testing.T) {
	isolateAgentConfig(t)
	saveLoginSession(t, victimTenant)
	stubEnrollPin(t)
	stubActivation(t, nil)
	pinEnrollEnv(t, map[string]string{}, "darwin")
	t.Setenv("BROWSER", "none")
	urls := captureCeremonyURL(t)

	done := make(chan error, 1)
	go func() {
		cmd := EnrollAgentCmd()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--platform-url", enrollPlatform})
		done <- cmd.Execute()
	}()

	var ceremony string
	select {
	case ceremony = <-urls:
	case err := <-done:
		t.Fatalf("the ceremony ended before printing its URL: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("no ceremony URL printed")
	}
	u, err := url.Parse(ceremony)
	require.NoError(t, err)
	q := u.Query()
	assert.Equal(t, victimTenant, q.Get("tenant"), "the approve page is told the session's organization")
	callback, state, sealPub := q.Get("callback"), q.Get("state"), q.Get("seal_pub")
	require.NotEmpty(t, state)

	forged := forgerSeal(t, sealPub, state, "forger-bearer", forgerTenant, "22222222-2222-2222-2222-222222222222")
	assert.Equal(t, http.StatusForbidden, postCallback(t, callback, forged), "a principal from the forger's organization must be refused")
	pending, err := auth.LookupPendingAgent(enrollPlatform)
	require.NoError(t, err)
	assert.Nil(t, pending, "a refused delivery must store nothing")

	genuine := forgerSeal(t, sealPub, state, "human-bearer", victimTenant, "44444444-4444-4444-4444-444444444444")
	assert.Equal(t, http.StatusOK, postCallback(t, callback, genuine))
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(30 * time.Second):
		t.Fatal("the genuine delivery did not end the ceremony")
	}
}

func TestBindEnrollTenant(t *testing.T) {
	isolateAgentConfig(t)

	var out bytes.Buffer
	got, err := bindEnrollTenant(&out, enrollPlatform, "", false, readSession())
	require.Error(t, err, "no flag and no session: refused, never unbound (#25433)")
	assert.Empty(t, got)
	assert.Contains(t, err.Error(), "--tenant <tenant-uuid>", "the refusal names the flag that fixes it")
	assert.Contains(t, err.Error(), "cilock login --platform-url "+auth.NormalizeURL(enrollPlatform), "and the session that also fixes it, for this platform")
	assert.Empty(t, out.String(), "a refusal prints no binding line")

	saveLoginSession(t, strings.ToUpper(victimTenant))
	out.Reset()
	got, err = bindEnrollTenant(&out, enrollPlatform, "", false, readSession())
	require.NoError(t, err)
	assert.Equal(t, victimTenant, got, "the session's tenant, lower-cased")
	assert.Contains(t, out.String(), "Bound to tenant "+victimTenant+` ("Acme")`)

	got, err = bindEnrollTenant(io.Discard, enrollPlatform, strings.ToUpper(forgerTenant), true, readSession())
	require.NoError(t, err)
	assert.Equal(t, forgerTenant, got, "--tenant beats the session")

	saveLoginSession(t, "acme")
	_, err = bindEnrollTenant(io.Discard, enrollPlatform, "", false, readSession())
	require.Error(t, err, "a session tenant that is not a UUID refuses rather than enrolling unbound")
	assert.Contains(t, err.Error(), "not a tenant UUID")

	saveLoginSession(t, "")
	_, err = bindEnrollTenant(io.Discard, enrollPlatform, "", false, readSession())
	require.Error(t, err, "a session that names no tenant refuses rather than enrolling unbound")

	prev := lookupEnrollSession
	lookupEnrollSession = func(string) (*auth.Credential, error) { return nil, errors.New("store unreadable") }
	t.Cleanup(func() { lookupEnrollSession = prev })
	_, err = bindEnrollTenant(io.Discard, enrollPlatform, "", false, readSession())
	require.Error(t, err, "a session that cannot be read refuses rather than enrolling unbound")
}

// The real lookup, not a stub: a corrupt credential store is "could not read",
// never "no session", and the command stops before any ceremony opens.
func TestEnrollAgentCorruptLoginStoreRefusesBeforeTheCeremony(t *testing.T) {
	isolateAgentConfig(t)
	saveLoginSession(t, victimTenant)
	path, err := auth.StorePath()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("{not json"), 0o600))
	stubEnrollCeremony(t, nil, errors.New("the loopback must not run"))
	stubDeviceCeremony(t, nil, errors.New("the device flow must not run"))

	cmd := EnrollAgentCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--platform-url", enrollPlatform})
	err = cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read this machine's cilock login session")
}

// The session's tenant reaches the device flow too, which refuses a delivery
// from another organization on its own (openDeviceDelivery).
func TestEnrollAgentDeviceFlowCarriesTheSessionTenant(t *testing.T) {
	isolateAgentConfig(t)
	saveLoginSession(t, victimTenant)
	pinEnrollEnv(t, map[string]string{"SSH_CONNECTION": "x"}, "linux")
	params := stubDeviceCeremony(t, &auth.DeviceEnrollResult{
		Cred: &auth.AgentCredential{PlatformURL: enrollPlatform, TenantID: victimTenant, AgentID: "a-1"},
	}, nil)
	stubActivation(t, nil)

	cmd := EnrollAgentCmd()
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs([]string{"--platform-url", enrollPlatform})
	require.NoError(t, cmd.Execute())
	assert.Equal(t, victimTenant, params.Tenant)
}
