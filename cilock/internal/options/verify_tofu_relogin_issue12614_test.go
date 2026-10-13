// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// loginAs writes the credential a fresh `cilock login` builds: a new token and
// no TrustBundleSPKI, because the login flow never sees the pin.
func loginAs(t *testing.T, platformURL, token string) {
	t.Helper()
	if err := auth.Save(auth.Credential{
		PlatformURL: platformURL,
		Token:       token,
		Email:       "alice@acme-corp.com",
		AuthMode:    auth.AuthModeBrowser,
		ExpiresAt:   time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("login: %v", err)
	}
}

func resolveVerify(t *testing.T, platformURL string) (*VerifyOptions, error) {
	t.Helper()
	cmd, vo := newVerifyCmd(t)
	if err := cmd.ParseFlags([]string{"--platform-url", platformURL}); err != nil {
		t.Fatal(err)
	}
	return vo, vo.ResolvePlatformDefaults(cmd)
}

// TestSecurity_Issue12614_ReloginKeepsDiscoveryPin: the GHSA #5988 pin must
// survive a re-login. The attacker controls what the platform host serves
// after the operator's first verify; the operator re-logs in (daily, or every
// ephemeral CI job). Before the fix, the login's Save replaced the whole entry,
// dropping the pin, and the next verify silently adopted the attacker bundle.
// The shared (platformauth) backend's carry-forward is covered in package auth,
// which can re-arm that backend's one-shot migration.
func TestSecurity_Issue12614_ReloginKeepsDiscoveryPin(t *testing.T) {
	isolateCredentialStore(t)

	var served atomic.Value
	served.Store(honestTrustBundlePEM)
	srv := flipDiscoveryStub(t, &served)
	defer srv.Close()

	loginAs(t, srv.URL, "first-session")
	if _, err := resolveVerify(t, srv.URL); err != nil {
		t.Fatalf("first verify pins the honest bundle: %v", err)
	}

	// Re-login, unchanged bundle: no new prompt or refusal.
	loginAs(t, srv.URL, "second-session")
	vo, err := resolveVerify(t, srv.URL)
	if err != nil {
		t.Fatalf("verify after re-login with an unchanged bundle must succeed: %v", err)
	}
	if string(vo.PolicyCARootsPEM) != honestTrustBundlePEM {
		t.Fatalf("verify after re-login should keep trusting the pinned bundle, got %q", vo.PolicyCARootsPEM)
	}

	// Re-login, then the host serves a different bundle.
	loginAs(t, srv.URL, "third-session")
	served.Store(attackerTrustBundlePEM)
	vo, err = resolveVerify(t, srv.URL)
	if string(vo.PolicyCARootsPEM) == attackerTrustBundlePEM {
		t.Fatal("SECURITY: re-login reset the TOFU pin; the changed bundle was silently adopted (#12614)")
	}
	if err == nil {
		t.Fatal("SECURITY: a changed bundle after re-login must be refused (#12614); got nil")
	}
}
