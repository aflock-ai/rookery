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

// The ALPS-1 platform anchor (docs/design/alps1-ceiling.md, "The platform
// anchor") is the discovery bundle only when it matches the trust-on-first-use
// pin or is pinned now. Every other trust source leaves it empty.

func seedPinnableSession(t *testing.T, platformURL string) {
	t.Helper()
	if err := auth.Save(auth.Credential{
		PlatformURL: platformURL,
		Token:       "stored-session-credential",
		Email:       "alice@acme-corp.com",
		AuthMode:    auth.AuthModeBrowser,
		ExpiresAt:   time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("seed credential: %v", err)
	}
}

func resolveVerifyAnchor(t *testing.T, flags ...string) (*VerifyOptions, error) {
	t.Helper()
	cmd, vo := newVerifyCmd(t)
	if err := cmd.ParseFlags(flags); err != nil {
		t.Fatal(err)
	}
	return vo, vo.ResolvePlatformDefaults(cmd)
}

func TestPlatformAnchorOnlyFromPinnedDiscovery(t *testing.T) {
	t.Run("first use pins, and the pinned bundle is the anchor on every later resolve", func(t *testing.T) {
		isolateCredentialStore(t)
		var served atomic.Value
		served.Store(honestTrustBundlePEM)
		srv := flipDiscoveryStub(t, &served)
		defer srv.Close()
		seedPinnableSession(t, srv.URL)
		for i := 0; i < 2; i++ {
			vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL)
			if err != nil {
				t.Fatalf("resolve %d: %v", i, err)
			}
			if string(vo.PlatformAnchorPEM) != honestTrustBundlePEM {
				t.Fatalf("resolve %d: anchor %q, want the pinned bundle", i, vo.PlatformAnchorPEM)
			}
		}
	})

	t.Run("a bundle that differs from the pin is never the anchor", func(t *testing.T) {
		isolateCredentialStore(t)
		var served atomic.Value
		served.Store(honestTrustBundlePEM)
		srv := flipDiscoveryStub(t, &served)
		defer srv.Close()
		seedPinnableSession(t, srv.URL)
		if _, err := resolveVerifyAnchor(t, "--platform-url", srv.URL); err != nil {
			t.Fatal(err)
		}
		served.Store(attackerTrustBundlePEM)
		vo, _ := resolveVerifyAnchor(t, "--platform-url", srv.URL)
		if len(vo.PlatformAnchorPEM) != 0 {
			t.Fatalf("SECURITY: an unpinned rotated bundle became the ALPS anchor: %q", vo.PlatformAnchorPEM)
		}
	})

	t.Run("operator policy CA roots are never the anchor", func(t *testing.T) {
		isolateCredentialStore(t)
		var served atomic.Value
		served.Store(honestTrustBundlePEM)
		srv := flipDiscoveryStub(t, &served)
		defer srv.Close()
		seedPinnableSession(t, srv.URL)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--policy-ca-roots", "/path/to/my-root.pem")
		if err != nil {
			t.Fatal(err)
		}
		if len(vo.PlatformAnchorPEM) != 0 {
			t.Fatalf("SECURITY: --policy-ca-roots produced an ALPS anchor: %q", vo.PlatformAnchorPEM)
		}
	})

	t.Run("a bundle adopted unpinned under --trust-discovery is never the anchor", func(t *testing.T) {
		isolateCredentialStore(t)
		var served atomic.Value
		served.Store(honestTrustBundlePEM)
		srv := flipDiscoveryStub(t, &served)
		defer srv.Close()
		seedJctlSession(t, srv.URL)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--trust-discovery")
		if err != nil {
			t.Fatal(err)
		}
		if string(vo.PolicyCARootsPEM) != honestTrustBundlePEM {
			t.Fatalf("precondition: --trust-discovery should adopt the bundle for policy trust, got %q", vo.PolicyCARootsPEM)
		}
		if len(vo.PlatformAnchorPEM) != 0 {
			t.Fatalf("SECURITY: an unpinned bundle became the ALPS anchor: %q", vo.PlatformAnchorPEM)
		}
	})

	t.Run("offline has no anchor", func(t *testing.T) {
		isolateCredentialStore(t)
		vo, err := resolveVerifyAnchor(t, "--offline")
		if err != nil {
			t.Fatal(err)
		}
		if len(vo.PlatformAnchorPEM) != 0 {
			t.Fatalf("offline verify produced an ALPS anchor: %q", vo.PlatformAnchorPEM)
		}
	})
}
