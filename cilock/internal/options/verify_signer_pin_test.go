// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The platform signer pin (docs/design/planned/verify-explicit-signer-pin.md):
// the pinned (SAN, issuer) is the comparand, discovery's platform_signer must
// equal it byte for byte, and a login session never overrides it.

const (
	signerSAN    = "signer@platform.example.com"
	signerIssuer = "https://platform.example.com/fulcio/oidc"
)

// noSignerDiscoveryStub serves bundle with no platform_signer at all.
func noSignerDiscoveryStub(t *testing.T, bundle string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/judge-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signing": map[string]any{"trust_bundle_pem": bundle}})
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func pinFlags(url, rootDigest string) []string {
	return []string{"--platform-url", url, "--platform-anchor-sha256", rootDigest,
		"--platform-signer-san", signerSAN, "--platform-signer-issuer", signerIssuer}
}

// signerRefused: an error naming want, and no signer adopted.
func signerRefused(t *testing.T, vo *VerifyOptions, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("SECURITY: a signer pin discovery does not match was accepted, signer %+v", vo.PlatformSigner)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal %q does not name %q", err, want)
	}
	if vo.PlatformSigner.SAN != "" || vo.PlatformSigner.Issuer != "" || vo.PlatformSignerSource == AnchorSourceExplicitPin {
		t.Fatalf("SECURITY: a refused signer pin still set signer %+v (source %q)", vo.PlatformSigner, vo.PlatformSignerSource)
	}
}

// TestPlatformSignerPinMismatch: discovery's platform_signer must equal the
// pin in both fields, byte for byte, or verify refuses naming the field. No
// trimming, case-folding or prefix match.
func TestPlatformSignerPinMismatch(t *testing.T) {
	root := newTestCert(t, "TestifySec Platform Root CA", nil)
	for _, c := range []struct {
		name, san, issuer, field string
	}{
		{"SAN differs by one byte", "signer@platform.example.con", signerIssuer, "SAN"},
		{"SAN differs in case", "Signer@platform.example.com", signerIssuer, "SAN"},
		{"SAN with a trailing dot", signerSAN + ".", signerIssuer, "SAN"},
		{"SAN is a prefix of the pin", "signer@platform", signerIssuer, "SAN"},
		{"issuer with a trailing slash", signerSAN, signerIssuer + "/", "issuer"},
		{"issuer over http", signerSAN, "http://platform.example.com/fulcio/oidc", "issuer"},
		{"issuer differs in case", signerSAN, "https://Platform.example.com/fulcio/oidc", "issuer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			isolateCredentialStore(t)
			url := anchorDiscoveryStubSigner(t, root.pem, c.san, c.issuer).URL
			vo, err := resolveVerifyAnchor(t, pinFlags(url, root.digest())...)
			signerRefused(t, vo, err, c.field)
		})
	}
	t.Run("discovery publishes no platform_signer", func(t *testing.T) {
		isolateCredentialStore(t)
		url := noSignerDiscoveryStub(t, root.pem)
		vo, err := resolveVerifyAnchor(t, pinFlags(url, root.digest())...)
		signerRefused(t, vo, err, "platform_signer")
	})
	t.Run("an exact match is the comparand, source explicit-pin", func(t *testing.T) {
		isolateCredentialStore(t)
		url := anchorDiscoveryStubSigner(t, root.pem, signerSAN, signerIssuer).URL
		vo, err := resolveVerifyAnchor(t, pinFlags(url, root.digest())...)
		if err != nil {
			t.Fatal(err)
		}
		if vo.PlatformSigner.SAN != signerSAN || vo.PlatformSigner.Issuer != signerIssuer || vo.PlatformSignerSource != AnchorSourceExplicitPin {
			t.Fatalf("signer %+v (source %q), want the pinned pair from explicit-pin", vo.PlatformSigner, vo.PlatformSignerSource)
		}
	})
}

// TestSignerPinBeatsSessionSigner: with a login session as well, the pinned
// pair is the comparand and the session's signer must equal it, or verify
// refuses naming the field. The session never replaces the pin.
func TestSignerPinBeatsSessionSigner(t *testing.T) {
	root := newTestCert(t, "TestifySec Platform Root CA", nil)
	t.Run("session signer equals the pin", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStubSigner(t, root.pem, signerSAN, signerIssuer)
		seedPinnableSession(t, srv.URL)
		vo, err := resolveVerifyAnchor(t, pinFlags(srv.URL, root.digest())...)
		if err != nil {
			t.Fatal(err)
		}
		if vo.PlatformSigner.SAN != signerSAN || vo.PlatformSigner.Issuer != signerIssuer || vo.PlatformSignerSource != AnchorSourceExplicitPin {
			t.Fatalf("signer %+v (source %q), want the pinned pair, source explicit-pin", vo.PlatformSigner, vo.PlatformSignerSource)
		}
	})
	for _, c := range []struct {
		name, san, issuer, field string
	}{
		{"session signer differs in SAN", "other@platform.example.com", signerIssuer, "SAN"},
		{"session signer differs in issuer", signerSAN, "https://other.example.com/fulcio/oidc", "issuer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			isolateCredentialStore(t)
			srv := anchorDiscoveryStubSigner(t, root.pem, c.san, c.issuer)
			seedPinnableSession(t, srv.URL)
			vo, err := resolveVerifyAnchor(t, pinFlags(srv.URL, root.digest())...)
			signerRefused(t, vo, err, c.field)
		})
	}
	t.Run("session whose discovery omits platform_signer", func(t *testing.T) {
		isolateCredentialStore(t)
		url := noSignerDiscoveryStub(t, root.pem)
		seedPinnableSession(t, url)
		vo, err := resolveVerifyAnchor(t, pinFlags(url, root.digest())...)
		signerRefused(t, vo, err, "platform_signer")
	})
}
