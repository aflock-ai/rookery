// jade:ring local

// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package options

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// An explicit platform anchor (docs/design/planned/verify-explicit-platform-anchor.md):
// the operator pins the platform ROOT by its DER SHA-256, verify fetches
// discovery and anchors only on an exact match. Every other outcome is an
// error, never "unanchored".

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
}

func newTestCert(t *testing.T, cn string, parent *testCert) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return testCert{cert: c, key: key, pem: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
}

func (c testCert) digest() string {
	sum := sha256.Sum256(c.cert.Raw)
	return hex.EncodeToString(sum[:])
}

// anchorDiscoveryStub serves a discovery document whose trust bundle is
// bundle (omitted when empty) with a platform signer beside it.
func anchorDiscoveryStub(t *testing.T, bundle string) *httptest.Server {
	t.Helper()
	return anchorDiscoveryStubSigner(t, bundle, "signer@platform.example.com", "https://platform.example.com/fulcio/oidc")
}

func anchorDiscoveryStubSigner(t *testing.T, bundle, san, issuer string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/judge-configuration" {
			http.NotFound(w, r)
			return
		}
		signing := map[string]any{
			"fulcio_oidc_issuer": "https://platform.example.com/fulcio/oidc",
			"platform_signer":    map[string]any{"san": san, "issuer": issuer},
		}
		if bundle != "" {
			signing["trust_bundle_pem"] = bundle
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"archivista_url": r.Host, "signing": signing})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeTemp(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExplicitPlatformAnchor(t *testing.T) {
	root := newTestCert(t, "TestifySec Platform Root CA", nil)
	inter := newTestCert(t, "TestifySec Platform Fulcio CA", &root)
	other := newTestCert(t, "Attacker Root CA", nil)
	bundle := inter.pem + root.pem

	accepted := func(t *testing.T, vo *VerifyOptions, err error, want testCert) {
		t.Helper()
		if err != nil {
			t.Fatalf("resolve: %v", err)
		}
		if string(vo.PlatformAnchorPEM) != want.pem {
			t.Fatalf("anchor %q, want exactly the pinned root", vo.PlatformAnchorPEM)
		}
		if vo.PlatformAnchorSource != AnchorSourceExplicitPin {
			t.Fatalf("anchor source %q, want %q", vo.PlatformAnchorSource, AnchorSourceExplicitPin)
		}
	}
	noSigner := func(t *testing.T, vo *VerifyOptions) {
		t.Helper()
		if vo.PlatformSigner.SAN != "" || vo.PlatformSigner.Issuer != "" {
			t.Fatalf("SECURITY: the explicit pin adopted discovery's unauthenticated platform signer %+v", vo.PlatformSigner)
		}
	}
	refused := func(t *testing.T, vo *VerifyOptions, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("SECURITY: resolve accepted a pin it cannot honour; it must be an error, never unanchored")
		}
		if len(vo.PlatformAnchorPEM) != 0 || vo.PlatformAnchorSource == AnchorSourceExplicitPin {
			t.Fatalf("SECURITY: a refused pin still produced an anchor %q (source %q)", vo.PlatformAnchorPEM, vo.PlatformAnchorSource)
		}
	}

	t.Run("matching digest, no session, anchors the pinned root only", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, bundle)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor-sha256", root.digest())
		accepted(t, vo, err, root)
		noSigner(t, vo)
	})

	t.Run("the genuine root beside an altered platform signer: anchored, signer not adopted", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStubSigner(t, bundle, "attacker@evil.example", "https://platform.example.com/fulcio/oidc")
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor-sha256", root.digest())
		accepted(t, vo, err, root)
		noSigner(t, vo)
	})

	t.Run("matching root PEM file, no session", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, bundle)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor", writeTemp(t, root.pem))
		accepted(t, vo, err, root)
		noSigner(t, vo)
	})

	t.Run("a bundle with two roots anchors only the pinned one", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, root.pem+other.pem)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor-sha256", other.digest())
		accepted(t, vo, err, other)
	})

	t.Run("with a login session the pin still decides, and names only the root", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, bundle)
		seedPinnableSession(t, srv.URL)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor-sha256", root.digest())
		accepted(t, vo, err, root)
		if string(vo.PolicyCARootsPEM) != bundle {
			t.Fatalf("policy-signer trust changed: %q, want the session's discovery bundle as today", vo.PolicyCARootsPEM)
		}
		if vo.PlatformSigner.SAN != "signer@platform.example.com" {
			t.Fatalf("platform signer %+v, want the session's, exactly as without the pin", vo.PlatformSigner)
		}
	})

	t.Run("with --policy-ca-roots the pin anchors and the operator roots stay policy trust only", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, bundle)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor-sha256", root.digest(),
			"--policy-ca-roots", "/path/to/my-root.pem")
		accepted(t, vo, err, root)
		if len(vo.PolicyCARootsPEM) != 0 {
			t.Fatalf("the pin adopted discovery as policy trust over --policy-ca-roots: %q", vo.PolicyCARootsPEM)
		}
	})

	// Every case below is a pin verify cannot honour: an error, and no anchor.
	gone := httptest.NewServer(http.NotFoundHandler())
	goneURL := gone.URL
	gone.Close()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(failing.Close)
	evil := newTestCert(t, "TestifySec Platform Root CA", nil) // same name, different key
	platform := anchorDiscoveryStub(t, bundle).URL
	for _, c := range []struct {
		name  string
		flags []string
	}{
		{"a digest that is not the platform root", []string{"--platform-url", platform, "--platform-anchor-sha256", other.digest()}},
		{"a substituted bundle: valid, but a different root", []string{"--platform-url", anchorDiscoveryStub(t, inter.pem+evil.pem).URL, "--platform-anchor-sha256", root.digest()}},
		{"the right root, the URL of a different platform", []string{"--platform-url", anchorDiscoveryStub(t, other.pem).URL, "--platform-anchor-sha256", root.digest()}},
		{"the digest of the intermediate is not a root", []string{"--platform-url", platform, "--platform-anchor-sha256", inter.digest()}},
		{"discovery serves no trust bundle", []string{"--platform-url", anchorDiscoveryStub(t, "").URL, "--platform-anchor-sha256", root.digest()}},
		{"discovery unreachable", []string{"--platform-url", goneURL, "--platform-anchor-sha256", root.digest()}},
		{"discovery answers non-200", []string{"--platform-url", failing.URL, "--platform-anchor-sha256", root.digest()}},
		{"a pin with --offline", []string{"--offline", "--platform-anchor-sha256", root.digest()}},
		{"a pin with an empty --platform-url", []string{"--platform-url", "", "--platform-anchor", writeTemp(t, root.pem)}},
		{"both pin flags", []string{"--platform-url", platform, "--platform-anchor-sha256", root.digest(), "--platform-anchor", writeTemp(t, root.pem)}},
		// A pin flag that was GIVEN is a pin, whatever its value: an unset
		// shell variable must not turn into an unanchored verify.
		{"an explicitly empty digest", []string{"--platform-url", platform, "--platform-anchor-sha256="}},
		{"an explicitly empty path", []string{"--platform-url", platform, "--platform-anchor="}},
		{"an empty digest beside a valid path", []string{"--platform-url", platform, "--platform-anchor-sha256=", "--platform-anchor", writeTemp(t, root.pem)}},
		{"an empty path beside a valid digest", []string{"--platform-url", platform, "--platform-anchor=", "--platform-anchor-sha256", root.digest()}},
		{"an explicitly empty digest, offline", []string{"--offline", "--platform-anchor-sha256="}},
		{"a whitespace-only digest", []string{"--platform-url", platform, "--platform-anchor-sha256", "   "}},
		{"a whitespace-only path", []string{"--platform-url", platform, "--platform-anchor", "   "}},
	} {
		t.Run(c.name, func(t *testing.T) {
			isolateCredentialStore(t)
			vo, err := resolveVerifyAnchor(t, c.flags...)
			refused(t, vo, err)
		})
	}
	t.Run("no pin and no session keeps today's behaviour", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, bundle)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if len(vo.PlatformAnchorPEM) != 0 || vo.PlatformAnchorSource != "" {
			t.Fatalf("a sessionless verify with no pin got an anchor %q (source %q)", vo.PlatformAnchorPEM, vo.PlatformAnchorSource)
		}
	})

	t.Run("a login session alone reports its source", func(t *testing.T) {
		isolateCredentialStore(t)
		srv := anchorDiscoveryStub(t, bundle)
		seedPinnableSession(t, srv.URL)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if vo.PlatformAnchorSource != AnchorSourceLoginSession || string(vo.PlatformAnchorPEM) != bundle {
			t.Fatalf("session anchor %q (source %q), want the pinned bundle from the login session", vo.PlatformAnchorPEM, vo.PlatformAnchorSource)
		}
	})
}

// TestExplicitPlatformAnchorDigestFormat: exactly 64 lower-case hex
// characters. Every other spelling is refused before any fetch.
func TestExplicitPlatformAnchorDigestFormat(t *testing.T) {
	root := newTestCert(t, "root", nil)
	d := root.digest()
	srv := anchorDiscoveryStub(t, root.pem)
	bad := map[string]string{
		"upper case":      strings.ToUpper(d),
		"sha256: prefix":  "sha256:" + d,
		"too short":       d[:63],
		"too long":        d + "0",
		"not hex":         "g" + d[1:],
		"surrounding ws":  " " + d,
		"empty-ish colon": ":",
	}
	for name, v := range bad {
		t.Run(name, func(t *testing.T) {
			isolateCredentialStore(t)
			vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor-sha256", v)
			if err == nil || len(vo.PlatformAnchorPEM) != 0 {
				t.Fatalf("digest %q accepted (err %v, anchor %q)", v, err, vo.PlatformAnchorPEM)
			}
		})
	}
}

// TestExplicitPlatformAnchorFile: the file is one root certificate and
// nothing else.
func TestExplicitPlatformAnchorFile(t *testing.T) {
	root := newTestCert(t, "root", nil)
	inter := newTestCert(t, "inter", &root)
	other := newTestCert(t, "other", nil)
	srv := anchorDiscoveryStub(t, inter.pem+root.pem)
	keyDER, err := x509.MarshalECPrivateKey(root.key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	bad := map[string]string{
		"root then an extra certificate": root.pem + other.pem,
		"extra certificate then root":    other.pem + root.pem,
		"root and its intermediate":      root.pem + inter.pem,
		"the intermediate alone":         inter.pem,
		"trailing junk":                  root.pem + "junk\n",
		"leading junk":                   "junk\n" + root.pem,
		"a private key":                  keyPEM,
		"root then a private key":        root.pem + keyPEM,
		"empty":                          "",
		"not PEM":                        "hello",
		"unparseable certificate":        "-----BEGIN CERTIFICATE-----\nMIIX\n-----END CERTIFICATE-----\n",
		"certificate with PEM headers":   strings.Replace(root.pem, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nProc-Type: 4,ENCRYPTED\n\n", 1),
		// pem.Decode skips a malformed block and returns the next good one, so
		// each of these used to parse as "one valid root" (Codex on #15059).
		"a malformed CERTIFICATE block, then the root": "-----BEGIN CERTIFICATE-----\n!!not base64!!\n-----END CERTIFICATE-----\n" + root.pem,
		"a malformed other block, then the root":       "-----BEGIN JUNK-----\n!!not base64!!\n-----END JUNK-----\n" + root.pem,
		"an unterminated BEGIN, then the root":         "-----BEGIN CERTIFICATE-----\n" + root.pem,
		"the root, then an unterminated BEGIN":         root.pem + "-----BEGIN CERTIFICATE-----\n",
		"the root, then a stray END line":              root.pem + "-----END CERTIFICATE-----\n",
		"text between BEGIN and the body":              strings.Replace(root.pem, "-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nnot base64 at all\n", 1),
	}
	for name, body := range bad {
		t.Run(name, func(t *testing.T) {
			isolateCredentialStore(t)
			vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor", writeTemp(t, body))
			if err == nil || len(vo.PlatformAnchorPEM) != 0 {
				t.Fatalf("anchor file accepted (err %v, anchor %q)", err, vo.PlatformAnchorPEM)
			}
		})
	}
	t.Run("a missing file", func(t *testing.T) {
		isolateCredentialStore(t)
		vo, err := resolveVerifyAnchor(t, "--platform-url", srv.URL, "--platform-anchor", filepath.Join(t.TempDir(), "nope.pem"))
		if err == nil || len(vo.PlatformAnchorPEM) != 0 {
			t.Fatalf("missing anchor file accepted (err %v)", err)
		}
	})
}
