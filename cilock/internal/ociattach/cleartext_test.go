// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package ociattach

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation/credguard"
	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// cleartextRegistry is a plain-http registry that challenges every request
// with challenge and counts the requests that reached it carrying a
// credential: an Authorization header, or a refresh_token/password form field.
type cleartextRegistry struct {
	srv  *httptest.Server
	seen atomic.Int32
}

func newCleartextRegistry(t *testing.T, challenge string) *cleartextRegistry {
	t.Helper()
	c := &cleartextRegistry{}
	c.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "" || strings.Contains(string(b), "refresh_token=") || strings.Contains(string(b), "password=") {
			c.seen.Add(1)
		}
		w.Header().Set("WWW-Authenticate", challenge)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(c.srv.Close)
	return c
}

// privateRange reaches c through a private-range literal: ggcr names the
// registry 10.255.255.1:5000, which it speaks http to (name.Registry.Scheme),
// and the dialer delivers every connection to the loopback test server.
func (c *cleartextRegistry) privateRange() http.RoundTripper {
	addr := c.srv.Listener.Addr().String()
	return &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
}

const privateHost = "10.255.255.1:5000"

func digestAt(t *testing.T, host string) name.Digest {
	t.Helper()
	d, err := name.NewDigest(host + "/app@sha256:" + strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// TestARegistryCredentialNeverGoesInClearToAPrivateRangeRegistry is #25004:
// ggcr falls back to http for a registry on a private-range address and its
// transport is not cilock's, so a docker-keychain credential went out in clear.
// Each way ggcr can send one (basic on the request, basic to the token realm,
// an identity token in the oauth form body) is refused before it is sent.
func TestARegistryCredentialNeverGoesInClearToAPrivateRangeRegistry(t *testing.T) {
	realm := `Bearer realm="http://` + privateHost + `/token",service="s"`
	cases := map[string]struct {
		challenge string
		auth      authn.Authenticator
	}{
		"basic":                  {`Basic realm="r"`, &authn.Basic{Username: "u", Password: "p"}},
		"basic to the realm":     {realm, &authn.Basic{Username: "u", Password: "p"}},
		"identity token in body": {realm, authn.FromConfig(authn.AuthConfig{IdentityToken: "tok"})},
	}
	for label, tc := range cases {
		t.Run(label, func(t *testing.T) {
			c := newCleartextRegistry(t, tc.challenge)
			reg := Registry{Transport: c.privateRange(), Options: []remote.Option{remote.WithAuth(tc.auth)}}
			_, _, err := Referrers(digestAt(t, privateHost), reg)
			if n := c.seen.Load(); n != 0 {
				t.Fatalf("%d credentialed requests reached the cleartext registry", n)
			}
			if !errors.Is(err, credguard.ErrCleartextCredential) {
				t.Fatalf("err = %v, want ErrCleartextCredential", err)
			}
		})
	}
}

// TestALoopbackRegistryStillGetsItsCredential is the control: the same
// registry reached on loopback receives the credential, so the test above can
// see one when it is sent.
func TestALoopbackRegistryStillGetsItsCredential(t *testing.T) {
	c := newCleartextRegistry(t, `Basic realm="r"`)
	reg := Registry{Options: []remote.Option{remote.WithAuth(&authn.Basic{Username: "u", Password: "p"})}}
	_, _, _ = Referrers(digestAt(t, strings.TrimPrefix(c.srv.URL, "http://")), reg)
	if c.seen.Load() == 0 {
		t.Fatal("the loopback registry never received the credential")
	}
}
