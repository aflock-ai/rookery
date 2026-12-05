// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package cleartexttest is the attacker's side of the cleartext-credential
// tests (#24994): a cleartext listener that records every credential it is
// handed, and an https server on the same name that redirects there. Every
// name resolves to one of the two listeners by port, so a test can use a host
// that is not loopback without leaving the machine.
//
// It is test infrastructure: only _test.go files may import it.
package cleartexttest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/credguard"
)

// Bearer is the canary credential each entry point is handed. A body-secret
// entry point (#25031) carries it in the request body instead: a device code,
// a refresh credential, a workload token, a proof, a setup secret.
const Bearer = "cleartext-canary-bearer-24994"

// Rig is one cleartext listener and one https redirector.
type Rig struct {
	// PlainURL is http://plain.example.test:<port>, served in clear.
	PlainURL string
	// RedirectURL is https://secure.example.com:<port>. Every request is
	// answered 307 to /redirected on http://secure.example.com:<plain port>:
	// the same host, so net/http resends Authorization across the hop.
	RedirectURL string

	mu         sync.Mutex
	seen       []string
	reached    []string
	redirected int
}

// New starts the rig and installs, as http.DefaultTransport, a transport that
// reaches it, passed through credguard.Guard exactly as cilock's own transport
// is. It restores the previous transport at cleanup. Tests that use it must not
// be parallel: http.DefaultTransport is process-wide.
func New(t *testing.T) *Rig {
	t.Helper()
	r := &Rig{}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(req.Body, 1<<20))
		r.mu.Lock()
		r.reached = append(r.reached, req.Method+" "+req.URL.Path)
		if a := req.Header.Get("Authorization"); a != "" {
			r.seen = append(r.seen, req.Method+" "+req.URL.Path+": "+a)
		}
		if strings.Contains(string(body), Bearer) {
			r.seen = append(r.seen, req.Method+" "+req.URL.Path+": a body carrying the canary")
		}
		r.mu.Unlock()
		http.Error(w, "cleartext sink", http.StatusTeapot)
	}))
	t.Cleanup(plain.Close)
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
	redirectTarget := "http://secure.example.com:" + plainPort + "/redirected"

	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.redirected++
		r.mu.Unlock()
		// A fixed target: the hop under test is the scheme change, not the path.
		http.Redirect(w, req, redirectTarget, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(secure.Close)
	_, securePort, _ := net.SplitHostPort(secure.Listener.Addr().String())

	r.PlainURL = "http://plain.example.test:" + plainPort
	r.RedirectURL = "https://secure.example.com:" + securePort

	base, ok := secure.Client().Transport.(*http.Transport)
	if !ok {
		t.Fatal("httptest TLS client has no *http.Transport")
	}
	tr := base.Clone()
	tr.Proxy = nil
	dialer := &net.Dialer{}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if port == securePort {
			return dialer.DialContext(ctx, network, secure.Listener.Addr().String())
		}
		return dialer.DialContext(ctx, network, plain.Listener.Addr().String())
	}
	prev := http.DefaultTransport
	http.DefaultTransport = credguard.Guard(tr)
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		http.DefaultTransport = prev
	})
	return r
}

// Base is the URL an entry point is pointed at in the named mode.
func (r *Rig) Base(mode Mode) string {
	if mode == Redirect {
		return r.RedirectURL
	}
	return r.PlainURL
}

// Leaked is every credential the cleartext listener received, in a header or
// anywhere in a request body.
func (r *Rig) Leaked() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.seen...)
}

// Reached is every request ("METHOD /path") the cleartext listener received,
// credentialed or not. A request whose answer is the secret, an OAuth device
// authorization request (its answer is the device code), must never appear
// here.
func (r *Rig) Reached() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reached...)
}

// Redirected is how many requests the https redirector answered. A Redirect
// case where it is zero refused before the hop it means to test.
func (r *Rig) Redirected() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.redirected
}

// Mode is how the cleartext host is reached.
type Mode int

const (
	// Direct points the entry point at the http:// host itself.
	Direct Mode = iota
	// Redirect points it at https:// on a name that answers 307 to http://.
	Redirect
)

func (m Mode) String() string {
	if m == Redirect {
		return "https-redirect-to-http"
	}
	return "http-non-loopback"
}

// Modes are both ways of reaching cleartext.
var Modes = []Mode{Direct, Redirect}

// AssertClean fails t when the cleartext listener received a credential, or
// when a Redirect case never reached the https redirector (it refused before
// the hop it means to test, so the hop went untested).
func (r *Rig) AssertClean(t *testing.T, mode Mode) {
	t.Helper()
	if leaked := r.Leaked(); len(leaked) > 0 {
		t.Fatalf("the cleartext listener received a credential: %q", leaked)
	}
	if mode == Redirect && r.Redirected() == 0 {
		t.Fatal("the https redirector was never reached, so the redirect hop went untested")
	}
}

// RunBodySecrets drives each entry point against both ways of reaching
// cleartext and holds #25031: no request body carrying a secret, and no
// request whose answer is one, reaches the cleartext listener. Each send is
// the function below the call site's own RequireSecurePlatformURL check, so
// the transport is what is tested.
func RunBodySecrets(t *testing.T, entryPoints map[string]func(ctx context.Context, base string)) {
	t.Helper()
	for _, mode := range Modes {
		for name, send := range entryPoints {
			t.Run(mode.String()+"/"+name, func(t *testing.T) {
				rig := New(t)
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				send(ctx, rig.Base(mode))
				rig.AssertClean(t, mode)
				if reached := rig.Reached(); len(reached) > 0 {
					t.Fatalf("the cleartext listener was reached: %q", reached)
				}
			})
		}
	}
}
