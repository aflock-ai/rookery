// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package credguard refuses to send a credential over cleartext http to a host
// that is not loopback, in the transport, so no call site has to remember to
// (#24994).
//
// cilock used to check config.RequireSecurePlatformURL at each call site that
// attached a bearer. A site that forgot it (`cilock policy push` against a
// jctl context saved for an http:// platform, `cilock build`, `cilock goal`,
// `cilock logout`, the Archivista client, ...) put the bearer on the network
// in clear. The rule now lives in the *http.Transport every cilock request
// goes through, and it runs on every request that transport sends, so each
// redirect hop is checked against the headers it actually carries.
//
// The hook is the transport's Proxy function, which net/http calls once per
// request before it dials. Using it keeps http.DefaultTransport an
// *http.Transport, so code that clones it (the Archivista client's
// WithRootCAs) inherits the guard with the clone.
package credguard

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// ErrCleartextCredential is the error a guarded transport returns for a
// request it refused. The request is not sent at all.
var ErrCleartextCredential = errors.New("refusing to send a credential over cleartext")

// Check returns an ErrCleartextCredential error when req carries a credential
// (an Authorization or Cookie header, or URL userinfo) and its URL is not
// https to any host or http to a loopback host. The error names the scheme and
// host, never the URL, whose query can hold a secret.
func Check(req *http.Request) error {
	if req == nil || req.URL == nil || !carriesCredential(req) {
		return nil
	}
	return secure(req.URL)
}

// carriesCredential reads every header key, not only the canonical one:
// net/http sends a key assigned directly into the map ("authorization") as it
// is, and every value of it.
func carriesCredential(req *http.Request) bool {
	if req.URL.User != nil {
		return true
	}
	for k, vs := range req.Header {
		if !strings.EqualFold(k, "Authorization") && !strings.EqualFold(k, "Cookie") {
			continue
		}
		for _, v := range vs {
			if v != "" {
				return true
			}
		}
	}
	return false
}

// secure admits https to any host and http to a loopback host.
func secure(u *url.URL) error {
	if strings.EqualFold(u.Scheme, "https") || isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%w: scheme %q to host %q, which is not loopback; use https", ErrCleartextCredential, u.Scheme, u.Hostname())
}

// isLoopbackHost is exactly the set of hosts net/http never sends to a proxy
// (golang.org/x/net/http/httpproxy): the literal "localhost" and loopback IP
// literals. It is narrower than config.RequireSecurePlatformURL on purpose,
// as jctl's is (judge-api/pkg/judgeclient/cleartext.go): a *.localhost name
// goes to HTTP_PROXY when one is set, and a remote proxy would then receive
// the credential in clear.
func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Guard makes t refuse what Check refuses, and a credential form body to a
// cleartext host that is not loopback (see Wrap), on every request it sends,
// and returns t. The proxy t already chose (nil for none) still decides where an
// admitted request goes, but a credentialed http request (to loopback, the
// only kind admitted) travels to that proxy in clear, so the proxy must itself
// be https or loopback. Call Guard before t is shared.
func Guard(t *http.Transport) *http.Transport {
	next := t.Proxy
	t.Proxy = func(req *http.Request) (*url.URL, error) {
		if err := refuse(req); err != nil {
			return nil, err
		}
		if next == nil {
			return nil, nil
		}
		proxy, err := next(req)
		if err != nil || proxy == nil || strings.EqualFold(req.URL.Scheme, "https") || !carriesCredential(req) {
			return proxy, err
		}
		if err := secure(proxy); err != nil {
			return nil, fmt.Errorf("%w (through the proxy)", err)
		}
		return proxy, nil
	}
	return t
}

// Install replaces http.DefaultTransport with a guarded clone of it. Every
// client that sets no transport of its own uses it, and so does every clone
// taken after Install. It fails when http.DefaultTransport is not an
// *http.Transport, which would leave it unguarded.
func Install() error {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fmt.Errorf("credential guard: http.DefaultTransport is %T, not *http.Transport", http.DefaultTransport)
	}
	http.DefaultTransport = Guard(base.Clone())
	return nil
}

// Wrap refuses, before next sees it, every request Check refuses and every
// cleartext request to a host that is not loopback whose form body carries a
// credential: go-containerregistry's oauth token exchange posts a docker
// identity token as refresh_token, or a password, with no header (#25004).
// Guard refuses the same; Wrap is for a transport that is not an
// *http.Transport cilock built, such as one a go-containerregistry caller
// passes in.
func Wrap(next http.RoundTripper) http.RoundTripper {
	return roundTripper{next}
}

type roundTripper struct{ next http.RoundTripper }

func (g roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := refuse(req); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return g.next.RoundTrip(req)
}

// refuse is what Guard and Wrap refuse: Check, plus a credential form body to
// a cleartext host that is not loopback.
func refuse(req *http.Request) error {
	if err := Check(req); err != nil || req == nil || req.URL == nil || secure(req.URL) == nil {
		return err
	}
	return formCredential(req)
}

// maxForm bounds how much of a form body formCredential reads. A token
// exchange is a few KiB; a larger form is refused rather than half read.
const maxForm = 1 << 16

// formCredential refuses a urlencoded form carrying a credential field. It
// reads a copy through GetBody; a form with no GetBody, or one too large to
// read whole, is refused, since what it carries cannot be known.
func formCredential(req *http.Request) error {
	if req.Body == nil || req.Body == http.NoBody {
		return nil
	}
	mt, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	if mt != "application/x-www-form-urlencoded" {
		return nil
	}
	refuse := fmt.Errorf("%w: a form body over %q to host %q, which is not loopback; use https", ErrCleartextCredential, req.URL.Scheme, req.URL.Hostname())
	if req.GetBody == nil {
		return refuse
	}
	body, err := req.GetBody()
	if err != nil {
		return refuse
	}
	defer func() { _ = body.Close() }()
	b, err := io.ReadAll(io.LimitReader(body, maxForm+1))
	if err != nil || len(b) > maxForm {
		return refuse
	}
	v, err := url.ParseQuery(string(b))
	if err != nil {
		return refuse
	}
	for _, k := range []string{"refresh_token", "password", "client_secret"} {
		for _, s := range v[k] {
			if s != "" {
				return refuse
			}
		}
	}
	return nil
}
