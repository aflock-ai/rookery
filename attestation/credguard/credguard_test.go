// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package credguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// TestCheckSpace enumerates the dimensions Check decides on: whether the
// request carries a credential, its scheme, and its host.
func TestCheckSpace(t *testing.T) {
	creds := map[string]func(*http.Request){
		"Authorization": func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") },
		"Basic":         func(r *http.Request) { r.SetBasicAuth("u", "p") },
		"Cookie":        func(r *http.Request) { r.Header.Set("Cookie", "session=x") },
		"URL userinfo":  func(r *http.Request) { r.URL.User = url.UserPassword("u", "p") },
	}
	refused := []string{
		"http://plain.example.test/x",
		"http://10.0.0.5:8080/x",
		"http://192.168.1.1/x",
		"http://169.254.169.254/latest",
		"http://[fe80::1]/x",
		"http://foo.localhost/x", // proxied when HTTP_PROXY is set
		"http://LOCALHOST/x",     // ditto: httpproxy matches the literal only
		"http://localhost.example/x",
		"http://127.0.0.1.nip.io/x",
		"ws://plain.example.test/x",
		"ftp://plain.example.test/x",
		"HTTP://plain.example.test/x",
	}
	admitted := []string{
		"https://plain.example.test/x",
		"HTTPS://plain.example.test/x",
		"https://10.0.0.5/x",
		"http://localhost:8080/x",
		"http://127.0.0.1/x",
		"http://127.9.9.9/x",
		"http://[::1]:9/x",
	}
	for name, set := range creds {
		for _, u := range refused {
			req := newReq(t, u)
			set(req)
			if err := Check(req); !errors.Is(err, ErrCleartextCredential) {
				t.Errorf("%s to %s: err = %v, want refusal", name, u, err)
			}
		}
		for _, u := range admitted {
			req := newReq(t, u)
			set(req)
			if err := Check(req); err != nil {
				t.Errorf("%s to %s: refused: %v", name, u, err)
			}
		}
	}
	for _, u := range refused {
		if err := Check(newReq(t, u)); err != nil {
			t.Errorf("no credential to %s: refused: %v", u, err)
		}
		empty := newReq(t, u)
		empty.Header["Authorization"] = []string{""}
		if err := Check(empty); err != nil {
			t.Errorf("an empty Authorization to %s: refused: %v", u, err)
		}
	}
}

// TestCheckReadsEveryHeaderSpelling: net/http sends a key assigned directly
// into the map as it is, and every value, so a credential under a lowercase
// key or in a later value is still a credential.
func TestCheckReadsEveryHeaderSpelling(t *testing.T) {
	for name, set := range map[string]func(http.Header){
		"lowercase key":      func(h http.Header) { h["authorization"] = []string{"Bearer x"} },
		"uppercase key":      func(h http.Header) { h["COOKIE"] = []string{"s=x"} },
		"second value":       func(h http.Header) { h["Authorization"] = []string{"", "Bearer x"} },
		"second cookie line": func(h http.Header) { h.Add("Cookie", ""); h.Add("Cookie", "s=x") },
	} {
		req := newReq(t, "http://plain.example.test/")
		set(req.Header)
		if err := Check(req); !errors.Is(err, ErrCleartextCredential) {
			t.Errorf("%s: err = %v, want refusal", name, err)
		}
	}
}

// TestGuardRefusesACleartextProxyForACredential: a credentialed http request
// to loopback is admitted, but not through a proxy reached in clear on another
// host, which would read the credential.
func TestGuardRefusesACleartextProxyForACredential(t *testing.T) {
	for proxy, wantRefused := range map[string]bool{
		"http://proxy.example.test:3128": true,
		"http://10.0.0.1:3128":           true,
		"https://proxy.example.test:443": false,
		"http://127.0.0.1:3128":          false,
	} {
		p, _ := url.Parse(proxy)
		tr := Guard(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return p, nil }})
		req := newReq(t, "http://localhost:8080/")
		req.Header.Set("Authorization", "Bearer x")
		_, err := tr.Proxy(req)
		if refused := errors.Is(err, ErrCleartextCredential); refused != wantRefused {
			t.Errorf("credential to http://localhost via %s: err = %v, want refused=%v", proxy, err, wantRefused)
		}
		if _, err := tr.Proxy(newReq(t, "http://localhost:8080/")); err != nil {
			t.Errorf("no credential via %s: refused: %v", proxy, err)
		}
		https := newReq(t, "https://plain.example.test/")
		https.Header.Set("Authorization", "Bearer x")
		if _, err := tr.Proxy(https); err != nil {
			t.Errorf("https (tunnelled) via %s: refused: %v", proxy, err)
		}
	}
}

// TestRefusalNeverQuotesTheURL keeps a query secret out of the error.
func TestRefusalNeverQuotesTheURL(t *testing.T) {
	req := newReq(t, "http://plain.example.test/x?token=s3cret")
	req.Header.Set("Authorization", "Bearer x")
	err := Check(req)
	if err == nil {
		t.Fatal("not refused")
	}
	if got := err.Error(); strings.Contains(got, "s3cret") || strings.Contains(got, "token=") {
		t.Fatalf("error quotes the URL: %q", got)
	}
}

// TestGuardedTransportRefusesEveryHop runs a real client through a guarded
// transport: an https endpoint that answers 307 to http on the same name gets
// the credential once, over TLS, and the cleartext listener never sees it.
func TestGuardedTransportRefusesEveryHop(t *testing.T) {
	var leaked atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
	}))
	defer plain.Close()
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
	var hops atomic.Int32
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		http.Redirect(w, r, "http://secure.example.com:"+plainPort+"/next", http.StatusTemporaryRedirect)
	}))
	defer secure.Close()
	_, securePort, _ := net.SplitHostPort(secure.Listener.Addr().String())

	tr := secure.Client().Transport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		target := plain.Listener.Addr().String()
		if port == securePort {
			target = secure.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	for name, rt := range map[string]*http.Transport{"guarded": Guard(tr), "clone of guarded": Guard(tr.Clone()).Clone()} {
		hops.Store(0)
		req := newReq(t, "https://secure.example.com:"+securePort+"/start")
		req.Header.Set("Authorization", "Bearer x")
		resp, err := (&http.Client{Transport: rt}).Do(req)
		if resp != nil {
			_ = resp.Body.Close()
		}
		if !errors.Is(err, ErrCleartextCredential) {
			t.Errorf("%s: err = %v, want the redirect hop refused", name, err)
		}
		if hops.Load() != 1 {
			t.Errorf("%s: the https hop ran %d times, want 1", name, hops.Load())
		}
	}
	if leaked.Load() != 0 {
		t.Fatalf("the cleartext listener received %d credentials", leaked.Load())
	}
}

// TestGuardKeepsTheProxyChoice: an admitted request still goes where the
// transport's own Proxy sends it.
func TestGuardKeepsTheProxyChoice(t *testing.T) {
	want, _ := url.Parse("http://proxy.example.test:3128")
	tr := Guard(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return want, nil }})
	got, err := tr.Proxy(newReq(t, "https://plain.example.test/"))
	if err != nil || got != want {
		t.Fatalf("Proxy = %v, %v; want %v", got, err, want)
	}
	got, err = Guard(&http.Transport{}).Proxy(newReq(t, "https://plain.example.test/"))
	if err != nil || got != nil {
		t.Fatalf("no proxy: Proxy = %v, %v; want nil, nil", got, err)
	}
}

func TestInstall(t *testing.T) {
	prev := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = prev })

	if err := Install(); err != nil {
		t.Fatal(err)
	}
	req := newReq(t, "http://plain.example.test/")
	req.Header.Set("Authorization", "Bearer x")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrCleartextCredential) {
		t.Fatalf("installed transport: err = %v, want refusal", err)
	}

	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) { return nil, nil })
	if err := Install(); err == nil {
		t.Fatal("Install accepted a transport it cannot guard")
	}
}

// TestWrapSpace enumerates what Wrap and Guard decide on: a credential
// header, a credential field in a form body (any of its values), the content
// type, a body they cannot reread, and the scheme and host.
func TestWrapSpace(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	type tc struct {
		url, ctype, body, auth string
		noGetBody, refused     bool
	}
	cases := map[string]tc{
		"auth header, private http":   {url: "http://10.0.0.5/v2/", auth: "Basic dTpw", refused: true},
		"refresh_token, private http": {url: "http://10.0.0.5/token", ctype: form, body: "grant_type=refresh_token&refresh_token=tok", refused: true},
		"password, public http":       {url: "http://reg.example.test/token", ctype: form, body: "username=u&password=p", refused: true},
		"client_secret, private http": {url: "http://192.168.1.1/token", ctype: form + "; charset=utf-8", body: "client_secret=s", refused: true},
		"form without GetBody":        {url: "http://10.0.0.5/token", ctype: form, body: "scope=x", noGetBody: true, refused: true},
		"form over the read cap":      {url: "http://10.0.0.5/token", ctype: form, body: "scope=" + strings.Repeat("x", maxForm), refused: true},
		"second value populated":      {url: "http://10.0.0.5/token", ctype: form, body: "refresh_token=&refresh_token=tok", refused: true},
		"form with no credential":     {url: "http://10.0.0.5/token", ctype: form, body: "scope=x&service=s"},
		"empty credential field":      {url: "http://10.0.0.5/token", ctype: form, body: "refresh_token="},
		"credential form over https":  {url: "https://10.0.0.5/token", ctype: form, body: "refresh_token=tok"},
		"credential form to loopback": {url: "http://127.0.0.1:5000/token", ctype: form, body: "refresh_token=tok"},
		"blob upload, not a form":     {url: "http://10.0.0.5/v2/x/blobs/uploads/", ctype: "application/octet-stream", body: "password=p"},
		"anonymous get, private http": {url: "http://10.0.0.5/v2/"},
		"auth header, https private":  {url: "https://10.0.0.5/v2/", auth: "Bearer x"},
		"auth header, loopback http":  {url: "http://localhost:5000/v2/", auth: "Bearer x"},
	}
	// Guard decides in the Proxy hook, so a nil error there is "sent".
	guards := map[string]func(*http.Request) error{
		"Wrap": func(req *http.Request) error {
			ok := func(*http.Request) (*http.Response, error) {
				return &http.Response{Body: http.NoBody}, nil
			}
			resp, err := Wrap(roundTripFunc(ok)).RoundTrip(req)
			if resp != nil {
				_ = resp.Body.Close()
			}
			return err
		},
		"Guard": func(req *http.Request) error {
			_, err := Guard(&http.Transport{}).Proxy(req)
			return err
		},
	}
	for gname, send := range guards {
		for cname, c := range cases {
			name := gname + ": " + cname
			var body io.Reader
			if c.body != "" {
				body = strings.NewReader(c.body)
			}
			req, err := http.NewRequest(http.MethodPost, c.url, body)
			if err != nil {
				t.Fatal(err)
			}
			if c.ctype != "" {
				req.Header.Set("Content-Type", c.ctype)
			}
			if c.auth != "" {
				req.Header.Set("Authorization", c.auth)
			}
			if c.noGetBody {
				req.GetBody = nil
			}
			err = send(req)
			if c.refused && !errors.Is(err, ErrCleartextCredential) {
				t.Errorf("%s: err = %v; want refused before sending", name, err)
			}
			if !c.refused && err != nil {
				t.Errorf("%s: err = %v; want sent", name, err)
			}
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func newReq(t *testing.T, u string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}
