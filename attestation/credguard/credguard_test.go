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

// bodySecrets is every request body shape cilock sends with a secret in it
// (#25031), spelled as the call site builds it, with S3CRET as the secret. A
// new body-secret request belongs here.
var bodySecrets = map[string]string{
	"device code poll (auth.pollDevice, nodeapprove.poll)": `{"grant_type":"urn:ietf:params:oauth:grant-type:device_code","device_code":"S3CRET","client_id":"cilock"}`,
	"agent exchange, refresh credential":                   `{"tenant_id":"t","agent_id":"a","refresh_credential":"S3CRET"}`,
	"agent exchange, workload token":                       `{"tenant_id":"t","agent_id":"a","workload_token":"S3CRET"}`,
	"agent exchange, device proof":                         `{"tenant_id":"t","agent_id":"a","nonce":"n","proof":"S3CRET"}`,
	"node renew (noderenew.Request)":                       `{"tenant_id":"t","registration_id":"r","agent_id":"a","nonce":"n","proof":"S3CRET","seal_pub":"p","state":"s"}`,
	"node leaf exchange (nodeleaf)":                        `{"tenant_id":"t","registration_id":"r","nonce":"n","proof":"S3CRET"}`,
	"ceremony token (policy publish agent)":                `{"tenant_id":"t","agent_id":"a","refresh_credential":"S3CRET"}`,
	"pushgate setup link redemption":                       `{"agent":"a","setup":"S3CRET"}`,
	"agent enroll approval with a workload token (nested)": `{"approval":{"workload":{"token":"S3CRET"}}}`,
	"device authorization: the answer is the device code":  `{"client_id":"cilock","scope":"agent:enroll","approval":{"kind":"k"}}`,
	"fulcio signing request (nested identity token)":       `{"credentials":{"oidcIdentityToken":"S3CRET"},"publicKeyRequest":{}}`,
	"secret inside an array":                               `{"items":[{"refresh_token":"S3CRET"}]}`,
	"OAuth form spelling in JSON":                          `{"client_secret":"S3CRET"}`,
	"camel case":                                           `{"refreshCredential":"S3CRET"}`,
	"a non-string secret value":                            `{"proof":{"jws":"S3CRET"}}`,
	"top-level array":                                      `[{"password":"S3CRET"}]`,
}

// bodyPublic is what cilock may send in clear legitimately (an Archivista
// server on a private network with no auth): none of it may be refused.
var bodyPublic = map[string]string{
	"archivista upload (a DSSE envelope)": `{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[{"keyid":"k","sig":"c2ln"}]}`,
	"archivista graphql query":            `{"query":"query($d:[String!]){dsses}","variables":{"d":["sha256:00"]}}`,
	"node renewal nonce request":          `{"tenant_id":"t","registration_id":"r"}`,
	"empty secret field":                  `{"proof":"","device_code":null}`,
	"token_type is not a token":           `{"token_type":"Bearer","credential_kind":"refresh"}`,
	"scope without client_id":             `{"scope":"x"}`,
	"empty object":                        `{}`,
}

// bodyGuards are the two ways a transport is guarded. Guard decides in the
// Proxy hook, so a nil error there is "sent".
var bodyGuards = map[string]func(*http.Request) error{
	"Wrap": func(req *http.Request) error {
		ok := func(*http.Request) (*http.Response, error) { return &http.Response{Body: http.NoBody}, nil }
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

func newPost(t *testing.T, u, ctype, body string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, u, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	return req
}

// TestBodySecretSpace enumerates what the guard decides on for a body: every
// body-secret request shape, the content types a JSON body travels under, and
// the scheme and host; and the public bodies it must still send.
func TestBodySecretSpace(t *testing.T) {
	jsonTypes := []string{"application/json", "application/json; charset=utf-8", "application/vnd.cilock+json", "", "text/plain"}
	cleartext := []string{"http://plain.example.test/x", "http://10.0.0.5:8080/x", "http://foo.localhost/x"}
	secure := []string{"https://plain.example.test/x", "http://127.0.0.1:8080/x", "http://localhost/x", "http://[::1]/x"}
	for gname, send := range bodyGuards {
		for bname, body := range bodySecrets {
			for _, ct := range jsonTypes {
				for _, u := range cleartext {
					err := send(newPost(t, u, ct, body))
					if !errors.Is(err, ErrCleartextCredential) {
						t.Errorf("%s: %s as %q to %s: err = %v; want refused", gname, bname, ct, u, err)
					}
					if err != nil && strings.Contains(err.Error(), "S3CRET") {
						t.Errorf("%s: %s: the refusal quotes the secret: %v", gname, bname, err)
					}
				}
				for _, u := range secure {
					if err := send(newPost(t, u, ct, body)); err != nil {
						t.Errorf("%s: %s as %q to %s: err = %v; want sent", gname, bname, ct, u, err)
					}
				}
			}
		}
		for bname, body := range bodyPublic {
			for _, ct := range jsonTypes {
				for _, u := range cleartext {
					if err := send(newPost(t, u, ct, body)); err != nil {
						t.Errorf("%s: public %s as %q to %s: err = %v; want sent", gname, bname, ct, u, err)
					}
				}
			}
		}
	}
}

// TestBodyReadSpace: a body the guard cannot reread, cannot parse, or reads
// as a form; and the content types it does not scan.
func TestBodyReadSpace(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	cases := map[string]struct {
		ctype, body string
		noGetBody   bool
		refused     bool
	}{
		"json without GetBody":          {ctype: "application/json", body: `{"a":"b"}`, noGetBody: true, refused: true},
		"untyped without GetBody":       {body: `{"a":"b"}`, noGetBody: true, refused: true},
		"declared json, not json":       {ctype: "application/json", body: `{"proof":`, refused: true},
		"declared json, trailing":       {ctype: "application/json", body: `{} {"proof":"S3CRET"}`, refused: true},
		"too deep to read":              {ctype: "application/json", body: strings.Repeat("[", 200) + strings.Repeat("]", 200), refused: true},
		"form device authorization":     {ctype: form, body: "client_id=c&scope=s", refused: true},
		"form device code":              {ctype: form, body: "device_code=S3CRET", refused: true},
		"untyped form secret":           {body: "refresh_token=S3CRET", refused: true},
		"untyped, a bare % in a secret": {body: "password=S3CRET%zz", refused: true},
		"all white space":               {ctype: "text/plain", body: "  \n"},
		"form, bad parameter, bad form": {ctype: form + "; charset", body: "password=S3CRET%zz", refused: true},
		"json, bad parameter":           {ctype: "application/json; charset", body: `{"proof":"S3CRET"}`, refused: true},
		"white space past the cap":      {ctype: "text/plain", body: strings.Repeat(" ", maxForm+1) + "password=S3CRET", refused: true},
		"untyped json over the cap":     {body: `{"a":"` + strings.Repeat("x", maxForm) + `"}`},
		"text that is not a form":       {ctype: "text/plain", body: "hello world"},
		"octet-stream is not scanned":   {ctype: "application/octet-stream", body: `{"proof":"S3CRET"}`},
	}
	for gname, send := range bodyGuards {
		for name, c := range cases {
			req := newPost(t, "http://10.0.0.5/x", c.ctype, c.body)
			if c.noGetBody {
				req.GetBody = nil
			}
			err := send(req)
			if c.refused && !errors.Is(err, ErrCleartextCredential) {
				t.Errorf("%s: %s: err = %v; want refused", gname, name, err)
			}
			if !c.refused && err != nil {
				t.Errorf("%s: %s: err = %v; want sent", gname, name, err)
			}
		}
		// A read that fails is refused, whatever the bytes before it were:
		// the guard could not see the rest.
		for _, ctype := range []string{"", "text/plain", "application/json", "application/x-www-form-urlencoded"} {
			req := newPost(t, "http://10.0.0.5/x", ctype, "x")
			req.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(io.MultiReader(strings.NewReader(" "), iotestErrReader{})), nil
			}
			if err := send(req); !errors.Is(err, ErrCleartextCredential) {
				t.Errorf("%s: a failing read as %q: err = %v; want refused", gname, ctype, err)
			}
		}
	}
}

type iotestErrReader struct{}

func (iotestErrReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }

// TestGuardedTransportRefusesABodySecretOnTheRedirectHop: a 307 resends the
// body, so the cleartext hop is refused on what the resent body carries.
func TestGuardedTransportRefusesABodySecretOnTheRedirectHop(t *testing.T) {
	var leaked, hops atomic.Int32
	var delivered atomic.Value
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "S3CRET") {
			leaked.Add(1)
		}
		delivered.Store(string(b))
	}))
	defer plain.Close()
	_, plainPort, _ := net.SplitHostPort(plain.Listener.Addr().String())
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
	req := newPost(t, "https://secure.example.com:"+securePort+"/start", "application/json", `{"device_code":"S3CRET"}`)
	resp, err := (&http.Client{Transport: Guard(tr)}).Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if !errors.Is(err, ErrCleartextCredential) {
		t.Errorf("err = %v; want the redirect hop refused", err)
	}
	if hops.Load() != 1 {
		t.Errorf("the https hop ran %d times, want 1", hops.Load())
	}
	if leaked.Load() != 0 {
		t.Fatalf("the cleartext listener received the body secret %d times", leaked.Load())
	}

	// A public body crosses the same hop intact: the guard rereads the
	// resent body, it does not refuse every redirected one.
	envelope := bodyPublic["archivista upload (a DSSE envelope)"]
	resp, err = (&http.Client{Transport: Guard(tr)}).Do(newPost(t, "https://secure.example.com:"+securePort+"/start", "application/json", envelope))
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		t.Fatalf("a public body over the redirect hop: %v", err)
	}
	if got, _ := delivered.Load().(string); got != envelope {
		t.Fatalf("the cleartext listener received %q, want the envelope intact", got)
	}
}

// TestGuardRefusesACleartextProxyForABodySecret: a body secret to loopback
// http is admitted, but not through a proxy reached in clear on another host.
func TestGuardRefusesACleartextProxyForABodySecret(t *testing.T) {
	p, _ := url.Parse("http://proxy.example.test:3128")
	tr := Guard(&http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return p, nil }})
	if _, err := tr.Proxy(newPost(t, "http://localhost:8080/x", "application/json", `{"device_code":"S3CRET"}`)); !errors.Is(err, ErrCleartextCredential) {
		t.Errorf("body secret via a cleartext proxy: err = %v; want refused", err)
	}
	if _, err := tr.Proxy(newPost(t, "http://localhost:8080/x", "application/json", `{"tenant_id":"t"}`)); err != nil {
		t.Errorf("public body via a cleartext proxy: refused: %v", err)
	}
}
