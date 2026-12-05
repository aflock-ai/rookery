// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ociref

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const fetchDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"

func fetchRef(t *testing.T, srv *httptest.Server) (*Resolver, Reference) {
	t.Helper()
	r := &Resolver{HTTPClient: srv.Client(), HostOverride: map[string]string{"reg.example": strings.TrimPrefix(srv.URL, "http://")}}
	return r, Reference{Host: "reg.example", Repo: "team/app", Digest: fetchDigest}
}

func reasonOf(err error) string {
	var fe *FetchError
	if errors.As(err, &fe) {
		return fe.Reason
	}
	return ""
}

func TestFetchManifestAnswersEachChallenge(t *testing.T) {
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("AWS:pw"))
	tests := []struct {
		name       string
		challenge  string
		cred       *Credential
		wantReason string
	}{
		{"anonymous registry", "", nil, ""},
		{"bearer, anonymous token", "bearer", nil, ""},
		{"bearer, login sent to the token endpoint", "bearer-login", &Credential{Username: "AWS", Secret: "pw"}, ""},
		{"basic with a login", "basic", &Credential{Username: "AWS", Secret: "pw"}, ""},
		{"basic with no login", "basic", nil, ReasonUnauthorized},
		{"basic with the wrong login", "basic", &Credential{Username: "AWS", Secret: "nope"}, ReasonUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/token" {
					if tt.challenge == "bearer-login" && req.Header.Get("Authorization") != basic {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_, _ = w.Write([]byte(`{"token":"tok"}`))
					return
				}
				if req.URL.Path != "/v2/team/app/manifests/"+fetchDigest || req.Method != http.MethodGet {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				auth := req.Header.Get("Authorization")
				switch tt.challenge {
				case "bearer", "bearer-login":
					if auth != "Bearer tok" {
						w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="reg",scope="repository:team/app:pull"`)
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				case "basic":
					if auth != basic {
						w.Header().Set("WWW-Authenticate", `Basic realm="reg"`)
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
				}
				_, _ = w.Write([]byte(`{"schemaVersion":2}`))
			}))
			defer srv.Close()
			r, ref := fetchRef(t, srv)
			body, err := r.FetchManifest(context.Background(), ref, tt.cred)
			if got := reasonOf(err); got != tt.wantReason {
				t.Fatalf("reason %q, want %q (err %v)", got, tt.wantReason, err)
			}
			if tt.wantReason == "" && string(body) != `{"schemaVersion":2}` {
				t.Fatalf("body %q", body)
			}
		})
	}
}

func TestFetchManifestReasons(t *testing.T) {
	tests := []struct {
		name   string
		handle func(http.ResponseWriter)
		want   string
	}{
		{"not found", func(w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, ReasonNotFound},
		{"forbidden", func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, ReasonUnauthorized},
		{"server error", func(w http.ResponseWriter) { w.WriteHeader(http.StatusBadGateway) }, ReasonRegistryError},
		{"oversize", func(w http.ResponseWriter) { _, _ = w.Write(make([]byte, MaxManifestSize+1)) }, ReasonOversize},
		{"unsupported challenge", func(w http.ResponseWriter) {
			w.Header().Set("WWW-Authenticate", `Negotiate x`)
			w.WriteHeader(http.StatusUnauthorized)
		}, ReasonUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tt.handle(w) }))
			defer srv.Close()
			r, ref := fetchRef(t, srv)
			_, err := r.FetchManifest(context.Background(), ref, nil)
			if got := reasonOf(err); got != tt.want {
				t.Fatalf("reason %q, want %q (err %v)", got, tt.want, err)
			}
		})
	}
}

// A redirect, for the manifest or the token, is never followed: it would send the request and any login to a host
// the caller never chose.
func TestFetchManifestFollowsNoRedirect(t *testing.T) {
	var hit bool
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hit = true; _, _ = w.Write([]byte(`{}`)) }))
	defer inner.Close()
	for name, handle := range map[string]http.HandlerFunc{
		"manifest": func(w http.ResponseWriter, req *http.Request) {
			http.Redirect(w, req, inner.URL+"/x", http.StatusFound)
		},
		"token": func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/token" {
				http.Redirect(w, req, inner.URL+"/token", http.StatusFound)
				return
			}
			w.Header().Set("WWW-Authenticate", `Bearer realm="http://`+req.Host+`/token"`)
			w.WriteHeader(http.StatusUnauthorized)
		},
	} {
		t.Run(name, func(t *testing.T) {
			hit = false
			srv := httptest.NewServer(handle)
			defer srv.Close()
			r, ref := fetchRef(t, srv)
			if _, err := r.FetchManifest(context.Background(), ref, &Credential{Username: "u", Secret: "p"}); err == nil || hit {
				t.Fatalf("followed a redirect (err %v, redirect target reached %v)", err, hit)
			}
		})
	}
}

// A token realm must be https: a login never goes out in clear, and a registry cannot point the handshake at an
// arbitrary plain-http service. Only a plain-http loopback registry (a test one) may name a plain-http loopback realm.
func TestFetchManifestRefusesAPlainHTTPRealm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="http://metadata.internal/token"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	r, ref := fetchRef(t, srv)
	if _, err := r.FetchManifest(context.Background(), ref, nil); reasonOf(err) != ReasonUnauthorized || !strings.Contains(err.Error(), "not https") {
		t.Fatalf("a plain-http realm was used: %v", err)
	}
}

// A registry may name any https host as its token realm. Only the registry's own host, Docker Hub's token service
// for Docker Hub, or a host the caller trusts is contacted; any other realm receives no request at all.
func TestFetchManifestContactsOnlyABoundRealm(t *testing.T) {
	r := &Resolver{}
	for _, tc := range []struct {
		registry, realm string
		want            bool
	}{
		{"ghcr.io", "ghcr.io", true},
		{DefaultRegistry, "auth.docker.io", true},
		{"123.dkr.ecr.us-east-1.amazonaws.com", "collector.example", false},
		{"ghcr.io", "auth.docker.io", false},
	} {
		if got := r.credentialRealm(tc.registry, tc.realm); got != tc.want {
			t.Errorf("%s -> %s: %v, want %v", tc.registry, tc.realm, got, tc.want)
		}
	}
	if r.credentialRealm("registry.gitlab.com", "ghcr.io") {
		t.Error("another registry's host is bound as this registry's realm")
	}

	// End to end: a realm on another host than the registry receives no request.
	var asked int
	realm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		asked++
		_, _ = w.Write([]byte(`{"token":"anon"}`))
	}))
	defer realm.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="`+strings.Replace(realm.URL, "127.0.0.1", "localhost", 1)+`/token"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	rr, ref := fetchRef(t, srv)
	_, err := rr.FetchManifest(context.Background(), ref, &Credential{Username: "u", Secret: "secret"})
	if asked != 0 || reasonOf(err) != ReasonUnauthorized {
		t.Fatalf("a realm the registry is not bound to was contacted %d time(s) (err %v)", asked, err)
	}
}

// An identity token (Docker's identitytoken, a helper's "<token>" user) is exchanged at the bound realm as an OAuth2
// refresh token, never sent as Basic.
func TestFetchManifestExchangesAnIdentityToken(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/oauth2/token" {
			_ = req.ParseForm()
			if req.Method != http.MethodPost || req.PostForm.Get("grant_type") != "refresh_token" || req.PostForm.Get("refresh_token") != "idtok" ||
				req.PostForm.Get("scope") != "repository:team/app:pull" || req.Header.Get("Authorization") != "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"acc"}`))
			return
		}
		if req.Header.Get("Authorization") != "Bearer acc" {
			w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/oauth2/token",service="reg",scope="repository:team/app:pull"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"schemaVersion":2}`))
	}))
	defer srv.Close()
	r, ref := fetchRef(t, srv)
	if body, err := r.FetchManifest(context.Background(), ref, &Credential{IdentityToken: "idtok"}); err != nil || string(body) != `{"schemaVersion":2}` {
		t.Fatalf("identity token not exchanged: %v", err)
	}
	if (&Credential{Username: "u", Secret: "s", IdentityToken: "idtok"}).basic() != "" {
		t.Error("an identity token went out as Basic")
	}
}

func TestFetchManifestNeedsADigest(t *testing.T) {
	if _, err := (&Resolver{}).FetchManifest(context.Background(), Reference{Host: "h", Repo: "r", Tag: "v1"}, nil); err == nil {
		t.Fatal("a tag reference fetched; only a digest names fixed bytes")
	}
}

// A token endpoint's answer is read up to maxTokenResponse: a realm that
// answers without end is an error, never a token the runner buffered whole.
func TestFetchTokenBoundsTheResponse(t *testing.T) {
	realm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"token":"` + strings.Repeat("a", 2*maxTokenResponse) + `"}`))
	}))
	defer realm.Close()
	r := &Resolver{}
	if tok, err := r.fetchToken(context.Background(), realm.Client(), `Bearer realm="`+realm.URL+`/token"`, ""); err == nil {
		t.Fatalf("an oversize token response was accepted (%d bytes)", len(tok))
	}
}

// A token service that fails is the registry's outage, not a refused login: a 5xx or a dropped connection at the
// realm is registry-error, a realm that refuses the login is unauthorized, for the Basic and the identity-token
// exchange alike.
func TestFetchManifestTokenServiceReasons(t *testing.T) {
	tests := []struct {
		name   string
		cred   *Credential
		status int
		want   string
	}{
		{"token service 503", nil, http.StatusServiceUnavailable, ReasonRegistryError},
		{"token service 500, identity token", &Credential{IdentityToken: "id"}, http.StatusInternalServerError, ReasonRegistryError},
		{"token service refuses the login", &Credential{Username: "u", Secret: "p"}, http.StatusUnauthorized, ReasonUnauthorized},
		{"token service forbids, identity token", &Credential{IdentityToken: "id"}, http.StatusForbidden, ReasonUnauthorized},
		{"token service drops the connection", nil, 0, ReasonRegistryError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				if req.URL.Path == "/token" {
					if tt.status == 0 {
						if conn, _, err := w.(http.Hijacker).Hijack(); err == nil {
							_ = conn.Close()
						}
						return
					}
					w.WriteHeader(tt.status)
					return
				}
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="reg"`)
				w.WriteHeader(http.StatusUnauthorized)
			}))
			defer srv.Close()
			r, ref := fetchRef(t, srv)
			_, err := r.FetchManifest(context.Background(), ref, tt.cred)
			if got := reasonOf(err); got != tt.want {
				t.Fatalf("reason %q, want %q (err %v)", got, tt.want, err)
			}
		})
	}
}

// A token endpoint's error body never reaches the error text: the request carried the registry login, and an
// endpoint that echoes it would put the secret in the runner's log.
func TestFetchTokenErrorOmitsTheBody(t *testing.T) {
	const secret = "s3cr3t-login"
	realm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("bad login " + req.Header.Get("Authorization")))
	}))
	defer realm.Close()
	r := &Resolver{}
	_, err := r.fetchToken(context.Background(), realm.Client(), `Bearer realm="`+realm.URL+`/token"`, "Basic "+secret)
	if err == nil {
		t.Fatal("a 400 from the token endpoint was accepted")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error text carries the endpoint's body: %v", err)
	}
}
