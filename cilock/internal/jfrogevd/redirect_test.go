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

package jfrogevd

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sink records every request that reaches a host the token must not reach.
type sink struct {
	mu   sync.Mutex
	hits []string
}

func (s *sink) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hits = append(s.hits, r.Host+" "+r.Header.Get("Authorization"))
	s.mu.Unlock()
	_, _ = w.Write([]byte("{}"))
}

func (s *sink) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := s.hits
	s.hits = nil
	return h
}

// redirectRig is a JFrog platform at http://jfrog.test that answers every
// request with a 307 to target, and an attacker that answers for every other
// name, port and scheme. The dialer routes by name, so subdomains and IP
// literals are real hosts to the client.
type redirectRig struct {
	c      Client
	evil   *sink
	origin *sink
	mu     sync.Mutex
	target string
}

func newRedirectRig(t *testing.T) *redirectRig {
	x := &redirectRig{evil: &sink{}, origin: &sink{}}
	evil := httptest.NewServer(x.evil)
	evilTLS := httptest.NewTLSServer(x.evil)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ui/login": // an open redirect: Location comes from the query
			http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusTemporaryRedirect)
		case "/landed":
			x.origin.ServeHTTP(w, r)
		default:
			x.mu.Lock()
			to := x.target
			x.mu.Unlock()
			http.Redirect(w, r, to, http.StatusTemporaryRedirect)
		}
	}))
	t.Cleanup(func() { evil.Close(); evilTLS.Close(); origin.Close() })
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			to := evil.Listener.Addr().String()
			switch {
			case host == "jfrog.test" && port == "80":
				to = origin.Listener.Addr().String()
			case port == "443":
				to = evilTLS.Listener.Addr().String()
			}
			return (&net.Dialer{}).DialContext(ctx, network, to)
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: the test's own attacker endpoint; it must accept the handshake to record the leak
	}
	x.c = Client{URL: "http://jfrog.test", Token: token, HTTP: &http.Client{Transport: tr}}
	return x
}

func (x *redirectRig) to(target string) {
	x.mu.Lock()
	x.target = target
	x.mu.Unlock()
}

// The token goes to the platform and the registry hosts the caller named, so
// a redirect is a second chance to aim it elsewhere: net/http follows it and
// resends Authorization to the same name on any port or scheme, and to any
// subdomain. Every redirect off the request's own origin is refused before a
// byte reaches the target, both on the platform calls and on the registry HEAD.
func TestTheTokenNeverFollowsARedirectOffItsOrigin(t *testing.T) {
	x := newRedirectRig(t)
	d, err := name.NewDigest("jfrog.test/docker-local/app@sha256:" + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	require.NoError(t, err)
	calls := map[string]func() error{
		"platform POST": func() error { return x.c.RegisterKey(context.Background(), "k1", "pem") },
		"registry HEAD": func() error { _, err := x.c.Subjects(context.Background(), d); return err },
	}
	for what, target := range map[string]string{
		"another host":              "http://evil.example/steal",
		"a subdomain":               "http://evil.jfrog.test/steal",
		"another port":              "http://jfrog.test:8080/steal",
		"https on the same name":    "https://jfrog.test/steal",
		"userinfo hiding the host":  "http://jfrog.test:80@evil.jfrog.test/steal",
		"an IP literal":             "http://169.254.169.254/latest/meta-data/",
		"an open redirect in query": "http://jfrog.test/ui/login?next=http://evil.jfrog.test/steal",
	} {
		x.to(target)
		for call, do := range calls {
			// assert, not require: every route is reported, not just the first.
			err := do()
			assert.Empty(t, x.evil.take(), "%s redirected to %s: a request reached the attacker", call, what)
			if assert.Error(t, err, "%s redirected to %s", call, what) {
				assert.NotContains(t, err.Error(), token)
			}
		}
	}

	// A redirect that stays on the origin is still followed, with the token.
	x.to("/landed")
	require.NoError(t, x.c.RegisterKey(context.Background(), "k1", "pem"))
	require.Equal(t, []string{"jfrog.test Bearer " + token}, x.origin.take())
	require.Empty(t, x.evil.take())
}
