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

package workspacenode

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const (
	tenantID    = "5b3f6f0a-0000-4000-8000-000000000001"
	workspaceID = "7c1e2a90-0000-4000-8000-0000000000aa"
	linkDigest  = "0b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff0"
)

// verifyProof is the platform's check of a poll proof (compute_grant_poll.go
// verifyComputePollProof), restated: header exactly {alg, typ}, an ES256
// signature by pub over the signing input, and the claims it returns.
func verifyProof(t *testing.T, proof string, pub *ecdsa.PublicKey) map[string]any {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("proof is not compact: %q", proof)
	}
	var header map[string]string
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	if err := json.Unmarshal(raw, &header); err != nil || len(header) != 2 || header["alg"] != "ES256" || header["typ"] != PollTyp {
		t.Fatalf("proof header %s", raw)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if len(sig) != 64 || !ecdsa.Verify(pub, sum[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("proof signature does not verify under the node key")
	}
	var claims map[string]any
	raw, _ = base64.RawURLEncoding.DecodeString(parts[1])
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func nodeKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestPollSignsEveryFieldThePlatformActsOn(t *testing.T) {
	k := nodeKey(t)
	key, _ := KeySHA256(k.Public())
	ep := netip.MustParseAddrPort("198.51.100.7:40001")
	var seen map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in map[string]string
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if r.Method != http.MethodPost || r.URL.Path != PollPath || dec.Decode(&in) != nil || len(in) != 3 ||
			in["tenant_id"] != tenantID || in["key_sha256"] != key {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		seen = verifyProof(t, in["proof"], &k.PublicKey)
		_, _ = w.Write([]byte(`{"token":"tok","grant_id":"g1","expires_at":"2026-12-10T00:05:00Z"}`))
	}))
	defer srv.Close()
	now := time.Unix(1_800_000_000, 0)
	p := Poller{PlatformURL: srv.URL, TenantID: tenantID, WorkspaceID: workspaceID, NodeKey: k, HTTP: srv.Client(), Now: func() time.Time { return now }}
	token, ok, err := p.Poll(context.Background(), ep, linkDigest)
	if err != nil || !ok || token != "tok" {
		t.Fatalf("poll: %q %v %v", token, ok, err)
	}
	want := map[string]any{"htm": "POST", "htu": srv.URL + PollPath, "iat": float64(now.Unix()), "tenant_id": tenantID,
		"key_sha256": key, "workspace_id": workspaceID, "node_endpoint": ep.String(), "link_key_digest": linkDigest}
	jti, _ := seen["jti"].(string)
	if b, err := base64.RawURLEncoding.DecodeString(jti); err != nil || len(b) < 16 {
		t.Fatalf("jti %q: want at least 16 random bytes", jti)
	}
	delete(seen, "jti")
	if len(seen) != len(want) {
		t.Fatalf("claims %v, want exactly %v plus jti", seen, want)
	}
	for name, v := range want {
		if seen[name] != v {
			t.Errorf("claim %s = %v, want %v", name, seen[name], v)
		}
	}
	// Each poll is a fresh proof: the platform spends a jti once.
	if _, _, err := p.Poll(context.Background(), ep, linkDigest); err != nil {
		t.Fatal(err)
	}
	if seen["jti"] == jti {
		t.Error("two polls carried one jti")
	}
}

func TestPollAnswers(t *testing.T) {
	k := nodeKey(t)
	for _, c := range []struct {
		name       string
		status     int
		body, wait string
		location   string
		check      func(t *testing.T, token string, ok bool, err error)
	}{
		{name: "no request in 25 s", status: http.StatusNoContent, check: func(t *testing.T, _ string, ok bool, err error) {
			if ok || err != nil {
				t.Fatalf("204: ok %v err %v", ok, err)
			}
		}},
		{name: "refused", status: http.StatusUnauthorized, body: `{"error":"refused"}`, check: func(t *testing.T, _ string, ok bool, err error) {
			if ok || !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "refused") {
				t.Fatalf("401: %v", err)
			}
		}},
		{name: "a refusal with a body over the cap is still a refusal", status: http.StatusUnauthorized, body: strings.Repeat("x", maxAnswer+10), check: func(t *testing.T, _ string, _ bool, err error) {
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("401 with a large body: %v", err)
			}
		}},
		{name: "not entitled", status: http.StatusForbidden, body: `{"error":"not_entitled"}`, check: func(t *testing.T, _ string, _ bool, err error) {
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("403: %v", err)
			}
		}},
		{name: "unavailable waits as told", status: http.StatusServiceUnavailable, wait: "17", check: func(t *testing.T, _ string, _ bool, err error) {
			var ra *RetryAfter
			if !errors.As(err, &ra) || ra.Wait != 17*time.Second {
				t.Fatalf("503: %v", err)
			}
		}},
		{name: "a wait with a body over the cap is still a wait", status: http.StatusServiceUnavailable, wait: "120", body: strings.Repeat("x", maxAnswer+10), check: func(t *testing.T, _ string, _ bool, err error) {
			var ra *RetryAfter
			if !errors.As(err, &ra) || ra.Wait != 120*time.Second {
				t.Fatalf("503 with a large body: %v", err)
			}
		}},
		{name: "a wait past five minutes is clamped", status: http.StatusTooManyRequests, wait: "86400", check: func(t *testing.T, _ string, _ bool, err error) {
			var ra *RetryAfter
			if !errors.As(err, &ra) || ra.Wait != 5*time.Minute {
				t.Fatalf("429: %v", err)
			}
		}},
		{name: "the control", status: http.StatusOK, body: `{"token":"t","grant_id":"g","expires_at":"2026-12-10T00:05:00Z"}`, check: func(t *testing.T, token string, ok bool, err error) {
			if err != nil || !ok || token != "t" {
				t.Fatalf("a well-formed answer: %q %v %v", token, ok, err)
			}
		}},
		{name: "trailing data", status: http.StatusOK, body: `{"token":"t","grant_id":"g","expires_at":"2026-12-10T00:05:00Z"}{}`, check: refused},
		{name: "unknown member", status: http.StatusOK, body: `{"token":"t","grant_id":"g","expires_at":"2026-12-10T00:05:00Z","node_endpoint":"1.2.3.4:5"}`, check: func(t *testing.T, token string, ok bool, err error) {
			refused(t, token, ok, err)
			if strings.Contains(err.Error(), "node_endpoint") {
				t.Fatalf("the answer's own text reached the error: %v", err)
			}
		}},
		{name: "no token", status: http.StatusOK, body: `{"grant_id":"g","expires_at":"2026-12-10T00:05:00Z"}`, check: refused},
		{name: "no grant id", status: http.StatusOK, body: `{"token":"t","expires_at":"2026-12-10T00:05:00Z"}`, check: refused},
		{name: "no expiry", status: http.StatusOK, body: `{"token":"t","grant_id":"g"}`, check: refused},
		{name: "an expiry that is not a time", status: http.StatusOK, body: `{"token":"t","grant_id":"g","expires_at":"soon"}`, check: refused},
		{name: "an error code the poll never sends is not logged", status: http.StatusUnauthorized, body: `{"error":"call_support_at_evil.example"}`, check: func(t *testing.T, _ string, _ bool, err error) {
			if !errors.Is(err, ErrRefused) || strings.Contains(err.Error(), "evil") {
				t.Fatalf("401: %v", err)
			}
		}},
		{name: "over the cap", status: http.StatusOK, body: `{"token":"` + strings.Repeat("a", maxAnswer) + `"}`, check: refused},
		{name: "a redirect is not followed and its target is not logged", status: http.StatusFound, check: func(t *testing.T, token string, ok bool, err error) {
			refused(t, token, ok, err)
			if strings.Contains(err.Error(), "elsewhere") {
				t.Fatalf("the redirect target reached the error: %v", err)
			}
		}},
		{name: "a malformed redirect target is not logged", status: http.StatusFound, location: "https://elsewhere.example/%zz?sig=SECRET", check: func(t *testing.T, token string, ok bool, err error) {
			refused(t, token, ok, err)
			if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "elsewhere") {
				t.Fatalf("the redirect target reached the error: %v", err)
			}
		}},
		{name: "a repeated token", status: http.StatusOK, body: `{"token":"t","grant_id":"g","expires_at":"2026-12-10T00:05:00Z","token":"u"}`, check: refused},
		{name: "a key in another case", status: http.StatusOK, body: `{"Token":"t","grant_id":"g","expires_at":"2026-12-10T00:05:00Z"}`, check: refused},
		{name: "free text never reaches the error", status: http.StatusTeapot, body: `{"error":"<script>\nalert(1)"}`, check: func(t *testing.T, _ string, _ bool, err error) {
			if err == nil || strings.Contains(err.Error(), "script") {
				t.Fatalf("418: %v", err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if c.wait != "" {
					w.Header().Set("Retry-After", c.wait)
				}
				if c.status == http.StatusFound {
					loc := c.location
					if loc == "" {
						loc = "https://elsewhere.example/"
					}
					w.Header().Set("Location", loc)
				}
				w.WriteHeader(c.status)
				_, _ = w.Write([]byte(c.body))
			}))
			defer srv.Close()
			token, ok, err := Poller{PlatformURL: srv.URL, TenantID: tenantID, WorkspaceID: workspaceID, NodeKey: k}.
				Poll(context.Background(), netip.MustParseAddrPort("198.51.100.7:40001"), linkDigest)
			c.check(t, token, ok, err)
		})
	}
}

func refused(t *testing.T, token string, ok bool, err error) {
	t.Helper()
	if err == nil || ok || token != "" {
		t.Fatalf("accepted: %q %v %v", token, ok, err)
	}
}
