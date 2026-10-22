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

// jade:ring local

package nodereceipt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

const tenant = "7d0c3b52-1c1e-4a55-8f61-3f1f6b0a9e21"

func TestGitoidIsTheGitBlobDigestOfTheBytes(t *testing.T) {
	sum := sha256.Sum256([]byte("blob 5\x00hello"))
	require.Equal(t, "gitoid:blob:sha256:"+hex.EncodeToString(sum[:]), Gitoid([]byte("hello")))
}

func platform(t *testing.T, handler func(w http.ResponseWriter, body []byte)) (*httptest.Server, *[]byte) {
	t.Helper()
	var got []byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/api/node/boundary", r.URL.Path)
		require.Equal(t, "tenant_id="+tenant, r.URL.RawQuery)
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		got, _ = io.ReadAll(r.Body)
		handler(w, got)
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

// The platform's gitoid must be of the exact bytes posted, in either form.
func TestUploadReturnsTheGitoidOfThePostedBytes(t *testing.T) {
	env := []byte(`{"payload":"e30=","payloadType":"application/vnd.in-toto+json","signatures":[]}`)
	for name, answer := range map[string]string{
		"uri": Gitoid(env), "bare hex": strings.TrimPrefix(Gitoid(env), "gitoid:blob:sha256:"),
	} {
		srv, got := platform(t, func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + answer + `"}`))
		})
		gid, err := Upload(context.Background(), srv.Client(), srv.URL, tenant, env)
		require.NoError(t, err, name)
		require.Equal(t, Gitoid(env), gid, name)
		require.Equal(t, env, *got, name)
	}
}

// An attacker's capability here is the network or a platform that stores
// something else: every answer but the gitoid of these bytes is a refusal.
func TestUploadRefusesAnyOtherAnswer(t *testing.T) {
	env := []byte(`{"payload":"e30="}`)
	other := Gitoid([]byte(`{"payload":"e30=" }`))
	for name, h := range map[string]func(http.ResponseWriter, []byte){
		"gitoid of other bytes": func(w http.ResponseWriter, _ []byte) { _, _ = w.Write([]byte(`{"receipt_gitoid":"` + other + `"}`)) },
		"gitoid prefix only": func(w http.ResponseWriter, _ []byte) {
			_, _ = w.Write([]byte(`{"receipt_gitoid":"gitoid:blob:sha256:"}`))
		},
		"other field name": func(w http.ResponseWriter, b []byte) { _, _ = w.Write([]byte(`{"gitoid":"` + Gitoid(b) + `"}`)) },
		"extra field": func(w http.ResponseWriter, b []byte) {
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `","x":1}`))
		},
		"two values": func(w http.ResponseWriter, b []byte) {
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `"}{}`))
		},
		// json.Decoder.More reports false before an unmatched delimiter.
		"trailing ]": func(w http.ResponseWriter, b []byte) {
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `"}]`))
		},
		"trailing }": func(w http.ResponseWriter, b []byte) {
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `"}}`))
		},
		"trailing garbage": func(w http.ResponseWriter, b []byte) {
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `"} x`))
		},
		"empty body": func(w http.ResponseWriter, _ []byte) {},
		"unauthorized": func(w http.ResponseWriter, b []byte) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `"}`))
		},
		"accepted not stored": func(w http.ResponseWriter, b []byte) {
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(b) + `"}`))
		},
		"oversized": func(w http.ResponseWriter, _ []byte) { _, _ = w.Write([]byte(strings.Repeat(" ", maxResponseBytes+1))) },
	} {
		srv, _ := platform(t, h)
		gid, err := Upload(context.Background(), srv.Client(), srv.URL, tenant, env)
		require.Error(t, err, name)
		require.Empty(t, gid, name)
	}
}

// A redirect is never followed: a 307 or 308 would replay the signed body to
// a target the https check never saw. The client's own CheckRedirect is not
// trusted either.
func TestUploadNeverFollowsARedirect(t *testing.T) {
	env := []byte(`{"payload":"e30="}`)
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`{"receipt_gitoid":"` + Gitoid(env) + `"}`))
	}))
	t.Cleanup(plain.Close)
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		srv, _ := platform(t, func(w http.ResponseWriter, _ []byte) {
			w.Header().Set("Location", plain.URL+"/api/node/boundary")
			w.WriteHeader(code)
		})
		hc := srv.Client()
		hc.CheckRedirect = nil // the default policy, which follows
		gid, err := Upload(context.Background(), hc, srv.URL, tenant, env)
		require.Error(t, err, code)
		require.Empty(t, gid, code)
	}
	require.Zero(t, hits.Load(), "the signed body reached the redirect target")
}

func TestUploadRefusesAnUnsafeTargetBeforeSending(t *testing.T) {
	for name, u := range map[string]string{
		"http": "http://platform.example", "no host": "https://", "userinfo": "https://u:p@platform.example",
		"query": "https://platform.example?x=1", "fragment": "https://platform.example#x", "garbage": "::",
	} {
		_, err := Upload(context.Background(), http.DefaultClient, u, tenant, []byte(`{}`))
		require.Error(t, err, name)
	}
	for _, tid := range []string{"", strings.ToUpper(tenant), tenant + "&tenant_id=x", "not-a-uuid"} {
		_, err := Upload(context.Background(), http.DefaultClient, "https://platform.example", tid, []byte(`{}`))
		require.Error(t, err, tid)
	}
}

// The platform answers 401 not_registered for every node it no longer takes
// receipts from: revoked, expired, its EK approval revoked, or named under
// another tenant (judge-api handlers_node_boundary.go). The operator sees
// that and the fix, not a raw status line; any other answer stays an
// ordinary refusal.
func TestUploadNamesANodeThePlatformNoLongerAccepts(t *testing.T) {
	env := []byte(`{"payload":"e30="}`)
	srv, _ := platform(t, func(w http.ResponseWriter, _ []byte) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"not_registered"}`))
	})
	gid, err := Upload(context.Background(), srv.Client(), srv.URL, tenant, env)
	require.Empty(t, gid)
	require.ErrorIs(t, err, ErrNodeNotRegistered)
	for _, want := range []string{tenant, "revoked", "expired", "not started", "Nodes page", "cilock node enroll"} {
		require.Contains(t, err.Error(), want)
	}
	// ErrorResponse's optional message does not hide the code.
	srv, _ = platform(t, func(w http.ResponseWriter, _ []byte) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"not_registered","message":"registration revoked"}`))
	})
	_, err = Upload(context.Background(), srv.Client(), srv.URL, tenant, env)
	require.ErrorIs(t, err, ErrNodeNotRegistered)

	for name, h := range map[string]func(http.ResponseWriter, []byte){
		"401 another code": func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthenticated"}`))
		},
		"503 with the code": func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"not_registered"}`))
		},
		"401 two values": func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"not_registered"}{}`))
		},
		"401 extra field": func(w http.ResponseWriter, _ []byte) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"not_registered","x":1}`))
		},
	} {
		srv, _ := platform(t, h)
		_, err := Upload(context.Background(), srv.Client(), srv.URL, tenant, env)
		require.Error(t, err, name)
		require.NotErrorIs(t, err, ErrNodeNotRegistered, name)
	}
}
