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

package attestclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

const tenant = "7d0c3b52-1c1e-4a55-8f61-3f1f6b0a9e21"

// The tenant is the only query parameter on both doors and is in no body.
func TestClient_TenantInQueryOnly(t *testing.T) {
	type seen struct{ path, query, body string }
	var got []seen
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = append(got, seen{r.URL.Path, r.URL.RawQuery, string(b)})
		_ = json.NewEncoder(w).Encode(map[string]string{"attempt_id": "a1", "registration_gitoid": "g1"})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL + "/", TenantID: tenant}
	if _, err := c.Begin(context.Background(), nodeevidence.AttestBeginRequest{EKPublicDERB64: "ZWs="}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Activate(context.Background(), nodeevidence.AttestActivateRequest{AttemptID: "a1"}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].path != nodeevidence.PathAttestBegin || got[1].path != nodeevidence.PathAttestActivate {
		t.Fatalf("requests: %+v", got)
	}
	for _, s := range got {
		if s.query != nodeevidence.QueryTenantID+"="+tenant {
			t.Fatalf("%s query %q, want only the tenant", s.path, s.query)
		}
		if strings.Contains(s.body, "tenant") {
			t.Fatalf("%s body carries a tenant: %s", s.path, s.body)
		}
	}
}

func TestClient_Refusals(t *testing.T) {
	ctx := context.Background()
	for _, c := range []Client{
		{BaseURL: "http://platform.example.com", TenantID: tenant},
		{BaseURL: "ftp://127.0.0.1", TenantID: tenant},
	} {
		if _, err := c.Begin(ctx, nodeevidence.AttestBeginRequest{}); err == nil || !strings.Contains(err.Error(), "https required") {
			t.Fatalf("%s: %v", c.BaseURL, err)
		}
	}
	if _, err := (&Client{BaseURL: "https://platform.example.com"}).Begin(ctx, nodeevidence.AttestBeginRequest{}); err == nil ||
		!strings.Contains(err.Error(), "tenant id is required") {
		t.Fatalf("no tenant: %v", err)
	}
	// A redirect would replay the body (the activation secret) unchecked.
	var replayed bool
	sink := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { replayed = true }))
	defer sink.Close()
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		srv := httptest.NewServer(http.RedirectHandler(sink.URL+nodeevidence.PathAttestActivate, code))
		_, err := (&Client{BaseURL: srv.URL, TenantID: tenant}).Activate(ctx, nodeevidence.AttestActivateRequest{})
		srv.Close()
		if err == nil || replayed {
			t.Fatalf("%d redirect followed (replayed=%v): %v", code, replayed, err)
		}
	}
}
