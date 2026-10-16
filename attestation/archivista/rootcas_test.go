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

package archivista

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/dsse"
)

// An appliance on a private-CA certificate uploads its VSA to its own
// Archivista. The system roots do not hold that CA, so the client must be able
// to verify against a pool the operator configured, without turning
// verification off (judge#13119).
func TestWithRootCAsVerifiesAPrivateCA(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"gitoid":"abc"}`))
	}))
	defer srv.Close()
	env := dsse.Envelope{PayloadType: "t", Payload: []byte("p")}

	_, err := New(srv.URL).Store(context.Background(), env)
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("without the pool the private CA must be refused, got %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := New(srv.URL, WithRootCAs(pool), WithTimeout(7*time.Second))
	got, err := c.Store(context.Background(), env)
	if err != nil || got != "abc" {
		t.Fatalf("with the pool the upload must verify: gitoid=%q err=%v", got, err)
	}
	if c.client.CheckRedirect == nil {
		t.Fatal("WithRootCAs must keep the same-origin redirect guard")
	}
	if c.client.Timeout != 7*time.Second {
		t.Fatalf("WithRootCAs must not reset the timeout, got %v", c.client.Timeout)
	}

	// An empty pool still refuses: the option replaces trust, it never
	// disables verification.
	if _, err := New(srv.URL, WithRootCAs(x509.NewCertPool())).Store(context.Background(), env); err == nil {
		t.Fatal("a server whose certificate is not in the pool must be refused")
	}
}

// A nil pool changes nothing.
func TestWithRootCAsNilKeepsTheDefaultClient(t *testing.T) {
	c := New("https://example.invalid", WithRootCAs(nil))
	if c.client.Transport != nil {
		t.Fatalf("nil pool must leave the default transport, got %T", c.client.Transport)
	}
}
