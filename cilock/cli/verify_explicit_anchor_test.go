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

package cli

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/attestation/standards"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/spf13/cobra"
)

// TestExplicitAnchorCreditsPrincipalIssuedWithoutSession is #14975 end to
// end: a verifier with no login session, evidence signed by an enrolled agent
// leaf under the platform root (through its intermediate), and
// --platform-anchor-sha256 naming that root. principal_issued is credited
// only with the pin; without it, today's ALPS-0 stands.
func TestExplicitAnchorCreditsPrincipalIssuedWithoutSession(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)

	root, rootKey := testCA(t)
	inter, interKey := certUnder(t, root, rootKey, true, certificate.Extensions{}, nil)
	agent, _ := certUnder(t, inter, interKey, false,
		certificate.Extensions{Issuer: "https://platform.example/fulcio/oidc/agent"}, nil,
		"spiffe://platform.example/tenant/t/agent/a")
	bundle := string(pemOf(inter, root))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/judge-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signing": map[string]any{"trust_bundle_pem": bundle}})
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(root.Raw)
	results := map[string]policy.StepResult{"build": {Passed: []policy.PassedCollection{
		passedVia(t, agent, []*x509.Certificate{inter}, true),
	}}}

	resolve := func(t *testing.T, flags ...string) *options.VerifyOptions {
		t.Helper()
		vo := &options.VerifyOptions{}
		cmd := &cobra.Command{Use: "verify"}
		vo.AddFlags(cmd)
		if err := cmd.ParseFlags(append([]string{"--platform-url", srv.URL}, flags...)); err != nil {
			t.Fatal(err)
		}
		if err := vo.ResolvePlatformDefaults(cmd); err != nil {
			t.Fatalf("resolve: %v", err)
		}
		return vo
	}
	ceiling := func(t *testing.T, vo *options.VerifyOptions) (standards.Observations, string) {
		t.Helper()
		_, ao, ok := verifyObservations(results, platformAnchorRoots(vo.PlatformAnchorPEM))
		if !ok {
			t.Fatal("no observations from a passed collection")
		}
		return ao, standards.ComputeSplit(ao, ao, standards.ScopeVerify, standards.AudienceHuman).ALPS.Ceiling
	}

	t.Run("pinned root: principal issued", func(t *testing.T) {
		vo := resolve(t, "--platform-anchor-sha256", hex.EncodeToString(sum[:]))
		ao, got := ceiling(t, vo)
		if !ao.ChainsToPlatformAnchor || got != "ALPS-1" {
			t.Fatalf("chains=%v ceiling=%s, want the agent leaf credited as platform issued (ALPS-1)", ao.ChainsToPlatformAnchor, got)
		}
		if vo.PlatformAnchorSource != options.AnchorSourceExplicitPin {
			t.Fatalf("anchor source %q, want %q", vo.PlatformAnchorSource, options.AnchorSourceExplicitPin)
		}
	})

	t.Run("no pin, no session: unchanged", func(t *testing.T) {
		vo := resolve(t)
		ao, got := ceiling(t, vo)
		if ao.ChainsToPlatformAnchor || got != "ALPS-0" {
			t.Fatalf("chains=%v ceiling=%s, want no anchor and ALPS-0 as before", ao.ChainsToPlatformAnchor, got)
		}
	})

	t.Run("operator policy CA roots alone: still no anchor", func(t *testing.T) {
		vo := resolve(t, "--policy-ca-roots", "/path/to/root.pem")
		if ao, got := ceiling(t, vo); ao.ChainsToPlatformAnchor || got != "ALPS-0" {
			t.Fatalf("SECURITY: --policy-ca-roots anchored issuance (chains=%v ceiling=%s)", ao.ChainsToPlatformAnchor, got)
		}
	})
}
