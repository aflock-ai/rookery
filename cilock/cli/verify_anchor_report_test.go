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
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"strings"
	"testing"

	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
)

// TestPlatformAnchorReport: verify's JSON names the anchor source and the
// roots it judged issuance against, and "none" whenever the anchor PEM yields
// no root, whatever source was recorded.
func TestPlatformAnchorReport(t *testing.T) {
	root, rootKey := testCA(t)
	inter, _ := certUnder(t, root, rootKey, true, certificate.Extensions{}, nil)
	sum := sha256.Sum256(root.Raw)

	cases := []struct {
		name       string
		anchor     []*x509.Certificate
		source     string
		wantSource string
		wantRoots  []string
	}{
		{"explicit pin", platformAnchorRoots(pemOf(root)), options.AnchorSourceExplicitPin, "explicit-pin", []string{hex.EncodeToString(sum[:])}},
		{"login session", platformAnchorRoots(pemOf(inter, root)), options.AnchorSourceLoginSession, "login-session", []string{hex.EncodeToString(sum[:])}},
		{"no anchor", nil, "", "none", nil},
		{"a source but no parseable root", platformAnchorRoots(pemOf(inter)), options.AnchorSourceExplicitPin, "none", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := platformAnchorReport(c.anchor, c.source)
			if r.Source != c.wantSource || strings.Join(r.RootSHA256, ",") != strings.Join(c.wantRoots, ",") {
				t.Fatalf("report %+v, want source %q roots %v", r, c.wantSource, c.wantRoots)
			}
			var buf bytes.Buffer
			if err := writeVerifyVerdictJSON(&buf, VerifyVerdict{Passed: true, Verdict: "passed", PlatformAnchor: r}); err != nil {
				t.Fatal(err)
			}
			want := `"platformAnchor":{"source":"` + c.wantSource + `","rootSha256":[`
			if !strings.Contains(strings.Join(strings.Fields(buf.String()), ""), want) {
				t.Fatalf("JSON %s does not carry %s", buf.String(), want)
			}
		})
	}
}

// TestPlatformSignerReport: verify's JSON names the platform signer it judges
// an ALPS 2 node registration against, and which pin produced it. It reports
// "none" whenever that comparison cannot credit anything: no anchor to chain
// the registration to, or a signer missing either field (isPlatformSigner
// matches nothing then), whatever source was recorded.
func TestPlatformSignerReport(t *testing.T) {
	anchored := &PlatformAnchorReport{Source: options.AnchorSourceExplicitPin, RootSHA256: []string{"ab"}}
	unanchored := &PlatformAnchorReport{Source: anchorSourceNone, RootSHA256: []string{}}
	signer := platformconfig.PlatformSigner{SAN: "signer@platform.example", Issuer: "https://platform.example/fulcio/oidc"}

	cases := []struct {
		name       string
		anchor     *PlatformAnchorReport
		signer     platformconfig.PlatformSigner
		source     string
		wantSource string
		wantSAN    string
		wantIssuer string
	}{
		{"explicit pin", anchored, signer, options.AnchorSourceExplicitPin, "explicit-pin", signer.SAN, signer.Issuer},
		{"login session", anchored, signer, options.AnchorSourceLoginSession, "login-session", signer.SAN, signer.Issuer},
		{"root pin only: no signer", anchored, platformconfig.PlatformSigner{}, "", "none", "", ""},
		{"a signer but no anchor", unanchored, signer, options.AnchorSourceLoginSession, "none", "", ""},
		{"a source but no SAN", anchored, platformconfig.PlatformSigner{Issuer: signer.Issuer}, options.AnchorSourceLoginSession, "none", "", ""},
		{"a source but no issuer", anchored, platformconfig.PlatformSigner{SAN: signer.SAN}, options.AnchorSourceLoginSession, "none", "", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := platformSignerReport(c.anchor, c.signer, c.source)
			if r.Source != c.wantSource || r.SAN != c.wantSAN || r.Issuer != c.wantIssuer {
				t.Fatalf("report %+v, want source %q san %q issuer %q", r, c.wantSource, c.wantSAN, c.wantIssuer)
			}
			var buf bytes.Buffer
			if err := writeVerifyVerdictJSON(&buf, VerifyVerdict{Passed: true, Verdict: "passed", PlatformSigner: r}); err != nil {
				t.Fatal(err)
			}
			want := `"platformSigner":{"source":"` + c.wantSource + `","san":"` + c.wantSAN + `","issuer":"` + c.wantIssuer + `"}`
			if !strings.Contains(strings.Join(strings.Fields(buf.String()), ""), want) {
				t.Fatalf("JSON %s does not carry %s", buf.String(), want)
			}
		})
	}
}
