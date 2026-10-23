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
