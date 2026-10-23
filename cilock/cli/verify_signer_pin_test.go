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
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// The platform signer pin (docs/design/planned/verify-explicit-signer-pin.md).

const (
	pinSAN    = "platform-signer@platform.example"
	pinIssuer = "https://platform.example/fulcio/oidc"
)

// signerPinPlatform is a discovery stub serving root as the trust bundle
// and the given platform_signer, plus the root pin that matches it.
func signerPinPlatform(t *testing.T, root *x509.Certificate, san, issuer string) (url, rootPin string) {
	t.Helper()
	bundle := string(pemOf(root))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/judge-configuration" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signing": map[string]any{
			"trust_bundle_pem": bundle,
			"platform_signer":  map[string]any{"san": san, "issuer": issuer},
		}})
	}))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(root.Raw)
	return srv.URL, hex.EncodeToString(sum[:])
}

func resolveVerify(t *testing.T, flags ...string) (*options.VerifyOptions, error) {
	t.Helper()
	vo := &options.VerifyOptions{}
	cmd := &cobra.Command{Use: "verify"}
	vo.AddFlags(cmd)
	if err := cmd.ParseFlags(flags); err != nil {
		return vo, err
	}
	return vo, vo.ResolvePlatformDefaults(cmd)
}

func sessionless(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
}

// TestPlatformSignerPinFlags: half a signer pin, a signer pin with no root
// pin, and an empty or whitespace value all refuse, by flag and over
// cilockd's MCP verify tool. A missing field is never a wildcard. Each case
// is resolved against a platform that would otherwise succeed, so a refusal
// is the flag check, not a fetch failure.
func TestPlatformSignerPinFlags(t *testing.T) {
	_, root := mintBoundaryCA(t)
	url, rootPin := signerPinPlatform(t, root, pinSAN, pinIssuer)
	base := []string{"--platform-url", url, "--platform-anchor-sha256", rootPin}

	refused := func(t *testing.T, vo *options.VerifyOptions, err error) {
		t.Helper()
		if err == nil {
			t.Fatalf("SECURITY: signer pin accepted, signer %+v", vo.PlatformSigner)
		}
		if vo.PlatformSigner.SAN != "" || vo.PlatformSigner.Issuer != "" {
			t.Fatalf("SECURITY: a refused signer pin still set a signer %+v", vo.PlatformSigner)
		}
	}

	for _, c := range []struct {
		name  string
		flags []string
	}{
		{"SAN without issuer", append(base, "--platform-signer-san", pinSAN)},
		{"issuer without SAN", append(base, "--platform-signer-issuer", pinIssuer)},
		{"both signer flags, no root pin", []string{"--platform-url", url, "--platform-signer-san", pinSAN, "--platform-signer-issuer", pinIssuer}},
		{"empty SAN", append(base, "--platform-signer-san=", "--platform-signer-issuer", pinIssuer)},
		{"empty issuer", append(base, "--platform-signer-san", pinSAN, "--platform-signer-issuer=")},
		{"whitespace SAN", append(base, "--platform-signer-san", "   ", "--platform-signer-issuer", pinIssuer)},
		{"whitespace issuer", append(base, "--platform-signer-san", pinSAN, "--platform-signer-issuer", " \t")},
	} {
		t.Run(c.name, func(t *testing.T) {
			sessionless(t)
			vo, err := resolveVerify(t, c.flags...)
			refused(t, vo, err)
		})
	}

	reg, err := mcptools.Build(daemonToolTree(), classes(t))
	require.NoError(t, err)
	tool, ok := reg.Tool("verify")
	require.True(t, ok)
	for _, args := range []string{
		`{"platform-anchor-sha256":"` + rootPin + `","platform-signer-san":"","platform-signer-issuer":"` + pinIssuer + `"}`,
		`{"platform-anchor-sha256":"` + rootPin + `","platform-signer-san":"` + pinSAN + `","platform-signer-issuer":"  "}`,
		`{"platform-anchor-sha256":"` + rootPin + `","platform-signer-san":"` + pinSAN + `"}`,
	} {
		t.Run("mcp "+args, func(t *testing.T) {
			sessionless(t)
			argv, err := mcptools.Argv(tool, json.RawMessage(args))
			require.NoError(t, err)
			vo, err := resolveVerify(t, append([]string{"--platform-url", url}, argv...)...)
			refused(t, vo, err)
		})
	}
	for _, args := range []string{`{"platform-signer-san":null}`, `{"platform-signer-issuer":null}`} {
		t.Run("mcp "+args, func(t *testing.T) {
			if argv, err := mcptools.Argv(tool, json.RawMessage(args)); err == nil {
				t.Fatalf("SECURITY: a null signer pin was accepted as argv %q", argv)
			}
		})
	}
}

// TestBoundaryNotCreditedWithRootPinOnly joins the root pin to the boundary
// evidence: discovery names the registration's real signer, yet with the root
// pin alone the comparand is the zero value and the registration is not the
// platform's. With the signer pinned to that same identity it is.
func TestBoundaryNotCreditedWithRootPinOnly(t *testing.T) {
	caKey, ca := mintBoundaryCA(t)
	ts := timestamp.FakeTimestamper{T: vectorCollectionTime}
	tsv := []timestamp.TimestampVerifier{ts}
	url, rootPin := signerPinPlatform(t, ca, pinSAN, pinIssuer)

	key, cert := mintBoundaryCert(t, ca, caKey, func(c *x509.Certificate) {
		c.EmailAddresses = []string{pinSAN}
		exts, err := certificate.Extensions{Issuer: pinIssuer}.Render()
		require.NoError(t, err)
		c.ExtraExtensions = exts
	})
	pred, err := json.Marshal(nodeevidence.NodeRegistration{Node: nodeevidence.RegisteredNode{TenantID: vectorTenant}})
	require.NoError(t, err)
	st, err := intoto.NewStatement(nodeevidence.RegistrationPredicateType, pred, map[string]cryptoutil.DigestSet{
		nodeevidence.SubjectNodeKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: strings.Repeat("d", 64)},
	})
	require.NoError(t, err)
	payload, err := json.Marshal(st)
	require.NoError(t, err)
	signer, err := cryptoutil.NewX509Signer(cryptoutil.NewECDSASigner(key, crypto.SHA256), cert, nil, []*x509.Certificate{ca})
	require.NoError(t, err)
	reg, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(payload), dsse.SignWithSigners(signer), dsse.SignWithTimestampers(ts))
	require.NoError(t, err)

	dir := t.TempDir()
	write := func(name string, v any) string {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	regPath := write("registration.json", reg)
	receiptPath := write("receipt.json", dsse.Envelope{PayloadType: intoto.PayloadType})

	credited := func(t *testing.T, flags ...string) bool {
		t.Helper()
		sessionless(t)
		vo, err := resolveVerify(t, append([]string{"--platform-url", url, "--platform-anchor-sha256", rootPin}, flags...)...)
		require.NoError(t, err)
		vo.BoundaryReceiptPath, vo.NodeRegistrationPath = receiptPath, regPath
		ev, err := loadBoundaryEvidence(context.Background(), *vo, platformAnchorRoots(vo.PlatformAnchorPEM), tsv)
		require.NoError(t, err)
		require.NotNil(t, ev)
		return ev.registration.SignerChainsToAnchor
	}

	t.Run("root pin only: discovery's signer is not the comparand", func(t *testing.T) {
		if credited(t) {
			t.Fatal("SECURITY: with the root pin alone, a discovery-supplied signer earned registration credit")
		}
	})
	t.Run("root and signer pinned to the registration's signer", func(t *testing.T) {
		if !credited(t, "--platform-signer-san", pinSAN, "--platform-signer-issuer", pinIssuer) {
			t.Fatal("a registration signed by the pinned platform signer under the pinned root was not credited")
		}
	})
}
