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

package options

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	platformconfig "github.com/aflock-ai/rookery/cilock/internal/config"
)

// tsaTestPKI is a platform PKI in the production shape: one Root CA, a Fulcio
// CA under it (the trust bundle is Fulcio CA + Root), and a TSA leaf under the
// same root (the TSA chain is TSA leaf + Root).
type tsaTestPKI struct {
	bundlePEM string
	chainPEM  string
	root      *x509.Certificate
	rootKey   *ecdsa.PrivateKey
}

func tsaTestCert(t *testing.T, cn string, isCA bool, eku []x509.ExtKeyUsage, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true, ExtKeyUsage: eku,
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if isCA {
		tpl.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func newTSATestPKI(t *testing.T) *tsaTestPKI {
	t.Helper()
	root, rootKey, rootPEM := tsaTestCert(t, "Test Platform Root CA", true, nil, nil, nil)
	_, _, fulcioPEM := tsaTestCert(t, "Test Platform Fulcio CA", true, nil, root, rootKey)
	_, _, tsaPEM := tsaTestCert(t, "Test Platform TSA", false, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, root, rootKey)
	return &tsaTestPKI{bundlePEM: fulcioPEM + rootPEM, chainPEM: tsaPEM + rootPEM, root: root, rootKey: rootKey}
}

// tsaDiscoveryStub serves discovery WITH a tsa_cert_chain_url, plus the chain
// itself. crossOrigin points tsa_cert_chain_url at a foreign host to prove the
// same-origin guard.
func tsaDiscoveryStub(t *testing.T, pki *tsaTestPKI, crossOrigin bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/judge-configuration":
			chainURL := srv.URL + "/api/v1/timestamp/certchain"
			if crossOrigin {
				chainURL = "https://evil.example.com/api/v1/timestamp/certchain"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"archivista_url": srv.URL + "/archivista",
				"signing": map[string]any{
					"fulcio_oidc_issuer": srv.URL + "/fulcio/oidc",
					"trust_bundle_pem":   pki.bundlePEM,
					"tsa_cert_chain_url": chainURL,
				},
			})
		case "/api/v1/timestamp/certchain":
			w.Header().Set("Content-Type", "application/pem-certificate-chain")
			_, _ = io.WriteString(w, pki.chainPEM)
		default:
			http.NotFound(w, r)
		}
	}))
	return srv
}

func seedTSASession(t *testing.T, platformURL, pin string) {
	t.Helper()
	if err := auth.Save(auth.Credential{
		PlatformURL:     platformURL,
		Token:           "stored-session-credential",
		Email:           "alice@acme-corp.com",
		AuthMode:        auth.AuthModeBrowser,
		ExpiresAt:       time.Now().Add(time.Hour),
		TrustBundleSPKI: pin,
	}); err != nil {
		t.Fatalf("seed credential: %v", err)
	}
}

func bundlePin(bundle string) string {
	sum := sha256.Sum256([]byte(bundle))
	return hex.EncodeToString(sum[:])
}

func resolveTSA(t *testing.T, srvURL string, extra ...string) (*VerifyOptions, error) {
	t.Helper()
	cmd, vo := newVerifyCmd(t)
	if err := cmd.ParseFlags(append([]string{"--platform-url", srvURL}, extra...)); err != nil {
		t.Fatal(err)
	}
	return vo, vo.ResolvePlatformDefaults(cmd)
}

// TestVerifyResolvePlatformDefaults_DerivesTSAChainFromDiscovery completes the
// flagless trust story: a logged-in verify derives the platform TSA chain from
// discovery's tsa_cert_chain_url so RFC3161 tokens validate with no
// --policy-timestamp-servers file.
func TestVerifyResolvePlatformDefaults_DerivesTSAChainFromDiscovery(t *testing.T) {
	isolateCredentialStore(t)
	pki := newTSATestPKI(t)
	srv := tsaDiscoveryStub(t, pki, false)
	defer srv.Close()
	seedTSASession(t, srv.URL, "")

	vo, err := resolveTSA(t, srv.URL)
	if err != nil {
		t.Fatalf("ResolvePlatformDefaults: %v", err)
	}
	if string(vo.PolicyCARootsPEM) != pki.bundlePEM {
		t.Fatalf("precondition: CA bundle should adopt, got %q", string(vo.PolicyCARootsPEM))
	}
	if string(vo.PolicyTSAChainPEM) != pki.chainPEM {
		t.Fatalf("PolicyTSAChainPEM = %q, want the discovered TSA chain", string(vo.PolicyTSAChainPEM))
	}
}

// pinnedLeafWithEKU forges a chain whose leaf chains to the pinned root but
// carries the given extended key usages instead of exactly id-kp-timeStamping.
func pinnedLeafWithEKU(eku ...x509.ExtKeyUsage) func(*testing.T, *tsaTestPKI) string {
	return func(t *testing.T, pki *tsaTestPKI) string {
		_, _, leafPEM := tsaTestCert(t, "Test Platform TSA", false, eku, pki.root, pki.rootKey)
		return leafPEM + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.root.Raw}))
	}
}

// TestVerifyResolvePlatformDefaults_TSAChainMustAnchorInPinnedBundle (#12617):
// the trust bundle is pinned on first use, the TSA chain is re-fetched on every
// verify. After the pin, the host serves a TSA chain whose certificates do not
// all verify to a root in the pinned bundle. Every such shape is refused, and
// refused loudly (a hard error, not a silently absent TSA).
func TestVerifyResolvePlatformDefaults_TSAChainMustAnchorInPinnedBundle(t *testing.T) {
	for name, forge := range map[string]func(t *testing.T, pki *tsaTestPKI) string{
		"foreign root with the same name": func(t *testing.T, _ *tsaTestPKI) string {
			root, key, rootPEM := tsaTestCert(t, "Test Platform Root CA", true, nil, nil, nil)
			_, _, leafPEM := tsaTestCert(t, "Test Platform TSA", false, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, root, key)
			return leafPEM + rootPEM
		},
		"foreign leaf beside the pinned root": func(t *testing.T, pki *tsaTestPKI) string {
			root, key, _ := tsaTestCert(t, "Other Root", true, nil, nil, nil)
			_, _, leafPEM := tsaTestCert(t, "Test Platform TSA", false, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, root, key)
			return leafPEM + string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pki.root.Raw}))
		},
		"foreign root appended to the real chain": func(t *testing.T, pki *tsaTestPKI) string {
			_, _, rootPEM := tsaTestCert(t, "Extra Root", true, nil, nil, nil)
			return pki.chainPEM + rootPEM
		},
		// A leaf under the pinned root whose EKU is not exactly
		// id-kp-timeStamping. x509.Verify treats an absent EKU and
		// anyExtendedKeyUsage as matching any requested usage.
		"leaf with a code-signing EKU":  pinnedLeafWithEKU(x509.ExtKeyUsageCodeSigning),
		"leaf with no EKU extension":    pinnedLeafWithEKU(),
		"leaf with anyExtendedKeyUsage": pinnedLeafWithEKU(x509.ExtKeyUsageAny),
		"leaf with time-stamping and code-signing": pinnedLeafWithEKU(
			x509.ExtKeyUsageTimeStamping, x509.ExtKeyUsageCodeSigning),
		"non-certificate PEM block": func(_ *testing.T, pki *tsaTestPKI) string {
			return pki.chainPEM + "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"
		},
		"junk before the chain": func(_ *testing.T, pki *tsaTestPKI) string {
			return "junk\n" + pki.chainPEM
		},
		"unparseable certificate": func(_ *testing.T, pki *tsaTestPKI) string {
			return pki.chainPEM + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
		},
	} {
		t.Run(name, func(t *testing.T) {
			isolateCredentialStore(t)
			pki := newTSATestPKI(t)
			pki.chainPEM = forge(t, pki)
			srv := tsaDiscoveryStub(t, pki, false)
			defer srv.Close()
			seedTSASession(t, srv.URL, bundlePin(pki.bundlePEM)) // pinned, unchanged

			vo, err := resolveTSA(t, srv.URL)
			if !errors.Is(err, platformconfig.ErrTSAChainNotAnchored) {
				t.Fatalf("ResolvePlatformDefaults error = %v, want ErrTSAChainNotAnchored", err)
			}
			if len(vo.PolicyTSAChainPEM) != 0 {
				t.Fatalf("an unanchored TSA chain was adopted: %q", string(vo.PolicyTSAChainPEM))
			}
		})
	}
}

// TestVerifyResolvePlatformDefaults_TSAExplicitFlagWins: an operator-supplied
// --policy-timestamp-servers chain always suppresses the discovered one.
func TestVerifyResolvePlatformDefaults_TSAExplicitFlagWins(t *testing.T) {
	isolateCredentialStore(t)
	srv := tsaDiscoveryStub(t, newTSATestPKI(t), false)
	defer srv.Close()
	seedTSASession(t, srv.URL, "")

	vo, err := resolveTSA(t, srv.URL, "--policy-timestamp-servers", "/path/to/tsa-chain.pem")
	if err != nil {
		t.Fatalf("ResolvePlatformDefaults: %v", err)
	}
	if len(vo.PolicyTSAChainPEM) != 0 {
		t.Fatal("explicit --policy-timestamp-servers must suppress the discovered TSA chain")
	}
}

// TestVerifyResolvePlatformDefaults_TSARidesCAGate: with NO session, neither
// the CA bundle nor the TSA chain may be adopted from the network — the
// timestamp-trust leg must never outrun the CA-trust decision (GHSA #5988).
func TestVerifyResolvePlatformDefaults_TSARidesCAGate(t *testing.T) {
	isolateCredentialStore(t) // NO stored session
	srv := tsaDiscoveryStub(t, newTSATestPKI(t), false)
	defer srv.Close()

	vo, err := resolveTSA(t, srv.URL)
	if err != nil {
		t.Fatalf("ResolvePlatformDefaults: %v", err)
	}
	if len(vo.PolicyTSAChainPEM) != 0 {
		t.Fatalf("not-logged-in verify must NOT adopt a network-sourced TSA chain, got %q", string(vo.PolicyTSAChainPEM))
	}
}

// TestVerifyResolvePlatformDefaults_TSACrossOriginRefused: a discovery document
// pointing tsa_cert_chain_url off the platform origin must not be followed —
// trust material only travels from the platform itself (#5987).
func TestVerifyResolvePlatformDefaults_TSACrossOriginRefused(t *testing.T) {
	isolateCredentialStore(t)
	srv := tsaDiscoveryStub(t, newTSATestPKI(t), true)
	defer srv.Close()
	seedTSASession(t, srv.URL, "")

	vo, err := resolveTSA(t, srv.URL)
	if err != nil {
		t.Fatalf("ResolvePlatformDefaults: %v", err)
	}
	if len(vo.PolicyTSAChainPEM) != 0 {
		t.Fatalf("cross-origin tsa_cert_chain_url must be refused, got %q", string(vo.PolicyTSAChainPEM))
	}
}
