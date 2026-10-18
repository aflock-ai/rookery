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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"github.com/stretchr/testify/require"
)

type kpCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func kpIssue(t *testing.T, tpl *x509.Certificate, parent *kpCA) *kpCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	parentCert, parentKey := tpl, key
	if parent != nil {
		parentCert, parentKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parentCert, &key.PublicKey, parentKey)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &kpCA{cert: c, key: key}
}

func kpCATemplate(serial int64, cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn, Organization: []string{"TestifySec"}},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, IsCA: true, BasicConstraintsValid: true,
	}
}

func kpPEM(certs ...*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return b.String()
}

// platformPKI is the hosted platform's shape: a Fulcio intermediate under a
// root, and a TSA leaf under that same root.
type platformPKI struct {
	fulcioRoot, fulcioInter, tsaRoot, tsaLeaf *kpCA
}

func newPlatformPKI(t *testing.T) platformPKI {
	t.Helper()
	fr := kpIssue(t, kpCATemplate(1, "TestifySec Platform Root"), nil)
	fi := kpIssue(t, kpCATemplate(2, "TestifySec Platform Fulcio CA"), fr)
	tr := fr // production shape: the TSA sits under the trust bundle's root (#12617)
	tl := kpIssue(t, &x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "TestifySec Platform TSA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, tr)
	return platformPKI{fulcioRoot: fr, fulcioInter: fi, tsaRoot: tr, tsaLeaf: tl}
}

// platformServer serves discovery and the TSA chain on loopback http, the one
// place cilock accepts plain http for trust material.
func platformServer(t *testing.T, signing map[string]any, tsaChain string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("/.well-known/judge-configuration", func(w http.ResponseWriter, _ *http.Request) {
		s := map[string]any{"tsa_cert_chain_url": srv.URL + "/api/v1/timestamp/certchain"}
		for k, v := range signing {
			s[k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signing": s})
	})
	mux.HandleFunc("/api/v1/timestamp/certchain", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(tsaChain))
	})
	return srv
}

const kpIssuer = "https://platform.example/fulcio/oidc"

func goodSigning(p platformPKI) map[string]any {
	return map[string]any{
		"fulcio_oidc_issuer": kpIssuer,
		"trust_bundle_pem":   kpPEM(p.fulcioInter.cert, p.fulcioRoot.cert),
	}
}

func TestKeylessTrustCarriesThePlatformRoot(t *testing.T) {
	pki := newPlatformPKI(t)
	srv := platformServer(t, goodSigning(pki), kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert))

	in, err := discoverKeylessTrust(srv.URL)
	require.NoError(t, err)
	require.Equal(t, kpIssuer, in.issuer)
	require.Equal(t, "TestifySec Platform Fulcio CA", in.fulcio[0].Subject.CommonName)
	require.Equal(t, "TestifySec Platform TSA", in.tsaChain[0].Subject.CommonName)

	// The root is what Kyverno hands sigstore-go (ivpol/cosign/opts.go
	// resolveTrustedMaterial: root.NewTrustedRootFromJSON). It names the
	// platform Fulcio chain and TSA, and no log of any kind.
	tr, err := root.NewTrustedRootFromJSON(in.trustedRoot)
	require.NoError(t, err)
	cas := tr.FulcioCertificateAuthorities()
	require.Len(t, cas, 1)
	fca := cas[0].(*root.FulcioCertificateAuthority)
	require.Equal(t, pki.fulcioRoot.cert.Raw, fca.Root.Raw)
	require.Len(t, fca.Intermediates, 1)
	require.Equal(t, pki.fulcioInter.cert.Raw, fca.Intermediates[0].Raw)
	tsas := tr.TimestampingAuthorities()
	require.Len(t, tsas, 1)
	tsa := tsas[0].(*root.SigstoreTimestampingAuthority)
	require.Equal(t, pki.tsaLeaf.cert.Raw, tsa.Leaf.Raw)
	require.Equal(t, pki.tsaRoot.cert.Raw, tsa.Root.Raw)
	require.Empty(t, tr.RekorLogs())
	require.Empty(t, tr.CTLogs())

	// A ten-minute leaf from the platform intermediate chains under the root;
	// one from a same-named stranger CA does not.
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(9), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(9 * time.Minute),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}
	_, err = verify.VerifyLeafCertificate(time.Now(), kpIssue(t, leafTpl, pki.fulcioInter).cert, tr)
	require.NoError(t, err)
	stranger := kpIssue(t, kpCATemplate(5, "TestifySec Platform Fulcio CA"), nil)
	_, err = verify.VerifyLeafCertificate(time.Now(), kpIssue(t, leafTpl, stranger).cert, tr)
	require.Error(t, err)
}

// Every trust refusal: a root built from partial trust material would deny
// everything for a reason nobody could see, or trust what it should not.
func TestKyvernoKeylessPolicyRefuses(t *testing.T) {
	pki := newPlatformPKI(t)
	tsaChain := kpPEM(pki.tsaLeaf.cert, pki.tsaRoot.cert)
	foreignRoot := kpIssue(t, kpCATemplate(9, "Foreign TSA Root"), nil)
	foreignLeaf := kpIssue(t, &x509.Certificate{
		SerialNumber: big.NewInt(10), Subject: pkix.Name{CommonName: "Foreign TSA"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, foreignRoot)
	foreignTSAChain := kpPEM(foreignLeaf.cert, foreignRoot.cert)
	orphan := kpIssue(t, kpCATemplate(6, "Orphan CA"), kpIssue(t, kpCATemplate(7, "Absent Root"), nil))

	for name, tc := range map[string]struct {
		signing  map[string]any
		tsaChain string
		want     string
	}{
		"no trust bundle":       {map[string]any{"fulcio_oidc_issuer": kpIssuer}, tsaChain, "trust_bundle_pem"},
		"an empty trust bundle": {map[string]any{"fulcio_oidc_issuer": kpIssuer, "trust_bundle_pem": ""}, tsaChain, "trust_bundle_pem"},
		"a blank trust bundle":  {map[string]any{"fulcio_oidc_issuer": kpIssuer, "trust_bundle_pem": " \n"}, tsaChain, "trust_bundle_pem"},
		"an intermediate whose root is not in the bundle": {map[string]any{
			"fulcio_oidc_issuer": kpIssuer, "trust_bundle_pem": kpPEM(pki.fulcioInter.cert, pki.fulcioRoot.cert, orphan.cert),
		}, tsaChain, "Orphan CA"},
		"a TSA chain with no leaf":   {goodSigning(pki), kpPEM(pki.tsaRoot.cert), "TSA"},
		"a TSA chain with no root":   {goodSigning(pki), kpPEM(pki.tsaLeaf.cert), "TSA"},
		"a TSA leaf from another CA": {goodSigning(pki), kpPEM(pki.tsaLeaf.cert, kpIssue(t, kpCATemplate(8, "Other TSA Root"), nil).cert), "TSA"},

		// A well-formed chain under a root the Fulcio bundle does not hold:
		// the trust must refuse it as unanchored, not trust it (#12617).
		"a complete TSA chain under a foreign root": {goodSigning(pki), foreignTSAChain, "not anchored"},
	} {
		t.Run(name, func(t *testing.T) {
			srv := platformServer(t, tc.signing, tc.tsaChain)
			_, err := discoverKeylessTrust(srv.URL)
			require.ErrorContains(t, err, tc.want)
		})
	}
}
