// jade:ring local

package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/stretchr/testify/require"
)

// A PIV signature certificate from an enterprise PKI carries emailProtection,
// not codeSigning. The policy root it chains to may declare that
// (docs/design/planned/cilock-piv-pki-roots.md §4.1, slice 1).

type pkiCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func pkiIssue(t *testing.T, tmpl *x509.Certificate, parent *pkiCert) pkiCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, &key.PublicKey, signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return pkiCert{cert: cert, key: key}
}

func pkiCA(t *testing.T, name string, parent *pkiCert) pkiCert {
	return pkiIssue(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, parent)
}

func pkiLeaf(t *testing.T, issuer pkiCert, cn string, ext ...pkix.Extension) pkiCert {
	return pkiIssue(t, &x509.Certificate{
		Subject:         pkix.Name{Country: []string{"US"}, Organization: []string{"U.S. Government"}, CommonName: cn},
		KeyUsage:        x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		ExtKeyUsage:     []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection},
		ExtraExtensions: ext,
	}, &issuer)
}

func pkiPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

type pkiFixture struct {
	root, other, inter pkiCert
	bundles            map[string]TrustBundle
}

func newPKIFixture(t *testing.T) pkiFixture {
	root := pkiCA(t, "PKI Root CA 6", nil)
	other := pkiCA(t, "Unrelated Root", nil)
	inter := pkiCA(t, "PKI ID CA-70", &root)
	p := Policy{Roots: map[string]Root{
		"pki":   {Certificate: pkiPEM(root.cert), Intermediates: [][]byte{pkiPEM(inter.cert)}, LeafExtKeyUsages: []string{"1.3.6.1.5.5.7.3.4"}},
		"other": {Certificate: pkiPEM(other.cert)},
	}}
	bundles, err := p.TrustBundles()
	require.NoError(t, err)
	return pkiFixture{root: root, other: other, inter: inter, bundles: bundles}
}

// verifyEnvelope signs with leaf and verifies the envelope under the
// fixture's roots, with the declarations LeafAlgorithmOptions builds.
func (f pkiFixture) verifyEnvelope(t *testing.T, leaf pkiCert, bundles map[string]TrustBundle) ([]dsse.CheckedVerifier, error) {
	t.Helper()
	signer, err := cryptoutil.NewSigner(leaf.key, cryptoutil.SignWithCertificate(leaf.cert))
	require.NoError(t, err)
	env, err := dsse.Sign("test", bytes.NewReader([]byte("approval")), dsse.SignWithSigners(signer))
	require.NoError(t, err)
	opts := append([]dsse.VerificationOption{
		dsse.VerifyWithRoots(f.root.cert, f.other.cert),
		dsse.VerifyWithIntermediates(f.inter.cert),
		dsse.VerifyWithCurrentTimeFallback(),
	}, LeafAlgorithmOptions(bundles)...)
	return env.Verify(opts...)
}

func TestPIVLeafChainsOnlyUnderADeclaringRoot(t *testing.T) {
	f := newPKIFixture(t)
	leaf := pkiLeaf(t, f.inter, "DOE.JANE.Q.1234567890")

	// The root's declaration is what admits an emailProtection leaf.
	_, err := f.verifyEnvelope(t, leaf, f.bundles)
	require.NoError(t, err)
	undeclared := map[string]TrustBundle{}
	for id, b := range f.bundles {
		b.LeafExtKeyUsages = nil
		undeclared[id] = b
	}
	_, err = f.verifyEnvelope(t, leaf, undeclared)
	require.Error(t, err, "an emailProtection leaf verified with no root declaring it")
}

func TestTrustBundlesParseLeafExtKeyUsages(t *testing.T) {
	cert := pkiPEM(pkiCA(t, "r", nil).cert)
	for _, bad := range []string{"", "emailProtection", "1.3.6.1.5.5.7.3.4.", "1.3.6.1.5.5.7.3.04"} {
		p := Policy{Roots: map[string]Root{"r": {Certificate: cert, LeafExtKeyUsages: []string{bad}}}}
		_, err := p.TrustBundles()
		require.Error(t, err, "%q", bad)
	}
	tsa := Policy{TimestampAuthorities: map[string]Root{"t": {Certificate: cert, LeafExtKeyUsages: []string{"1.3.6.1.5.5.7.3.4"}}}}
	_, err := tsa.TimestampAuthorityTrustBundles()
	require.ErrorContains(t, err, "only a root may")

	r := Root{LeafExtKeyUsages: []string{"1.3.6.1.5.5.7.3.4"}}
	cp := r.DeepCopy()
	cp.LeafExtKeyUsages[0] = "changed"
	require.Equal(t, "1.3.6.1.5.5.7.3.4", r.LeafExtKeyUsages[0])
}
