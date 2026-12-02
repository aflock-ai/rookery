// jade:ring local

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Each test below uses RSA modulus sizes no other test in this package
// generates, so the process-wide counter can be compared before and after
// while other tests run in parallel.

func chainCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, parentKey crypto.Signer) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, parentKey)
	require.NoError(t, err)
	c, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return c
}

func caTemplate(cn string, now time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
}

func rsaKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	require.NoError(t, err)
	return k
}

// TestX509VerifierObservesRSAChainSignatures (#24608): crypto/x509 checks every
// certificate signature on the chain, and none of those went through
// RSAVerifier. A verified X509Verifier.Verify counts each RSA link by the
// issuer's modulus and the child's scheme; the root's own self-signature is
// never checked, so it is not counted; a failed verification counts nothing.
func TestX509VerifierObservesRSAChainSignatures(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	rootKey, interKey := rsaKey(t, 1536), rsaKey(t, 1280)
	root := chainCert(t, caTemplate("rsa root", now), caTemplate("rsa root", now), &rootKey.PublicKey, rootKey)
	interTmpl := caTemplate("rsa intermediate", now)
	interTmpl.SignatureAlgorithm = x509.SHA256WithRSA
	inter := chainCert(t, interTmpl, root, &interKey.PublicKey, rootKey)
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leaf := chainCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(7), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		SignatureAlgorithm: x509.SHA256WithRSAPSS,
	}, inter, &leafKey.PublicKey, interKey)

	msg := []byte("chain observe")
	digest := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, leafKey, digest[:])
	require.NoError(t, err)
	v, err := NewX509Verifier(leaf, []*x509.Certificate{inter}, []*x509.Certificate{root}, now)
	require.NoError(t, err)

	rootLink := RSAVerifyKind{Bits: 1536, Scheme: SchemeRSAPKCS1v15}
	interLink := RSAVerifyKind{Bits: 1280, Scheme: SchemeRSAPSS}
	before := RSAVerifications()
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
	require.Error(t, v.Verify(bytes.NewReader([]byte("other")), sig))
	after := RSAVerifications()
	require.Equal(t, before[rootLink]+2, after[rootLink], "root->intermediate link")
	require.Equal(t, before[interLink]+2, after[interLink], "intermediate->leaf link")
}

// TestObserveRSAChainsSkipsECDSAAndDuplicateLinks: an ECDSA issuer is not an
// RSA verification, and a link shared by two returned chains was checked once.
func TestObserveRSAChainsSkipsECDSAAndDuplicateLinks(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ecRoot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaInter := rsaKey(t, 1088)
	root := chainCert(t, caTemplate("ec root", now), caTemplate("ec root", now), &ecRoot.PublicKey, ecRoot)
	inter := chainCert(t, caTemplate("rsa inter", now), root, &rsaInter.PublicKey, ecRoot)
	leafTmpl := caTemplate("leaf", now)
	leafTmpl.IsCA = false
	leaf := chainCert(t, leafTmpl, inter, &ecRoot.PublicKey, rsaInter)

	rsaLink := RSAVerifyKind{Bits: 1088, Scheme: SchemeRSAPKCS1v15}
	site := NewRSASite("test-chain")
	siteLink := RSASiteVerifyKind{Site: site.Name(), RSAVerifyKind: rsaLink}
	before := RSAVerifications()
	beforeSite := RSAVerificationsBySite()[siteLink]
	// The second chain carries separately parsed copies, as when a trusted
	// intermediate also arrives in the supplied pool: still one signature.
	leaf2, err := x509.ParseCertificate(leaf.Raw)
	require.NoError(t, err)
	inter2, err := x509.ParseCertificate(inter.Raw)
	require.NoError(t, err)
	ObserveRSAChains(site, [][]*x509.Certificate{{leaf, inter, root}, {leaf2, inter2}})
	ObserveRSAChains(site, [][]*x509.Certificate{{inter, root}}) // ECDSA issuer only
	after := RSAVerifications()
	require.Equal(t, before[rsaLink]+1, after[rsaLink])
	require.Equal(t, beforeSite+1, RSAVerificationsBySite()[siteLink], "the link is credited to the site that verified it")
	for k, n := range after {
		if k != rsaLink && k.Bits == 1088 {
			require.Equal(t, before[k], n, "unexpected kind %+v", k)
		}
	}
}

// TestSCTObservesRSALogSignature: an SCT from an RSA CT log is an RSA
// verification (cryptoutil/sct.go); one from an ECDSA log is not.
func TestSCTObservesRSALogSignature(t *testing.T) {
	p := newCTTestPKI(t)
	rsaLog := rsaKey(t, 1216)
	ctLog, err := NewCTLog("https://rsa-ct.test", &rsaLog.PublicKey, time.Time{}, time.Time{})
	require.NoError(t, err)
	root := p.trustRoot()
	root.Logs = []CTLog{ctLog}
	kind := RSAVerifyKind{Bits: 1216, Scheme: SchemeRSAPKCS1v15}

	before := RSAVerifications()[kind]
	leaf := p.issue(t, sctListExtension(t, signSCT(t, rsaLog, p.root, p.precertTBS(t), p.now)))
	require.NoError(t, verifyLeaf(t, p, leaf, WithCTTrustRoots(root)))
	require.Equal(t, before+1, RSAVerifications()[kind])

	ecLeaf := p.issue(t, sctListExtension(t, signSCT(t, p.logKey, p.root, p.precertTBS(t), p.now)))
	require.NoError(t, verifyLeaf(t, p, ecLeaf, WithCTTrustRoots(p.trustRoot())))
	require.Equal(t, before+1, RSAVerifications()[kind])
}
