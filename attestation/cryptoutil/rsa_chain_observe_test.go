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

// TestX509VerifierAdmitsRSAChainSignatures (#24608): crypto/x509 checks every
// certificate signature on the chain, and none of those went through
// RSAVerifier. A verified X509Verifier.Verify counts each RSA link by the
// issuer's modulus and the child's scheme, then refuses the chain when a link
// is below the floor; the root's own self-signature is never checked, so it is
// not counted; a failed verification counts nothing.
func TestX509VerifierAdmitsRSAChainSignatures(t *testing.T) {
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
	require.ErrorIs(t, v.Verify(bytes.NewReader(msg), sig), ErrRSABelowFloor)
	require.ErrorIs(t, v.Verify(bytes.NewReader(msg), sig), ErrRSABelowFloor)
	err = v.Verify(bytes.NewReader([]byte("other")), sig)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrRSABelowFloor)
	after := RSAVerifications()
	require.Equal(t, before[rootLink]+2, after[rootLink], "root->intermediate link")
	require.Equal(t, before[interLink]+2, after[interLink], "intermediate->leaf link")

	// The same shape above the floor verifies, and is counted the same way.
	strongRoot, strongInter := rsaKey(t, 2112), rsaKey(t, 2176)
	root = chainCert(t, caTemplate("strong root", now), caTemplate("strong root", now), &strongRoot.PublicKey, strongRoot)
	inter = chainCert(t, caTemplate("strong intermediate", now), root, &strongInter.PublicKey, strongRoot)
	leaf = chainCert(t, &x509.Certificate{
		SerialNumber: big.NewInt(8), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}, inter, &leafKey.PublicKey, strongInter)
	v, err = NewX509Verifier(leaf, []*x509.Certificate{inter}, []*x509.Certificate{root}, now)
	require.NoError(t, err)
	strongLink := RSAVerifyKind{Bits: 2176, Scheme: SchemeRSAPKCS1v15}
	before = RSAVerifications()
	require.NoError(t, v.Verify(bytes.NewReader(msg), sig))
	require.Equal(t, before[strongLink]+1, RSAVerifications()[strongLink])
}

// TestAdmitRSAChainsNeedsOneChainAboveTheFloor: crypto/x509 returns every
// valid path to a trusted root. One whose links are all above the floor is
// enough, even beside a path through a weak cross-signed intermediate; with
// only the weak path, or no chain at all, nothing is admitted.
func TestAdmitRSAChainsNeedsOneChainAboveTheFloor(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	weakRootKey, strongRootKey, interKey := rsaKey(t, 1024), rsaKey(t, 2048), rsaKey(t, 2048)
	weakRoot := chainCert(t, caTemplate("weak root", now), caTemplate("weak root", now), &weakRootKey.PublicKey, weakRootKey)
	strongRoot := chainCert(t, caTemplate("strong root", now), caTemplate("strong root", now), &strongRootKey.PublicKey, strongRootKey)
	interByWeak := chainCert(t, caTemplate("inter", now), weakRoot, &interKey.PublicKey, weakRootKey)
	interByStrong := chainCert(t, caTemplate("inter", now), strongRoot, &interKey.PublicKey, strongRootKey)
	leafTmpl := caTemplate("leaf", now)
	leafTmpl.IsCA = false
	leaf := chainCert(t, leafTmpl, interByStrong, &interKey.PublicKey, interKey)

	site := NewRSASite("test-chain-floor")
	weak := []*x509.Certificate{leaf, interByWeak, weakRoot}
	strong := []*x509.Certificate{leaf, interByStrong, strongRoot}
	require.NoError(t, AdmitRSAChains(site, [][]*x509.Certificate{weak, strong}))
	require.NoError(t, AdmitRSAChains(site, [][]*x509.Certificate{strong, weak}))
	require.ErrorIs(t, AdmitRSAChains(site, [][]*x509.Certificate{weak}), ErrRSABelowFloor)
	require.Error(t, AdmitRSAChains(site, nil))
}

// TestAdmitRSAChainsSkipsECDSAAndDuplicateLinks: an ECDSA issuer is not an
// RSA verification, and a link shared by two returned chains was checked once.
func TestAdmitRSAChainsSkipsECDSAAndDuplicateLinks(t *testing.T) {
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
	require.ErrorIs(t, AdmitRSAChains(site, [][]*x509.Certificate{{leaf, inter, root}, {leaf2, inter2}}), ErrRSABelowFloor)
	require.NoError(t, AdmitRSAChains(site, [][]*x509.Certificate{{inter, root}})) // ECDSA issuer only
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
	require.ErrorIs(t, verifyLeaf(t, p, leaf, WithCTTrustRoots(root)), ErrRSABelowFloor, "an SCT from a below-floor RSA log is refused")
	require.Equal(t, before+1, RSAVerifications()[kind], "and counted")

	ecLeaf := p.issue(t, sctListExtension(t, signSCT(t, p.logKey, p.root, p.precertTBS(t), p.now)))
	require.NoError(t, verifyLeaf(t, p, ecLeaf, WithCTTrustRoots(p.trustRoot())))
	require.Equal(t, before+1, RSAVerifications()[kind])
}
