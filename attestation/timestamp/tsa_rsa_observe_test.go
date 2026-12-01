// jade:ring local

package timestamp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/digitorus/timestamp"
	"github.com/stretchr/testify/require"
)

func rsaTSAToken(t *testing.T, signer crypto.Signer, leaf *x509.Certificate, payload []byte, at time.Time) []byte {
	t.Helper()
	digest := sha256.Sum256(payload)
	ts := timestamp.Timestamp{
		HashAlgorithm: crypto.SHA256, HashedMessage: digest[:], Time: at.UTC(),
		Policy: oidTSAPolicy, Accuracy: time.Second, AddTSACertificate: true,
	}
	resp, err := ts.CreateResponseWithOpts(leaf, signer, crypto.SHA256)
	require.NoError(t, err)
	parsed, err := timestamp.ParseResponse(resp)
	require.NoError(t, err)
	return parsed.RawToken
}

// TestTSPVerifierObservesRSA (#24608): a TSA token signed by an RSA key under
// an RSA root is two RSA verifications nothing counted before: the CMS signer
// signature (PKCS#1 v1.5, the only RSA scheme the pkcs7 library verifies) and
// the root->signer certificate signature crypto/x509 checked. An ECDSA TSA
// counts nothing, and a token that fails verification counts nothing.
func TestTSPVerifierObservesRSA(t *testing.T) {
	now := time.Now()
	rootKey, err := rsa.GenerateKey(rand.Reader, 1344)
	require.NoError(t, err)
	leafKey, err := rsa.GenerateKey(rand.Reader, 1408)
	require.NoError(t, err)
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rsa tsa root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	require.NoError(t, err)
	root, err := x509.ParseCertificate(rootDER)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "rsa tsa leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}, root, &leafKey.PublicKey, rootKey)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	payload := []byte("rsa tsa observe")
	token := rsaTSAToken(t, leafKey, leaf, payload, now)
	v := NewVerifier(VerifyWithCerts([]*x509.Certificate{root}))
	signerKind := cryptoutil.RSAVerifyKind{Bits: 1408, Scheme: cryptoutil.SchemeRSAPKCS1v15}
	chainKind := cryptoutil.RSAVerifyKind{Bits: 1344, Scheme: cryptoutil.SchemeRSAPKCS1v15}

	before := cryptoutil.RSAVerifications()
	_, err = v.Verify(context.Background(), bytes.NewReader(token), bytes.NewReader(payload))
	require.NoError(t, err)
	_, err = v.Verify(context.Background(), bytes.NewReader(token), bytes.NewReader([]byte("other payload")))
	require.Error(t, err)
	after := cryptoutil.RSAVerifications()
	require.Equal(t, before[signerKind]+1, after[signerKind], "CMS signer signature")
	require.Equal(t, before[chainKind]+1, after[chainKind], "root->signer certificate signature")

	ecRoot, ecLeaf, ecKey := tsaChainWithValidity(t, now.Add(-time.Hour), now.Add(time.Hour), now.Add(-time.Hour), now.Add(time.Hour))
	ecToken := rsaTSAToken(t, ecKey, ecLeaf, payload, now)
	before = cryptoutil.RSAVerifications()
	_, err = NewVerifier(VerifyWithCerts([]*x509.Certificate{ecRoot})).Verify(context.Background(), bytes.NewReader(ecToken), bytes.NewReader(payload))
	require.NoError(t, err)
	require.Equal(t, before, cryptoutil.RSAVerifications(), "an ECDSA TSA is no RSA verification")
}
