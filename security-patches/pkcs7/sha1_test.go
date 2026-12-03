package pkcs7

// Fork-owned (TestifySec, #24619): no SHA-1 SignerInfo, produced or verified.

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
	"time"
)

func TestSHA1SignerInfoIsNotProduced(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.Signer{rsaKey, ecKey} {
		cert := selfSigned(t, key)
		sd, err := NewSignedData([]byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA1)
		if err := sd.AddSigner(cert, key, SignerInfoConfig{}); !errors.Is(err, ErrSHA1Refused) {
			t.Fatalf("%T AddSigner with SHA-1: err = %v, want ErrSHA1Refused", key, err)
		}
		sd, _ = NewSignedData([]byte("x"))
		sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA1)
		if err := sd.SignWithoutAttr(cert, key, SignerInfoConfig{}); !errors.Is(err, ErrSHA1Refused) {
			t.Fatalf("%T SignWithoutAttr with SHA-1: err = %v, want ErrSHA1Refused", key, err)
		}

		// The default digest is no longer SHA-1.
		sd, _ = NewSignedData([]byte("x"))
		if err := sd.AddSigner(cert, key, SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		if got := sd.sd.SignerInfos[0].DigestAlgorithm.Algorithm; !got.Equal(OIDDigestAlgorithmSHA256) {
			t.Fatalf("default digest = %v, want SHA-256", got)
		}
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.ECDSAWithSHA1} {
		if _, err := GetDigestOIDForSignatureAlgorithm(alg); !errors.Is(err, ErrSHA1Refused) {
			t.Fatalf("GetDigestOIDForSignatureAlgorithm(%v): err = %v, want ErrSHA1Refused", alg, err)
		}
	}
}

// Each SignerInfo below is a correct SHA-1 signature by the certified key:
// the only reason to refuse it is SHA-1.
// SetEncryptionAlgorithm names the signatureAlgorithm SignWithoutAttr writes
// as is; a SHA-1 one must be refused there too, whatever the digest.
func TestSHA1SignatureAlgorithmIsNotProducedWithoutAttributes(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		key crypto.Signer
		oid asn1.ObjectIdentifier
	}{
		{rsaKey, OIDEncryptionAlgorithmRSASHA1},
		{ecKey, OIDDigestAlgorithmECDSASHA1},
		{rsaKey, OIDDigestAlgorithmDSASHA1},
	} {
		sd, _ := NewSignedData(testContent)
		sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA256)
		sd.SetEncryptionAlgorithm(c.oid)
		if err := sd.SignWithoutAttr(selfSigned(t, c.key), c.key, SignerInfoConfig{}); !errors.Is(err, ErrSHA1Refused) {
			t.Errorf("SignWithoutAttr with signatureAlgorithm %v: err = %v, want ErrSHA1Refused", c.oid, err)
		}
	}
}

func TestSHA1SignerInfoIsNotVerified(t *testing.T) {
	sum := sha1.Sum(testContent)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sha1Sign := func(key crypto.Signer) func([]byte) []byte {
		return func(msg []byte) []byte {
			d := sha1.Sum(msg)
			sig, err := key.Sign(rand.Reader, d[:], crypto.SHA1)
			if err != nil {
				t.Fatal(err)
			}
			return sig
		}
	}
	base := func(key crypto.Signer) []byte {
		sd, err := NewSignedData(testContent)
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA256)
		if err := sd.AddSigner(selfSigned(t, key), key, SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		der, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	rsaDER, ecDER := base(rsaKey), base(ecKey)
	cases := []struct {
		name   string
		der    []byte
		digest asn1.ObjectIdentifier
		sigAlg asn1.ObjectIdentifier
		key    crypto.Signer
	}{
		{"sha1 digest, rsaEncryption", rsaDER, OIDDigestAlgorithmSHA1, OIDEncryptionAlgorithmRSA, rsaKey},
		{"sha1 digest, sha1WithRSAEncryption", rsaDER, OIDDigestAlgorithmSHA1, OIDEncryptionAlgorithmRSASHA1, rsaKey},
		{"sha256 digest, sha1WithRSAEncryption", rsaDER, OIDDigestAlgorithmSHA256, OIDEncryptionAlgorithmRSASHA1, rsaKey},
		{"sha1 digest, ecdsa-with-SHA1", ecDER, OIDDigestAlgorithmSHA1, OIDDigestAlgorithmECDSASHA1, ecKey},
		{"sha256 digest, ecdsa-with-SHA1", ecDER, OIDDigestAlgorithmSHA256, OIDDigestAlgorithmECDSASHA1, ecKey},
		{"sha1 digest, id-ecPublicKey P-256", ecDER, OIDDigestAlgorithmSHA1, OIDEncryptionAlgorithmECDSAP256, ecKey},
	}
	for _, c := range cases {
		der := rewrite(t, c.der, func(si *signerInfo) {
			si.DigestAlgorithm = pkix.AlgorithmIdentifier{Algorithm: c.digest}
			si.DigestEncryptionAlgorithm = pkix.AlgorithmIdentifier{Algorithm: c.sigAlg}
			if c.digest.Equal(OIDDigestAlgorithmSHA1) {
				setMessageDigest(t, si, sum[:])
			}
		}, sha1Sign(c.key))
		p7, err := Parse(der)
		if err != nil {
			t.Fatal(err)
		}
		if err := p7.Verify(); !errors.Is(err, ErrSHA1Refused) {
			t.Errorf("%s: Verify err = %v, want ErrSHA1Refused", c.name, err)
		}
		if err := p7.VerifyWithChainAtTime(nil, time.Now()); !errors.Is(err, ErrSHA1Refused) {
			t.Errorf("%s: VerifyWithChainAtTime err = %v, want ErrSHA1Refused", c.name, err)
		}
	}
}
