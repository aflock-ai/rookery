//go:build go1.27

package timestamp

// Fork-owned (TestifySec, #24619): RFC 3161 tokens whose SignerInfo is ML-DSA
// (RFC 9882), created and verified through the pkcs7 fork, and SHA-1
// SignerInfos refused.

import (
	"crypto"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/digitorus/pkcs7"
)

func mldsaTSA(t *testing.T, p mldsa.Parameters) (*mldsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	if fips140.Version() == "v1.0.0" {
		// No ML-DSA key can exist; pkcs7's TestMLDSAFIPS140v100Child proves
		// the refusal in this mode.
		t.Skip("ml-dsa is unavailable in the FIPS 140-3 module v1.0.0")
	}
	key, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "ml-dsa tsa"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return key, cert
}

func mldsaToken(t *testing.T, key crypto.Signer, cert *x509.Certificate, opts crypto.SignerOpts) ([]byte, error) {
	t.Helper()
	sum := sha512.Sum512([]byte("timestamped artifact"))
	ts := Timestamp{
		HashAlgorithm:     crypto.SHA512,
		HashedMessage:     sum[:],
		Time:              time.Now().UTC(),
		Nonce:             big.NewInt(7),
		Policy:            asn1.ObjectIdentifier{1, 2, 3, 4, 1},
		Accuracy:          time.Second,
		AddTSACertificate: true,
	}
	return ts.CreateResponseWithOpts(cert, key, opts)
}

func TestMLDSATimestampRoundTrip(t *testing.T) {
	for _, p := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		key, cert := mldsaTSA(t, p)
		resp, err := mldsaToken(t, key, cert, crypto.SHA512)
		if err != nil {
			t.Fatalf("%s: create: %v", p, err)
		}
		// ParseResponse verifies the SignerInfo against the embedded cert.
		ts, err := ParseResponse(resp)
		if err != nil {
			t.Fatalf("%s: parse: %v", p, err)
		}
		if ts.HashAlgorithm != crypto.SHA512 || !ts.AddTSACertificate || len(ts.Certificates) != 1 {
			t.Fatalf("%s: unexpected token %+v", p, ts)
		}
		p7, err := pkcs7.Parse(ts.RawToken)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]asn1.ObjectIdentifier{
			"ML-DSA-44": pkcs7.OIDSignatureMLDSA44,
			"ML-DSA-65": pkcs7.OIDSignatureMLDSA65,
			"ML-DSA-87": pkcs7.OIDSignatureMLDSA87,
		}[p.String()]
		if got := p7.Signers[0].DigestEncryptionAlgorithm.Algorithm; !got.Equal(want) {
			t.Fatalf("%s: SignerInfo signatureAlgorithm %v, want %v", p, got, want)
		}
		roots := x509.NewCertPool()
		roots.AddCert(cert)
		if err := p7.VerifyWithChain(roots); err != nil {
			t.Fatalf("%s: verify with chain: %v", p, err)
		}
	}
}

// The token's SignerInfo digest follows the CreateResponseWithOpts opts; one
// that RFC 9882 Table 1 does not allow for the key is refused, and SHA-1 is
// refused for every key.
func TestMLDSATimestampRefusals(t *testing.T) {
	key87, cert87 := mldsaTSA(t, mldsa.MLDSA87())
	if _, err := mldsaToken(t, key87, cert87, crypto.SHA256); err == nil || !strings.Contains(err.Error(), "Table 1") {
		t.Fatalf("ML-DSA-87 token with a SHA-256 SignerInfo digest: err = %v, want a Table 1 refusal", err)
	}
	if _, err := mldsaToken(t, key87, cert87, crypto.SHA1); !errors.Is(err, pkcs7.ErrSHA1Refused) {
		t.Fatalf("SHA-1 SignerInfo digest: err = %v, want pkcs7.ErrSHA1Refused", err)
	}

	// A token signed by one ML-DSA key and carrying another's certificate,
	// or with a flipped signature byte, does not parse.
	key65, cert65 := mldsaTSA(t, mldsa.MLDSA65())
	other, _ := mldsaTSA(t, mldsa.MLDSA65())
	forged, err := mldsaToken(t, other, cert65, crypto.SHA512)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResponse(forged); err == nil {
		t.Fatal("token signed by a key other than its certificate's parsed")
	}
	good, err := mldsaToken(t, key65, cert65, crypto.SHA512)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := ParseResponse(good)
	if err != nil {
		t.Fatal(err)
	}
	p7, _ := pkcs7.Parse(ts.RawToken)
	sig := p7.Signers[0].EncryptedDigest
	i := strings.Index(string(good), string(sig))
	if i < 0 {
		t.Fatal("signature not found in the response")
	}
	tampered := append([]byte{}, good...)
	tampered[i+len(sig)/2] ^= 0x01
	if _, err := ParseResponse(tampered); err == nil {
		t.Fatal("token with a flipped ML-DSA signature bit parsed")
	}
}
