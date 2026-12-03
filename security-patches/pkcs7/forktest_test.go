package pkcs7

// Fork-owned (TestifySec, #24619): helpers shared by the fork's tests, which
// build a SignedData, then rewrite and re-sign its SignerInfo the way an
// attacker holding (or not holding) the key could.

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"
)

var testContent = []byte("signed content")

// selfSigned returns a self-signed certificate for key.
func selfSigned(t *testing.T, key crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "pkcs7 ml-dsa test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func signWith(t *testing.T, cert *x509.Certificate, key crypto.Signer, digest asn1.ObjectIdentifier) []byte {
	t.Helper()
	sd, err := NewSignedData(testContent)
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(digest)
	if err := sd.AddSigner(cert, key, SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// rewrite parses a SignedData, lets mutate change its first SignerInfo, and
// re-encodes it. When resign is non-nil the signature is replaced by
// resign(DER of the signed attributes).
func rewrite(t *testing.T, der []byte, mutate func(*signerInfo), resign func([]byte) []byte) []byte {
	t.Helper()
	var outer contentInfo
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatal(err)
	}
	var sd signedData
	if _, err := asn1.Unmarshal(outer.Content.Bytes, &sd); err != nil {
		t.Fatal(err)
	}
	si := &sd.SignerInfos[0]
	if mutate != nil {
		mutate(si)
	}
	if resign != nil {
		msg, err := marshalAttributes(si.AuthenticatedAttributes)
		if err != nil {
			t.Fatal(err)
		}
		si.EncryptedDigest = resign(msg)
	}
	inner, err := asn1.Marshal(sd)
	if err != nil {
		t.Fatal(err)
	}
	out, err := asn1.Marshal(contentInfo{ContentType: OIDSignedData, Content: asn1.RawValue{Class: 2, Tag: 0, Bytes: inner, IsCompound: true}})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// setMessageDigest replaces the message-digest attribute with sum.
func setMessageDigest(t *testing.T, si *signerInfo, sum []byte) {
	t.Helper()
	oct, err := asn1.Marshal(sum)
	if err != nil {
		t.Fatal(err)
	}
	set, err := asn1.Marshal(asn1.RawValue{Class: 0, Tag: 17, IsCompound: true, Bytes: oct})
	if err != nil {
		t.Fatal(err)
	}
	for i := range si.AuthenticatedAttributes {
		if si.AuthenticatedAttributes[i].Type.Equal(OIDAttributeMessageDigest) {
			var v asn1.RawValue
			if _, err := asn1.Unmarshal(set, &v); err != nil {
				t.Fatal(err)
			}
			si.AuthenticatedAttributes[i].Value = v
			return
		}
	}
	t.Fatal("no message-digest attribute")
}

func verifyDER(der []byte, roots *x509.CertPool) error {
	p7, err := Parse(der)
	if err != nil {
		return err
	}
	return p7.VerifyWithChain(roots)
}
