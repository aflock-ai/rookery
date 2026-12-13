// jade:ring local

package pkcs7

// Fork-owned (TestifySec, #24619): signature algorithms registered from
// outside the package (extension.go). The test algorithm is Ed25519 under a
// private-arc OID, so the fork's own Ed25519 code can never be what passes.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

var oidExtTest = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 24619, 1}

type extTestPublicKey struct{ ed25519.PublicKey }

type extTestSigner struct{ key ed25519.PrivateKey }

func (s extTestSigner) Public() crypto.PublicKey {
	return extTestPublicKey{s.key.Public().(ed25519.PublicKey)}
}

// Sign insists on the message and crypto.Hash(0), as RFC 10082 §3.3 needs.
func (s extTestSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts.HashFunc() != 0 {
		return nil, errors.New("extTestSigner: got a pre-hashed input")
	}
	return ed25519.Sign(s.key, msg), nil
}

var registerExtTest = sync.OnceValue(func() error {
	return RegisterSignatureAlgorithm(SignatureAlgorithm{
		OID:    oidExtTest,
		Digest: OIDDigestAlgorithmSHA512,
		ForKey: func(pub crypto.PublicKey) bool { _, ok := pub.(extTestPublicKey); return ok },
		Verify: func(spki, msg, sig []byte) error {
			pub, err := x509.ParsePKIXPublicKey(spki)
			if err != nil {
				return err
			}
			ed, ok := pub.(ed25519.PublicKey)
			if !ok || !ed25519.Verify(ed, msg, sig) {
				return errors.New("extTest: invalid signature")
			}
			return nil
		},
	})
})

func extTestKey(t *testing.T) (*x509.Certificate, extTestSigner) {
	t.Helper()
	if err := registerExtTest(); err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return selfSigned(t, key), extTestSigner{key}
}

func TestRegisterSignatureAlgorithmRefuses(t *testing.T) {
	if err := registerExtTest(); err != nil {
		t.Fatal(err)
	}
	ok := SignatureAlgorithm{
		OID:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 24619, 2},
		Digest: OIDDigestAlgorithmSHA512,
		ForKey: func(crypto.PublicKey) bool { return false },
		Verify: func(_, _, _ []byte) error { return nil },
	}
	with := func(f func(*SignatureAlgorithm)) SignatureAlgorithm { a := ok; f(&a); return a }
	cases := map[string]SignatureAlgorithm{
		"no OID":           with(func(a *SignatureAlgorithm) { a.OID = nil }),
		"no ForKey":        with(func(a *SignatureAlgorithm) { a.ForKey = nil }),
		"no Verify":        with(func(a *SignatureAlgorithm) { a.Verify = nil }),
		"no digest":        with(func(a *SignatureAlgorithm) { a.Digest = nil }),
		"SHA-1 digest":     with(func(a *SignatureAlgorithm) { a.Digest = OIDDigestAlgorithmSHA1 }),
		"unknown digest":   with(func(a *SignatureAlgorithm) { a.Digest = asn1.ObjectIdentifier{1, 2, 3} }),
		"already register": with(func(a *SignatureAlgorithm) { a.OID = oidExtTest }),
	}
	// Every signatureAlgorithm the package implements itself stays its own.
	for _, oid := range []asn1.ObjectIdentifier{
		OIDEncryptionAlgorithmRSA, OIDEncryptionAlgorithmRSASHA1, OIDEncryptionAlgorithmRSASHA256,
		OIDEncryptionAlgorithmRSASHA384, OIDEncryptionAlgorithmRSASHA512,
		OIDDigestAlgorithmECDSASHA1, OIDDigestAlgorithmECDSASHA256, OIDDigestAlgorithmECDSASHA384,
		OIDDigestAlgorithmECDSASHA512, OIDEncryptionAlgorithmECDSAP256, OIDEncryptionAlgorithmECDSAP384,
		OIDEncryptionAlgorithmECDSAP521, OIDDigestAlgorithmDSA, OIDDigestAlgorithmDSASHA1,
		OIDEncryptionAlgorithmEDDSA25519, OIDSignatureMLDSA44, OIDSignatureMLDSA65, OIDSignatureMLDSA87,
	} {
		cases["built-in "+oid.String()] = with(func(a *SignatureAlgorithm) { a.OID = oid })
	}
	for name, a := range cases {
		if err := RegisterSignatureAlgorithm(a); err == nil {
			t.Errorf("%s: registered", name)
		}
	}
}

// A caller enabling a family must never observe half the family after an error.
func TestRegisterSignatureAlgorithmsIsAtomic(t *testing.T) {
	if err := registerExtTest(); err != nil {
		t.Fatal(err)
	}
	existing, ok := extensionByOID(oidExtTest)
	if !ok {
		t.Fatal("registered test algorithm missing")
	}
	first := existing
	first.OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 24619, 3}
	for _, tc := range []struct {
		name string
		last SignatureAlgorithm
	}{
		{"already registered", existing},
		{"duplicate in batch", first},
		{"invalid entry", SignatureAlgorithm{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := RegisterSignatureAlgorithms(first, tc.last); err == nil {
				t.Fatal("registered a batch containing a refused entry")
			}
			if _, ok := extensionByOID(first.OID); ok {
				t.Fatal("the failed batch installed its first algorithm")
			}
			if _, ok := extensionByOID(existing.OID); !ok {
				t.Fatal("the failed batch removed an existing algorithm")
			}
		})
	}
}

func TestRegisteredSignatureAlgorithmSignsAndVerifies(t *testing.T) {
	cert, key := extTestKey(t)
	for _, withAttrs := range []bool{true, false} {
		sd, err := NewSignedData(testContent)
		if err != nil {
			t.Fatal(err)
		}
		sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA512)
		if withAttrs {
			err = sd.AddSigner(cert, key, SignerInfoConfig{})
		} else {
			err = sd.SignWithoutAttr(cert, key, SignerInfoConfig{})
		}
		if err != nil {
			t.Fatalf("attrs=%v: sign: %v", withAttrs, err)
		}
		der, err := sd.Finish()
		if err != nil {
			t.Fatal(err)
		}
		p7, err := Parse(der)
		if err != nil {
			t.Fatal(err)
		}
		si := p7.Signers[0]
		if !si.DigestEncryptionAlgorithm.Algorithm.Equal(oidExtTest) || len(si.DigestEncryptionAlgorithm.Parameters.FullBytes) != 0 {
			t.Fatalf("attrs=%v: signatureAlgorithm = %+v", withAttrs, si.DigestEncryptionAlgorithm)
		}
		if !si.DigestAlgorithm.Algorithm.Equal(OIDDigestAlgorithmSHA512) || len(si.DigestAlgorithm.Parameters.FullBytes) != 0 {
			t.Fatalf("attrs=%v: digestAlgorithm = %+v", withAttrs, si.DigestAlgorithm)
		}
		if err := p7.Verify(); err != nil {
			t.Fatalf("attrs=%v: Verify: %v", withAttrs, err)
		}
		if err := p7.VerifyWithChainAtTime(nil, time.Now()); err != nil {
			t.Fatalf("attrs=%v: VerifyWithChainAtTime: %v", withAttrs, err)
		}
	}
}

func TestRegisteredSignatureAlgorithmSignRefusesOtherDigests(t *testing.T) {
	cert, key := extTestKey(t)
	for _, digest := range []asn1.ObjectIdentifier{OIDDigestAlgorithmSHA256, OIDDigestAlgorithmSHA384} {
		sd, _ := NewSignedData(testContent)
		sd.SetDigestAlgorithm(digest)
		if err := sd.AddSigner(cert, key, SignerInfoConfig{}); err == nil {
			t.Errorf("AddSigner with %v: produced", digest)
		}
		sd, _ = NewSignedData(testContent)
		sd.SetDigestAlgorithm(digest)
		if err := sd.SignWithoutAttr(cert, key, SignerInfoConfig{}); err == nil {
			t.Errorf("SignWithoutAttr with %v: produced", digest)
		}
	}
	sd, _ := NewSignedData(testContent)
	sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA512)
	sd.SetEncryptionAlgorithm(OIDEncryptionAlgorithmEDDSA25519)
	if err := sd.SignWithoutAttr(cert, key, SignerInfoConfig{}); err == nil {
		t.Error("SignWithoutAttr under another signatureAlgorithm: produced")
	}
}

func TestRegisteredSignatureAlgorithmVerifyRefuses(t *testing.T) {
	cert, key := extTestKey(t)
	null := asn1.RawValue{FullBytes: []byte{5, 0}}
	for _, withAttrs := range []bool{true, false} {
		cases := map[string]func(*PKCS7){
			"digestAlgorithm SHA-256": func(p *PKCS7) {
				p.Signers[0].DigestAlgorithm = pkix.AlgorithmIdentifier{Algorithm: OIDDigestAlgorithmSHA256}
			},
			"digestAlgorithm with NULL parameters": func(p *PKCS7) { p.Signers[0].DigestAlgorithm.Parameters = null },
			"signatureAlgorithm with NULL parameters": func(p *PKCS7) {
				p.Signers[0].DigestEncryptionAlgorithm.Parameters = null
			},
			"unregistered signatureAlgorithm": func(p *PKCS7) {
				p.Signers[0].DigestEncryptionAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 24619, 3}
			},
			"signature bit flipped": func(p *PKCS7) { p.Signers[0].EncryptedDigest[7] ^= 1 },
			"content changed":       func(p *PKCS7) { p.Content = []byte("other content") },
		}
		for name, mutate := range cases {
			sd, _ := NewSignedData(testContent)
			sd.SetDigestAlgorithm(OIDDigestAlgorithmSHA512)
			var err error
			if withAttrs {
				err = sd.AddSigner(cert, key, SignerInfoConfig{})
			} else {
				err = sd.SignWithoutAttr(cert, key, SignerInfoConfig{})
			}
			if err != nil {
				t.Fatal(err)
			}
			der, _ := sd.Finish()
			p7, err := Parse(der)
			if err != nil {
				t.Fatal(err)
			}
			mutate(p7)
			if err := p7.Verify(); err == nil {
				t.Errorf("attrs=%v, %s: Verify accepted", withAttrs, name)
			}
			if err := p7.VerifyWithChainAtTime(nil, time.Now()); err == nil {
				t.Errorf("attrs=%v, %s: VerifyWithChainAtTime accepted", withAttrs, name)
			} else if name == "unregistered signatureAlgorithm" && !strings.Contains(err.Error(), "unsupported algorithm") {
				t.Errorf("attrs=%v, %s: err = %v", withAttrs, name, err)
			}
		}
	}
}
