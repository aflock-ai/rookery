// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build go1.27

package cms

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/compositesig"
	"github.com/digitorus/pkcs7"
)

var content = []byte("rfc 10082 signed content")

// mldsaSigSize is the ML-DSA component's length (FIPS 204 Table 2): the
// composite signature is that, then the ECDSA Ecdsa-Sig-Value (RFC 10073 §5).
func mldsaSigSize(alg *compositesig.Algorithm) int {
	if alg == compositesig.MLDSA87ECDSAP384SHA512 {
		return 4627
	}
	return 3309
}

type fixture struct {
	ca   *x509.Certificate
	cert *x509.Certificate
	key  *compositesig.PrivateKey
}

// issue makes an ECDSA CA and a composite leaf it issued for key.
func issue(t *testing.T, key *compositesig.PrivateKey) fixture {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "cms test ca"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "cms test signer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	der, err := compositesig.CreateCertificate(rand.Reader, leafTmpl, ca, key.PublicKey(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return fixture{ca, cert, key}
}

func newKey(t *testing.T, alg *compositesig.Algorithm) *compositesig.PrivateKey {
	t.Helper()
	k, err := compositesig.GenerateKey(alg)
	if errors.Is(err, compositesig.ErrMLDSAUnavailable) {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t *testing.T, f fixture, withAttrs bool) []byte {
	t.Helper()
	sd, err := pkcs7.NewSignedData(content)
	if err != nil {
		t.Fatal(err)
	}
	sd.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA512)
	if withAttrs {
		err = sd.AddSigner(f.cert, f.key, pkcs7.SignerInfoConfig{})
	} else {
		err = sd.SignWithoutAttr(f.cert, f.key, pkcs7.SignerInfoConfig{})
	}
	if err != nil {
		t.Fatalf("sign (attrs=%v): %v", withAttrs, err)
	}
	der, err := sd.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func parse(t *testing.T, der []byte) *pkcs7.PKCS7 {
	t.Helper()
	p7, err := pkcs7.Parse(der)
	if err != nil {
		t.Fatal(err)
	}
	return p7
}

// verify checks p7 every way the fork can: without and with the chain.
func verify(p7 *pkcs7.PKCS7, ca *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return errors.Join(p7.Verify(), p7.VerifyWithChain(roots), p7.VerifyWithChainAtTime(roots, time.Now()))
}

func TestCompositeSignerInfoRoundTrip(t *testing.T) {
	if err := Register(); err != nil {
		t.Fatal(err)
	}
	for _, alg := range compositesig.Algorithms() {
		f := issue(t, newKey(t, alg))
		for _, withAttrs := range []bool{true, false} {
			p7 := parse(t, sign(t, f, withAttrs))
			si := p7.Signers[0]
			// RFC 10082 §3.4: the composite OID with absent parameters, and
			// Table 1's id-sha512 with absent parameters.
			if !si.DigestEncryptionAlgorithm.Algorithm.Equal(alg.OID()) || len(si.DigestEncryptionAlgorithm.Parameters.FullBytes) != 0 {
				t.Fatalf("%s: signatureAlgorithm = %+v", alg, si.DigestEncryptionAlgorithm)
			}
			if !si.DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA512) || len(si.DigestAlgorithm.Parameters.FullBytes) != 0 {
				t.Fatalf("%s: digestAlgorithm = %+v", alg, si.DigestAlgorithm)
			}
			if err := verify(p7, f.ca); err != nil {
				t.Fatalf("%s attrs=%v: %v", alg, withAttrs, err)
			}
		}
	}
}

func TestCompositeSignerInfoSignRefusesOtherDigests(t *testing.T) {
	if err := Register(); err != nil {
		t.Fatal(err)
	}
	f := issue(t, newKey(t, compositesig.MLDSA65ECDSAP256SHA512))
	for _, digest := range []asn1.ObjectIdentifier{pkcs7.OIDDigestAlgorithmSHA256, pkcs7.OIDDigestAlgorithmSHA384} {
		sd, _ := pkcs7.NewSignedData(content)
		sd.SetDigestAlgorithm(digest)
		if err := sd.AddSigner(f.cert, f.key, pkcs7.SignerInfoConfig{}); err == nil {
			t.Errorf("AddSigner with %v: produced", digest)
		}
		sd, _ = pkcs7.NewSignedData(content)
		sd.SetDigestAlgorithm(digest)
		if err := sd.SignWithoutAttr(f.cert, f.key, pkcs7.SignerInfoConfig{}); err == nil {
			t.Errorf("SignWithoutAttr with %v: produced", digest)
		}
	}
}

// Each case is a SignerInfo an attacker could hand the verifier; every one
// must be refused.
func TestCompositeSignerInfoVerifyRefuses(t *testing.T) {
	if err := Register(); err != nil {
		t.Fatal(err)
	}
	alg := compositesig.MLDSA65ECDSAP256SHA512
	key := newKey(t, alg)
	f := issue(t, key)
	seed := key.Bytes()[:32]
	otherEC, _ := ecdsa.GenerateKey(alg.Curve(), rand.Reader)
	otherSeed := make([]byte, 32)
	if _, err := rand.Read(otherSeed); err != nil {
		t.Fatal(err)
	}
	ecOf := func(k *compositesig.PrivateKey) *ecdsa.PrivateKey {
		ec, err := x509.ParseECPrivateKey(k.Bytes()[32:])
		if err != nil {
			t.Fatal(err)
		}
		return ec
	}
	// sameMLDSA shares key's ML-DSA half and has another ECDSA half;
	// sameECDSA shares key's ECDSA half and has another ML-DSA half.
	sameMLDSA, err := compositesig.NewPrivateKey(alg, seed, otherEC)
	if err != nil {
		t.Fatal(err)
	}
	sameECDSA, err := compositesig.NewPrivateKey(alg, otherSeed, ecOf(key))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sameMLDSA.PublicKey().MLDSABytes(), key.PublicKey().MLDSABytes()) ||
		!sameECDSA.PublicKey().ECDSA().Equal(key.PublicKey().ECDSA()) {
		t.Fatal("the splice keys do not share the intended half with key")
	}
	null := asn1.RawValue{FullBytes: []byte{5, 0}}
	n := mldsaSigSize(alg)
	for _, withAttrs := range []bool{true, false} {
		cases := map[string]func(*pkcs7.PKCS7){
			"halves swapped": func(p *pkcs7.PKCS7) {
				s := p.Signers[0].EncryptedDigest
				p.Signers[0].EncryptedDigest = append(append([]byte(nil), s[n:]...), s[:n]...)
			},
			"ECDSA half dropped": func(p *pkcs7.PKCS7) { p.Signers[0].EncryptedDigest = p.Signers[0].EncryptedDigest[:n] },
			"ML-DSA bit flipped": func(p *pkcs7.PKCS7) { p.Signers[0].EncryptedDigest[10] ^= 1 },
			"ECDSA bit flipped": func(p *pkcs7.PKCS7) {
				s := p.Signers[0].EncryptedDigest
				s[len(s)-1] ^= 1
			},
			"other variant's OID": func(p *pkcs7.PKCS7) {
				p.Signers[0].DigestEncryptionAlgorithm.Algorithm = compositesig.MLDSA65ECDSAP384SHA512.OID()
			},
			"digestAlgorithm SHA-256": func(p *pkcs7.PKCS7) {
				p.Signers[0].DigestAlgorithm = pkix.AlgorithmIdentifier{Algorithm: pkcs7.OIDDigestAlgorithmSHA256}
			},
			"digestAlgorithm with NULL parameters":    func(p *pkcs7.PKCS7) { p.Signers[0].DigestAlgorithm.Parameters = null },
			"signatureAlgorithm with NULL parameters": func(p *pkcs7.PKCS7) { p.Signers[0].DigestEncryptionAlgorithm.Parameters = null },
			"content changed":                         func(p *pkcs7.PKCS7) { p.Content = []byte("other content") },
		}
		// Without signed attributes the signed message is the content, so a
		// half another key signed over the same message can be spliced in:
		// each half is valid for some key, and the pair must still fail.
		if !withAttrs {
			resign := func(p *pkcs7.PKCS7, k *compositesig.PrivateKey) []byte {
				sig, err := k.Sign(rand.Reader, p.Content, nil)
				if err != nil {
					t.Fatal(err)
				}
				return sig
			}
			cases["valid ML-DSA half, ECDSA half from another key"] = func(p *pkcs7.PKCS7) {
				own, other := p.Signers[0].EncryptedDigest, resign(p, sameMLDSA)
				p.Signers[0].EncryptedDigest = append(own[:n:n], other[n:]...)
			}
			cases["valid ECDSA half, ML-DSA half from another key"] = func(p *pkcs7.PKCS7) {
				own, other := p.Signers[0].EncryptedDigest, resign(p, sameECDSA)
				p.Signers[0].EncryptedDigest = append(other[:n:n], own[n:]...)
			}
		}
		for name, mutate := range cases {
			p7 := parse(t, sign(t, f, withAttrs))
			mutate(p7)
			roots := x509.NewCertPool()
			roots.AddCert(f.ca)
			for i, err := range []error{p7.Verify(), p7.VerifyWithChain(roots), p7.VerifyWithChainAtTime(roots, time.Now())} {
				if err == nil {
					t.Errorf("attrs=%v, %s: verifier %d accepted", withAttrs, name, i)
				}
			}
		}
	}
}
