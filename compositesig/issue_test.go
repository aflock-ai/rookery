// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build go1.27

package compositesig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

// caFixture is a CA whose signer crypto/x509 supports.
func caFixture(t *testing.T, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl := certTemplate("ca", true)
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestCreateCertificate(t *testing.T) {
	requireMLDSA(t)
	ecCA, _ := ecdsa.GenerateKey(elliptic.P384(), nil)
	_, edCA, _ := ed25519.GenerateKey(nil)
	mlCA, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	rsaCA, _ := rsa.GenerateKey(nil, 2048)
	var placeholder crypto.PublicKey
	orig := newPlaceholder
	t.Cleanup(func() { newPlaceholder = orig })
	newPlaceholder = func() (crypto.PublicKey, error) {
		p, err := orig()
		placeholder = p
		return p, err
	}
	for name, signer := range map[string]crypto.Signer{"ecdsa-p384": ecCA, "ed25519": edCA, "ml-dsa-65": mlCA, "rsa-pss": rsaCA} {
		for _, alg := range Algorithms() {
			ca := caFixture(t, signer)
			k, _ := GenerateKey(alg)
			tmpl := certTemplate("leaf", false)
			if name == "rsa-pss" { // x509 signs with *rsa.PSSOptions, which must carry over
				tmpl.SignatureAlgorithm = x509.SHA256WithRSAPSS
			}
			der, err := CreateCertificate(nil, tmpl, ca, k.PublicKey(), signer)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, alg, err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			// crypto/x509 checks the CA's signature by itself: the signature
			// covers the TBSCertificate that carries the composite key.
			if err := cert.CheckSignatureFrom(ca); err != nil {
				t.Fatalf("%s/%s: %v", name, alg, err)
			}
			got, err := ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
			if err != nil || !got.Equal(k.PublicKey()) {
				t.Fatalf("%s/%s: subject key %v", name, alg, err)
			}
			phSPKI, _ := x509.MarshalPKIXPublicKey(placeholder)
			phPoint := phSPKI[len(phSPKI)-65:]
			if bytes.Contains(der, phPoint) {
				t.Fatalf("%s/%s: the placeholder key survived", name, alg)
			}
			// The same signature over the placeholder TBS must not verify.
			var tbs asn1.RawValue
			if _, err := asn1.Unmarshal(cert.RawTBSCertificate, &tbs); err != nil {
				t.Fatal(err)
			}
			phTBS, err := replaceSPKI(tbs, phSPKI)
			if err != nil {
				t.Fatal(err)
			}
			if ca.CheckSignature(cert.SignatureAlgorithm, phTBS, cert.Signature) == nil {
				t.Fatalf("%s/%s: signature also covers the placeholder", name, alg)
			}
			sum := sha256.Sum256(k.PublicKey().Bytes())
			if !bytes.Equal(cert.SubjectKeyId, sum[:20]) {
				t.Fatalf("%s/%s: SubjectKeyId %x, want RFC 7093 method 1", name, alg, cert.SubjectKeyId)
			}
			if !bytes.Equal(cert.AuthorityKeyId, ca.SubjectKeyId) {
				t.Fatalf("%s/%s: AuthorityKeyId", name, alg)
			}
			if tmpl.SubjectKeyId != nil {
				t.Fatal("the caller's template was modified")
			}
		}
	}
	// A template SubjectKeyId is kept; a nil argument is refused.
	ca := caFixture(t, ecCA)
	k, _ := GenerateKey(MLDSA65ECDSAP256SHA512)
	tmpl := certTemplate("leaf", false)
	tmpl.SubjectKeyId = []byte{1, 2, 3}
	der, err := CreateCertificate(nil, tmpl, ca, k.PublicKey(), ecCA)
	if err != nil {
		t.Fatal(err)
	}
	if cert, _ := x509.ParseCertificate(der); !bytes.Equal(cert.SubjectKeyId, []byte{1, 2, 3}) {
		t.Fatal("template SubjectKeyId replaced")
	}
	// Same subject name as the issuer (a rollover): AuthorityKeyId still set.
	same := certTemplate("ca", false)
	der, err = CreateCertificate(nil, same, ca, k.PublicKey(), ecCA)
	if cert, _ := x509.ParseCertificate(der); err != nil || !bytes.Equal(cert.AuthorityKeyId, ca.SubjectKeyId) {
		t.Fatalf("same-name issuance lost AuthorityKeyId: %v", err)
	}
	// A template copied from a certificate the previous CA key issued carries
	// that key's AuthorityKeyId: refused, never kept, since chain building
	// would look for the old key.
	stale := certTemplate("ca", false)
	stale.AuthorityKeyId = []byte{0xde, 0xad}
	if _, err := CreateCertificate(nil, stale, ca, k.PublicKey(), ecCA); err == nil {
		t.Fatal("a stale template AuthorityKeyId was accepted")
	}
	// A template AuthorityKeyId that names the parent's key is fine.
	stale.AuthorityKeyId = ca.SubjectKeyId
	if _, err := CreateCertificate(nil, stale, ca, k.PublicKey(), ecCA); err != nil {
		t.Fatalf("matching template AuthorityKeyId: %v", err)
	}
	// The same stale key ID as a raw extension, which x509 prefers to the field.
	akid, _ := asn1.Marshal(struct {
		ID []byte `asn1:"optional,tag:0"`
	}{[]byte{0xde, 0xad}})
	raw := certTemplate("ca", false)
	raw.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: akid}}
	if _, err := CreateCertificate(nil, raw, ca, k.PublicKey(), ecCA); err == nil {
		t.Fatal("a stale AuthorityKeyId extension was accepted")
	}
	// A parent without a SubjectKeyId cannot vouch for any template AuthorityKeyId.
	bare := certTemplate("bare", true)
	bare.SubjectKeyId = nil
	bareDER, _ := x509.CreateCertificate(nil, bare, bare, &ecCA.PublicKey, ecCA)
	bareCA, _ := x509.ParseCertificate(bareDER)
	bareCA.SubjectKeyId = nil
	stale.AuthorityKeyId = []byte{0xde, 0xad}
	if _, err := CreateCertificate(nil, stale, bareCA, k.PublicKey(), ecCA); err == nil {
		t.Fatal("a template AuthorityKeyId was kept under a parent without a SubjectKeyId")
	}
	if _, err := CreateCertificate(nil, tmpl, ca, nil, ecCA); err == nil {
		t.Fatal("nil key accepted")
	}
	// A signer that is not the parent's key is refused by crypto/x509.
	other, _ := ecdsa.GenerateKey(elliptic.P384(), nil)
	if _, err := CreateCertificate(nil, tmpl, ca, k.PublicKey(), other); err == nil {
		t.Fatal("signer that does not match the parent accepted")
	}
}
