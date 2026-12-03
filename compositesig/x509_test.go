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
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestVectorCertificates(t *testing.T) {
	v := loadVectors(t)
	for _, tc := range v.Tests {
		cert, err := x509.ParseCertificate(tc.X5C)
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckSignature(tc.alg.OID(), cert.RawTBSCertificate, cert.Signature, pub); err != nil {
			t.Fatalf("%s self-signature: %v", tc.TcID, err)
		}
		// The vectors are end-entity certificates (keyUsage digitalSignature
		// only): as a parent they fail the same CA checks crypto/x509 applies.
		var cve x509.ConstraintViolationError
		if err := CheckCertificateSignatureFrom(cert, cert); !errors.As(err, &cve) {
			t.Fatalf("%s as its own CA: %v", tc.TcID, err)
		}
		for _, other := range v.Tests {
			if other.alg != tc.alg && CheckSignature(other.alg.OID(), cert.RawTBSCertificate, cert.Signature, pub) == nil {
				t.Errorf("%s key accepted for a %s signature", tc.TcID, other.TcID)
			}
		}
		if CheckSignature(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, cert.RawTBSCertificate, cert.Signature, pub) == nil {
			t.Fatal("composite signature accepted under the pure ML-DSA-65 OID")
		}
	}
}

// rewrite replaces element idx of the SEQUENCE der with val (nil leaves it).
func rewrite(t *testing.T, der []byte, idx int, val []byte) []byte {
	t.Helper()
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		t.Fatal(err)
	}
	var elems [][]byte
	for rest := seq.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			t.Fatal(err)
		}
		elems = append(elems, e.FullBytes)
	}
	if val != nil {
		elems[idx] = val
	}
	out, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(elems, nil)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// compositeSigned re-signs a certificate or CSR built by crypto/x509 with a
// composite key: spkiIdx/spki swap the subject key, sigIdx (-1 for a CSR)
// the inner algorithm, and the outer algorithm and signature become k's.
func compositeSigned(t *testing.T, der []byte, spkiIdx int, spki []byte, sigIdx int, k *PrivateKey) []byte {
	t.Helper()
	var env signedEnvelope
	if _, err := asn1.Unmarshal(der, &env); err != nil {
		t.Fatal(err)
	}
	algID, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: k.PublicKey().alg.oid})
	tbs := rewrite(t, env.Signed.FullBytes, spkiIdx, spki)
	if sigIdx >= 0 {
		tbs = rewrite(t, tbs, sigIdx, algID)
	}
	sig, err := k.Sign(nil, tbs, nil)
	if err != nil {
		t.Fatal(err)
	}
	env.Signed = asn1.RawValue{FullBytes: tbs}
	env.Algorithm = pkix.AlgorithmIdentifier{Algorithm: k.PublicKey().alg.oid}
	env.Signature = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
	out, err := asn1.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func certTemplate(cn string, ca bool) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
}

// compositeCert makes a certificate for subject key k (or a fresh ECDSA key
// when spki is nil) signed by the composite issuer, from a crypto/x509 base.
func compositeCert(t *testing.T, tmpl, parent *x509.Certificate, spki []byte, issuer *PrivateKey) *x509.Certificate {
	t.Helper()
	dummy, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	if parent == nil {
		parent = tmpl
	}
	base, err := x509.CreateCertificate(nil, tmpl, parent, &dummy.PublicKey, dummy)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(compositeSigned(t, base, 6, spki, 2, issuer))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckCertificateSignatureFrom(t *testing.T) {
	requireMLDSA(t)
	caKey, _ := GenerateKey(MLDSA87ECDSAP384SHA512)
	caSPKI, _ := MarshalPKIXPublicKey(caKey.PublicKey())
	ca := compositeCert(t, certTemplate("ca", true), nil, caSPKI, caKey)
	if ca.PublicKey != nil || ca.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		t.Fatal("crypto/x509 now understands composite: revisit these helpers")
	}
	if err := CheckCertificateSignatureFrom(ca, ca); err != nil {
		t.Fatalf("self-signed composite CA: %v", err)
	}
	leaf := compositeCert(t, certTemplate("leaf", false), ca, nil, caKey)
	if err := CheckCertificateSignatureFrom(leaf, ca); err != nil {
		t.Fatalf("leaf: %v", err)
	}
	if leaf.CheckSignatureFrom(ca) == nil {
		t.Fatal("crypto/x509 verified a composite signature by itself")
	}

	otherKey, _ := GenerateKey(MLDSA87ECDSAP384SHA512)
	otherSPKI, _ := MarshalPKIXPublicKey(otherKey.PublicKey())
	other := compositeCert(t, certTemplate("ca", true), nil, otherSPKI, otherKey)
	if CheckCertificateSignatureFrom(leaf, other) == nil {
		t.Error("leaf verified under another composite CA")
	}
	notCA := compositeCert(t, certTemplate("ee", false), nil, caSPKI, caKey)
	if CheckCertificateSignatureFrom(leaf, notCA) == nil {
		t.Error("a non-CA parent was accepted")
	}
	noCertSign := certTemplate("ca", true)
	noCertSign.KeyUsage = x509.KeyUsageDigitalSignature
	if CheckCertificateSignatureFrom(leaf, compositeCert(t, noCertSign, nil, caSPKI, caKey)) == nil {
		t.Error("a parent without keyCertSign was accepted")
	}
	// A signature of the same key made with a non-empty context.
	tampered := *leaf
	tampered.Raw = rewrite(t, leaf.Raw, 2, mustBitString(t, mustSign(t, caKey, leaf.RawTBSCertificate, "x")))
	if CheckCertificateSignatureFrom(&tampered, ca) == nil {
		t.Error("a signature with a non-empty context verified")
	}
	// The CA really signed a TBS whose inner algorithm says .46; the outer
	// one says .49, the CA's own variant.
	inner, _ := asn1.Marshal(pkix.AlgorithmIdentifier{Algorithm: MLDSA65ECDSAP384SHA512.OID()})
	tbs46 := rewrite(t, leaf.RawTBSCertificate, 2, inner)
	mismatch := *leaf
	mismatch.RawTBSCertificate = tbs46
	sig46 := mustSign(t, caKey, tbs46, "")
	mismatch.Raw = rewrite(t, rewrite(t, leaf.Raw, 0, tbs46), 2, mustBitString(t, sig46))
	if CheckSignature(MLDSA87ECDSAP384SHA512.OID(), tbs46, sig46, caKey.PublicKey()) != nil {
		t.Fatal("fixture: the CA's signature over the altered TBS does not verify")
	}
	if CheckCertificateSignatureFrom(&mismatch, ca) == nil {
		t.Error("inner/outer algorithm mismatch accepted")
	}
	// Raw carries other TBS bytes than the RawTBSCertificate its signature covers.
	swapped := *leaf
	swapped.Raw = rewrite(t, leaf.Raw, 0, ca.RawTBSCertificate)
	if CheckCertificateSignatureFrom(&swapped, ca) == nil {
		t.Error("RawTBSCertificate not bound to Raw")
	}

	// A classical chain still goes through crypto/x509.
	ecCA, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	ecCADER, _ := x509.CreateCertificate(nil, certTemplate("ec", true), certTemplate("ec", true), &ecCA.PublicKey, ecCA)
	ecCert, _ := x509.ParseCertificate(ecCADER)
	if err := CheckCertificateSignatureFrom(ecCert, ecCert); err != nil {
		t.Fatalf("classical self-signed: %v", err)
	}
	if CheckCertificateSignatureFrom(leaf, ecCert) == nil {
		t.Error("composite signature checked against an ECDSA parent")
	}
}

func mustSign(t *testing.T, k *PrivateKey, msg []byte, ctx string) []byte {
	t.Helper()
	s, err := k.Sign(nil, msg, &Options{Context: ctx})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func mustBitString(t *testing.T, b []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(asn1.BitString{Bytes: b, BitLength: 8 * len(b)})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestCheckCSRSignature(t *testing.T) {
	requireMLDSA(t)
	k, _ := GenerateKey(MLDSA65ECDSAP256SHA512)
	spki, _ := MarshalPKIXPublicKey(k.PublicKey())
	dummy, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	base, err := x509.CreateCertificateRequest(nil, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "c"}}, dummy)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckCSRSignature(mustCSR(t, base)); err != nil {
		t.Fatalf("classical CSR: %v", err)
	}
	csr := mustCSR(t, compositeSigned(t, base, 2, spki, -1, k))
	if csr.PublicKey != nil {
		t.Fatal("crypto/x509 now parses composite keys: revisit CheckCSRSignature")
	}
	if err := CheckCSRSignature(csr); err != nil {
		t.Fatalf("composite CSR: %v", err)
	}
	if csr.CheckSignature() == nil {
		t.Fatal("crypto/x509 verified a composite CSR by itself")
	}
	// Signed by a different key than the one it requests a certificate for.
	k2, _ := GenerateKey(MLDSA65ECDSAP256SHA512)
	if CheckCSRSignature(mustCSR(t, compositeSigned(t, base, 2, spki, -1, k2))) == nil {
		t.Error("CSR without proof of possession verified")
	}
	// A key of one variant signing under another variant's OID.
	k3, _ := GenerateKey(MLDSA65ECDSAP384SHA512)
	if CheckCSRSignature(mustCSR(t, compositeSigned(t, base, 2, spki, -1, k3))) == nil {
		t.Error("variant mismatch verified")
	}
	// An extra element after the signature, inside the envelope.
	var env asn1.RawValue
	if _, err := asn1.Unmarshal(csr.Raw, &env); err != nil {
		t.Fatal(err)
	}
	extra := *csr
	extra.Raw, _ = asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: append(append([]byte(nil), env.Bytes...), 0x05, 0x00)})
	if CheckCSRSignature(&extra) == nil {
		t.Error("an extra envelope element verified")
	}
	// A request that names k's key but is signed by k4, presented with k4 as
	// its RawSubjectPublicKeyInfo: the signature verifies under the struct
	// field, so only a check that reads the signed key refuses it.
	k4, _ := GenerateKey(MLDSA65ECDSAP256SHA512)
	other := mustCSR(t, compositeSigned(t, base, 2, spki, -1, k4))
	other.RawSubjectPublicKeyInfo, _ = MarshalPKIXPublicKey(k4.PublicKey())
	if CheckSignature(MLDSA65ECDSAP256SHA512.OID(), other.RawTBSCertificateRequest, other.Signature, k4.PublicKey()) != nil {
		t.Fatal("fixture: k4 did not sign the request")
	}
	if CheckCSRSignature(other) == nil {
		t.Error("a RawSubjectPublicKeyInfo other than the signed key verified")
	}
	if CheckCSRSignature(nil) == nil {
		t.Error("nil CSR")
	}
}

func mustCSR(t *testing.T, der []byte) *x509.CertificateRequest {
	t.Helper()
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

var _ crypto.Signer = (*PrivateKey)(nil)
