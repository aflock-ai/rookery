// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build go1.27

package compositesig

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestRFC10073VectorsEncoding(t *testing.T) {
	v := loadVectors(t)
	for _, tc := range v.Tests {
		t.Run(tc.TcID, func(t *testing.T) {
			pub, err := NewPublicKey(tc.alg, tc.PK)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(tc.X5C)
			if err != nil {
				t.Fatal(err)
			}
			spkiPub, err := ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
			if err != nil || !spkiPub.Equal(pub) {
				t.Fatalf("certificate SPKI: %v", err)
			}
			der, err := MarshalPKIXPublicKey(pub)
			if err != nil || !bytes.Equal(der, cert.RawSubjectPublicKeyInfo) {
				t.Fatalf("MarshalPKIXPublicKey differs from the certificate SPKI (err %v)", err)
			}
			priv, err := ParsePrivateKey(tc.alg, tc.SK)
			if err != nil {
				t.Fatal(err)
			}
			if !priv.PublicKey().Equal(pub) || !bytes.Equal(priv.Bytes(), tc.SK) {
				t.Fatal("sk does not round-trip to pk and itself")
			}
			p8, err := ParsePKCS8PrivateKey(tc.SKPKCS8)
			if err != nil || !p8.Equal(priv) {
				t.Fatalf("sk_pkcs8: %v", err)
			}
			p8der, err := MarshalPKCS8PrivateKey(priv)
			if err != nil || !bytes.Equal(p8der, tc.SKPKCS8) {
				t.Fatalf("MarshalPKCS8PrivateKey differs from sk_pkcs8 (err %v)", err)
			}
		})
	}
}

func TestEncodingRejects(t *testing.T) {
	requireMLDSA(t)
	a := MLDSA65ECDSAP384SHA512
	k, err := GenerateKey(a)
	if err != nil {
		t.Fatal(err)
	}
	good, err := MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	// RFC 10073 Section 4 forbids ECPrivateKey's publicKey field.
	withPub, _ := x509.MarshalECPrivateKey(k.ecdsa)
	null := asn1.RawValue{FullBytes: asn1.NullBytes}
	mk := func(v int, oid asn1.ObjectIdentifier, params asn1.RawValue, key []byte) []byte {
		der, err := asn1.Marshal(oneAsymmetricKey{v, pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: params}, key})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for name, der := range map[string][]byte{
		"ec-with-publickey": mk(0, a.OID(), asn1.RawValue{}, cat(k.seed, withPub)),
		"null-params":       mk(0, a.OID(), null, k.Bytes()),
		"version-1":         mk(1, a.OID(), asn1.RawValue{}, k.Bytes()),
		"unknown-oid":       mk(0, asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 44}, asn1.RawValue{}, k.Bytes()),
		"other-curve-oid":   mk(0, MLDSA65ECDSAP256SHA512.OID(), asn1.RawValue{}, k.Bytes()),
		"short-seed":        mk(0, a.OID(), asn1.RawValue{}, k.Bytes()[1:]),
		"seed-only":         mk(0, a.OID(), asn1.RawValue{}, k.seed),
		"trailing":          cat(good, []byte{0}),
	} {
		if _, err := ParsePKCS8PrivateKey(der); err == nil {
			t.Errorf("pkcs8 %s: accepted", name)
		}
	}

	spki, _ := MarshalPKIXPublicKey(k.PublicKey())
	pk := k.PublicKey().Bytes()
	ms := func(oid asn1.ObjectIdentifier, params asn1.RawValue, bs asn1.BitString) []byte {
		der, err := asn1.Marshal(subjectPublicKeyInfo{pkix.AlgorithmIdentifier{Algorithm: oid, Parameters: params}, bs})
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	full := asn1.BitString{Bytes: pk, BitLength: 8 * len(pk)}
	for name, der := range map[string][]byte{
		"null-params":   ms(a.OID(), null, full),
		"pure-mldsa":    ms(asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, asn1.RawValue{}, full),
		"other-variant": ms(MLDSA87ECDSAP384SHA512.OID(), asn1.RawValue{}, full),
		"partial-bits":  ms(a.OID(), asn1.RawValue{}, asn1.BitString{Bytes: cat(pk[:len(pk)-1], []byte{pk[len(pk)-1] &^ 1}), BitLength: 8*len(pk) - 1}),
		"trailing":      cat(spki, []byte{0}),
	} {
		if _, err := ParsePKIXPublicKey(der); err == nil {
			t.Errorf("spki %s: accepted", name)
		}
	}
	if _, err := MarshalPKIXPublicKey(nil); err == nil {
		t.Error("nil public key marshalled")
	}
	if _, err := MarshalPKCS8PrivateKey(nil); err == nil {
		t.Error("nil private key marshalled")
	}
	if _, err := MarshalPKIXPublicKey(new(PublicKey)); err == nil {
		t.Error("zero public key marshalled")
	}
	if _, err := MarshalPKCS8PrivateKey(new(PrivateKey)); err == nil {
		t.Error("zero private key marshalled")
	}
}
