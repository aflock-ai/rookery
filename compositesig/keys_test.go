// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build go1.27

package compositesig

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"testing"
)

// TestCrossVariant presents each vector's signature to every other
// variant's key, and keys of the wrong parameter set under an OID.
func TestCrossVariant(t *testing.T) {
	v := loadVectors(t)
	for _, a := range v.Tests {
		pub, err := NewPublicKey(a.alg, a.PK)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range v.Tests {
			if a.alg != b.alg && Verify(pub, v.M, b.S, "") == nil {
				t.Errorf("%s signature verified under a %s key", b.TcID, a.TcID)
			}
			if a.alg != b.alg {
				if _, err := NewPublicKey(a.alg, b.PK); err == nil {
					t.Errorf("%s key parsed as %s", b.TcID, a.TcID)
				}
			}
		}
	}
	mk44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	pt, _ := ec.PublicKey.Bytes()
	if _, err := NewPublicKey(MLDSA65ECDSAP256SHA512, cat(mk44.PublicKey().Bytes(), pt)); err == nil {
		t.Error("ML-DSA-44 key parsed under the ML-DSA-65 OID")
	}
}

func TestPublicKeyRejects(t *testing.T) {
	v := loadVectors(t)
	tc := v.Tests[0] // P-256
	a := tc.alg
	pub, err := NewPublicKey(a, tc.PK)
	if err != nil {
		t.Fatal(err)
	}
	m, e := tc.PK[:a.mldsaPubSize], tc.PK[a.mldsaPubSize:]
	compressed := elliptic.MarshalCompressed(elliptic.P256(), pub.ECDSA().X, pub.ECDSA().Y)
	offCurve := cat(e, nil)
	offCurve[len(offCurve)-1] ^= 1
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), nil)
	p384pt, _ := p384.PublicKey.Bytes()
	for name, b := range map[string][]byte{
		"empty":       nil,
		"mldsa-only":  m,
		"compressed":  cat(m, compressed),
		"off-curve":   cat(m, offCurve),
		"wrong-curve": cat(m, p384pt),
		"trailing":    cat(tc.PK, []byte{0}),
		"infinity":    cat(m, []byte{0}),
	} {
		if _, err := NewPublicKey(a, b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := NewPublicKey(nil, tc.PK); err == nil {
		t.Error("nil algorithm accepted")
	}
	if _, err := NewPublicKey(&Algorithm{}, tc.PK); err == nil {
		t.Error("zero Algorithm accepted")
	}
	cp := *a
	if k2, err := NewPublicKey(&cp, tc.PK); err != nil || !k2.Equal(pub) {
		t.Errorf("a copied Algorithm is not the same variant: %v", err)
	}
	pub.ECDSA().X.SetInt64(1) // ECDSA hands out a copy
	if err := Verify(pub, v.M, tc.S, ""); err != nil {
		t.Errorf("ECDSA() aliased the key: %v", err)
	}
	if err := Verify(nil, v.M, tc.S, ""); err == nil {
		t.Error("nil key verified")
	}
	if err := Verify(&PublicKey{}, v.M, tc.S, ""); err == nil {
		t.Error("zero key verified")
	}
	if !pub.Equal(pub) || pub.Equal(&PublicKey{}) || pub.Equal(nil) {
		t.Error("Equal")
	}
}

// TestAlgorithmComponents pins each variant's components (RFC 10073 Section 6).
func TestAlgorithmComponents(t *testing.T) {
	for _, c := range []struct {
		a      *Algorithm
		mldsa  string
		curve  elliptic.Curve
		hash   crypto.Hash
		pkSize int
	}{
		{MLDSA65ECDSAP256SHA512, "ML-DSA-65", elliptic.P256(), crypto.SHA256, 1952},
		{MLDSA65ECDSAP384SHA512, "ML-DSA-65", elliptic.P384(), crypto.SHA384, 1952},
		{MLDSA87ECDSAP384SHA512, "ML-DSA-87", elliptic.P384(), crypto.SHA384, 2592},
	} {
		if c.a.MLDSAParameterSet() != c.mldsa || c.a.Curve() != c.curve || c.a.ECDSAHash() != c.hash ||
			c.a.mldsaParams().String() != c.mldsa || c.a.mldsaParams().PublicKeySize() != c.pkSize {
			t.Errorf("%s: components differ from RFC 10073", c.a)
		}
	}
}
