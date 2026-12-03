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
	"errors"
	"strings"
	"testing"
)

func TestSignVectorKeys(t *testing.T) {
	v := loadVectors(t)
	for _, tc := range v.Tests {
		t.Run(tc.TcID, func(t *testing.T) {
			mk, ek := tc.components(t)
			k, err := NewPrivateKey(tc.alg, tc.SK[:32], ek)
			if err != nil {
				t.Fatal(err)
			}
			if string(k.PublicKey().Bytes()) != string(tc.PK) {
				t.Fatal("sk does not derive pk")
			}
			for _, ctx := range []string{"", string(v.Ctx), strings.Repeat("c", 255)} {
				sig, err := k.Sign(nil, v.M, &Options{Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				if err := Verify(k.PublicKey(), v.M, sig, ctx); err != nil {
					t.Fatalf("ctx %q: %v", ctx, err)
				}
				// Independent of Verify: the first half is pure ML-DSA over M'
				// with the Label as context (RFC 10073 Section 3.2 step 4).
				mPrime, _ := tc.alg.messageRepresentative(v.M, ctx)
				if err := mldsa.Verify(mk.PublicKey(), mPrime, sig[:tc.alg.mldsaSigSize], &mldsa.Options{Context: tc.alg.Label()}); err != nil {
					t.Fatalf("ML-DSA component: %v", err)
				}
			}
		})
	}
}

func TestSignOptions(t *testing.T) {
	requireMLDSA(t)
	msg := []byte("attested payload")
	for _, a := range Algorithms() {
		k, err := GenerateKey(a)
		if err != nil {
			t.Fatal(err)
		}
		var signer crypto.Signer = k
		if !k.Public().(*PublicKey).Equal(k.PublicKey()) {
			t.Fatal("Public differs from PublicKey")
		}
		for _, opts := range []crypto.SignerOpts{nil, crypto.Hash(0), (*Options)(nil), &Options{}} {
			sig, err := signer.Sign(nil, msg, opts)
			if err != nil || Verify(k.PublicKey(), msg, sig, "") != nil {
				t.Errorf("%s opts %#v: %v", a, opts, err)
			}
		}
		// A caller that hashed first must not get a signature over the digest.
		for _, opts := range []crypto.SignerOpts{crypto.SHA256, crypto.SHA512, crypto.MLDSAMu, &mldsa.Options{}} {
			if _, err := signer.Sign(nil, msg, opts); err == nil {
				t.Errorf("%s signed with opts %T %v", a, opts, opts.HashFunc())
			}
		}
		if _, err := k.Sign(nil, msg, &Options{Context: strings.Repeat("a", 256)}); err == nil {
			t.Errorf("%s signed with a 256-byte context", a)
		}
		k2, _ := GenerateKey(a)
		if k.Equal(k2) || !k.Equal(k) || k.PublicKey().Equal(k2.PublicKey()) {
			t.Errorf("%s: Equal", a)
		}
	}
	if _, err := new(PrivateKey).Sign(nil, msg, nil); err == nil {
		t.Error("zero private key signed")
	}
	if _, err := GenerateKey(nil); err == nil {
		t.Error("nil algorithm generated")
	}
}

func TestNewPrivateKeyRejects(t *testing.T) {
	requireMLDSA(t)
	a := MLDSA65ECDSAP256SHA512
	seed := make([]byte, 32)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), nil)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	if _, err := NewPrivateKey(a, seed, p384); err == nil {
		t.Error("P-384 key accepted for a P-256 variant")
	}
	if _, err := NewPrivateKey(MLDSA87ECDSAP384SHA512, seed, p256); err == nil {
		t.Error("P-256 key accepted for a P-384 variant")
	}
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := NewPrivateKey(a, make([]byte, n), p256); err == nil {
			t.Errorf("%d-byte seed accepted", n)
		}
	}
	if _, err := NewPrivateKey(a, seed, nil); err == nil {
		t.Error("nil ECDSA key accepted")
	}
	if _, err := NewPrivateKey(nil, seed, p256); err == nil {
		t.Error("nil algorithm accepted")
	}
	k, err := NewPrivateKey(a, seed, p256)
	if err != nil {
		t.Fatal(err)
	}
	if !k.PublicKey().ECDSA().Equal(&p256.PublicKey) {
		t.Fatal("public ECDSA component differs")
	}
	before := k.PublicKey().Bytes()
	seed[0] = 1 // the caller's seed and key are copied, not aliased
	*p256 = *p384
	if k.seed[0] != 0 || string(k.PublicKey().Bytes()) != string(before) {
		t.Fatal("seed or ECDSA key aliased")
	}
	*k.PublicKey() = PublicKey{} // the advertised key is a copy
	*k.Public().(*PublicKey) = PublicKey{}
	if string(k.PublicKey().Bytes()) != string(before) || new(PrivateKey).PublicKey() != nil {
		t.Fatal("PublicKey or Public exposed the signer's own key")
	}
	if k.Equal(&PrivateKey{}) || (&PrivateKey{}).Equal(k) {
		t.Fatal("equal to the zero key")
	}
}

// TestContextLength is RFC 10073 Section 3.2 step 1: len(ctx) > 255 is an error.
func TestContextLength(t *testing.T) {
	requireMLDSA(t)
	for _, a := range Algorithms() {
		if _, err := a.messageRepresentative(nil, strings.Repeat("a", 255)); err != nil {
			t.Errorf("%s: 255-byte context: %v", a, err)
		}
		if _, err := a.messageRepresentative(nil, strings.Repeat("a", 256)); err == nil {
			t.Errorf("%s: 256-byte context accepted", a)
		}
		k, err := GenerateKey(a)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(k.PublicKey(), nil, nil, strings.Repeat("a", 256)); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: Verify with a 256-byte context: %v", a, err)
		}
	}
}
