// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build go1.27

package compositesig

import (
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/sha512"
	"crypto/x509"
	"strings"
	"testing"
)

// components decodes the vector's private keys with the standard library alone.
func (tc vector) components(t *testing.T) (*mldsa.PrivateKey, *ecdsa.PrivateKey) {
	t.Helper()
	mk, err := mldsa.NewPrivateKey(tc.alg.mldsaParams(), tc.SK[:32])
	if err != nil {
		t.Fatal(err)
	}
	ek, err := x509.ParseECPrivateKey(tc.SK[32:])
	if err != nil {
		t.Fatal(err)
	}
	return mk, ek
}

func cat(a, b []byte) []byte { return append(append([]byte(nil), a...), b...) }

// TestVerifyRejectsForgeries attacks Verify from the forger's side: each
// signature below is what an attacker can make without both private
// components signing the exact message representative (RFC 10073 Section 3.3).
func TestVerifyRejectsForgeries(t *testing.T) {
	v := loadVectors(t)
	msg := v.M
	for _, tc := range v.Tests {
		t.Run(tc.TcID, func(t *testing.T) {
			a := tc.alg
			pub, err := NewPublicKey(a, tc.PK)
			if err != nil {
				t.Fatal(err)
			}
			mk, ek := tc.components(t)
			mlSign := func(m []byte, ctx string) []byte {
				s, err := mk.Sign(nil, m, &mldsa.Options{Context: ctx})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			ecSign := func(m []byte) []byte {
				h := a.hash.New()
				h.Write(m)
				s, err := ecdsa.SignASN1(nil, ek, h.Sum(nil))
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			otherLabel := MLDSA65ECDSAP256SHA512.Label()
			if a == MLDSA65ECDSAP256SHA512 {
				otherLabel = MLDSA87ECDSAP384SHA512.Label()
			}
			mPrime, _ := a.messageRepresentative(msg, "")
			mSig, tSig := mlSign(mPrime, a.Label()), ecSign(mPrime)
			if err := Verify(pub, msg, cat(mSig, tSig), ""); err != nil {
				t.Fatalf("the honest composition does not verify: %v", err)
			}
			otherPrime, _ := a.messageRepresentative([]byte("other"), "")
			flipped := append([]byte(nil), mSig...)
			flipped[10] ^= 1
			ph := sha512.Sum512(msg)
			phPrime, _ := a.messageRepresentative(ph[:], "")
			sig := cat(mSig, tSig)
			for name, s := range map[string][]byte{
				"empty":                      nil,
				"mldsa-only":                 mSig,
				"mldsa-short-by-one":         mSig[:len(mSig)-1],
				"truncated":                  sig[:len(sig)-1],
				"extended":                   cat(sig, []byte{0}),
				"valid-mldsa-bad-ecdsa":      cat(mSig, ecSign(otherPrime)),
				"bad-mldsa-valid-ecdsa":      cat(mlSign(otherPrime, a.Label()), tSig),
				"flipped-mldsa-valid-ecdsa":  cat(flipped, tSig),
				"swapped-halves":             cat(tSig, mSig),
				"pure-mldsa-and-ecdsa-on-m":  cat(mlSign(msg, ""), ecSign(msg)),
				"mldsa-empty-ctx-not-label":  cat(mlSign(mPrime, ""), tSig),
				"mldsa-other-variant-label":  cat(mlSign(mPrime, otherLabel), tSig),
				"ecdsa-over-m-not-mprime":    cat(mSig, ecSign(msg)),
				"prehash-presented-as-pure":  cat(mlSign(phPrime, a.Label()), ecSign(phPrime)),
				"ecdsa-sig-trailing-byte":    cat(mSig, cat(tSig, []byte{0})),
				"mldsa-padded-ecdsa-shifted": cat(cat(mSig, []byte{0}), tSig),
			} {
				if err := Verify(pub, msg, s, ""); err == nil {
					t.Errorf("%s: forged signature verified", name)
				}
			}
			if Verify(pub, msg[1:], sig, "") == nil {
				t.Error("verified over a different message")
			}
			if Verify(pub, msg, sig, strings.Repeat("a", 256)) == nil {
				t.Error("verified with a 256-byte context")
			}
		})
	}
}
