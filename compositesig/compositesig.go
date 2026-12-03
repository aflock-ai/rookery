// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package compositesig implements composite ML-DSA signatures (RFC 10073)
// for the three ECDSA variants in Algorithms().
//
// A composite signature is valid only when both the ML-DSA (FIPS 204) and
// the ECDSA component verify over the same message representative
// (RFC 10073 Section 3.3). Every parse error, wrong length, or unavailable
// primitive is a refusal.
//
// ML-DSA needs crypto/mldsa (Go 1.27). Built with an older Go, or with the
// FIPS 140-3 Go Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0), every
// operation that touches ML-DSA returns ErrMLDSAUnavailable.
package compositesig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	_ "crypto/sha256" // the P-256 variant's ECDSA hash
	"crypto/sha512"
	"encoding/asn1"
	"errors"
	"fmt"
)

var (
	// ErrMLDSAUnavailable is returned by every operation needing ML-DSA in a
	// binary that has none.
	ErrMLDSAUnavailable = errors.New("compositesig: ml-dsa is unavailable in this binary (FIPS 140-3 module v1.0.0, or built before Go 1.27)")
	// ErrUnknownAlgorithm is returned for an OID that is not one of Algorithms().
	ErrUnknownAlgorithm = errors.New("compositesig: unknown composite algorithm")
	// ErrInvalidSignature is returned by Verify for any signature that does not verify.
	ErrInvalidSignature = errors.New("compositesig: invalid signature")
)

// prefix is RFC 10073 Section 2.2's Prefix.
const prefix = "CompositeAlgorithmSignatures2025"

// Algorithm is one composite ML-DSA variant (RFC 10073 Section 6).
type Algorithm struct {
	name         string
	oid          asn1.ObjectIdentifier
	label        string
	mldsaName    string
	mldsaPubSize int
	mldsaSigSize int
	curve        elliptic.Curve
	curveOID     asn1.ObjectIdentifier
	hash         crypto.Hash // the ECDSA component's hash; the pre-hash is always SHA-512
}

var (
	oidP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7}
	oidP384 = asn1.ObjectIdentifier{1, 3, 132, 0, 34}

	// MLDSA65ECDSAP256SHA512 is id-MLDSA65-ECDSA-P256-SHA512.
	MLDSA65ECDSAP256SHA512 = &Algorithm{"id-MLDSA65-ECDSA-P256-SHA512", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 45},
		"COMPSIG-MLDSA65-ECDSA-P256-SHA512", "ML-DSA-65", 1952, 3309, elliptic.P256(), oidP256, crypto.SHA256}
	// MLDSA65ECDSAP384SHA512 is id-MLDSA65-ECDSA-P384-SHA512.
	MLDSA65ECDSAP384SHA512 = &Algorithm{"id-MLDSA65-ECDSA-P384-SHA512", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 46},
		"COMPSIG-MLDSA65-ECDSA-P384-SHA512", "ML-DSA-65", 1952, 3309, elliptic.P384(), oidP384, crypto.SHA384}
	// MLDSA87ECDSAP384SHA512 is id-MLDSA87-ECDSA-P384-SHA512.
	MLDSA87ECDSAP384SHA512 = &Algorithm{"id-MLDSA87-ECDSA-P384-SHA512", asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 49},
		"COMPSIG-MLDSA87-ECDSA-P384-SHA512", "ML-DSA-87", 2592, 4627, elliptic.P384(), oidP384, crypto.SHA384}
)

// Algorithms lists every implemented variant.
func Algorithms() []*Algorithm {
	return []*Algorithm{MLDSA65ECDSAP256SHA512, MLDSA65ECDSAP384SHA512, MLDSA87ECDSAP384SHA512}
}

// AlgorithmByOID returns the variant an OID names, or ErrUnknownAlgorithm.
// The same OID identifies the public key and the signature algorithm.
func AlgorithmByOID(oid asn1.ObjectIdentifier) (*Algorithm, error) {
	for _, a := range Algorithms() {
		if a.oid.Equal(oid) {
			return a, nil
		}
	}
	return nil, fmt.Errorf("%w: %v", ErrUnknownAlgorithm, oid)
}

// canonical maps a copied or zero *Algorithm to the package's own, or refuses it.
func canonical(alg *Algorithm) (*Algorithm, error) {
	if alg == nil {
		return nil, ErrUnknownAlgorithm
	}
	return AlgorithmByOID(alg.oid)
}

// String is the RFC's identifier name, e.g. "id-MLDSA65-ECDSA-P256-SHA512".
func (a *Algorithm) String() string { return a.name }

// OID returns a copy of the algorithm's object identifier.
func (a *Algorithm) OID() asn1.ObjectIdentifier { return append(asn1.ObjectIdentifier(nil), a.oid...) }

// Label is the signature label (RFC 10073 Section 2.2).
func (a *Algorithm) Label() string { return a.label }

// MLDSAParameterSet is the ML-DSA component, e.g. "ML-DSA-65".
func (a *Algorithm) MLDSAParameterSet() string { return a.mldsaName }

// Curve is the ECDSA component's curve.
func (a *Algorithm) Curve() elliptic.Curve { return a.curve }

// ECDSAHash is the hash the ECDSA component signs M' with.
func (a *Algorithm) ECDSAHash() crypto.Hash { return a.hash }

// messageRepresentative is RFC 10073 Section 3.2 step 2:
// M' = Prefix || Label || len(ctx) || ctx || SHA-512(M).
func (a *Algorithm) messageRepresentative(msg []byte, ctx string) ([]byte, error) {
	if len(ctx) > 255 {
		return nil, errors.New("compositesig: context longer than 255 bytes")
	}
	ph := sha512.Sum512(msg)
	m := make([]byte, 0, len(prefix)+len(a.label)+1+len(ctx)+len(ph))
	m = append(m, prefix...)
	m = append(m, a.label...)
	m = append(m, byte(len(ctx))) //nolint:gosec // G115: len(ctx) <= 255, checked above
	m = append(m, ctx...)
	return append(m, ph[:]...), nil
}

func (a *Algorithm) ecdsaDigest(mPrime []byte) []byte {
	h := a.hash.New()
	h.Write(mPrime)
	return h.Sum(nil)
}

// PublicKey is a composite public key: an ML-DSA public key and an ECDSA
// point on the variant's curve.
type PublicKey struct {
	alg   *Algorithm
	mldsa []byte
	ec    *ecdsa.PublicKey
}

// NewPublicKey decodes a raw composite public key, mldsaPK || uncompressed
// X9.62 point (RFC 10073 Section 4.1).
func NewPublicKey(alg *Algorithm, raw []byte) (*PublicKey, error) {
	alg, err := canonical(alg)
	if err != nil {
		return nil, err
	}
	if len(raw) <= alg.mldsaPubSize {
		return nil, fmt.Errorf("compositesig: %s public key is %d bytes, too short", alg, len(raw))
	}
	m := bytes.Clone(raw[:alg.mldsaPubSize])
	if err := mldsaCheckPublicKey(alg, m); err != nil {
		return nil, err
	}
	ec, err := ecdsa.ParseUncompressedPublicKey(alg.curve, raw[alg.mldsaPubSize:])
	if err != nil {
		return nil, fmt.Errorf("compositesig: %s ECDSA component: %w", alg, err)
	}
	return &PublicKey{alg: alg, mldsa: m, ec: ec}, nil
}

// Algorithm is the key's variant.
func (k *PublicKey) Algorithm() *Algorithm { return k.alg }

// Bytes is the raw composite encoding (RFC 10073 Section 4.1).
func (k *PublicKey) Bytes() []byte {
	pt, err := k.ec.Bytes()
	if err != nil { // unreachable: k.ec was parsed or derived on k.alg's curve
		panic(err)
	}
	return append(bytes.Clone(k.mldsa), pt...)
}

// MLDSABytes is the ML-DSA component's FIPS 204 encoding.
func (k *PublicKey) MLDSABytes() []byte { return bytes.Clone(k.mldsa) }

// ECDSA returns a copy of the ECDSA component.
func (k *PublicKey) ECDSA() *ecdsa.PublicKey {
	pt, err := k.ec.Bytes()
	if err == nil {
		if c, err := ecdsa.ParseUncompressedPublicKey(k.alg.curve, pt); err == nil {
			return c
		}
	}
	panic("compositesig: ECDSA component does not re-encode") // unreachable: k.ec is on k.alg's curve
}

// Equal reports whether x is the same composite key of the same variant.
func (k *PublicKey) Equal(x crypto.PublicKey) bool {
	o, ok := x.(*PublicKey)
	return ok && o != nil && k.alg == o.alg && bytes.Equal(k.mldsa, o.mldsa) && k.ec.Equal(o.ec)
}

// Verify checks a composite signature over msg with application context ctx
// (RFC 10073 Section 3.3). Both components must verify; any malformed input
// is ErrInvalidSignature, and a binary without ML-DSA is ErrMLDSAUnavailable.
func Verify(pub *PublicKey, msg, sig []byte, ctx string) error {
	if pub == nil || pub.alg == nil || pub.ec == nil {
		return errors.New("compositesig: nil or zero public key")
	}
	a := pub.alg
	mPrime, err := a.messageRepresentative(msg, ctx)
	if err != nil {
		return errors.Join(ErrInvalidSignature, err)
	}
	if len(sig) <= a.mldsaSigSize {
		return ErrInvalidSignature
	}
	if err := mldsaVerify(a, pub.mldsa, mPrime, sig[:a.mldsaSigSize]); err != nil {
		return err
	}
	// VerifyASN1 parses the Ecdsa-Sig-Value strictly: one DER SEQUENCE of two
	// minimal INTEGERs and nothing after it.
	if !ecdsa.VerifyASN1(pub.ec, a.ecdsaDigest(mPrime), sig[a.mldsaSigSize:]) {
		return ErrInvalidSignature
	}
	return nil
}
