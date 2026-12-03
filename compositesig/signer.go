// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package compositesig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
)

// Options selects the application context of a composite signature. A nil
// *Options or crypto.Hash(0) is the empty context.
type Options struct {
	Context string
}

// HashFunc returns 0: composite ML-DSA signs the message itself.
func (*Options) HashFunc() crypto.Hash { return 0 }

// PrivateKey is a composite private key. It implements crypto.Signer.
type PrivateKey struct {
	pub    *PublicKey
	seed   []byte
	signer mldsaSigner
	ecdsa  *ecdsa.PrivateKey
}

// mldsaSigner is the ML-DSA component, opaque so the API builds before Go 1.27.
type mldsaSigner interface {
	sign(msg []byte, ctx string) ([]byte, error)
}

// GenerateKey creates a fresh key from crypto/rand.
func GenerateKey(alg *Algorithm) (*PrivateKey, error) {
	alg, err := canonical(alg)
	if err != nil {
		return nil, err
	}
	seed := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, err
	}
	ec, err := ecdsa.GenerateKey(alg.curve, rand.Reader)
	if err != nil {
		return nil, err
	}
	return NewPrivateKey(alg, seed, ec)
}

// NewPrivateKey builds a key from a 32-byte ML-DSA seed (FIPS 204 Section
// 5.1's ξ) and an ECDSA key on the variant's curve.
func NewPrivateKey(alg *Algorithm, seed []byte, ec *ecdsa.PrivateKey) (*PrivateKey, error) {
	alg, err := canonical(alg)
	if err != nil {
		return nil, err
	}
	if len(seed) != 32 {
		return nil, fmt.Errorf("compositesig: ML-DSA seed is %d bytes, want 32", len(seed))
	}
	if ec == nil || ec.Curve != alg.curve {
		return nil, fmt.Errorf("compositesig: %s needs an ECDSA key on %s", alg, alg.curve.Params().Name)
	}
	// Keep a copy, so the caller's later changes to ec cannot move this key.
	d, err := ec.Bytes()
	if err == nil {
		ec, err = ecdsa.ParseRawPrivateKey(alg.curve, d)
	}
	if err != nil {
		return nil, fmt.Errorf("compositesig: ECDSA component: %w", err)
	}
	signer, mpub, err := mldsaFromSeed(alg, seed)
	if err != nil {
		return nil, err
	}
	pub := &PublicKey{alg: alg, mldsa: mpub, ec: &ec.PublicKey}
	return &PrivateKey{pub: pub, seed: bytes.Clone(seed), signer: signer, ecdsa: ec}, nil
}

// PublicKey returns the composite public key.
func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil || k.pub == nil {
		return nil
	}
	c := *k.pub
	return &c
}

// Public implements crypto.Signer.
func (k *PrivateKey) Public() crypto.PublicKey { return k.PublicKey() }

// Equal reports whether x is the same composite private key.
func (k *PrivateKey) Equal(x crypto.PrivateKey) bool {
	o, ok := x.(*PrivateKey)
	return ok && o != nil && k != nil && k.pub != nil && o.pub != nil && k.pub.alg == o.pub.alg &&
		subtle.ConstantTimeCompare(k.seed, o.seed) == 1 && k.ecdsa.Equal(o.ecdsa)
}

// Sign signs msg itself (not a digest) per RFC 10073 Section 3.2. opts must
// be nil, crypto.Hash(0), or *Options; anything else is refused, so a caller
// that pre-hashed cannot silently produce a signature over the digest.
func (k *PrivateKey) Sign(r io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	if k == nil || k.signer == nil {
		return nil, errors.New("compositesig: nil or zero private key")
	}
	var ctx string
	switch o := opts.(type) {
	case nil:
	case *Options:
		if o != nil {
			ctx = o.Context
		}
	case crypto.Hash:
		if o != 0 {
			return nil, fmt.Errorf("compositesig: refusing pre-hashed input (%v); pass the message and crypto.Hash(0)", o)
		}
	default:
		return nil, fmt.Errorf("compositesig: unsupported signer options %T", opts)
	}
	mPrime, err := k.pub.alg.messageRepresentative(msg, ctx)
	if err != nil {
		return nil, err
	}
	mSig, err := k.signer.sign(mPrime, k.pub.alg.label)
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = rand.Reader
	}
	tSig, err := ecdsa.SignASN1(r, k.ecdsa, k.pub.alg.ecdsaDigest(mPrime))
	if err != nil {
		return nil, err
	}
	return append(mSig, tSig...), nil
}
