// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package compositesig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"reflect"
)

// ecPrivateKey is RFC 5915's ECPrivateKey without publicKey, as RFC 10073
// Section 4 requires: version 1, the scalar, and the named curve.
type ecPrivateKey struct {
	Version    int
	PrivateKey []byte
	Curve      asn1.ObjectIdentifier `asn1:"explicit,tag:0"`
}

// ParsePrivateKey decodes a raw composite private key, seed || ECPrivateKey
// (RFC 10073 Section 4.2).
func ParsePrivateKey(alg *Algorithm, raw []byte) (*PrivateKey, error) {
	alg, err := canonical(alg)
	if err != nil {
		return nil, err
	}
	if len(raw) <= 32 {
		return nil, errors.New("compositesig: private key too short")
	}
	var ecpk ecPrivateKey
	if err := strictUnmarshal(raw[32:], &ecpk); err != nil {
		return nil, fmt.Errorf("compositesig: ECPrivateKey: %w", err)
	}
	if ecpk.Version != 1 || !ecpk.Curve.Equal(alg.curveOID) {
		return nil, fmt.Errorf("compositesig: ECPrivateKey is not a version 1 %s key", alg.curve.Params().Name)
	}
	ec, err := ecdsa.ParseRawPrivateKey(alg.curve, ecpk.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("compositesig: ECDSA component: %w", err)
	}
	return NewPrivateKey(alg, raw[:32], ec)
}

// Bytes is the raw composite encoding (RFC 10073 Section 4.2).
func (k *PrivateKey) Bytes() []byte {
	d, err := k.ecdsa.Bytes()
	if err != nil { // unreachable: a key on a NIST curve always encodes
		panic(err)
	}
	der, err := asn1.Marshal(ecPrivateKey{Version: 1, PrivateKey: d, Curve: k.pub.alg.curveOID})
	if err != nil {
		panic(err)
	}
	return append(bytes.Clone(k.seed), der...)
}

// subjectPublicKeyInfo and oneAsymmetricKey carry the raw composite
// encodings directly (RFC 10073 Section 5.1), parameters absent.
type subjectPublicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type oneAsymmetricKey struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

// MarshalPKIXPublicKey encodes pub as a DER SubjectPublicKeyInfo.
func MarshalPKIXPublicKey(pub *PublicKey) ([]byte, error) {
	if pub == nil || pub.alg == nil || pub.ec == nil {
		return nil, errors.New("compositesig: nil public key")
	}
	raw := pub.Bytes()
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: pub.alg.oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: 8 * len(raw)},
	})
}

// ParsePKIXPublicKey decodes a DER SubjectPublicKeyInfo holding a composite
// key. Parameters must be absent and the encoding must be canonical DER.
func ParsePKIXPublicKey(der []byte) (*PublicKey, error) {
	var spki subjectPublicKeyInfo
	if err := strictUnmarshal(der, &spki); err != nil {
		return nil, fmt.Errorf("compositesig: SubjectPublicKeyInfo: %w", err)
	}
	alg, err := algorithmOf(spki.Algorithm)
	if err != nil {
		return nil, err
	}
	if spki.PublicKey.BitLength != 8*len(spki.PublicKey.Bytes) {
		return nil, errors.New("compositesig: public key BIT STRING is not whole bytes")
	}
	return NewPublicKey(alg, spki.PublicKey.Bytes)
}

// MarshalPKCS8PrivateKey encodes k as a DER OneAsymmetricKey (version 0).
func MarshalPKCS8PrivateKey(k *PrivateKey) ([]byte, error) {
	if k == nil || k.pub == nil || k.ecdsa == nil {
		return nil, errors.New("compositesig: nil private key")
	}
	return asn1.Marshal(oneAsymmetricKey{
		Algorithm:  pkix.AlgorithmIdentifier{Algorithm: k.pub.alg.oid},
		PrivateKey: k.Bytes(),
	})
}

// ParsePKCS8PrivateKey decodes a DER OneAsymmetricKey (version 0, no
// attributes, parameters absent) holding a composite key.
func ParsePKCS8PrivateKey(der []byte) (*PrivateKey, error) {
	var p oneAsymmetricKey
	if err := strictUnmarshal(der, &p); err != nil {
		return nil, fmt.Errorf("compositesig: PKCS #8: %w", err)
	}
	if p.Version != 0 {
		return nil, fmt.Errorf("compositesig: PKCS #8 version %d", p.Version)
	}
	alg, err := algorithmOf(p.Algorithm)
	if err != nil {
		return nil, err
	}
	return ParsePrivateKey(alg, p.PrivateKey)
}

func algorithmOf(ai pkix.AlgorithmIdentifier) (*Algorithm, error) {
	if len(ai.Parameters.FullBytes) != 0 {
		return nil, errors.New("compositesig: AlgorithmIdentifier parameters must be absent")
	}
	return AlgorithmByOID(ai.Algorithm)
}

// strictUnmarshal accepts der only when it is exactly the DER encoding of
// what it decodes to: no trailing data, no extra fields, nothing non-canonical.
func strictUnmarshal(der []byte, v any) error {
	rest, err := asn1.Unmarshal(der, v)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return errors.New("trailing data")
	}
	again, err := asn1.Marshal(reflect.ValueOf(v).Elem().Interface())
	if err != nil {
		return err
	}
	if !bytes.Equal(again, der) {
		return errors.New("not canonical DER")
	}
	return nil
}
