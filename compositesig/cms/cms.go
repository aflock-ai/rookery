// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// Package cms produces and verifies RFC 10082 composite ML-DSA SignerInfo
// through the pkcs7 fork (github.com/digitorus/pkcs7, replaced by
// subtrees/rookery/security-patches/pkcs7). Nothing registers it by default:
// a binary signs or accepts composite SignerInfo only after it calls Register.
//
// The CMSAlgorithmProtection attribute RFC 10082 §5 recommends (RFC 6211) is
// neither written nor required yet.
package cms

import (
	"crypto"
	"encoding/asn1"
	"fmt"
	"sync"

	"github.com/aflock-ai/rookery/compositesig"
	"github.com/digitorus/pkcs7"
)

// Register adds every compositesig variant to the pkcs7 fork's signature
// algorithms. A failed call leaves the registry unchanged. It is safe to call more than once.
func Register() error { return register() }

var register = sync.OnceValue(func() error {
	var family []pkcs7.SignatureAlgorithm
	for _, alg := range compositesig.Algorithms() {
		digest, ok := table1[alg.OID().String()]
		if !ok {
			return fmt.Errorf("cms: %s has no RFC 10082 Table 1 digest", alg)
		}
		family = append(family, pkcs7.SignatureAlgorithm{
			OID:    alg.OID(),
			Digest: digest,
			ForKey: func(pub crypto.PublicKey) bool {
				k, ok := pub.(*compositesig.PublicKey)
				return ok && k != nil && k.Algorithm() == alg
			},
			Verify: verifier(alg),
		})
	}
	return pkcs7.RegisterSignatureAlgorithms(family...)
})

// table1 is RFC 10082 §3.4 Table 1 for the variants compositesig implements:
// each one's pre-hash, which the SignerInfo digestAlgorithm MUST name.
var table1 = map[string]asn1.ObjectIdentifier{
	compositesig.MLDSA65ECDSAP256SHA512.OID().String(): pkcs7.OIDDigestAlgorithmSHA512,
	compositesig.MLDSA65ECDSAP384SHA512.OID().String(): pkcs7.OIDDigestAlgorithmSHA512,
	compositesig.MLDSA87ECDSAP384SHA512.OID().String(): pkcs7.OIDDigestAlgorithmSHA512,
}

// verifier checks a SignerInfo signature with the signer certificate's
// SubjectPublicKeyInfo. RFC 10082 §3.3: "the context string is set to the
// empty string", which compositesig.CheckSignature uses; it also refuses a
// key of any other variant. Without ML-DSA in the binary (Go before 1.27, or
// FIPS 140-3 module v1.0.0) parsing the key returns ErrMLDSAUnavailable.
func verifier(alg *compositesig.Algorithm) func(spki, msg, sig []byte) error {
	return func(spki, msg, sig []byte) error {
		pub, err := compositesig.ParsePKIXPublicKey(spki)
		if err != nil {
			return fmt.Errorf("cms: signer certificate: %w", err)
		}
		return compositesig.CheckSignature(alg.OID(), msg, sig, pub)
	}
}
