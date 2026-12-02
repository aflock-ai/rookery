// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package auth

import (
	"crypto/hpke"
	"encoding/base64"
)

// SUITE 0x02: the hybrid post-quantum seal (#24618).
//
// Suite 0x01 (agentenrollseal.go) is ECDH P-256, so a recording of the
// platform's answer can be opened by whoever later breaks P-256. Suite 0x02 is
// RFC 9180 HPKE, base mode, with the MLKEM768-P256 KEM of draft-ietf-hpke-pq,
// HKDF-SHA256 and AES-256-GCM, state as the AEAD additional data and info
// sealInfoV2. Breaking it needs both ML-KEM-768 and P-256. Go's FIPS 140-3
// module provides both halves, which is why the hybrid is P-256 and not X25519.
//
// The node offers it by sending seal_kem beside seal_pub: the hybrid public
// key, ML-KEM-768 encapsulation key (1184 bytes) then the P-256 point, which
// is the very seal_pub key. Every existing binding of seal_pub (the human's
// review, App Attest, the renewal proof) so still covers the classical half.
//
// The platform marks the suite in ephemeral_pub. A 0x01 ephemeral_pub is an
// uncompressed P-256 point: 65 bytes, first byte 0x04. A 0x02 one is
// 0x02 || enc (1153 bytes); its sealed_credential is the HPKE ciphertext with
// no separate nonce. judge-api's sealer is
// judge-api/internal/oauth/device/nodeseal_hybrid.go, and both sides are pinned
// to testdata/enroll-seal-v2-vector.json.
//
// The browser enrollment page seals with WebCrypto, which has no ML-KEM, so it
// stays on 0x01 (docs/architecture/pushgate-agent-policy-contract.md).

// sealSuiteHybrid is the first byte of a suite 0x02 ephemeral_pub.
const sealSuiteHybrid byte = 0x02

// sealInfoV2 is suite 0x02's HPKE info; judge-api pins the same string.
const sealInfoV2 = "cilock/agent-enroll/v2"

// hybridEncLen is the MLKEM768-P256 encapsulation: 1088 + 65 bytes.
const hybridEncLen = 1088 + 65

// HybridPublicKeyB64 is the request's seal_kem: base64url without padding of
// the MLKEM768-P256 public key whose P-256 half is PublicKeyB64's point.
func (k *enrollSealKey) HybridPublicKeyB64() string {
	ek := k.kem.EncapsulationKey().Bytes()
	return base64.RawURLEncoding.EncodeToString(append(ek, k.priv.PublicKey().Bytes()...))
}

// openHybrid opens a suite 0x02 seal; enc is ephemeral_pub without its suite
// byte. Every failure is errSealOpen, as for suite 0x01.
func (k *enrollSealKey) openHybrid(enc []byte, sealedB64, state string) (string, error) {
	if len(enc) != hybridEncLen || k.kem == nil {
		return "", errSealOpen
	}
	ct, err := base64.RawURLEncoding.DecodeString(sealedB64)
	if err != nil {
		return "", errSealOpen
	}
	priv, err := hpke.NewHybridPrivateKey(k.kem, k.priv)
	if err != nil {
		return "", errSealOpen
	}
	r, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(sealInfoV2))
	if err != nil {
		return "", errSealOpen
	}
	plain, err := r.Open([]byte(state), ct)
	if err != nil || len(plain) == 0 {
		return "", errSealOpen
	}
	return string(plain), nil
}
