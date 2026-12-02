// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package auth

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// The suite 0x02 vector, byte-identical to judge-api's copy
// (judge-api/internal/oauth/device/testdata/enroll-seal-v2-vector.json), whose
// tests prove the server's seal opens with a frozen copy of openHybrid.
type sealV2Vector struct {
	MLKEMSeed        string `json:"mlkem_seed"`
	P256D            string `json:"p256_d"`
	SealPub          string `json:"seal_pub"`
	State            string `json:"state"`
	Credential       string `json:"credential"`
	EphemeralPub     string `json:"ephemeral_pub"`
	SealedCredential string `json:"sealed_credential"`
}

func b64d(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func vectorSealKey(t *testing.T) (*enrollSealKey, sealV2Vector) {
	t.Helper()
	raw, err := os.ReadFile("testdata/enroll-seal-v2-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v sealV2Vector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	kem, err := mlkem.NewDecapsulationKey768(b64d(t, v.MLKEMSeed))
	if err != nil {
		t.Fatal(err)
	}
	priv, err := ecdh.P256().NewPrivateKey(b64d(t, v.P256D))
	if err != nil {
		t.Fatal(err)
	}
	return &enrollSealKey{priv: priv, kem: kem}, v
}

// sealHybridForTest is judge-api's sealCredentialSuite for a non-empty
// seal_kem, step for step.
func sealHybridForTest(t *testing.T, sealKEMB64, state, plaintext string) (string, string) {
	t.Helper()
	pk, err := hpke.MLKEM768P256().NewPublicKey(b64d(t, sealKEMB64))
	if err != nil {
		t.Fatal(err)
	}
	enc, s, err := hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte("cilock/agent-enroll/v2"))
	if err != nil {
		t.Fatal(err)
	}
	ct, err := s.Seal([]byte(state), []byte(plaintext))
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(append([]byte{0x02}, enc...)), base64.RawURLEncoding.EncodeToString(ct)
}

func TestSealV2VectorOpens(t *testing.T) {
	k, v := vectorSealKey(t)
	if k.PublicKeyB64() != v.SealPub {
		t.Fatalf("seal_pub %s, vector %s", k.PublicKeyB64(), v.SealPub)
	}
	got, err := k.openSealedCredentialSuite(v.EphemeralPub, v.SealedCredential, v.State, true)
	if err != nil || got != v.Credential {
		t.Fatalf("open = %q, %v; want %q", got, err, v.Credential)
	}
}

func TestHybridPublicKeyIsMLKEMThenSealPub(t *testing.T) {
	k, err := newEnrollSealKey()
	if err != nil {
		t.Fatal(err)
	}
	raw := b64d(t, k.HybridPublicKeyB64())
	if len(raw) != 1184+65 {
		t.Fatalf("seal_kem is %d bytes, want %d", len(raw), 1184+65)
	}
	if !bytes.Equal(raw[1184:], b64d(t, k.PublicKeyB64())) {
		t.Fatal("seal_kem's P-256 half is not seal_pub")
	}
	if _, err := hpke.MLKEM768P256().NewPublicKey(raw); err != nil {
		t.Fatalf("seal_kem is not an MLKEM768-P256 public key: %v", err)
	}
}

func TestHybridSealRoundTripsThroughTheServerSealer(t *testing.T) {
	k, err := newEnrollSealKey()
	if err != nil {
		t.Fatal(err)
	}
	eph, sealed := sealHybridForTest(t, k.HybridPublicKeyB64(), "the-state", "jcap_secret")
	for _, require := range []bool{false, true} {
		if got, err := k.openSealedCredentialSuite(eph, sealed, "the-state", require); err != nil || got != "jcap_secret" {
			t.Fatalf("requireHybrid=%v: open = %q, %v", require, got, err)
		}
	}
}

// New client, old server: a platform that predates suite 0x02 never reads
// seal_kem and answers 0x01. sealForTest is that sealer (and the browser's).
// The new key opens it, except where the caller knows the platform took its
// seal_kem and so asks for 0x02 only.
func TestNewClientOpensAnOldServersLegacySeal(t *testing.T) {
	k, err := newEnrollSealKey()
	if err != nil {
		t.Fatal(err)
	}
	eph, sealed := sealForTest(t, k.PublicKeyB64(), "jcap_secret", "the-state")
	if got, err := k.openSealedCredential(eph, sealed, "the-state"); err != nil || got != "jcap_secret" {
		t.Fatalf("legacy open = %q, %v", got, err)
	}
	if _, err := k.openSealedCredentialSuite(eph, sealed, "the-state", true); err != errSealOpen {
		t.Fatalf("a 0x01 seal where 0x02 was agreed must be refused as a downgrade, got %v", err)
	}
}

func TestTamperedHybridSealsAreRefusedUniformly(t *testing.T) {
	k, v := vectorSealKey(t)
	enc := b64d(t, v.EphemeralPub)
	ct := b64d(t, v.SealedCredential)
	b := base64.RawURLEncoding.EncodeToString
	with := func(first byte) string { e := bytes.Clone(enc); e[0] = first; return b(e) }
	flip := func(p []byte, i int) []byte { q := bytes.Clone(p); q[i] ^= 1; return q }

	otherKEM, err := mlkem.NewDecapsulationKey768(bytes.Repeat([]byte{7}, 64))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, eph, sealed, state string
		key                      *enrollSealKey
	}{
		{"suite byte 0x01", with(0x01), v.SealedCredential, v.State, k},
		{"suite byte 0x03", with(0x03), v.SealedCredential, v.State, k},
		{"suite byte 0x04 (read as a P-256 point)", with(0x04), v.SealedCredential, v.State, k},
		{"enc one byte short", b(enc[:len(enc)-1]), v.SealedCredential, v.State, k},
		{"enc one byte long", b(append(bytes.Clone(enc), 0)), v.SealedCredential, v.State, k},
		{"ML-KEM ciphertext flipped", b(flip(enc, 10)), v.SealedCredential, v.State, k},
		{"P-256 share flipped", b(flip(enc, len(enc)-1)), v.SealedCredential, v.State, k},
		{"AEAD ciphertext flipped", v.EphemeralPub, b(flip(ct, 0)), v.State, k},
		{"tag flipped", v.EphemeralPub, b(flip(ct, len(ct)-1)), v.State, k},
		{"truncated ciphertext", v.EphemeralPub, b(ct[:len(ct)-1]), v.State, k},
		{"empty ciphertext", v.EphemeralPub, "", v.State, k},
		{"not base64", v.EphemeralPub, "!!", v.State, k},
		{"another ceremony's state", v.EphemeralPub, v.SealedCredential, "another-state", k},
		{"same P-256 key, another ML-KEM key", v.EphemeralPub, v.SealedCredential, v.State, &enrollSealKey{priv: k.priv, kem: otherKEM}},
		{"a key with no ML-KEM half", v.EphemeralPub, v.SealedCredential, v.State, &enrollSealKey{priv: k.priv}},
	}
	for _, c := range cases {
		if got, err := c.key.openSealedCredentialSuite(c.eph, c.sealed, c.state, false); err != errSealOpen || got != "" {
			t.Errorf("%s: open = %q, %v; want errSealOpen", c.name, got, err)
		}
	}
}
