// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build darwin && enclave_hw

package enclavekey

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/agentdevicekey"
)

// The signed helper on this Mac's Secure Enclave. CILOCK_ENCLAVE_APP is the
// built and signed bundle (the helper source in the private judge repository, `make
// PROFILE=… IDENTITY=…`). Nothing is swapped: the real path, the real code
// signature check, the real Enclave. The key is a wrapped blob in t.TempDir(),
// so the keychain is not touched. Run with
//
//	CILOCK_ENCLAVE_APP=…/cilock-enclave.app go test -tags enclave_hw -run Hardware -v ./internal/enclavekey
func TestHardwareEnclaveKey(t *testing.T) {
	app := os.Getenv("CILOCK_ENCLAVE_APP")
	if app == "" {
		t.Fatal("set CILOCK_ENCLAVE_APP to the signed cilock-enclave.app")
	}
	old := helperPath
	t.Cleanup(func() { helperPath = old })
	helperPath = func() (string, error) { return filepath.Join(app, "Contents", "MacOS", HelperName), nil }

	dir := t.TempDir()
	h := startHelper(t)
	pub, err := Generate(h, dir)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	signVerified(t, h, dir, pub, "first helper")

	// A second helper process reloads the key from key_data alone.
	signVerified(t, startHelper(t), dir, pub, "second helper")

	// Changed key_data must never sign with any key but the recorded one.
	// CryptoKit's key_data is DER: a cleartext copy of the public point (which
	// public-key answers without the Enclave), the wrapped key ("wk"), and
	// metadata. Measured by flipping each bit-0 of all 324 bytes on 2026-10-23:
	// no change yields a different working key. Most are refused or crash the
	// parser, the wrapped key loads but cannot sign, and the "rko" label is
	// not authenticated: it still signs, with the identical key.
	path := filepath.Join(dir, agentdevicekey.FileName)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f file
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	at := func(marker string, skip int) int {
		i := bytes.Index(f.KeyData, []byte(marker))
		if i < 0 {
			t.Fatalf("key_data has no %q: CryptoKit's layout changed, so re-measure before trusting this suite", marker)
		}
		return i + skip
	}
	flipped := func(i int) []byte {
		kd := bytes.Clone(f.KeyData)
		kd[i] ^= 0x01
		return kd
	}
	writeKey := func(kd, point []byte) {
		g := f
		g.KeyData, g.PublicKey = kd, point
		b, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	digest := sha256.Sum256([]byte("cilock enclave_hw tampered"))

	// A flipped wrapped key: public-key still answers the cleartext point, so
	// Open admits it, and the Enclave refuses to sign.
	writeKey(flipped(at("\x0c\x02wk\x04\x28", 6+20)), f.PublicKey)
	if k, err := Open(startHelper(t), dir); err != nil {
		t.Logf("flipped wrapped key refused at Open: %v", err)
	} else if _, err := k.Sign(nil, digest[:], crypto.SHA256); err == nil {
		t.Fatal("a flipped wrapped key signed")
	} else {
		t.Logf("flipped wrapped key refused at Sign: %v", err)
	}

	// The unauthenticated label: it signs, and only as the recorded key.
	writeKey(flipped(at("\x0c\x03rko", 2)), f.PublicKey)
	signVerified(t, startHelper(t), dir, pub, "flipped rko label")

	// Another key's point spliced into this key_data: public-key answers the
	// other point, so Open refuses it, and the helper will not sign naming it.
	otherPub, _, err := startHelper(t).Create()
	if err != nil {
		t.Fatal(err)
	}
	otherPoint, err := otherPub.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	spliced := bytes.Replace(bytes.Clone(f.KeyData), f.PublicKey, otherPoint, 1)
	writeKey(spliced, f.PublicKey)
	if _, err := Open(startHelper(t), dir); err == nil {
		t.Fatal("Open accepted key_data carrying another key's point")
	}
	if _, err := startHelper(t).sign(spliced, otherPoint, digest[:]); err == nil {
		t.Fatal("the helper signed spliced key_data naming the spliced-in point")
	} else {
		t.Logf("spliced point refused at sign: %v", err)
	}
}

func startHelper(t *testing.T) *Helper {
	t.Helper()
	h, err := Start()
	if err != nil {
		t.Fatalf("Start (code signature, then probe): %v", err)
	}
	t.Cleanup(h.Close)
	return h
}

func signVerified(t *testing.T, h *Helper, dir string, pub *ecdsa.PublicKey, who string) {
	t.Helper()
	k, err := Open(h, dir)
	if err != nil {
		t.Fatalf("%s: Open: %v", who, err)
	}
	digest := sha256.Sum256([]byte("cilock enclave_hw " + who))
	sig, err := k.Sign(nil, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatalf("%s: Sign: %v", who, err)
	}
	// Sign verifies before it returns; this checks again, outside the package's path.
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatalf("%s: the Enclave signature does not verify against the generated key", who)
	}
	t.Logf("%s: signed and verified (%d-byte DER)", who, len(sig))
}
