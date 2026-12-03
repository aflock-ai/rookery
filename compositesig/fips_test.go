// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package compositesig

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestFailsClosedWithoutMLDSA runs only without ML-DSA (Go before 1.27, or
// GOFIPS140=v1.0.0): every entry point returns ErrMLDSAUnavailable.
func TestFailsClosedWithoutMLDSA(t *testing.T) {
	if mldsaAvailable() {
		if os.Getenv("GOFIPS140") == "v1.0.0" {
			t.Fatal("the FIPS 140-3 v1.0.0 module has no ML-DSA, yet the probe found it")
		}
		t.Skip("ML-DSA is available in this binary")
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), nil)
	if _, err := GenerateKey(MLDSA65ECDSAP256SHA512); !errors.Is(err, ErrMLDSAUnavailable) {
		t.Errorf("GenerateKey: %v", err)
	}
	if _, err := NewPrivateKey(MLDSA65ECDSAP256SHA512, make([]byte, 32), ec); !errors.Is(err, ErrMLDSAUnavailable) {
		t.Errorf("NewPrivateKey: %v", err)
	}
	pt, _ := ec.PublicKey.Bytes()
	raw := append(make([]byte, MLDSA65ECDSAP256SHA512.mldsaPubSize), pt...)
	if _, err := NewPublicKey(MLDSA65ECDSAP256SHA512, raw); !errors.Is(err, ErrMLDSAUnavailable) {
		t.Errorf("NewPublicKey: %v", err)
	}
	pub := &PublicKey{alg: MLDSA65ECDSAP256SHA512, mldsa: raw[:1952], ec: &ec.PublicKey}
	if err := Verify(pub, []byte("m"), make([]byte, 3400), ""); !errors.Is(err, ErrMLDSAUnavailable) {
		t.Errorf("Verify: %v", err)
	}
}

// TestFIPS140v1_0_0 requires TestFailsClosedWithoutMLDSA to run and pass
// under the FIPS 140-3 Go Cryptographic Module v1.0.0, which has no ML-DSA.
func TestFIPS140v1_0_0(t *testing.T) {
	if os.Getenv("GOFIPS140") == "v1.0.0" || testing.Short() {
		t.Skip("already under GOFIPS140=v1.0.0, or -short")
	}
	// The ring builds with -trimpath, where runtime.GOROOT is empty: use the
	// go on PATH, the one running this test.
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Fatalf("no go on PATH to re-run under GOFIPS140=v1.0.0: %v", err)
	}
	cmd := exec.Command(gobin, "test", "-count=1", "-v", "-run", "^TestFailsClosedWithoutMLDSA$", ".")
	cmd.Env = append(os.Environ(), "GOFIPS140=v1.0.0", "GOWORK=off")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go test under GOFIPS140=v1.0.0: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "--- PASS: TestFailsClosedWithoutMLDSA") {
		t.Fatalf("TestFailsClosedWithoutMLDSA did not run and pass under GOFIPS140=v1.0.0:\n%s", out)
	}
}
