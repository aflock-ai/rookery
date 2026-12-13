// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cms

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/compositesig"
)

// TestVerifyFailsClosedWithoutMLDSA runs only without ML-DSA (Go before
// 1.27, or GOFIPS140=v1.0.0): a composite SignerInfo is refused with
// compositesig.ErrMLDSAUnavailable, never verified on its ECDSA half alone.
func TestVerifyFailsClosedWithoutMLDSA(t *testing.T) {
	alg := compositesig.MLDSA65ECDSAP256SHA512
	if _, err := compositesig.GenerateKey(alg); !errors.Is(err, compositesig.ErrMLDSAUnavailable) {
		if os.Getenv("GOFIPS140") == "v1.0.0" {
			t.Fatalf("GOFIPS140=v1.0.0 has no ML-DSA, yet GenerateKey returned %v", err)
		}
		t.Skip("ML-DSA is available in this binary")
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point, err := ec.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: alg.OID()}, asn1.BitString{Bytes: append(make([]byte, 1952), point...), BitLength: 8 * (1952 + len(point))}})
	if err != nil {
		t.Fatal(err)
	}
	ecSig, err := ecdsa.SignASN1(rand.Reader, ec, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier(alg)(spki, []byte("m"), append(make([]byte, 3309), ecSig...)); !errors.Is(err, compositesig.ErrMLDSAUnavailable) {
		t.Fatalf("verify: err = %v, want compositesig.ErrMLDSAUnavailable", err)
	}
}
