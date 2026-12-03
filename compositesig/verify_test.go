// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

//go:build go1.27

package compositesig

import (
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

// vector is an RFC 10073 Appendix E case (testdata: rfc-editor.org, 2026-12-03).
type vector struct {
	TcID    string `json:"tcId"`
	PK      []byte `json:"pk"`
	SK      []byte `json:"sk"`
	SKPKCS8 []byte `json:"sk_pkcs8"`
	X5C     []byte `json:"x5c"`
	S       []byte `json:"s"`
	SCtx    []byte `json:"sWithContext"`
	alg     *Algorithm
}

type vectors struct {
	M     []byte   `json:"m"`
	Ctx   []byte   `json:"ctx"`
	Tests []vector `json:"tests"`
}

// requireMLDSA skips only under GOFIPS140=v1.0.0, the module without ML-DSA
// (TestFailsClosedWithoutMLDSA covers it); anywhere else no ML-DSA is a failure.
func requireMLDSA(t *testing.T) {
	t.Helper()
	if !mldsaAvailable() {
		if os.Getenv("GOFIPS140") != "v1.0.0" {
			t.Fatal("this Go 1.27 build must have ML-DSA")
		}
		t.Skip("ML-DSA is unavailable in this binary")
	}
}

func loadVectors(t *testing.T) vectors {
	t.Helper()
	requireMLDSA(t)
	raw, err := os.ReadFile("testdata/rfc10073-ecdsa-vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	for i, tc := range v.Tests {
		for _, a := range Algorithms() {
			if a.String() == tc.TcID {
				v.Tests[i].alg = a
			}
		}
		if v.Tests[i].alg == nil {
			t.Fatalf("no algorithm named %s", tc.TcID)
		}
	}
	if len(v.Tests) != 3 {
		t.Fatalf("want 3 vectors, got %d", len(v.Tests))
	}
	return v
}

func TestRFC10073VectorsVerify(t *testing.T) {
	v := loadVectors(t)
	for _, tc := range v.Tests {
		t.Run(tc.TcID, func(t *testing.T) {
			pub, err := NewPublicKey(tc.alg, tc.PK)
			if err != nil {
				t.Fatal(err)
			}
			if string(pub.Bytes()) != string(tc.PK) {
				t.Fatal("public key does not round-trip")
			}
			if err := Verify(pub, v.M, tc.S, ""); err != nil {
				t.Fatalf("vector s: %v", err)
			}
			if err := Verify(pub, v.M, tc.SCtx, string(v.Ctx)); err != nil {
				t.Fatalf("vector sWithContext: %v", err)
			}
			if Verify(pub, v.M, tc.S, string(v.Ctx)) == nil || Verify(pub, v.M, tc.SCtx, "") == nil {
				t.Fatal("a signature verified under the wrong context")
			}
		})
	}
}

// TestMessageRepresentative is RFC 10073 Appendix D.
func TestMessageRepresentative(t *testing.T) {
	m, _ := hex.DecodeString("00010203040506070809")
	ctx, _ := hex.DecodeString("0813061205162623")
	ph := "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533"
	head := "436f6d706f73697465416c676f726974686d5369676e6174757265733230323" +
		"5434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132"
	for _, c := range []struct{ ctx, want string }{
		{"", head + "00" + ph},
		{string(ctx), head + "08" + "0813061205162623" + ph},
	} {
		got, err := MLDSA65ECDSAP256SHA512.messageRepresentative(m, c.ctx)
		if err != nil || hex.EncodeToString(got) != c.want {
			t.Fatalf("M' = %x (err %v), want %s", got, err, c.want)
		}
	}
}

func TestAlgorithmByOID(t *testing.T) {
	// RFC 10073 Section 6 / 8.2.
	for oid, want := range map[string]*Algorithm{
		"1.3.6.1.5.5.7.6.45": MLDSA65ECDSAP256SHA512,
		"1.3.6.1.5.5.7.6.46": MLDSA65ECDSAP384SHA512,
		"1.3.6.1.5.5.7.6.49": MLDSA87ECDSAP384SHA512,
	} {
		if got, err := AlgorithmByOID(want.OID()); err != nil || got != want || want.OID().String() != oid {
			t.Fatalf("%s: %s has OID %v (%v)", oid, want, want.OID(), err)
		}
	}
	for _, oid := range []asn1.ObjectIdentifier{
		{1, 3, 6, 1, 5, 5, 7, 6, 44},      // id-MLDSA44-ECDSA-P256-SHA256: not implemented
		{1, 3, 6, 1, 5, 5, 7, 6, 45, 1},   // extended arc
		{2, 16, 840, 1, 101, 3, 4, 3, 18}, // pure ML-DSA-65
		{1, 2, 840, 10045, 2, 1},          // ecPublicKey
		{},
	} {
		if _, err := AlgorithmByOID(oid); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Fatalf("%v: got %v, want ErrUnknownAlgorithm", oid, err)
		}
	}
}
