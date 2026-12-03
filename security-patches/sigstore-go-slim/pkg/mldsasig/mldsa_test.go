// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build go1.27

package mldsasig_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/compositesig"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/pkg/mldsasig"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/sigstore/sigstore/pkg/signature/options"
)

// fipsV1 reports whether this binary carries the v1.0.0 FIPS module, which
// has no ML-DSA (GOFIPS140=v1.0.0 go test ./pkg/mldsasig).
func fipsV1() bool { return fips140.Version() == "v1.0.0" }

// mu is FIPS 204 Algorithm 2/7's μ = H(tr || M', 64), tr = H(pk, 64), with
// M' = domain || len(ctx) || ctx || msg. It lets the test forge the HashML-DSA
// encoding (§5.4, domain 0x01) that crypto/mldsa cannot sign directly.
func mu(pk *mldsa.PublicKey, domain byte, msg []byte) []byte {
	tr := sha3.SumSHAKE256(pk.Bytes(), 64)
	return sha3.SumSHAKE256(append(append(tr, domain, 0), msg...), 64)
}

func TestVerifierRefusesWhatPureEmptyContextDidNotSign(t *testing.T) {
	if fipsV1() {
		t.Skip("no ML-DSA in this binary; TestUnavailableFailsClosed covers it")
	}
	sk, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	msg := []byte("artifact bytes")
	v, err := mldsasig.LoadDefaultVerifier(sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	good, _ := sk.Sign(nil, msg, nil)
	if err := v.VerifySignature(bytes.NewReader(good), bytes.NewReader(msg)); err != nil {
		t.Fatalf("pure empty-context signature refused: %v", err)
	}
	// Control: μ over the pure encoding (domain 0) is a valid pure signature,
	// so the HashML-DSA case below is refused for its domain, not a bad μ.
	pureMu, _ := sk.Sign(nil, mu(sk.PublicKey(), 0, msg), crypto.MLDSAMu)
	if err := v.VerifySignature(bytes.NewReader(pureMu), bytes.NewReader(msg)); err != nil {
		t.Fatalf("external-μ control refused: %v", err)
	}

	must := func(sig []byte, err error) []byte {
		t.Helper()
		if err != nil || len(sig) == 0 {
			t.Fatalf("signing the adversarial case failed: %v", err)
		}
		return sig
	}
	withCtx := must(sk.Sign(nil, msg, &mldsa.Options{Context: "sigstore"}))
	ph := sha512.Sum512(msg)
	sha512OID := []byte{0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03}
	hashML := must(sk.Sign(nil, mu(sk.PublicKey(), 1, append(sha512OID, ph[:]...)), crypto.MLDSAMu))
	byOther := must(other.Sign(nil, msg, nil))
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecSig, _ := signature.LoadECDSASigner(ec, crypto.SHA256)
	p256 := must(ecSig.SignMessage(bytes.NewReader(msg)))

	for name, sig := range map[string][]byte{
		"non-empty context":     withCtx,
		"HashML-DSA as pure":    hashML,
		"other ML-DSA-65 key":   byOther,
		"truncated":             good[:len(good)-1],
		"extended":              append(append([]byte{}, good...), 0),
		"empty":                 {},
		"P-256 under ML-DSA id": p256,
	} {
		if err := v.VerifySignature(bytes.NewReader(sig), bytes.NewReader(msg)); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	if err := v.VerifySignature(bytes.NewReader(good), bytes.NewReader([]byte("other"))); err == nil {
		t.Error("signature verified over a different message")
	}
	d := sha512.Sum512(msg)
	if err := v.VerifySignature(bytes.NewReader(good), bytes.NewReader(nil), options.WithDigest(d[:])); !errors.Is(err, mldsasig.ErrDigestOnly) {
		t.Errorf("digest-only verify: %v, want ErrDigestOnly", err)
	}
}

func TestClassicalKeysLoadAsUpstream(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	got, err := mldsasig.LoadDefaultVerifier(ec.Public())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got.(*signature.ECDSAVerifier); !ok {
		t.Fatalf("P-384 loaded as %T, upstream gives *signature.ECDSAVerifier", got)
	}
	if _, err := mldsasig.LoadDefaultVerifier(struct{}{}); err == nil {
		t.Fatal("unknown key type loaded")
	}
}

func spki(t *testing.T, oid asn1.ObjectIdentifier, key []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{pkix.AlgorithmIdentifier{Algorithm: oid}, asn1.BitString{Bytes: key, BitLength: 8 * len(key)}})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestParsePublicKeyPinsTheDeclaredParameterSet(t *testing.T) {
	if fipsV1() {
		t.Skip("no ML-DSA in this binary; TestUnavailableFailsClosed covers it")
	}
	k44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	k65, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := func(pub crypto.PublicKey) []byte { b, _ := x509.MarshalPKIXPublicKey(pub); return b }

	if _, err := mldsasig.ParsePublicKey(protocommon.PublicKeyDetails_ML_DSA_65, der(k65.PublicKey())); err != nil {
		t.Fatalf("ML-DSA-65 key under ML_DSA_65: %v", err)
	}
	for name, c := range map[string]struct {
		d   protocommon.PublicKeyDetails
		der []byte
	}{
		"ML-DSA-44 key under ML_DSA_65": {protocommon.PublicKeyDetails_ML_DSA_65, der(k44.PublicKey())},
		"ML-DSA-65 key under ML_DSA_87": {protocommon.PublicKeyDetails_ML_DSA_87, der(k65.PublicKey())},
		"P-256 key under ML_DSA_65":     {protocommon.PublicKeyDetails_ML_DSA_65, der(ec.Public())},
		"ML-DSA-65 key under P-256":     {protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256, der(k65.PublicKey())},
		"65 OID, 44-sized key":          {protocommon.PublicKeyDetails_ML_DSA_65, spki(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, k44.PublicKey().Bytes())},
		"trailing data":                 {protocommon.PublicKeyDetails_ML_DSA_65, append(der(k65.PublicKey()), 0)},
	} {
		if _, err := mldsasig.ParsePublicKey(c.d, c.der); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// parseFixture parses a self-signed ML-DSA-65 certificate made with Go 1.27.
func parseFixture(t *testing.T) *x509.Certificate {
	t.Helper()
	der, err := os.ReadFile("testdata/mldsa65-selfsigned.der")
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestLoadCertificateVerifierTakesAnMLDSALeaf(t *testing.T) {
	if fipsV1() {
		t.Skip("no ML-DSA in this binary; TestUnavailableFailsClosed covers it")
	}
	if _, err := mldsasig.LoadCertificateVerifier(parseFixture(t)); err != nil {
		t.Fatal(err)
	}
	v, err := mldsasig.LoadCertificateVerifier(parseCompositeFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.(*mldsasig.CompositeVerifier); !ok {
		t.Fatalf("composite leaf loaded as %T", v)
	}
}

// parseCompositeFixture parses a certificate whose subject key is
// MLDSA65-ECDSA-P256-SHA512 (RFC 10073), made with compositesig.
func parseCompositeFixture(t *testing.T) *x509.Certificate {
	t.Helper()
	der, err := os.ReadFile("testdata/mldsa65-ecdsa-p256-leaf.der")
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestUnavailableFailsClosed runs in every binary; under GOFIPS140=v1.0.0 it
// is the one that asserts the explicit refusal.
func TestUnavailableFailsClosed(t *testing.T) {
	if !fipsV1() {
		t.Skip("ML-DSA is available; run with GOFIPS140=v1.0.0")
	}
	der := spki(t, asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, make([]byte, 1952))
	if _, err := mldsasig.ParsePublicKey(protocommon.PublicKeyDetails_ML_DSA_65, der); !errors.Is(err, mldsasig.ErrUnavailable) {
		t.Fatalf("ParsePublicKey: %v, want ErrUnavailable", err)
	}
	// crypto/x509 parses an ML-DSA certificate here with a nil key.
	if _, err := mldsasig.LoadCertificateVerifier(parseFixture(t)); !errors.Is(err, mldsasig.ErrUnavailable) {
		t.Fatalf("LoadCertificateVerifier: %v, want ErrUnavailable", err)
	}
	if _, err := mldsasig.LoadCertificateVerifier(parseCompositeFixture(t)); !errors.Is(err, compositesig.ErrMLDSAUnavailable) {
		t.Fatalf("composite LoadCertificateVerifier: %v, want compositesig.ErrMLDSAUnavailable", err)
	}
	if _, err := mldsasig.NewVerifier(&mldsa.PublicKey{}); !errors.Is(err, mldsasig.ErrUnavailable) {
		t.Fatalf("NewVerifier: %v, want ErrUnavailable", err)
	}
}
