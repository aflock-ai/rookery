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

package verify_test

// Fork-owned (#24619): ML-DSA (FIPS 204, pure, empty context) bundles verify
// end to end against an ML-DSA trusted root (Fulcio chain, leaf, and a
// Rekor log key the root may list).

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/secure-systems-lab/go-securesystemslib/dsse"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	prototrustroot "github.com/sigstore/protobuf-specs/gen/pb-go/trustroot/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/mldsasig"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type mldsaPKI struct {
	chain []*x509.Certificate // intermediate, root
	leaf  *x509.Certificate
	key   *mldsa.PrivateKey // the leaf's
}

func newMLDSAKey(t *testing.T, p mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	if fips140.Version() == "v1.0.0" {
		t.Skip("no ML-DSA in the v1.0.0 FIPS module; pkg/mldsasig covers the refusal")
	}
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// must fails the test when producing a signature fails, so a refusal below
// is never a refusal of an empty signature.
func must(t *testing.T) func([]byte, error) []byte {
	return func(sig []byte, err error) []byte {
		t.Helper()
		if err != nil || len(sig) == 0 {
			t.Fatalf("signing failed: %v", err)
		}
		return sig
	}
}

func issue(t *testing.T, tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) *x509.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newMLDSAPKI(t *testing.T, caParams, leafParams mldsa.Parameters) mldsaPKI {
	t.Helper()
	rk, ik, lk := newMLDSAKey(t, caParams), newMLDSAKey(t, caParams), newMLDSAKey(t, leafParams)
	ca := func(cn string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	rc := issue(t, ca("mldsa root"), nil, rk.PublicKey(), rk)
	ic := issue(t, ca("mldsa intermediate"), rc, ik.PublicKey(), rk)
	lc := issue(t, &x509.Certificate{EmailAddresses: []string{"dev@example.com"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}, ic, lk.PublicKey(), ik)
	return mldsaPKI{chain: []*x509.Certificate{ic, rc}, leaf: lc, key: lk}
}

// trustedRootJSON is a trusted_root.json whose CA is chain and whose one
// Rekor log key is tlogKey, declared as details.
func trustedRootJSON(t *testing.T, chain []*x509.Certificate, tlogKey crypto.PublicKey, details protocommon.PublicKeyDetails) []byte {
	t.Helper()
	var certs []*protocommon.X509Certificate
	for _, c := range chain {
		certs = append(certs, &protocommon.X509Certificate{RawBytes: c.Raw})
	}
	keyDER, err := x509.MarshalPKIXPublicKey(tlogKey)
	if err != nil {
		t.Fatal(err)
	}
	logID := sha256.Sum256(keyDER)
	start := timestamppb.New(time.Now().Add(-time.Hour))
	raw, err := protojson.Marshal(&prototrustroot.TrustedRoot{
		MediaType: root.TrustedRootMediaType01,
		CertificateAuthorities: []*prototrustroot.CertificateAuthority{{
			Uri: "https://fulcio.example", CertChain: &protocommon.X509CertificateChain{Certificates: certs},
			ValidFor: &protocommon.TimeRange{Start: start},
		}},
		Tlogs: []*prototrustroot.TransparencyLogInstance{{
			BaseUrl: "https://rekor.example", HashAlgorithm: protocommon.HashAlgorithm_SHA2_256,
			PublicKey: &protocommon.PublicKey{RawBytes: keyDER, KeyDetails: details, ValidFor: &protocommon.TimeRange{Start: start}},
			LogId:     &protocommon.LogId{KeyId: logID[:]},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const bundleV03 = "application/vnd.dev.sigstore.bundle.v0.3+json"

func messageBundle(t *testing.T, vm *protobundle.VerificationMaterial, artifact, sig []byte) *bundle.Bundle {
	t.Helper()
	d := sha256.Sum256(artifact)
	b, err := bundle.NewBundle(&protobundle.Bundle{MediaType: bundleV03, VerificationMaterial: vm,
		Content: &protobundle.Bundle_MessageSignature{MessageSignature: &protocommon.MessageSignature{
			MessageDigest: &protocommon.HashOutput{Algorithm: protocommon.HashAlgorithm_SHA2_256, Digest: d[:]},
			Signature:     sig}}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func certMaterial(c *x509.Certificate) *protobundle.VerificationMaterial {
	return &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_Certificate{
		Certificate: &protocommon.X509Certificate{RawBytes: c.Raw}}}
}

func verifyBundle(t *testing.T, tm root.TrustedMaterial, b *bundle.Bundle, artifact verify.ArtifactPolicyOption, key bool) error {
	t.Helper()
	v, err := verify.NewVerifier(tm, verify.WithCurrentTime())
	if err != nil {
		t.Fatal(err)
	}
	opt := verify.WithoutIdentitiesUnsafe()
	if key {
		opt = verify.WithKey()
	}
	_, err = v.Verify(b, verify.NewPolicy(artifact, opt))
	return err
}

func TestMLDSABundleVerifiesAgainstMLDSATrustedRoot(t *testing.T) {
	pki := newMLDSAPKI(t, mldsa.MLDSA87(), mldsa.MLDSA65())
	tlogKey := newMLDSAKey(t, mldsa.MLDSA65())
	tr, err := root.NewTrustedRootFromJSON(trustedRootJSON(t, pki.chain, tlogKey.PublicKey(), protocommon.PublicKeyDetails_ML_DSA_65))
	if err != nil {
		t.Fatalf("ML-DSA trusted root refused: %v", err)
	}
	artifact := []byte("hello, post-quantum world")
	sig := must(t)(pki.key.Sign(nil, artifact, nil))

	t.Run("message signature", func(t *testing.T) {
		b := messageBundle(t, certMaterial(pki.leaf), artifact, sig)
		if err := verifyBundle(t, tr, b, verify.WithArtifact(bytes.NewReader(artifact)), false); err != nil {
			t.Fatal(err)
		}
		d := sha256.Sum256(artifact)
		if err := verifyBundle(t, tr, b, verify.WithArtifactDigest("sha256", d[:]), false); err == nil {
			t.Fatal("pure ML-DSA message signature verified against a digest only")
		}
		// A signature over the digest bytes must not pass a digest-only check
		// either: the verifier never treats the digest as the message.
		overDigest := messageBundle(t, certMaterial(pki.leaf), artifact, must(t)(pki.key.Sign(nil, d[:], nil)))
		if err := verifyBundle(t, tr, overDigest, verify.WithArtifactDigest("sha256", d[:]), false); err == nil {
			t.Fatal("signature over the digest verified against a digest only")
		}
		if err := verifyBundle(t, tr, b, verify.WithArtifact(strings.NewReader("tampered")), false); err == nil {
			t.Fatal("verified a different artifact")
		}
	})
	t.Run("dsse", func(t *testing.T) {
		payload := []byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"a","digest":{"sha256":"` +
			strings.Repeat("ab", 32) + `"}}],"predicateType":"https://example.com/p","predicate":{}}`)
		const pt = "application/vnd.in-toto+json"
		esig := must(t)(pki.key.Sign(nil, dsse.PAE(pt, payload), nil))
		vm := certMaterial(pki.leaf)
		mk := func(s []byte) *bundle.Bundle {
			b, err := bundle.NewBundle(&protobundle.Bundle{MediaType: bundleV03, VerificationMaterial: vm,
				Content: &protobundle.Bundle_DsseEnvelope{DsseEnvelope: &protodsse.Envelope{
					Payload: payload, PayloadType: pt, Signatures: []*protodsse.Signature{{Sig: s}}}}})
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		if err := verifyBundle(t, tr, mk(esig), verify.WithoutArtifactUnsafe(), false); err != nil {
			t.Fatal(err)
		}
		ctxSig := must(t)(pki.key.Sign(nil, dsse.PAE(pt, payload), &mldsa.Options{Context: "dsse"}))
		if err := verifyBundle(t, tr, mk(ctxSig), verify.WithoutArtifactUnsafe(), false); err == nil {
			t.Fatal("DSSE signature under a non-empty context verified")
		}
	})
	t.Run("leaf from an untrusted ML-DSA CA", func(t *testing.T) {
		rogue := newMLDSAPKI(t, mldsa.MLDSA87(), mldsa.MLDSA65())
		rs := must(t)(rogue.key.Sign(nil, artifact, nil))
		if err := verifyBundle(t, tr, messageBundle(t, certMaterial(rogue.leaf), artifact, rs), verify.WithArtifact(bytes.NewReader(artifact)), false); err == nil {
			t.Fatal("rogue chain verified")
		}
	})
	t.Run("signature by a key other than the leaf's", func(t *testing.T) {
		os := must(t)(newMLDSAKey(t, mldsa.MLDSA65()).Sign(nil, artifact, nil))
		if err := verifyBundle(t, tr, messageBundle(t, certMaterial(pki.leaf), artifact, os), verify.WithArtifact(bytes.NewReader(artifact)), false); err == nil {
			t.Fatal("signature from another key verified under the leaf")
		}
	})
}

func TestMLDSATrustedRootRefusesMismatchedLogKeys(t *testing.T) {
	pki := newMLDSAPKI(t, mldsa.MLDSA65(), mldsa.MLDSA65())
	k44 := newMLDSAKey(t, mldsa.MLDSA44())
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, c := range map[string]struct {
		key crypto.PublicKey
		d   protocommon.PublicKeyDetails
	}{
		"ML-DSA-44 key, root says ML-DSA-65": {k44.PublicKey(), protocommon.PublicKeyDetails_ML_DSA_65},
		"P-256 key, root says ML-DSA-65":     {ec.Public(), protocommon.PublicKeyDetails_ML_DSA_65},
		"ML-DSA-44 key, root says P-256":     {k44.PublicKey(), protocommon.PublicKeyDetails_PKIX_ECDSA_P256_SHA_256},
	} {
		if _, err := root.NewTrustedRootFromJSON(trustedRootJSON(t, pki.chain, c.key, c.d)); err == nil {
			t.Errorf("%s: trusted root accepted", name)
		}
	}
}

func TestMLDSAPublicKeyBundle(t *testing.T) {
	sk := newMLDSAKey(t, mldsa.MLDSA65())
	v, err := mldsasig.NewVerifier(sk.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	tm := root.NewTrustedPublicKeyMaterialFromMapping(map[string]*root.ExpiringKey{"mldsa": root.NewExpiringKey(v, time.Time{}, time.Time{})})
	vm := &protobundle.VerificationMaterial{Content: &protobundle.VerificationMaterial_PublicKey{PublicKey: &protocommon.PublicKeyIdentifier{Hint: "mldsa"}}}
	artifact := []byte("keyed artifact")
	sig := must(t)(sk.Sign(nil, artifact, nil))
	if err := verifyBundle(t, tm, messageBundle(t, vm, artifact, sig), verify.WithArtifact(bytes.NewReader(artifact)), true); err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := sha256.Sum256(artifact)
	ecSig := must(t)(ecdsa.SignASN1(rand.Reader, ec, d[:]))
	if err := verifyBundle(t, tm, messageBundle(t, vm, artifact, ecSig), verify.WithArtifact(bytes.NewReader(artifact)), true); err == nil {
		t.Fatal("P-256 signature verified under the ML-DSA key id")
	}
}
