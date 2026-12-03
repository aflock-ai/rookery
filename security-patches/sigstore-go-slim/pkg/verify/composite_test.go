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

// Fork-owned (#24619): composite ML-DSA (RFC 10073) Fulcio chains and bundle
// signatures, built with github.com/aflock-ai/rookery/compositesig.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/compositesig"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore-go/pkg/mldsasig"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

func newCompositeKey(t *testing.T, alg *compositesig.Algorithm) *compositesig.PrivateKey {
	t.Helper()
	if fips140.Version() == "v1.0.0" {
		t.Skip("no ML-DSA in the v1.0.0 FIPS module")
	}
	k, err := compositesig.GenerateKey(alg)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// seqReplace replaces element idx of the DER SEQUENCE der with val.
func seqReplace(t *testing.T, der []byte, idx int, val []byte) []byte {
	t.Helper()
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(der, &seq); err != nil {
		t.Fatal(err)
	}
	var elems [][]byte
	for rest := seq.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			t.Fatal(err)
		}
		elems = append(elems, e.FullBytes)
	}
	elems[idx] = val
	out, err := asn1.Marshal(asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(elems, nil)})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// signedCert is RFC 5280 Section 4.1's Certificate.
type signedCert struct {
	TBS       asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

// compositeIssued: crypto/x509 builds tmpl, then the subject key (spki) and the
// signature are replaced with issuer's composite ones (RFC 10073 Section 3.2).
func compositeIssued(t *testing.T, tmpl, parent *x509.Certificate, spki []byte, issuer *compositesig.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tmpl.NotAfter.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	}
	dummy, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if parent == nil {
		parent = tmpl
	}
	base, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &dummy.PublicKey, dummy)
	if err != nil {
		t.Fatal(err)
	}
	var env signedCert
	if _, err := asn1.Unmarshal(base, &env); err != nil {
		t.Fatal(err)
	}
	algID := pkix.AlgorithmIdentifier{Algorithm: issuer.PublicKey().Algorithm().OID()}
	algDER, _ := asn1.Marshal(algID)
	tbs := seqReplace(t, env.TBS.FullBytes, 2, algDER)
	if spki != nil {
		tbs = seqReplace(t, tbs, 6, spki)
	}
	sig := must(t)(issuer.Sign(nil, tbs, nil))
	der, err := asn1.Marshal(signedCert{asn1.RawValue{FullBytes: tbs}, algID, asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}})
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func compositeSPKI(t *testing.T, k *compositesig.PrivateKey) []byte {
	t.Helper()
	der, err := compositesig.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func caTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{Subject: pkix.Name{CommonName: cn}, IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign}
}

func leafTemplate() *x509.Certificate {
	return &x509.Certificate{EmailAddresses: []string{"dev@example.com"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
}

type compositePKI struct {
	root, inter       *x509.Certificate
	rootKey, interKey *compositesig.PrivateKey
	tr                *root.TrustedRoot
}

// newCompositePKI is an MLDSA87-ECDSA-P384 root and intermediate; mutate
// edits the root (0) or intermediate (1) template.
func newCompositePKI(t *testing.T, mutate func(i int, c *x509.Certificate)) compositePKI {
	t.Helper()
	rk := newCompositeKey(t, compositesig.MLDSA87ECDSAP384SHA512)
	ik := newCompositeKey(t, compositesig.MLDSA87ECDSAP384SHA512)
	rt, it := caTemplate("composite root"), caTemplate("composite intermediate")
	if mutate != nil {
		mutate(0, rt)
		mutate(1, it)
	}
	rc := compositeIssued(t, rt, nil, compositeSPKI(t, rk), rk)
	ic := compositeIssued(t, it, rc, compositeSPKI(t, ik), rk)
	tr, err := root.NewTrustedRootFromJSON(trustedRootJSON(t, []*x509.Certificate{ic, rc},
		newMLDSAKey(t, mldsa.MLDSA65()).PublicKey(), protocommon.PublicKeyDetails_ML_DSA_65))
	if err != nil {
		t.Fatal(err)
	}
	return compositePKI{root: rc, inter: ic, rootKey: rk, interKey: ik, tr: tr}
}

func TestCompositeBundleVerifiesAgainstCompositeChain(t *testing.T) {
	pki := newCompositePKI(t, nil)
	lk := newCompositeKey(t, compositesig.MLDSA65ECDSAP256SHA512)
	leaf := compositeIssued(t, leafTemplate(), pki.inter, compositeSPKI(t, lk), pki.interKey)
	artifact := []byte("composite artifact")
	good := must(t)(lk.Sign(nil, artifact, nil))
	verifyMsg := func(c *x509.Certificate, sig []byte) error {
		return verifyBundle(t, pki.tr, messageBundle(t, certMaterial(c), artifact, sig), verify.WithArtifact(bytes.NewReader(artifact)), false)
	}
	if err := verifyMsg(leaf, good); err != nil {
		t.Fatalf("composite bundle refused: %v", err)
	}
	if v, err := mldsasig.LoadDefaultVerifier(lk.PublicKey()); err != nil || v.VerifySignature(bytes.NewReader(good), bytes.NewReader(artifact)) != nil {
		t.Fatalf("trusted composite key: %v", err)
	}

	other := must(t)(lk.Sign(nil, []byte("another message"), nil))
	const mldsa65Sig = 3309 // FIPS 204 Table 2
	p384 := newCompositeKey(t, compositesig.MLDSA65ECDSAP384SHA512)
	for name, sig := range map[string][]byte{
		"ML-DSA half valid, ECDSA half over another message": append(append([]byte{}, good[:mldsa65Sig]...), other[mldsa65Sig:]...),
		"ECDSA half valid, ML-DSA half over another message": append(append([]byte{}, other[:mldsa65Sig]...), good[mldsa65Sig:]...),
		"non-empty context":   must(t)(lk.Sign(nil, artifact, &compositesig.Options{Context: "sigstore"})),
		"other variant's key": must(t)(p384.Sign(nil, artifact, nil)),
	} {
		if err := verifyMsg(leaf, sig); err == nil {
			t.Errorf("%s: verified", name)
		}
	}
	d := sha256.Sum256(artifact)
	if err := verifyBundle(t, pki.tr, messageBundle(t, certMaterial(leaf), artifact, good), verify.WithArtifactDigest("sha256", d[:]), false); err == nil {
		t.Error("composite signature verified against a digest only")
	}

}

func TestCompositeChainRefusals(t *testing.T) {
	pki := newCompositePKI(t, nil)
	lk := newCompositeKey(t, compositesig.MLDSA65ECDSAP256SHA512)
	artifact := []byte("composite artifact")
	sig := must(t)(lk.Sign(nil, artifact, nil))
	// refused requires the bundle to fail and the CA's own Verify to name why.
	refused := func(t *testing.T, p compositePKI, leaf *x509.Certificate, why string) {
		t.Helper()
		if err := verifyBundle(t, p.tr, messageBundle(t, certMaterial(leaf), artifact, sig), verify.WithArtifact(bytes.NewReader(artifact)), false); err == nil {
			t.Fatal("bundle verified")
		}
		_, err := p.tr.FulcioCertificateAuthorities()[0].Verify(leaf, time.Now())
		if err == nil || !strings.Contains(err.Error(), why) {
			t.Fatalf("CA Verify: %v, want %q", err, why)
		}
	}
	leafOf := func(p compositePKI, edit func(*x509.Certificate)) *x509.Certificate {
		tmpl := leafTemplate()
		if edit != nil {
			edit(tmpl)
		}
		return compositeIssued(t, tmpl, p.inter, compositeSPKI(t, lk), p.interKey)
	}

	t.Run("rogue CA under the intermediate's name", func(t *testing.T) {
		rogue := newCompositePKI(t, nil)
		refused(t, pki, leafOf(rogue, nil), "no trusted issuer")
	})
	t.Run("leaf not for code signing", func(t *testing.T) {
		refused(t, pki, leafOf(pki, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), "incompatible key usage")
	})
	t.Run("expired leaf", func(t *testing.T) {
		refused(t, pki, leafOf(pki, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
		}), "expired")
	})
	t.Run("unhandled critical extension", func(t *testing.T) {
		refused(t, pki, leafOf(pki, func(c *x509.Certificate) {
			c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}, Critical: true, Value: []byte{5, 0}}}
		}), "unhandled critical extension")
	})
	t.Run("self-issued rollover under pathLen 0 verifies", func(t *testing.T) {
		p := newCompositePKI(t, func(i int, c *x509.Certificate) {
			if i == 0 {
				c.MaxPathLen, c.MaxPathLenZero = 0, true
			} else {
				c.Subject.CommonName = "composite root"
			}
		})
		if _, err := p.tr.FulcioCertificateAuthorities()[0].Verify(leafOf(p, nil), time.Now()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("expired issuer does not mask a valid one", func(t *testing.T) {
		stale := compositeIssued(t, &x509.Certificate{Subject: pki.inter.Subject, IsCA: true, BasicConstraintsValid: true,
			MaxPathLen: -1, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)},
			pki.root, compositeSPKI(t, pki.interKey), pki.rootKey)
		ca := *pki.tr.FulcioCertificateAuthorities()[0].(*root.FulcioCertificateAuthority)
		ca.Intermediates = append([]*x509.Certificate{stale}, ca.Intermediates...)
		if _, err := ca.Verify(leafOf(pki, nil), time.Now()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("classical chain beside a composite intermediate stays crypto/x509's", func(t *testing.T) {
		// The composite path refuses name constraints; crypto/x509 honours them.
		rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		rc, it := issue(t, caTemplate("classical root"), nil, &rk.PublicKey, rk), caTemplate("classical intermediate")
		it.PermittedEmailAddresses = []string{"example.com"}
		ic := issue(t, it, rc, &ik.PublicKey, rk)
		ca := &root.FulcioCertificateAuthority{Root: rc, Intermediates: []*x509.Certificate{pki.inter, ic}}
		if _, err := ca.Verify(issue(t, leafTemplate(), ic, &lk.PublicKey, ik), time.Now()); err != nil {
			t.Fatal(err)
		}
		// crypto/x509 counts a self-issued rollover against pathLen 0 and
		// refuses; a composite intermediate in the pool must not overturn that.
		zt := caTemplate("classical root")
		zt.MaxPathLen, zt.MaxPathLenZero = 0, true
		zc := issue(t, zt, nil, &rk.PublicKey, rk)
		roll := issue(t, caTemplate("classical root"), zc, &ik.PublicKey, rk)
		ca = &root.FulcioCertificateAuthority{Root: zc, Intermediates: []*x509.Certificate{pki.inter, roll}}
		if _, err := ca.Verify(issue(t, leafTemplate(), roll, &lk.PublicKey, ik), time.Now()); err == nil {
			t.Fatal("classical rollover under pathLen 0 verified through the composite fallback")
		}
	})
	for name, c := range map[string]struct {
		mutate func(i int, c *x509.Certificate)
		why    string
	}{
		"root pathLen 0 over an intermediate": {func(i int, c *x509.Certificate) {
			if i == 0 {
				c.MaxPathLen, c.MaxPathLenZero = 0, true
			}
		}, "too many intermediates"},
		"intermediate name constraints": {func(i int, c *x509.Certificate) {
			if i == 1 {
				c.PermittedEmailAddresses = []string{"example.com"}
			}
		}, "name constraints"},
		"intermediate EKU without code signing": {func(i int, c *x509.Certificate) {
			if i == 1 {
				c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			}
		}, "incompatible key usage"},
	} {
		t.Run(name, func(t *testing.T) {
			p := newCompositePKI(t, c.mutate)
			refused(t, p, leafOf(p, nil), c.why)
		})
	}
}
