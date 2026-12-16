// jade:ring local

// Copyright 2026 The Witness Contributors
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

package cryptoutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// declaredLeaf is a signing leaf under parent with key pub, and a sign
// function that signs under one explicit scheme, never the key's default.
type declaredLeaf struct {
	name string
	cert *x509.Certificate
	sign func(msg []byte) []byte
}

func newDeclaredLeaf(t *testing.T, name string, parent *x509.Certificate, parentPriv interface{}, pub crypto.PublicKey, sign func([]byte) []byte) declaredLeaf {
	t.Helper()
	cert, err := createCert(parentPriv, pub, &x509.Certificate{
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}, parent)
	require.NoError(t, err)
	return declaredLeaf{name: name, cert: cert, sign: sign}
}

func ecdsaSignWith(t *testing.T, priv *ecdsa.PrivateKey, h crypto.Hash) func([]byte) []byte {
	return func(msg []byte) []byte {
		d := h.New()
		d.Write(msg)
		sig, err := ecdsa.SignASN1(rand.Reader, priv, d.Sum(nil))
		require.NoError(t, err)
		return sig
	}
}

// The leaf shapes of the crypto-agility certificate path: every key type the
// registry knows, and a P-384 key signing under each hash it is registered
// with. Indexed by name for the expectations below.
func declaredLeaves(t *testing.T, root *x509.Certificate, rootPriv interface{}) map[string]declaredLeaf {
	t.Helper()
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	leaves := []declaredLeaf{
		newDeclaredLeaf(t, "p384-sha384", root, rootPriv, &p384.PublicKey, ecdsaSignWith(t, p384, crypto.SHA384)),
		newDeclaredLeaf(t, "p384-sha256", root, rootPriv, &p384.PublicKey, ecdsaSignWith(t, p384, crypto.SHA256)),
		newDeclaredLeaf(t, "p256-sha256", root, rootPriv, &p256.PublicKey, ecdsaSignWith(t, p256, crypto.SHA256)),
		newDeclaredLeaf(t, "ed25519", root, rootPriv, edPub, func(msg []byte) []byte { return ed25519.Sign(edPriv, msg) }),
		newDeclaredLeaf(t, "rsa-pss-sha256", root, rootPriv, &rsaPriv.PublicKey, func(msg []byte) []byte {
			d := crypto.SHA256.New()
			d.Write(msg)
			sig, err := rsa.SignPSS(rand.Reader, rsaPriv, crypto.SHA256, d.Sum(nil), pssOptions(crypto.SHA256))
			require.NoError(t, err)
			return sig
		}),
	}
	out := make(map[string]declaredLeaf, len(leaves))
	for _, l := range leaves {
		out[l.name] = l
	}
	return out
}

// A root's leafAlgorithms is the only input choosing how a leaf under it is
// checked (crypto-agility D-1; Lean accept_oracle_congr: the verdict depends
// on the declared id alone, and accept_ignores_message_fields: nothing the
// signer sends, its certificate's key type included, changes it). Under
// ecdsa-p384-sha384 only a P-384 leaf signing SHA-384 verifies.
func TestLeafAlgorithmsDeclaredByRoot(t *testing.T) {
	root, rootPriv, err := createRoot()
	require.NoError(t, err)
	leaves := declaredLeaves(t, root, rootPriv)
	msg := []byte("signed body")

	for _, c := range []struct {
		declared []string // nil: the root declares nothing
		accept   []string // leaves that verify; every other one is refused
	}{
		{nil, []string{"p384-sha256", "p256-sha256", "ed25519", "rsa-pss-sha256"}},
		{[]string{"ecdsa-p384-sha384"}, []string{"p384-sha384"}},
		{[]string{"ecdsa-p384-sha256"}, []string{"p384-sha256"}},
		{[]string{"ecdsa-p256-sha256", "ed25519"}, []string{"p256-sha256", "ed25519"}},
		{[]string{"rsa-pss-sha256"}, []string{"rsa-pss-sha256"}},
		// A P-384 key fits both: which hash it signs is undecided, so refused.
		{[]string{"ecdsa-p384-sha256", "ecdsa-p384-sha384"}, nil},
		{[]string{}, nil},
		{[]string{"no-such-algorithm"}, nil},
	} {
		for name, leaf := range leaves {
			var opts []X509VerifierOption
			if c.declared != nil {
				opts = append(opts, WithLeafAlgorithms(root, c.declared...))
			}
			v, err := NewX509Verifier(leaf.cert, nil, []*x509.Certificate{root}, time.Time{}, opts...)
			require.NoError(t, err)
			want := false
			for _, a := range c.accept {
				want = want || a == name
			}
			err = v.Verify(bytes.NewReader(msg), leaf.sign(msg))
			require.Equal(t, want, err == nil, "declared %v, leaf %s: %v", c.declared, name, err)
		}
	}
}

// Every declaring root the leaf chains to narrows the set; a declaring root
// it does not chain to does not apply. Each root is asked on its own, so a
// leaf reachable through two roots meets both declarations.
func TestLeafAlgorithmsNarrowAcrossRoots(t *testing.T) {
	root, rootPriv, err := createRoot()
	require.NoError(t, err)
	other, _, err := createRoot()
	require.NoError(t, err)
	inter, interPriv, err := createIntermediate(root, rootPriv)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leaf := newDeclaredLeaf(t, "p384-sha384", inter, interPriv, &p384.PublicKey, ecdsaSignWith(t, p384, crypto.SHA384))
	msg := []byte("signed body")
	sig := leaf.sign(msg)

	verify := func(opts ...X509VerifierOption) error {
		v, err := NewX509Verifier(leaf.cert, []*x509.Certificate{inter}, []*x509.Certificate{root, other}, time.Time{}, opts...)
		require.NoError(t, err)
		return v.Verify(bytes.NewReader(msg), sig)
	}
	// A declaration on a root the leaf does not chain to leaves it inferred,
	// and the inferred P-384 verifier hashes SHA-256.
	require.Error(t, verify(WithLeafAlgorithms(other, "ecdsa-p384-sha384")))
	require.NoError(t, verify(WithLeafAlgorithms(root, "ecdsa-p384-sha384")))
	// A declaration binds on every anchor the leaf chains to, a nearer one
	// included: here the two sets meet at ecdsa-p384-sha384, or not at all.
	require.NoError(t, verify(WithLeafAlgorithms(root, "ecdsa-p384-sha384", "ed25519"), WithLeafAlgorithms(inter, "ecdsa-p384-sha384")))
	require.ErrorIs(t, verify(WithLeafAlgorithms(root, "ecdsa-p384-sha384"), WithLeafAlgorithms(inter, "ecdsa-p256-sha256")), ErrLeafAlgorithmUndecided)
}

// A policy may trust a parent CA and its subordinate both as roots. A signer
// under the subordinate who supplies no intermediates chains straight to the
// subordinate, and still meets the parent's declaration: the other trusted
// roots stand in as intermediates when each declaration is asked.
func TestLeafAlgorithmsBindThroughASubordinateRoot(t *testing.T) {
	parent, parentPriv, err := createRoot()
	require.NoError(t, err)
	sub, subPriv, err := createIntermediate(parent, parentPriv)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leaf := newDeclaredLeaf(t, "p384-sha384", sub, subPriv, &p384.PublicKey, ecdsaSignWith(t, p384, crypto.SHA384))
	msg := []byte("signed body")

	verify := func(opts ...X509VerifierOption) error {
		v, err := NewX509Verifier(leaf.cert, nil, []*x509.Certificate{parent, sub}, time.Time{}, opts...)
		require.NoError(t, err)
		return v.Verify(bytes.NewReader(msg), leaf.sign(msg))
	}
	require.NoError(t, verify(WithLeafAlgorithms(sub, "ecdsa-p384-sha384")))
	require.ErrorIs(t, verify(WithLeafAlgorithms(sub, "ecdsa-p384-sha384"), WithLeafAlgorithms(parent, "ecdsa-p256-sha256")), ErrLeafAlgorithmUndecided)
	require.ErrorIs(t, verify(WithLeafAlgorithms(parent, "ed25519")), ErrLeafAlgorithmUndecided)

	// Decoys named like the subordinate, supplied by the signer, cannot
	// spend the path search before the trusted subordinate is tried; the
	// leaf signs SHA-256, which the undeclared verifier would accept.
	decoys := make([]*x509.Certificate, 0, 120)
	for range 120 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		tmpl := &x509.Certificate{
			Subject:               sub.Subject,
			SubjectKeyId:          sub.SubjectKeyId,
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
		decoy, err := createCert(k, &k.PublicKey, tmpl, tmpl)
		require.NoError(t, err)
		decoys = append(decoys, decoy)
	}
	sig256 := ecdsaSignWith(t, p384, crypto.SHA256)(msg)
	v, err := NewX509Verifier(leaf.cert, decoys, []*x509.Certificate{parent, sub}, time.Time{}, WithLeafAlgorithms(parent, "ecdsa-p256-sha256"))
	require.NoError(t, err)
	require.ErrorIs(t, v.Verify(bytes.NewReader(msg), sig256), ErrLeafAlgorithmUndecided)
	// The trusted subordinate is tried before the decoys, so the parent's
	// declaration is decided, and one that admits the signature admits it.
	// SHA-384 is not the inferred scheme, so only a reached parent admits it.
	v, err = NewX509Verifier(leaf.cert, decoys, []*x509.Certificate{parent, sub}, time.Time{}, WithLeafAlgorithms(parent, "ecdsa-p384-sha384"))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), leaf.sign(msg)))
}

// CA rotation with a cross-signed intermediate: the leaf has a code-signing
// path to root A, and the same intermediate key cross-signed under root B
// permits only TLS. B is on no signing path, so its declaration does not
// apply, whatever it says.
func TestLeafAlgorithmsIgnoreARootOnNoSigningPath(t *testing.T) {
	rootA, rootAPriv, err := createRoot()
	require.NoError(t, err)
	rootB, rootBPriv, err := createRoot()
	require.NoError(t, err)
	interKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	interTmpl := func(eku []x509.ExtKeyUsage) *x509.Certificate {
		return &x509.Certificate{
			Subject:               pkix.Name{CommonName: "rotating CA"},
			NotBefore:             time.Now().Add(-time.Minute),
			NotAfter:              time.Now().Add(time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			ExtKeyUsage:           eku,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}
	}
	interA, err := createCert(rootAPriv, &interKey.PublicKey, interTmpl([]x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}), rootA)
	require.NoError(t, err)
	interB, err := createCert(rootBPriv, &interKey.PublicKey, interTmpl([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}), rootB)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leaf := newDeclaredLeaf(t, "p384-sha384", interA, interKey, &p384.PublicKey, ecdsaSignWith(t, p384, crypto.SHA384))
	msg := []byte("signed body")

	verify := func(opts ...X509VerifierOption) error {
		v, err := NewX509Verifier(leaf.cert, []*x509.Certificate{interA, interB}, []*x509.Certificate{rootA, rootB}, time.Time{}, opts...)
		require.NoError(t, err)
		return v.Verify(bytes.NewReader(msg), leaf.sign(msg))
	}
	require.NoError(t, verify(WithLeafAlgorithms(rootA, "ecdsa-p384-sha384"), WithLeafAlgorithms(rootB, "ecdsa-p384-sha384")))
	require.NoError(t, verify(WithLeafAlgorithms(rootA, "ecdsa-p384-sha384"), WithLeafAlgorithms(rootB, "ecdsa-p384-sha384", "ed25519")))
	require.NoError(t, verify(WithLeafAlgorithms(rootA, "ecdsa-p384-sha384"), WithLeafAlgorithms(rootB, "ed25519")))
	require.ErrorIs(t, verify(WithLeafAlgorithms(rootA, "ed25519"), WithLeafAlgorithms(rootB, "ecdsa-p384-sha384")), ErrLeafAlgorithmUndecided)

	// With only B declaring, the leaf keeps the inferred P-384 verifier,
	// which hashes SHA-256, whatever B says.
	sig256 := ecdsaSignWith(t, p384, crypto.SHA256)(msg)
	for _, ids := range [][]string{{"ecdsa-p384-sha384"}, {"ed25519"}, {"ecdsa-p384-sha256", "ecdsa-p384-sha384"}} {
		v, err := NewX509Verifier(leaf.cert, []*x509.Certificate{interA, interB}, []*x509.Certificate{rootA, rootB}, time.Time{},
			WithLeafAlgorithms(rootB, ids...))
		require.NoError(t, err)
		require.NoError(t, v.Verify(bytes.NewReader(msg), sig256), "B declares %v", ids)
	}
}

// When a declaring root's reach is undecided, it refuses only if it could
// change the verdict: the id the reached roots chose is outside its set, or
// nothing was reached and its one fit is not the inferred scheme.
func TestUndecidedRootRefusesOnlyWhenItMatters(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	v := &X509Verifier{cert: &x509.Certificate{PublicKey: &p384.PublicKey}, verifier: NewECDSAVerifier(&p384.PublicKey, crypto.SHA256)}
	require.Equal(t, "ecdsa-p384-sha256", v.inferredLeafAlgorithm())
	undecided := func(ids ...string) undecidedRoot {
		return undecidedRoot{ids: ids, err: ErrLeafAlgorithmUndecided}
	}
	for _, c := range []struct {
		allowed   map[string]bool
		undecided []undecidedRoot
		ok        bool
	}{
		{nil, []undecidedRoot{undecided("ecdsa-p384-sha256")}, true},
		{nil, []undecidedRoot{undecided("ecdsa-p384-sha384")}, false},
		{nil, []undecidedRoot{undecided("ecdsa-p384-sha256", "ecdsa-p384-sha384")}, false},
		{idSet([]string{"ecdsa-p384-sha384"}), []undecidedRoot{undecided("ecdsa-p384-sha384", "ed25519")}, true},
		{idSet([]string{"ecdsa-p384-sha384"}), []undecidedRoot{undecided("ed25519")}, false},
	} {
		_, err := v.leafVerifierFrom(c.allowed, c.undecided)
		require.Equal(t, c.ok, err == nil, "allowed %v undecided %v: %v", c.allowed, c.undecided, err)
	}
}

// A finished search that found no valid path lets a declaration not apply;
// one that did not finish (the signature-check budget spent, or any error
// crypto/x509 does not name) leaves it undecided, and undecided refuses.
func TestDeclaredRootReachedFailsClosed(t *testing.T) {
	root, _, err := createRoot()
	require.NoError(t, err)
	reached, err := declaredRootReached(root, nil)
	require.True(t, reached)
	require.NoError(t, err)
	for _, e := range []error{
		x509.UnknownAuthorityError{},
		x509.CertificateInvalidError{Reason: x509.Expired},
	} {
		reached, err := declaredRootReached(root, e)
		require.False(t, reached, "%v", e)
		require.NoError(t, err, "%v", e)
	}
	for _, e := range []error{
		errors.New("x509: signature check attempts limit reached while verifying certificate chain"),
		errors.New("some other failure"),
		x509.CertificateInvalidError{Reason: x509.TooManyConstraints},
		x509.CertificateInvalidError{Reason: x509.IncompatibleUsage},
	} {
		_, err := declaredRootReached(root, e)
		require.ErrorIs(t, err, ErrLeafAlgorithmUndecided, "%v", e)
	}
}

// CA rotation: the issuing CA is a trusted root and the envelope also carries
// its expired parent. A separate root's declaration does not apply to the
// leaf, and the expired branch explored while asking it refuses nothing.
func TestLeafAlgorithmsIgnoreAnExpiredUnrelatedBranch(t *testing.T) {
	oldKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	oldTmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "retired parent"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(-24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	expiredParent, err := createCert(oldKey, &oldKey.PublicKey, oldTmpl, oldTmpl)
	require.NoError(t, err)
	issuing, issuingPriv, err := createIntermediate(expiredParent, oldKey)
	require.NoError(t, err)
	declaring, _, err := createRoot()
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	leaf := newDeclaredLeaf(t, "p384-sha256", issuing, issuingPriv, &p384.PublicKey, ecdsaSignWith(t, p384, crypto.SHA256))
	msg := []byte("signed body")

	v, err := NewX509Verifier(leaf.cert, []*x509.Certificate{expiredParent}, []*x509.Certificate{issuing, declaring}, time.Time{},
		WithLeafAlgorithms(declaring, "ecdsa-p384-sha384"))
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), leaf.sign(msg)))
}

// CheckLeafAlgorithms refuses a leaf whose key fits the declared id when the
// verifier checked it under another one: a P-384 key fits ecdsa-p384-sha384,
// but the undeclared verifier hashed SHA-256; an RSA key fits rsa-pkcs1-sha256,
// but the undeclared verifier checked RSASSA-PSS. Only the comparison of the
// declared id with the verified one catches either (#25819).
func TestCheckLeafAlgorithmsComparesTheVerifiedScheme(t *testing.T) {
	root, rootPriv, err := createRoot()
	require.NoError(t, err)
	other, _, err := createRoot()
	require.NoError(t, err)
	leaves := declaredLeaves(t, root, rootPriv)

	// The scheme compared is the one a real verify used: the undeclared
	// verifier first verifies a P-384 leaf's SHA-256 signature, then agrees
	// with ecdsa-p384-sha256 and refuses ecdsa-p384-sha384, which the key
	// fits but the verify did not check.
	msg := []byte("signed body")
	p384 := leaves["p384-sha256"]
	v, err := NewX509Verifier(p384.cert, nil, []*x509.Certificate{root}, time.Time{})
	require.NoError(t, err)
	require.NoError(t, v.Verify(bytes.NewReader(msg), p384.sign(msg)))
	require.NoError(t, v.CheckLeafAlgorithms([]RootDeclaration{{Root: root, IDs: []string{"ecdsa-p384-sha256"}}}, other))
	require.ErrorIs(t, v.CheckLeafAlgorithms([]RootDeclaration{{Root: root, IDs: []string{"ecdsa-p384-sha384"}}}, other), ErrLeafAlgorithmNotDeclared)

	for _, c := range []struct {
		leaf string
		decl RootDeclaration
		want error // nil: agrees
	}{
		{"p384-sha384", RootDeclaration{Root: root, IDs: []string{"ecdsa-p384-sha384"}}, ErrLeafAlgorithmNotDeclared},
		{"p384-sha384", RootDeclaration{Root: root, IDs: []string{"ecdsa-p384-sha256"}}, nil},
		{"rsa-pss-sha256", RootDeclaration{Root: root, IDs: []string{"rsa-pkcs1-sha256"}}, ErrLeafAlgorithmNotDeclared},
		{"rsa-pss-sha256", RootDeclaration{Root: root, IDs: []string{"rsa-pss-sha384"}}, ErrLeafAlgorithmNotDeclared},
		{"rsa-pss-sha256", RootDeclaration{Root: root, IDs: []string{"rsa-pss-sha256"}}, nil},
		{"p256-sha256", RootDeclaration{Root: root, IDs: []string{"ecdsa-p256-sha256", "ed25519"}}, nil},
		{"ed25519", RootDeclaration{Root: root, IDs: []string{"ecdsa-p256-sha256", "ed25519"}}, nil},
		// No declared id fits the key: undecided, never agreed.
		{"p256-sha256", RootDeclaration{Root: root, IDs: []string{"ecdsa-p384-sha384"}}, ErrLeafAlgorithmUndecided},
		// A declaring root the leaf does not chain to does not apply.
		{"p256-sha256", RootDeclaration{Root: other, IDs: []string{"ecdsa-p384-sha384"}}, nil},
	} {
		v, err := NewX509Verifier(leaves[c.leaf].cert, nil, []*x509.Certificate{root}, time.Time{})
		require.NoError(t, err)
		err = v.CheckLeafAlgorithms([]RootDeclaration{c.decl}, other)
		if c.want == nil {
			require.NoError(t, err, "leaf %s, declared %v", c.leaf, c.decl.IDs)
		} else {
			require.ErrorIs(t, err, c.want, "leaf %s, declared %v", c.leaf, c.decl.IDs)
		}
	}
}
