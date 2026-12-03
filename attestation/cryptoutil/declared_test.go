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
	"encoding/pem"
	"errors"
	"testing"
)

type declaredTestKey struct {
	name string
	priv crypto.Signer
}

func declaredTestKeys(t *testing.T) []declaredTestKey {
	t.Helper()
	var keys []declaredTestKey
	for _, c := range []struct {
		name  string
		curve elliptic.Curve
	}{{"p256", elliptic.P256()}, {"p384", elliptic.P384()}, {"p521", elliptic.P521()}} {
		k, err := ecdsa.GenerateKey(c.curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, declaredTestKey{c.name, k})
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys = append(keys, declaredTestKey{"ed25519", ed})
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return append(keys, declaredTestKey{"rsa2048", r})
}

// signUnder signs msg exactly as the registry entry a names, independently of
// the code under test.
func signUnder(t *testing.T, a Algorithm, priv crypto.Signer, msg []byte) []byte {
	t.Helper()
	if a.Family == FamilyEd25519 {
		return ed25519.Sign(priv.(ed25519.PrivateKey), msg)
	}
	h := a.hash.New()
	h.Write(msg)
	digest := h.Sum(nil)
	var (
		sig []byte
		err error
	)
	switch a.Family {
	case FamilyECDSA:
		sig, err = ecdsa.SignASN1(rand.Reader, priv.(*ecdsa.PrivateKey), digest)
	case FamilyRSA:
		if a.rsaScheme == SchemeRSAPKCS1v15 {
			sig, err = rsa.SignPKCS1v15(rand.Reader, priv.(*rsa.PrivateKey), a.hash, digest)
		} else {
			sig, err = rsa.SignPSS(rand.Reader, priv.(*rsa.PrivateKey), a.hash, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		}
	default:
		t.Fatalf("no test signer for family %s", a.Family)
	}
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// TestDeclaredAlgorithmIsTheOnlyChoice enumerates key type x declared id x
// the id the signature was made under. The declared id alone picks how the
// signature is checked (crypto-agility D-1; Lean accept_oracle_congr,
// accept_ignores_message_fields): a declaration the key does not fit is
// refused at construction, and a fitting one accepts a signature made under
// exactly that id and no other, so a P-384 key declared ecdsa-p384-sha384
// refuses a SHA-256 signature, and rsa-pss refuses PKCS#1 v1.5.
func TestDeclaredAlgorithmIsTheOnlyChoice(t *testing.T) {
	msg := []byte("declared algorithm vector")
	for _, k := range declaredTestKeys(t) {
		pub := k.priv.Public()
		for _, declared := range Algorithms() {
			v, err := NewVerifierForAlgorithm(declared.ID, pub)
			if !declared.MatchKey(pub) {
				if err == nil {
					t.Errorf("%s declared %s: built a verifier for a key the id does not fit", k.name, declared.ID)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s declared %s: %v", k.name, declared.ID, err)
				continue
			}
			if got := v.Algorithm().ID; got != declared.ID {
				t.Errorf("%s declared %s: verifier reports %s", k.name, declared.ID, got)
			}
			for _, signed := range Algorithms() {
				if !signed.MatchKey(pub) {
					continue
				}
				sig := signUnder(t, signed, k.priv, msg)
				err := v.Verify(bytes.NewReader(msg), sig)
				if signed.ID == declared.ID && err != nil {
					t.Errorf("%s declared %s: refused its own signature: %v", k.name, declared.ID, err)
				}
				if signed.ID != declared.ID && err == nil {
					t.Errorf("%s declared %s: accepted a signature made under %s", k.name, declared.ID, signed.ID)
				}
			}
		}
	}
}

// The key ID names the key, not the scheme: a P-384 key declared
// ecdsa-p384-sha384 keeps the SHA-256 key ID the undeclared verifier gives it,
// so declaring an algorithm never renames a policy's publickeys entry.
func TestDeclaredAlgorithmKeepsKeyID(t *testing.T) {
	for _, k := range declaredTestKeys(t) {
		undeclared, err := NewVerifier(k.priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		want, err := undeclared.KeyID()
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range Algorithms() {
			if !a.MatchKey(k.priv.Public()) {
				continue
			}
			v, err := NewVerifierForAlgorithm(a.ID, k.priv.Public())
			if err != nil {
				t.Fatal(err)
			}
			if got, _ := v.KeyID(); got != want {
				t.Errorf("%s declared %s: key id %s, undeclared %s", k.name, a.ID, got, want)
			}
		}
	}
}

func TestDeclaredAlgorithmRefusesUnregisteredIDs(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"", " ecdsa-p256-sha256", "ECDSA-P256-SHA256", "inferred:ecdsa-p256-sha256", "unregistered", "ecdsa-p256-sha1", "ES256"} {
		if _, err := NewVerifierForAlgorithm(id, &k.PublicKey); !errors.Is(err, ErrAlgorithmNotRegistered) {
			t.Errorf("id %q: got %v, want ErrAlgorithmNotRegistered", id, err)
		}
	}
	if _, err := NewVerifierForAlgorithm("ecdsa-p256-sha256", nil); err == nil {
		t.Error("nil key: built a verifier")
	}
}

func rsaPEM(t *testing.T, pub *rsa.PublicKey, headers map[string]string) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: headers, Bytes: der})
}

// The PEM Signature-Scheme header and a declared id must agree: a PKCS#1
// header under an rsa-pss id, or on a non-RSA declaration, is refused; a
// declared rsa-pkcs1 id needs no header.
func TestDeclaredAlgorithmFromPEMHeaderAgreement(t *testing.T) {
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs1Header := map[string]string{SignatureSchemeHeader: SchemeRSAPKCS1v15}
	cases := []struct {
		id      string
		headers map[string]string
		ok      bool
	}{
		{"rsa-pkcs1-sha256", pkcs1Header, true},
		{"rsa-pkcs1-sha512", pkcs1Header, true},
		{"rsa-pkcs1-sha256", nil, true},
		{"rsa-pss-sha256", nil, true},
		{"rsa-pss-sha256", pkcs1Header, false},
		{"rsa-pss-sha384", pkcs1Header, false},
		{"rsa-pkcs1-sha256", map[string]string{SignatureSchemeHeader: SchemeRSAPSS}, false},
		{"rsa-pkcs1-sha256", map[string]string{SignatureSchemeHeader: "rsa-pkcs1-sha256"}, false},
	}
	msg := []byte("m")
	for _, c := range cases {
		v, err := NewVerifierFromPEMForAlgorithm(c.id, rsaPEM(t, &r.PublicKey, c.headers))
		if (err == nil) != c.ok {
			t.Errorf("%s headers %v: err %v, want ok=%v", c.id, c.headers, err, c.ok)
			continue
		}
		if err != nil {
			continue
		}
		a, _ := LookupAlgorithm(c.id)
		if err := v.Verify(bytes.NewReader(msg), signUnder(t, a, r, msg)); err != nil {
			t.Errorf("%s: refused its own signature: %v", c.id, err)
		}
	}

	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: pkcs1Header, Bytes: der})
	if _, err := NewVerifierFromPEMForAlgorithm("ecdsa-p256-sha256", ecPEM); err == nil {
		t.Error("ecdsa key with a PKCS#1 header: built a verifier")
	}
	// An unregistered id is named as such whatever header the PEM carries.
	if _, err := NewVerifierFromPEMForAlgorithm("rsa-pkcs1-sha1", rsaPEM(t, &r.PublicKey, pkcs1Header)); !errors.Is(err, ErrAlgorithmNotRegistered) {
		t.Errorf("unregistered id with a PKCS#1 header: got %v, want ErrAlgorithmNotRegistered", err)
	}
}

// A certificate is not a public key: a declared id on a PEM certificate is
// refused rather than verified through the certificate's chain.
func TestDeclaredAlgorithmFromPEMRefusesCertificate(t *testing.T) {
	cert, _, err := createRoot()
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if _, err := NewVerifierFromPEMForAlgorithm("ecdsa-p256-sha256", certPEM); err == nil {
		t.Error("certificate PEM: built a verifier")
	}
}
