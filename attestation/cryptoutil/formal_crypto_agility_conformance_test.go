// jade:ring local

package cryptoutil

// formal:differential crypto-agility TestFormalCryptoAgilityRegistry TestFormalCryptoAgilityScheme
//
// Binds the Lean model of crypto agility (formal/crypto-agility, #24810) to
// this package. The model's AsBuilt.lean states the registry and how rookery
// picks a verification scheme today; its theorems state where that falls
// short of the required design (G1: a certificate leaf the signer attached
// picks the scheme). This test fails when the Go code leaves the model:
//
//   - registry.json: Algorithms() is exactly the model's table, in order
//     (LookupAlgorithm takes the first match, so order is contract).
//   - scheme.json "raw": a policy publickeys PEM, with or without the
//     Signature-Scheme header, builds a verifier that accepts a valid
//     signature and records the model's id, or is refused when the model
//     says null.
//   - scheme.json "cert": a leaf under a P-384 root verifies under the
//     model's id for the leaf's key, whatever the root.
//
// The vectors live in the Judge monorepo, so the test skips when they are
// not on disk and FAILS instead when JADE_FORMAL_DIFFERENTIAL=1.

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"os"
	"testing"
	"time"
)

const (
	cryptoAgilityRegistryVectors = "../../../../formal/crypto-agility/vectors/registry.json"
	cryptoAgilitySchemeVectors   = "../../../../formal/crypto-agility/vectors/scheme.json"
)

func readCryptoAgilityVectors(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") != "" {
			t.Fatalf("formal:differential: JADE_FORMAL_DIFFERENTIAL=1 but the model's vectors are unreadable: %v", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v); set JADE_FORMAL_DIFFERENTIAL=1 to make this fatal", err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

func TestFormalCryptoAgilityRegistry(t *testing.T) {
	var v struct {
		Algorithms []struct {
			ID          string `json:"id"`
			Family      string `json:"family"`
			QuantumSafe bool   `json:"quantum_safe"`
		} `json:"algorithms"`
	}
	readCryptoAgilityVectors(t, cryptoAgilityRegistryVectors, &v)
	got := Algorithms()
	if len(got) != len(v.Algorithms) {
		t.Fatalf("registry has %d entries, the model %d: change AsBuilt.goRegistry with the table", len(got), len(v.Algorithms))
	}
	for i, want := range v.Algorithms {
		g := got[i]
		if g.ID != want.ID || g.Family != want.Family || g.QuantumSafe != want.QuantumSafe {
			t.Errorf("entry %d: registry {%s %s %v}, model {%s %s %v}", i, g.ID, g.Family, g.QuantumSafe, want.ID, want.Family, want.QuantumSafe)
		}
	}
}

// agilitySigned is a key of a model shape, a signature over the test message
// under the scheme the model expects for it, and, for RSA, a signature by the
// same key under the other padding, which that verifier must refuse.
type agilitySigned struct {
	pub   crypto.PublicKey
	sig   []byte
	wrong []byte
}

// agilityKey makes a key of a model shape and its signatures over msg.
func agilityKey(t *testing.T, shape string, pkcs1 bool, msg []byte) agilitySigned {
	t.Helper()
	ecKey := func(c elliptic.Curve) agilitySigned {
		priv, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := NewECDSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		return agilitySigned{pub: &priv.PublicKey, sig: sig}
	}
	rsaKey := func(bits int) agilitySigned {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := Digest(bytes.NewReader(msg), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		v15, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest)
		if err != nil {
			t.Fatal(err)
		}
		pss, err := NewRSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		if pkcs1 {
			return agilitySigned{pub: &priv.PublicKey, sig: v15, wrong: pss}
		}
		return agilitySigned{pub: &priv.PublicKey, sig: pss, wrong: v15}
	}
	switch shape {
	case "ecdsa-p256":
		return ecKey(elliptic.P256())
	case "ecdsa-p384":
		return ecKey(elliptic.P384())
	case "ecdsa-p521":
		return ecKey(elliptic.P521())
	case "ecdsa-p224":
		return ecKey(elliptic.P224())
	case "ed25519":
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return agilitySigned{pub: pub, sig: ed25519.Sign(priv, msg)}
	case "rsa-2048":
		return rsaKey(2048)
	case "rsa-1024":
		return rsaKey(1024)
	case "x25519":
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return agilitySigned{pub: priv.PublicKey()}
	}
	t.Fatalf("model names key shape %q the test cannot build", shape)
	return agilitySigned{}
}

// recordedAlgorithm is the id Verify passes to observeAlgorithm for v.
func recordedAlgorithm(v Verifier) string {
	switch v := v.(type) {
	case *ECDSAVerifier:
		return inferAlgorithm(v.pub, v.hash, "")
	case *ED25519Verifier:
		return inferAlgorithm(v.pub, 0, "")
	case *RSAVerifier:
		scheme := SchemeRSAPSS
		if v.pkcs1v15 {
			scheme = SchemeRSAPKCS1v15
		}
		return inferAlgorithm(v.pub, v.hash, scheme)
	case *X509Verifier:
		return recordedAlgorithm(v.verifier)
	}
	return ""
}

// checkRecorded verifies the expected signature with v and checks the id it
// records is want, both by the verifier's own state and by the process
// counter. A verifier checks exactly one scheme, so it must refuse the same
// key's signature under the other RSA padding.
func checkRecorded(t *testing.T, v Verifier, msg []byte, s agilitySigned, want string) {
	t.Helper()
	if s.wrong != nil {
		// A refusal must not be counted either: the counters are what observe
		// mode reports as verified. This test is not parallel, so no other
		// verification runs while it reads them.
		counted := AlgorithmVerifications()
		if err := v.Verify(bytes.NewReader(msg), s.wrong); err == nil {
			t.Fatalf("verifier for %s accepted the same key's signature under the other padding", want)
		}
		if after := AlgorithmVerifications(); !maps.Equal(counted, after) {
			t.Fatalf("verifier for %s refused the other padding but counted it as verified: %v -> %v", want, counted, after)
		}
	}
	// The scheme model knows no modulus floor; the RSA floor (#24608) is a
	// separate refusal. A below-floor key's signature is refused at the
	// default floor, and its scheme is then checked at the lowest floor.
	if pub, ok := s.pub.(*rsa.PublicKey); ok && pub.N.BitLen() < MinRSABits() {
		if err := v.Verify(bytes.NewReader(msg), s.sig); !errors.Is(err, ErrRSABelowFloor) {
			t.Fatalf("%d-bit key under %s: err = %v, want ErrRSABelowFloor", pub.N.BitLen(), want, err)
		}
		withRSAFloor(t, LowestMinRSABits)
	}
	before := AlgorithmVerifications()[InferredAlgorithmPrefix+want]
	if err := v.Verify(bytes.NewReader(msg), s.sig); err != nil {
		t.Fatalf("model accepts under %s; Verify: %v", want, err)
	}
	if got := recordedAlgorithm(v); got != InferredAlgorithmPrefix+want {
		t.Errorf("recorded %s, model %s", got, want)
	}
	if after := AlgorithmVerifications()[InferredAlgorithmPrefix+want]; after <= before {
		t.Errorf("Verify did not count %s (before %d, after %d)", want, before, after)
	}
}

type agilitySchemeVectors struct {
	Raw []struct {
		Key    string  `json:"key"`
		PKCS1  bool    `json:"pkcs1_header"`
		Scheme *string `json:"scheme"`
	} `json:"raw"`
	Cert []struct {
		Leaf   string  `json:"leaf"`
		Root   string  `json:"root"`
		Scheme *string `json:"scheme"`
	} `json:"cert"`
}

func TestFormalCryptoAgilityScheme(t *testing.T) {
	var v agilitySchemeVectors
	readCryptoAgilityVectors(t, cryptoAgilitySchemeVectors, &v)
	if len(v.Raw) == 0 || len(v.Cert) == 0 {
		t.Fatal("scheme vectors have an empty section")
	}
	msg := []byte("formal crypto-agility conformance")

	for _, c := range v.Raw {
		name := c.Key
		if c.PKCS1 {
			name += "/pkcs1-header"
		}
		t.Run("raw/"+name, func(t *testing.T) {
			s := agilityKey(t, c.Key, c.PKCS1, msg)
			der, err := x509.MarshalPKIXPublicKey(s.pub)
			if err != nil {
				t.Fatal(err)
			}
			block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
			if c.PKCS1 {
				block.Headers = map[string]string{SignatureSchemeHeader: SchemeRSAPKCS1v15}
			}
			ver, err := NewVerifierFromPEM(pem.EncodeToMemory(block))
			if c.Scheme == nil {
				if err == nil {
					t.Fatalf("model refuses; NewVerifierFromPEM built %T", ver)
				}
				return
			}
			if err != nil {
				t.Fatalf("model accepts under %s; NewVerifierFromPEM: %v", *c.Scheme, err)
			}
			checkRecorded(t, ver, msg, s, *c.Scheme)
		})
	}

	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "formal crypto-agility p-384 root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	for i, c := range v.Cert {
		t.Run("cert/"+c.Leaf, func(t *testing.T) {
			if c.Root != "ecdsa-p384" {
				t.Fatalf("model names root %q; the test builds a P-384 root", c.Root)
			}
			s := agilityKey(t, c.Leaf, false, msg)
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: "formal crypto-agility leaf " + c.Leaf},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			}
			leaf := agilityLeaf(t, leafTmpl, root, rootKey, s.pub)
			ver, err := NewX509Verifier(leaf, nil, []*x509.Certificate{root}, now)
			if c.Scheme == nil {
				// The refusal must be the key type itself: NewX509Verifier builds
				// its inner verifier from the leaf's key before any chain check,
				// so no other error may stand in for it.
				var unsupported ErrUnsupportedKeyType
				if !errors.As(err, &unsupported) {
					t.Fatalf("model refuses the leaf's key type; NewX509Verifier returned %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("model accepts under %s; NewX509Verifier: %v", *c.Scheme, err)
			}
			checkRecorded(t, ver, msg, s, *c.Scheme)
		})
	}
}

// agilityLeaf issues a leaf for pub under root and parses it as a caller
// would. crypto/x509 cannot issue a certificate for an X25519 key, though
// another CA can; agilityX25519Leaf builds one.
func agilityLeaf(t *testing.T, tmpl, root *x509.Certificate, rootKey crypto.Signer, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	if xk, ok := pub.(*ecdh.PublicKey); ok {
		return agilityX25519Leaf(t, tmpl, root, rootKey, xk)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, pub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

// agilityX25519Leaf issues a real, root-signed certificate for an X25519
// key, which crypto/x509 will not issue: it issues the leaf for a throwaway
// Ed25519 key, swaps in the X25519 SubjectPublicKeyInfo (both are 44 bytes,
// so every DER length is unchanged), re-signs the TBS with the root, and
// parses the result with x509.ParseCertificate, as a caller would.
func agilityX25519Leaf(t *testing.T, tmpl, root *x509.Certificate, rootKey crypto.Signer, xk *ecdh.PublicKey) *x509.Certificate {
	t.Helper()
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, root, edPub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	edLeaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	xSPKI, err := x509.MarshalPKIXPublicKey(xk)
	if err != nil {
		t.Fatal(err)
	}
	if len(xSPKI) != len(edLeaf.RawSubjectPublicKeyInfo) || bytes.Count(edLeaf.RawTBSCertificate, edLeaf.RawSubjectPublicKeyInfo) != 1 {
		t.Fatalf("cannot swap the key in place: X25519 SPKI %d bytes, Ed25519 SPKI %d bytes", len(xSPKI), len(edLeaf.RawSubjectPublicKeyInfo))
	}
	tbs := bytes.Replace(edLeaf.RawTBSCertificate, edLeaf.RawSubjectPublicKeyInfo, xSPKI, 1)
	digest := sha512.Sum384(tbs)
	sig, err := rootKey.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		t.Fatal(err)
	}
	var outer struct {
		TBS    asn1.RawValue
		SigAlg asn1.RawValue
		Sig    asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &outer); err != nil {
		t.Fatal(err)
	}
	outer.TBS = asn1.RawValue{FullBytes: tbs}
	outer.Sig = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
	xDER, err := asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(xDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate refused the X25519 leaf: %v", err)
	}
	// Measured: ParseCertificate accepts the leaf but leaves PublicKey nil
	// (an X25519 key is not a certificate key type in crypto/x509), so the
	// verifier is handed a nil key and must refuse that.
	if leaf.PublicKey != nil {
		t.Fatalf("crypto/x509 now parses an X25519 leaf key as %T: revisit this row", leaf.PublicKey)
	}
	if err := leaf.CheckSignatureFrom(root); err != nil {
		t.Fatalf("the X25519 leaf is not signed by the root: %v", err)
	}
	return leaf
}
