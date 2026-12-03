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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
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

// agilityKey makes a key of a model shape and a signature over msg under the
// scheme the model expects for it.
func agilityKey(t *testing.T, shape string, pkcs1 bool, msg []byte) (crypto.PublicKey, []byte) {
	t.Helper()
	digest := func() []byte {
		d, err := Digest(bytes.NewReader(msg), crypto.SHA256)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	ecKey := func(c elliptic.Curve) (crypto.PublicKey, []byte) {
		priv, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := NewECDSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(msg))
		if err != nil {
			t.Fatal(err)
		}
		return &priv.PublicKey, sig
	}
	rsaKey := func(bits int) (crypto.PublicKey, []byte) {
		priv, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		var sig []byte
		if pkcs1 {
			sig, err = rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest())
		} else {
			sig, err = NewRSASigner(priv, crypto.SHA256).Sign(bytes.NewReader(msg))
		}
		if err != nil {
			t.Fatal(err)
		}
		return &priv.PublicKey, sig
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
		return pub, ed25519.Sign(priv, msg)
	case "rsa-2048":
		return rsaKey(2048)
	case "rsa-1024":
		return rsaKey(1024)
	case "x25519":
		priv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return priv.PublicKey(), nil
	}
	t.Fatalf("model names key shape %q the test cannot build", shape)
	return nil, nil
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

// checkRecorded verifies sig with v and checks the id it records is want,
// both by the verifier's own state and by the process counter.
func checkRecorded(t *testing.T, v Verifier, msg, sig []byte, want string) {
	t.Helper()
	before := AlgorithmVerifications()[InferredAlgorithmPrefix+want]
	if err := v.Verify(bytes.NewReader(msg), sig); err != nil {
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
			pub, sig := agilityKey(t, c.Key, c.PKCS1, msg)
			der, err := x509.MarshalPKIXPublicKey(pub)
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
			checkRecorded(t, ver, msg, sig, *c.Scheme)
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
			pub, sig := agilityKey(t, c.Leaf, false, msg)
			leafTmpl := &x509.Certificate{
				SerialNumber: big.NewInt(int64(100 + i)), Subject: pkix.Name{CommonName: "formal crypto-agility leaf " + c.Leaf},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, root, pub, rootKey)
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := x509.ParseCertificate(leafDER)
			if err != nil {
				t.Fatal(err)
			}
			ver, err := NewX509Verifier(leaf, nil, []*x509.Certificate{root}, now)
			if c.Scheme == nil {
				if err == nil {
					t.Fatalf("model refuses; NewX509Verifier built a verifier")
				}
				return
			}
			if err != nil {
				t.Fatalf("model accepts under %s; NewX509Verifier: %v", *c.Scheme, err)
			}
			checkRecorded(t, ver, msg, sig, *c.Scheme)
		})
	}
}
