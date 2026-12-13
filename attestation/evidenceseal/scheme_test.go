// jade:ring local

package evidenceseal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"testing"
)

// VerifySignature accepts exactly one scheme per key: SHA-384 then ECDSA
// (ASN.1) on P-384, SHA-384 then RSASSA-PSS with a 48-byte salt on RSA of at
// least 3072 bits, and pure ML-DSA-65 with the empty context. Every other
// signature a holder of an allowed key can make over the same message, and
// every signature by a key outside that set, is refused. Each row is a
// signature that is valid under its own scheme.
func TestVerifySignatureAcceptsOnlyTheSealScheme(t *testing.T) {
	msg := []byte("judge-evidence-seal/v1\n")
	d384, d256 := sha512.Sum384(msg), sha256.Sum256(msg)
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	rsa2k, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3k, _ := rsa.GenerateKey(rand.Reader, 3072)
	ml65, ml44 := mldsaKey(t, mldsa.MLDSA65()), mldsaKey(t, mldsa.MLDSA44())

	must := func(sig []byte, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return sig
	}
	pss := func(k *rsa.PrivateKey, h crypto.Hash, digest []byte, salt int) []byte {
		return must(rsa.SignPSS(rand.Reader, k, h, digest, &rsa.PSSOptions{SaltLength: salt, Hash: h}))
	}
	cases := []struct {
		name string
		pub  crypto.PublicKey
		sig  []byte
		ok   bool
	}{
		{"p384 sha384", &p384.PublicKey, must(ecdsa.SignASN1(rand.Reader, p384, d384[:])), true},
		{"rsa3072 pss sha384 salt 48", &rsa3k.PublicKey, pss(rsa3k, crypto.SHA384, d384[:], rsa.PSSSaltLengthEqualsHash), true},
		{"ml-dsa-65 pure, empty context", ml65.PublicKey(), must(ml65.Sign(rand.Reader, msg, &mldsa.Options{})), true},

		{"p384 over sha256", &p384.PublicKey, must(ecdsa.SignASN1(rand.Reader, p384, d256[:])), false},
		{"rsa3072 pss sha256", &rsa3k.PublicKey, pss(rsa3k, crypto.SHA256, d256[:], rsa.PSSSaltLengthEqualsHash), false},
		{"rsa3072 pss sha384 max salt", &rsa3k.PublicKey, pss(rsa3k, crypto.SHA384, d384[:], rsa.PSSSaltLengthAuto), false},
		{"rsa3072 pkcs1v15 sha384", &rsa3k.PublicKey, must(rsa.SignPKCS1v15(rand.Reader, rsa3k, crypto.SHA384, d384[:])), false},
		{"ml-dsa-65 under a context", ml65.PublicKey(), must(ml65.Sign(rand.Reader, msg, &mldsa.Options{Context: "x"})), false},

		{"p256 sha384", &p256.PublicKey, must(ecdsa.SignASN1(rand.Reader, p256, d384[:])), false},
		{"p521 sha384", &p521.PublicKey, must(ecdsa.SignASN1(rand.Reader, p521, d384[:])), false},
		{"ed25519", edPub, ed25519.Sign(edPriv, msg), false},
		{"rsa2048 pss sha384", &rsa2k.PublicKey, pss(rsa2k, crypto.SHA384, d384[:], rsa.PSSSaltLengthEqualsHash), false},
		{"ml-dsa-44 pure", ml44.PublicKey(), must(ml44.Sign(rand.Reader, msg, &mldsa.Options{})), false},
	}
	for _, c := range cases {
		der, err := x509.MarshalPKIXPublicKey(c.pub)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := VerifySignature(der, msg, c.sig); (err == nil) != c.ok {
			t.Errorf("%s: verify err=%v, want accepted=%v", c.name, err, c.ok)
		}
	}
}
