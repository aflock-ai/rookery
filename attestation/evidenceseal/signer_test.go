// jade:ring local

package evidenceseal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func writeKeyFile(t *testing.T, key crypto.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFileSignerAcceptsOnlyP384AndRSA3072Plus(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rsa2k, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsa3k, _ := rsa.GenerateKey(rand.Reader, 3072)
	cases := []struct {
		name string
		key  crypto.PrivateKey
		alg  string
	}{
		{"p256", p256, ""},
		{"p521", p521, ""},
		{"ed25519", ed, ""},
		{"rsa2048", rsa2k, ""},
		{"p384", p384, AlgECDSAP384SHA384},
		{"rsa3072", rsa3k, AlgRSAPSSSHA384},
	}
	for _, c := range cases {
		s, err := NewFileSigner(writeKeyFile(t, c.key))
		if c.alg == "" {
			if err == nil {
				t.Errorf("%s: accepted", c.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if s.Algorithm() != c.alg {
			t.Errorf("%s: alg %s want %s", c.name, s.Algorithm(), c.alg)
		}
		sig, err := s.Sign(context.Background(), []byte("checkpoint"))
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := x509.MarshalPKIXPublicKey(s.Public())
		if err := VerifySignature(pub, []byte("checkpoint"), sig); err != nil {
			t.Errorf("%s: own signature refused: %v", c.name, err)
		}
		if err := VerifySignature(pub, []byte("checkpoinT"), sig); err == nil {
			t.Errorf("%s: signature over other bytes verified", c.name)
		}
	}
}

func TestVerifySignatureRefusesWeakKeys(t *testing.T) {
	p256, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	d := sha512.Sum384([]byte("m"))
	sig, _ := ecdsa.SignASN1(rand.Reader, p256, d[:])
	pub, _ := x509.MarshalPKIXPublicKey(&p256.PublicKey)
	if err := VerifySignature(pub, []byte("m"), sig); err == nil {
		t.Fatal("P-256 signature verified")
	}
}
