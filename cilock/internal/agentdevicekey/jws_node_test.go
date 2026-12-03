// jade:ring local
package agentdevicekey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"testing"
)

// SignCompactNode signs a P-256 node key's proof exactly as SignCompactES256
// does, and a P-384 node key's as ES384: header {alg: ES384, typ}, a 96-byte
// r||s over SHA-384 of the signing input (RFC 7518 §3.4), the form the
// platform's node doors take from a P-384 key (alps2-contract A16).
func TestSignCompactNodeES384ForAP384Key(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	out, err := SignCompactNode(p256, "node+jwt", []byte(`{"a":1}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := verifyCompact(t, &p256.PublicKey, out, "node+jwt"); string(got) != `{"a":1}` {
		t.Fatalf("payload %s", got)
	}

	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 64; i++ { // a short r or s must still be padded to 48 bytes
		out, err := SignCompactNode(p384, "node+jwt", []byte(`{"a":1}`))
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(out, ".")
		raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
		var header map[string]string
		if err := json.Unmarshal(raw, &header); err != nil || len(header) != 2 || header["alg"] != "ES384" || header["typ"] != "node+jwt" {
			t.Fatalf("header %s", raw)
		}
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(sig) != 96 {
			t.Fatalf("signature is %d bytes, want the 96-byte r||s", len(sig))
		}
		d := sha512.Sum384([]byte(parts[0] + "." + parts[1]))
		if !ecdsa.Verify(&p384.PublicKey, d[:], new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])) {
			t.Fatal("the ES384 JWS does not verify")
		}
	}

	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignCompactNode(p521, "node+jwt", nil); err == nil {
		t.Fatal("signed a node proof with a P-521 key")
	}
}
