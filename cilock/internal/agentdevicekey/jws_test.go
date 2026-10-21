// jade:ring local
package agentdevicekey

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"strings"
	"testing"
)

// verifyCompact is the platform's check, written out independently: exactly
// alg and typ in the header, and a raw r||s ES256 signature over the signing
// input.
func verifyCompact(t *testing.T, pub *ecdsa.PublicKey, compact, typ string) []byte {
	t.Helper()
	parts := strings.Split(compact, ".")
	if len(parts) != 3 {
		t.Fatalf("not compact: %q", compact)
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	var header map[string]string
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		t.Fatal(err)
	}
	if len(header) != 2 || header["alg"] != "ES256" || header["typ"] != typ {
		t.Fatalf("header %v: the platform admits exactly alg ES256 and typ %q", header, typ)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		t.Fatalf("signature is %d bytes, want the 64-byte r||s", len(sig))
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(pub, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
		t.Fatal("the JWS does not verify under the key")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestSignCompactES256WithASoftwareKey(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Many signatures, so a short r or s (leading zero bytes) is exercised:
	// the raw form must pad each half to 32 bytes.
	for i := 0; i < 64; i++ {
		jws, err := SignCompactES256(k, "cilock-agent-enroll+jws", []byte(`{"n":1}`))
		if err != nil {
			t.Fatal(err)
		}
		if got := verifyCompact(t, &k.PublicKey, jws, "cilock-agent-enroll+jws"); string(got) != `{"n":1}` {
			t.Fatalf("payload %q", got)
		}
	}
}

func TestSignCompactES256WithTheTPMKey(t *testing.T) {
	tpm := openSWTPM(t)
	dir := t.TempDir()
	if _, err := Generate(tpm, dir); err != nil {
		t.Fatal(err)
	}
	k, err := Open(tpm, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Close()
	jws, err := SignCompactES256(k, "cilock-agent-enroll+jws", []byte(`{"a":"b"}`))
	if err != nil {
		t.Fatal(err)
	}
	verifyCompact(t, k.Public().(*ecdsa.PublicKey), jws, "cilock-agent-enroll+jws")
}

type badSigner struct {
	pub crypto.PublicKey
	sig []byte
}

func (b badSigner) Public() crypto.PublicKey                                  { return b.pub }
func (b badSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) { return b.sig, nil }

func TestSignCompactES256RefusesWhatIsNotAP256Signature(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignCompactES256(badSigner{pub: &k.PublicKey, sig: []byte("not der")}, "t", nil); err == nil {
		t.Fatal("a non-DER signature became a JWS")
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignCompactES256(p384, "t", nil); err == nil {
		t.Fatal("a P-384 key signed an ES256 JWS")
	}
}
