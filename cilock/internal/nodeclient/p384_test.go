// jade:ring local

package nodeclient

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
)

// The client accepts a receipt from a P-384 node key signed over SHA-384 and
// refuses the same key's receipt signed over SHA-256 (alps2-contract A16: the
// key picks the hash). A P-521 node key is refused outright.
func TestCheckSignatureFollowsTheNodeKeysCurve(t *testing.T) {
	signed := func(k *ecdsa.PrivateKey, h crypto.Hash) ([]byte, string, intoto.Statement) {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(der)
		pred, _ := json.Marshal(nodeevidence.LaunchBoundary{})
		st, err := intoto.NewStatement(nodeevidence.BoundaryPredicateType, pred,
			map[string]cryptoutil.DigestSet{nodeevidence.SubjectNodeKey: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hex.EncodeToString(sum[:])}})
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(st)
		env, err := dsse.Sign(intoto.PayloadType, bytes.NewReader(body), dsse.SignWithSigners(cryptoutil.NewECDSASigner(k, h)))
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		return raw, base64.StdEncoding.EncodeToString(der), st
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if env, key, st := signed(p384, crypto.SHA384); checkSignature(env, key, st) != nil {
		t.Fatalf("a P-384 receipt over SHA-384: %v", checkSignature(env, key, st))
	}
	if env, key, st := signed(p384, crypto.SHA256); checkSignature(env, key, st) == nil {
		t.Fatal("a P-384 receipt over SHA-256 was accepted")
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if env, key, st := signed(p521, crypto.SHA512); checkSignature(env, key, st) == nil {
		t.Fatal("a P-521 receipt was accepted")
	}
}
