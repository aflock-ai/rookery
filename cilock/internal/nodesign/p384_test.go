// jade:ring local

package nodesign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/sha512"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
)

// A P-384 node key signs SHA-384 digests only, and its DSSE envelope verifies
// under the verifier the node evidence checks use (nodeevidence.NodeKeyHash,
// alps2-contract A16), not under a SHA-256 one.
func TestP384NodeKeySignsSHA384AndItsEnvelopeVerifiesAsTheVerifierReadsIt(t *testing.T) {
	tpm := openSWTPM(t)
	srk, err := nodetpm.CreateSRK(tpm)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, err := nodetpm.SigningKeyTemplateFor(nodeevidence.NodeKeyECDSAP384)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := nodetpm.CreateKey(tpm, srk, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	key, err := nodetpm.Load(tpm, srk, blob)
	nodetpm.Flush(tpm, srk)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewCryptoSigner(tpm, key)
	if err != nil {
		t.Fatal(err)
	}
	pub := s.Public().(*ecdsa.PublicKey)
	if pub.Curve != elliptic.P384() || s.HashFunc() != crypto.SHA384 {
		t.Fatalf("curve %s hash %v", pub.Curve.Params().Name, s.HashFunc())
	}
	d := sha512.Sum384([]byte("payload"))
	sig, err := s.Sign(nil, d[:], crypto.SHA384)
	if err != nil || !ecdsa.VerifyASN1(pub, d[:], sig) {
		t.Fatalf("SHA-384 signature: %v", err)
	}
	d256 := sha256.Sum256([]byte("payload"))
	if _, err := s.Sign(nil, d256[:], crypto.SHA256); err == nil {
		t.Fatal("a P-384 node key signed a SHA-256 digest")
	}

	ts := timestamp.FakeTimestamper{T: time.Unix(1_760_000_000, 0).UTC()}
	env, err := SignEnvelope(context.Background(), "application/vnd.in-toto+json", strings.NewReader(`{"x":1}`), s, ts)
	if err != nil {
		t.Fatal(err)
	}
	ver := cryptoutil.NewECDSAVerifier(pub, nodeevidence.NodeKeyHash(pub))
	if _, err := env.Verify(dsse.VerifyWithVerifiers(ver), dsse.VerifyWithTimestampVerifiers(ts)); err != nil {
		t.Fatalf("the P-384 envelope does not verify over SHA-384: %v", err)
	}
	if _, err := env.Verify(dsse.VerifyWithVerifiers(cryptoutil.NewECDSAVerifier(pub, crypto.SHA256)), dsse.VerifyWithTimestampVerifiers(ts)); err == nil {
		t.Fatal("the P-384 envelope verified over SHA-256")
	}
}
