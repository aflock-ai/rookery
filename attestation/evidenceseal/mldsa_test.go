// jade:ring local

package evidenceseal

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/algpolicy"
)

func mldsaKey(t *testing.T, p mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(p)
	if err != nil {
		t.Fatalf("crypto/mldsa unavailable in this build (GOFIPS140=v1.0.0?): %v", err)
	}
	return k
}

// #24806 names ML-DSA-65 and RSA-3072 countersign keys. An ML-DSA-65 key
// signs pure ML-DSA over the message itself with the empty context, and no
// other signature over it verifies.
func TestMLDSA65IsASealKeyAndSignsPureMLDSA(t *testing.T) {
	ctx := context.Background()
	k := mldsaKey(t, mldsa.MLDSA65())
	s, err := NewFileSigner(writeKeyFile(t, k))
	if err != nil {
		t.Fatalf("ML-DSA-65 file key refused: %v", err)
	}
	if s.Algorithm() != AlgMLDSA65 {
		t.Fatalf("alg %s want %s", s.Algorithm(), AlgMLDSA65)
	}
	msg := []byte("checkpoint")
	sig, err := s.Sign(ctx, msg)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := x509.MarshalPKIXPublicKey(s.Public())
	if err := VerifySignature(pub, msg, sig); err != nil {
		t.Fatalf("own signature refused: %v", err)
	}
	if err := mldsa.Verify(k.PublicKey(), msg, sig, nil); err != nil {
		t.Fatalf("signature is not pure ML-DSA over the message: %v", err)
	}
	if err := VerifySignature(pub, []byte("checkpoinT"), sig); err == nil {
		t.Fatal("signature over other bytes verified")
	}
	withCtx, _ := k.Sign(rand.Reader, msg, &mldsa.Options{Context: "other"})
	if err := VerifySignature(pub, msg, withCtx); err == nil {
		t.Fatal("signature under a non-empty context verified")
	}
	if _, err := NewFileSigner(writeKeyFile(t, mldsaKey(t, mldsa.MLDSA44()))); err == nil {
		t.Fatal("ML-DSA-44 key accepted")
	}
}

func TestCountersignatureUnderMLDSA65NamesItsAlgorithm(t *testing.T) {
	ctx := context.Background()
	s, err := NewFileSigner(writeKeyFile(t, mldsaKey(t, mldsa.MLDSA65())))
	if err != nil {
		t.Fatal(err)
	}
	spki, _ := x509.MarshalPKIXPublicKey(s.Public())
	pins := []string{KeySHA256(spki)}
	env := []byte(`{"envelope":1}`)
	rec, err := Countersign(ctx, s, env, csCreated, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cs, err := VerifyCountersignature(env, rec, pins)
	if err != nil {
		t.Fatalf("ML-DSA-65 countersignature refused: %v", err)
	}
	if cs.Key.Algorithm != "ml-dsa-65" || !cs.CreatedAt.Equal(csCreated) {
		t.Fatalf("verified %+v", cs)
	}
	cutoff := csCreated.Add(24 * time.Hour)
	p := algpolicy.Policy{RetireAfter: map[string]time.Time{"ecdsa-p256-sha256": cutoff}}
	p256 := algpolicy.Key{Algorithm: "ecdsa-p256-sha256"}
	if d := DecideWithCountersignatures(p, p256, cutoff.Add(time.Hour), env, []Countersignature{rec}, pins); !d.Accept {
		t.Fatalf("ML-DSA-65 record did not carry a retired P-256 signature: %s", d.Reason)
	}
}
