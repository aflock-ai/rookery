// jade:ring local

package nodetpm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/swtpmtest"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// openTestTPM opens NODETPM_DEVICE if set, else a fresh swtpm over TCP.
// swtpmtest.Binary: NODETPM_REQUIRE_SWTPM=1 makes a missing swtpm fail, not skip.
func openTestTPM(t *testing.T) transport.TPM {
	t.Helper()
	if dev := os.Getenv("NODETPM_DEVICE"); dev != "" {
		tpm := must(OpenDevice(dev))(t)
		t.Cleanup(func() { _ = tpm.Close() })
		return tpm
	}
	return swtpmtest.Open(t, swtpmtest.Binary(t))
}

// node holds the EK, AK and key. swtpm has no resource manager and three object
// slots, so the SRK is flushed after loading and the EK comes last.
type node struct{ ek, ak, key *Object }

func newNode(t *testing.T, tpm transport.TPM) *node {
	t.Helper()
	srk := must(CreateSRK(tpm))(t)
	akBlob := must(CreateKey(tpm, srk, AKTemplate()))(t)
	keyBlob := must(CreateKey(tpm, srk, SigningKeyTemplate()))(t)
	n := &node{ak: must(Load(tpm, srk, akBlob))(t), key: must(Load(tpm, srk, keyBlob))(t)}
	Flush(tpm, srk)
	n.ek = must(CreateEK(tpm, nodeevidence.EKKeyRSA2048))(t)
	return n
}

// makeCredential is the server half (lane D2), in software from public data.
func makeCredential(t *testing.T, ek tpm2.TPMTPublic, name tpm2.TPM2BName, secret []byte) (blob, seed []byte) {
	t.Helper()
	encKey := must(tpm2.ImportEncapsulationKey(&ek))(t)
	blob, seed, err := tpm2.CreateCredential(rand.Reader, encKey, name.Buffer, secret)
	if err != nil {
		t.Fatal(err)
	}
	return blob, seed
}

func TestEKIsDeterministicAndRSA2048(t *testing.T) {
	tpm := openTestTPM(t)
	a := must(CreateEK(tpm, nodeevidence.EKKeyRSA2048))(t)
	Flush(tpm, a)
	b := must(CreateEK(tpm, nodeevidence.EKKeyRSA2048))(t)
	ha, hb := must(SPKISHA256(a.Public))(t), must(SPKISHA256(b.Public))(t)
	if ha != hb || len(ha) != 64 || a.Public.Type != tpm2.TPMAlgRSA {
		t.Fatalf("EK not a stable RSA key: %q vs %q, type %v", ha, hb, a.Public.Type)
	}
	if want := os.Getenv("NODETPM_EXPECT_EK_SHA256"); want != "" && ha != want {
		t.Fatalf("EK SPKI sha256 %s, want %s", ha, want)
	}
}

func TestKeyAttributes(t *testing.T) {
	n := newNode(t, openTestTPM(t))
	for name, o := range map[string]*Object{"ak": n.ak, "signing key": n.key} {
		a := o.Public.ObjectAttributes
		if !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin || !a.NoDA || !a.SignEncrypt || a.Decrypt ||
			a.Restricted != (o == n.ak) {
			t.Errorf("%s: wrong attributes %+v", name, a)
		}
	}
}

func TestActivateCredentialReleasesSecretOnlyForTheAK(t *testing.T) {
	tpm := openTestTPM(t)
	n := newNode(t, tpm)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)

	blob, seed := makeCredential(t, n.ek.Public, n.ak.Name, secret)
	if got := must(ActivateCredential(tpm, n.ak, n.ek, blob, seed))(t); !bytes.Equal(got, secret) {
		t.Fatalf("activated %x, want %x", got, secret)
	}
	// Made for another object's Name: the server binds the secret to the AK.
	blob, seed = makeCredential(t, n.ek.Public, n.key.Name, secret)
	if _, err := ActivateCredential(tpm, n.ak, n.ek, blob, seed); err == nil {
		t.Fatal("credential for the signing key's Name activated against the AK")
	}
	// Encrypted to a different key than this TPM's EK.
	Flush(tpm, n.key)
	other := must(createPrimary(tpm, tpm2.TPMRHOwner, tpm2.RSASRKTemplate))(t)
	blob, seed = makeCredential(t, other.Public, n.ak.Name, secret)
	if _, err := ActivateCredential(tpm, n.ak, n.ek, blob, seed); err == nil {
		t.Fatal("credential sealed to a different key activated with the EK")
	}
}

// verifyCertify is lane D2's offline check: magic, type, nonce, Name, AK signature.
func verifyCertify(akPub, keyPub tpm2.TPMTPublic, nonce, attest, sig []byte) error {
	a, err := tpm2.Unmarshal[tpm2.TPMSAttest](attest) // checks magic == TPM_GENERATED_VALUE
	if err != nil {
		return err
	}
	info, err := a.Attested.Certify()
	if err != nil || a.Type != tpm2.TPMSTAttestCertify {
		return fmt.Errorf("not a certify attestation: %v", err)
	}
	want, err := tpm2.ObjectName(&keyPub)
	if err != nil {
		return err
	}
	if !bytes.Equal(a.ExtraData.Buffer, nonce) || !bytes.Equal(info.Name.Buffer, want.Buffer) {
		return fmt.Errorf("nonce or certified name mismatch")
	}
	s, err := tpm2.Unmarshal[tpm2.TPMTSignature](sig)
	if err != nil {
		return err
	}
	der, err := ECDSASignatureDER(*s)
	if err != nil {
		return err
	}
	pub, err := tpm2.Pub(akPub)
	if err != nil {
		return err
	}
	if d := sha256.Sum256(attest); !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), d[:], der) {
		return fmt.Errorf("AK signature over TPMS_ATTEST does not verify")
	}
	return nil
}

func TestCertifyBindsKeyNameAndNonce(t *testing.T) {
	tpm := openTestTPM(t)
	n := newNode(t, tpm)
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	attest, sig, err := Certify(tpm, n.key, n.ak, nonce)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyCertify(n.ak.Public, n.key.Public, nonce, attest, sig); err != nil {
		t.Fatalf("valid certify rejected: %v", err)
	}
	flip := func(b []byte, i int) []byte { c := append([]byte(nil), b...); c[i] ^= 1; return c }
	for name, bad := range map[string]error{
		"other nonce":     verifyCertify(n.ak.Public, n.key.Public, flip(nonce, 0), attest, sig),
		"other key":       verifyCertify(n.ak.Public, n.ak.Public, nonce, attest, sig),
		"tampered attest": verifyCertify(n.ak.Public, n.key.Public, nonce, flip(attest, len(attest)-1), sig),
		"wrong verifier":  verifyCertify(n.key.Public, n.key.Public, nonce, attest, sig),
	} {
		if bad == nil {
			t.Errorf("certify accepted with %s", name)
		}
	}
}

func TestSignProducesVerifiableDERAndRejectsBadDigest(t *testing.T) {
	tpm := openTestTPM(t)
	n := newNode(t, tpm)
	d := sha256.Sum256([]byte("dsse pae bytes"))
	sig := must(Sign(tpm, n.key, d[:]))(t)
	if !ecdsa.VerifyASN1(must(tpm2.Pub(n.key.Public))(t).(*ecdsa.PublicKey), d[:], sig) {
		t.Fatal("TPM signature does not verify")
	}
	for _, l := range []int{0, 20, 33, 64} {
		if _, err := Sign(tpm, n.key, make([]byte, l)); err == nil {
			t.Errorf("signed a %d-byte digest", l)
		}
	}
	// The restricted AK refuses a caller-chosen digest, which is why the node
	// needs a separate unrestricted key.
	if _, err := Sign(tpm, n.ak, d[:]); err == nil {
		t.Fatal("restricted AK signed an external digest")
	}
}

func TestBlobDoesNotLoadOnAnotherTPM(t *testing.T) {
	if os.Getenv("NODETPM_DEVICE") != "" {
		t.Skip("needs two TPMs")
	}
	tpmA, tpmB := openTestTPM(t), openTestTPM(t)
	blob := must(CreateKey(tpmA, must(CreateSRK(tpmA))(t), SigningKeyTemplate()))(t)
	if _, err := Load(tpmB, must(CreateSRK(tpmB))(t), blob); err == nil {
		t.Fatal("a key blob from one TPM loaded on another")
	}
}

// simulatorOnly skips a test that writes to the TPM's NV storage. These tests
// define EK certificate indexes as a manufacturer would and never undefine
// them, which a throwaway swtpm does not mind and a real TPM keeps for good:
// run with NODETPM_DEVICE on 2026-12-07 they left fake EK certificates in a
// Windows host's NV that every later SelectEK then read as the TPM's own, and
// two tests also changed its dictionary-attack parameters and owner password.
func simulatorOnly(t *testing.T) {
	t.Helper()
	if os.Getenv("NODETPM_DEVICE") != "" {
		t.Skip("changes TPM state that stays behind (NV, lockout, owner password): simulator only, never a real TPM")
	}
}
