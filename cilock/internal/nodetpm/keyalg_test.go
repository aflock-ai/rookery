// jade:ring local

package nodetpm

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"testing"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/google/go-tpm/tpm2"
)

// newNodeOn is newNode with the AK and signing key made for alg.
func newNodeOn(t *testing.T, alg string) *node {
	t.Helper()
	tpm := openTestTPM(t)
	srk := must(CreateSRK(tpm))(t)
	akBlob := must(CreateKey(tpm, srk, must(AKTemplateFor(alg))(t)))(t)
	keyBlob := must(CreateKey(tpm, srk, must(SigningKeyTemplateFor(alg))(t)))(t)
	n := &node{ak: must(Load(tpm, srk, akBlob))(t), key: must(Load(tpm, srk, keyBlob))(t)}
	Flush(tpm, srk)
	n.ek = must(CreateEK(tpm, nodeevidence.EKKeyRSA2048))(t)
	return n
}

// swtpm lists NIST P-384, so the preferred algorithm there is ecdsa-p384; the
// TPM's own curve list is what decides.
func TestPreferredKeyAlgorithmIsP384WhereTheTPMListsIt(t *testing.T) {
	tpm := openTestTPM(t)
	curves := must(ECCCurves(tpm))(t)
	if !containsCurve(curves, tpm2.TPMECCNistP256) || !containsCurve(curves, tpm2.TPMECCNistP384) {
		t.Fatalf("swtpm reports %v, want P-256 and P-384 among them", curves)
	}
	if got := must(PreferredKeyAlgorithm(tpm))(t); got != nodeevidence.NodeKeyECDSAP384 {
		t.Fatalf("preferred %q, want %q", got, nodeevidence.NodeKeyECDSAP384)
	}
	for curves, want := range map[string]string{
		"p256 only":  nodeevidence.NodeKeyECDSAP256,
		"p384 only":  nodeevidence.NodeKeyECDSAP384,
		"both":       nodeevidence.NodeKeyECDSAP384,
		"neither":    nodeevidence.NodeKeyECDSAP256,
		"bn and sm2": nodeevidence.NodeKeyECDSAP256,
	} {
		list := map[string][]tpm2.TPMECCCurve{
			"p256 only": {tpm2.TPMECCNistP256}, "p384 only": {tpm2.TPMECCNistP384},
			"both": {tpm2.TPMECCNistP256, tpm2.TPMECCNistP384}, "neither": nil,
			"bn and sm2": {tpm2.TPMECCBNP256, tpm2.TPMECCSM2P256},
		}[curves]
		if got := preferredFrom(list); got != want {
			t.Errorf("%s: preferred %q, want %q", curves, got, want)
		}
	}
}

// A P-384 AK and signing key made in a TPM: P-384, SHA-384 as name algorithm
// and as ECDSA hash, the node attributes; the AK certifies the key over
// SHA-384 and the key signs a SHA-384 digest a software verifier accepts.
func TestP384KeysCertifyAndSignOverSHA384(t *testing.T) {
	n := newNodeOn(t, nodeevidence.NodeKeyECDSAP384)
	for name, o := range map[string]*Object{"ak": n.ak, "signing key": n.key} {
		ecc := must(o.Public.Parameters.ECCDetail())(t)
		s := must(ecc.Scheme.Details.ECDSA())(t)
		if ecc.CurveID != tpm2.TPMECCNistP384 || o.Public.NameAlg != tpm2.TPMAlgSHA384 || s.HashAlg != tpm2.TPMAlgSHA384 {
			t.Errorf("%s: curve %v nameAlg %v hash %v", name, ecc.CurveID, o.Public.NameAlg, s.HashAlg)
		}
		if got := must(KeyAlgorithm(o.Public))(t); got != nodeevidence.NodeKeyECDSAP384 {
			t.Errorf("%s: algorithm %q", name, got)
		}
	}
}

func TestP384SignAndCertifyOnOneTPM(t *testing.T) {
	tpm := openTestTPM(t)
	srk := must(CreateSRK(tpm))(t)
	akBlob := must(CreateKey(tpm, srk, must(AKTemplateFor(nodeevidence.NodeKeyECDSAP384))(t)))(t)
	keyBlob := must(CreateKey(tpm, srk, must(SigningKeyTemplateFor(nodeevidence.NodeKeyECDSAP384))(t)))(t)
	ak, key := must(Load(tpm, srk, akBlob))(t), must(Load(tpm, srk, keyBlob))(t)
	Flush(tpm, srk)

	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	attest, sig := must2(Certify(tpm, key, ak, nonce))(t)
	s := must(tpm2.Unmarshal[tpm2.TPMTSignature](sig))(t)
	ecc := must(s.Signature.ECDSA())(t)
	if ecc.Hash != tpm2.TPMAlgSHA384 {
		t.Fatalf("certify signed over %v, want SHA-384", ecc.Hash)
	}
	der := must(ECDSASignatureDER(*s))(t)
	akPub := must(tpm2.Pub(ak.Public))(t).(*ecdsa.PublicKey)
	if d := sha512.Sum384(attest); akPub.Curve != elliptic.P384() || !ecdsa.VerifyASN1(akPub, d[:], der) {
		t.Fatal("the P-384 AK's certify does not verify over SHA-384")
	}

	d := sha512.Sum384([]byte("dsse pae bytes"))
	keyPub := must(tpm2.Pub(key.Public))(t).(*ecdsa.PublicKey)
	if sig := must(Sign(tpm, key, d[:]))(t); !ecdsa.VerifyASN1(keyPub, d[:], sig) {
		t.Fatal("the P-384 key's signature does not verify over SHA-384")
	}
	// A P-384 key signs a 48-byte digest only; a P-256 key a 32-byte one.
	d256 := sha256.Sum256([]byte("x"))
	for _, l := range [][]byte{d256[:], make([]byte, 64), nil} {
		if _, err := Sign(tpm, key, l); err == nil {
			t.Errorf("the P-384 key signed a %d-byte digest", len(l))
		}
	}
	if h := must(KeyHashFor(key.Public))(t); h != crypto.SHA384 {
		t.Fatalf("KeyHashFor the P-384 key is %v", h)
	}
}

// Every algorithm outside the two is refused by name.
func TestTemplatesForAnUnknownAlgorithmAreRefused(t *testing.T) {
	for _, alg := range []string{"", "ecdsa-p521", "ECDSA-P384", "rsa-2048", "ed25519"} {
		if _, err := AKTemplateFor(alg); err == nil {
			t.Errorf("AK template for %q", alg)
		}
		if _, err := SigningKeyTemplateFor(alg); err == nil {
			t.Errorf("signing key template for %q", alg)
		}
	}
	// The P-256 templates are exactly the ones made before P-384 existed, so a
	// stored blob's public area still matches what KeyAlgorithm reads. The
	// digests are of the marshalled templates keyTemplate made at 8dde7dcca1,
	// computed from that commit's code, not from this one's.
	for name, c := range map[string]struct {
		tmpl []tpm2.TPMTPublic
		want string
	}{
		"ak":          {[]tpm2.TPMTPublic{AKTemplate(), must(AKTemplateFor(nodeevidence.NodeKeyECDSAP256))(t)}, "de15b4e9ae0e65b0a921a2b997aebf6ae6aab464e4d07720ab16e2663c741e58"},
		"signing key": {[]tpm2.TPMTPublic{SigningKeyTemplate(), must(SigningKeyTemplateFor(nodeevidence.NodeKeyECDSAP256))(t)}, "d7f5d73fd9e388b8beb9d85035e99902c0b5d73dba1f174e3991a27402f8457b"},
	} {
		for _, p := range c.tmpl {
			if sum := sha256.Sum256(tpm2.Marshal(p)); hex.EncodeToString(sum[:]) != c.want {
				t.Fatalf("the P-256 %s template changed: %x", name, sum)
			}
		}
	}
}

func must2[A, B any](a A, b B, err error) func(*testing.T) (A, B) {
	return func(t *testing.T) (A, B) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
}
