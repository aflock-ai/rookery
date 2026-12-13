package evidenceseal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Algorithm ids follow docs/design/planned/crypto-agility.md §3.1.
const (
	AlgECDSAP384SHA384 = "ecdsa-p384-sha384"
	AlgRSAPSSSHA384    = "rsa-pss-sha384"
	AlgMLDSA65         = "ml-dsa-65"
)

// MinRSABits is the RSA floor for a seal key (NSA 2026-12-02 stopgap reading).
const MinRSABits = 3072

// Signer signs a seal checkpoint or a countersign statement. P-384 and RSA
// hash the message with SHA-384; ML-DSA-65 signs the message itself (pure
// ML-DSA, empty context).
type Signer interface {
	Public() crypto.PublicKey
	Algorithm() string
	Sign(ctx context.Context, msg []byte) ([]byte, error)
}

// sealAlgorithms are the registry ids a seal or countersign key may sign under.
var sealAlgorithms = []string{AlgECDSAP384SHA384, AlgRSAPSSSHA384, AlgMLDSA65}

// KeyAlgorithm is the only place an algorithm is chosen, and it is chosen from
// the key through the algorithm registry (cryptoutil): the first seal id whose
// entry fits the key. P-256, P-521, Ed25519, RSA below 3072 bits and every
// ML-DSA parameter set but ML-DSA-65 are refused.
func KeyAlgorithm(pub crypto.PublicKey) (string, error) {
	for _, id := range sealAlgorithms {
		a, ok := cryptoutil.LookupAlgorithm(id)
		if !ok || !a.MatchKey(pub) {
			continue
		}
		if k, isRSA := pub.(*rsa.PublicKey); isRSA && k.N.BitLen() < MinRSABits {
			return "", fmt.Errorf("rsa key is %d bits, a seal key needs at least %d", k.N.BitLen(), MinRSABits)
		}
		return id, nil
	}
	return "", fmt.Errorf("key type %T is not allowed for a seal key (want P-384, RSA of at least %d bits, or ML-DSA-65)", pub, MinRSABits)
}

var pssOpts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA384}

// VerifySignature checks sig over msg with the DER (PKIX) public key. The
// algorithm is derived from the key, never read from the bundle, and the
// signature is checked by the registry's verifier for that id: SHA-384 then
// ECDSA (ASN.1) or RSASSA-PSS with a 48-byte salt, or pure ML-DSA-65 with the
// empty context.
func VerifySignature(pubDER, msg, sig []byte) error {
	pub, err := x509.ParsePKIXPublicKey(pubDER)
	if err != nil {
		return fmt.Errorf("parse seal public key: %w", err)
	}
	id, err := KeyAlgorithm(pub)
	if err != nil {
		return err
	}
	a, _ := cryptoutil.LookupAlgorithm(id)
	v, err := cryptoutil.NewVerifier(pub, cryptoutil.VerifyWithHash(a.Hash()))
	if err != nil {
		return fmt.Errorf("seal key: %w", err)
	}
	if err := v.Verify(bytes.NewReader(msg), sig); err != nil {
		return fmt.Errorf("seal signature does not verify: %w", err)
	}
	return nil
}

type fileSigner struct {
	key crypto.Signer
	alg string
}

// NewFileSigner loads a PKCS#8, SEC1 or PKCS#1 PEM private key. For tests and
// offline drills; a production seal uses a KMS signer (judge-api/pkg/evidenceseal).
func NewFileSigner(path string) (Signer, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // the operator names the key file; tests and drills only
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("%s: no PEM block", path)
	}
	var key any
	switch block.Type {
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	s, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: key type %T cannot sign", path, key)
	}
	alg, err := KeyAlgorithm(s.Public())
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &fileSigner{key: s, alg: alg}, nil
}

func (f *fileSigner) Public() crypto.PublicKey { return f.key.Public() }
func (f *fileSigner) Algorithm() string        { return f.alg }

func (f *fileSigner) Sign(_ context.Context, msg []byte) ([]byte, error) {
	if f.alg == AlgMLDSA65 {
		return f.key.Sign(rand.Reader, msg, crypto.Hash(0))
	}
	d := sha512.Sum384(msg)
	if f.alg == AlgRSAPSSSHA384 {
		return f.key.Sign(rand.Reader, d[:], pssOpts)
	}
	return f.key.Sign(rand.Reader, d[:], crypto.SHA384)
}
