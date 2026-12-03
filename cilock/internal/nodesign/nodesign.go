// Package nodesign signs with the ALPS 2 node key held in the TPM: a
// crypto.Signer, a cryptoutil.Signer for DSSE, and an envelope helper that
// timestamps the signature with the platform TSA (plan alps2-linux-v5.md §7.2
// B3). The private key never leaves the TPM; every signature is a TPM2_Sign.
package nodesign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sync"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/dsse"
	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// CryptoSigner is a crypto.Signer over a loaded, unrestricted TPM ECDSA
// P-256 or P-384 key. It signs digests of the key's own scheme hash only
// (SHA-256 or SHA-384, HashFunc). A TPM transport carries one
// command at a time, so signing is serialised.
type CryptoSigner struct {
	mu   sync.Mutex
	tpm  transport.TPM
	key  *nodetpm.Object
	pub  *ecdsa.PublicKey
	hash crypto.Hash
}

// NewCryptoSigner refuses a key that is restricted, not a signing key, or
// whose private part could have existed outside this TPM: such a key is not
// the node key the registration certified.
func NewCryptoSigner(tpm transport.TPM, key *nodetpm.Object) (*CryptoSigner, error) {
	a := key.Public.ObjectAttributes
	if a.Restricted || !a.SignEncrypt || !a.FixedTPM || !a.FixedParent || !a.SensitiveDataOrigin {
		return nil, errors.New("nodesign: key must be an unrestricted fixedTPM, fixedParent, sensitiveDataOrigin signing key")
	}
	k, err := tpm2.Pub(key.Public)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("nodesign: key is not ECDSA")
	}
	h, err := nodetpm.KeyHashFor(key.Public)
	if err != nil {
		return nil, fmt.Errorf("nodesign: %w", err)
	}
	return &CryptoSigner{tpm: tpm, key: key, pub: pub, hash: h}, nil
}

// Public returns the node key's public half.
func (s *CryptoSigner) Public() crypto.PublicKey { return s.pub }

// HashFunc is the hash this key signs over: SHA-384 for P-384, SHA-256 for
// P-256.
func (s *CryptoSigner) HashFunc() crypto.Hash { return s.hash }

// Sign signs a digest of HashFunc and returns an ASN.1 DER ECDSA signature.
// rand is unused: the TPM supplies the nonce.
func (s *CryptoSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != s.hash {
		return nil, fmt.Errorf("nodesign: this key signs %v digests only", s.hash)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return nodetpm.Sign(s.tpm, s.key, digest)
}

// DSSESigner adapts CryptoSigner to cryptoutil.Signer, which signs a message
// (the DSSE PAE) rather than a digest.
type DSSESigner struct{ CS *CryptoSigner }

// KeyID is the same identifier cryptoutil gives the equivalent software key.
func (d DSSESigner) KeyID() (string, error) {
	return cryptoutil.GeneratePublicKeyID(d.CS.pub, crypto.SHA256)
}

// Sign hashes r with the key's hash and signs the digest in the TPM.
func (d DSSESigner) Sign(r io.Reader) ([]byte, error) {
	h := d.CS.hash.New()
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return d.CS.Sign(nil, h.Sum(nil), d.CS.hash)
}

// Verifier returns a software verifier for the node public key.
func (d DSSESigner) Verifier() (cryptoutil.Verifier, error) {
	return cryptoutil.NewECDSAVerifier(d.CS.pub, d.CS.hash), nil
}

// PlatformTimestamper is the RFC 3161 timestamper for the platform TSA that
// discovery advertises. It refuses an empty or non-https URL: a node receipt
// without a trusted time is not one the verifier will credit, so it is better
// to fail here than to sign an envelope that later fails verification.
func PlatformTimestamper(tsaURL string) (timestamp.Timestamper, error) {
	u, err := url.Parse(tsaURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("nodesign: platform TSA URL %q must be an https URL", tsaURL)
	}
	return timestamp.NewTimestamper(timestamp.TimestampWithUrl(tsaURL)), nil
}

// SignEnvelope signs body as a DSSE envelope with the node key and requires a
// timestamp on the signature from ts.
func SignEnvelope(ctx context.Context, payloadType string, body io.Reader, s *CryptoSigner, ts timestamp.Timestamper) (dsse.Envelope, error) {
	return SignEnvelopeWith(ctx, payloadType, body, DSSESigner{CS: s}, ts)
}

// SignEnvelopeWith is SignEnvelope for any DSSE signer: exactly one
// signature, and it must carry a timestamp from ts.
func SignEnvelopeWith(ctx context.Context, payloadType string, body io.Reader, s cryptoutil.Signer, ts timestamp.Timestamper) (dsse.Envelope, error) {
	if ts == nil {
		return dsse.Envelope{}, errors.New("nodesign: a timestamper is required")
	}
	if err := ctx.Err(); err != nil {
		return dsse.Envelope{}, err
	}
	env, err := dsse.Sign(payloadType, body, dsse.SignWithSigners(s), dsse.SignWithTimestampers(ts))
	if err != nil {
		return dsse.Envelope{}, err
	}
	if len(env.Signatures) != 1 {
		return dsse.Envelope{}, fmt.Errorf("nodesign: want one signature, got %d", len(env.Signatures))
	}
	for _, sig := range env.Signatures {
		if len(sig.Timestamps) == 0 {
			return dsse.Envelope{}, errors.New("nodesign: signature carries no timestamp")
		}
	}
	return env, nil
}
