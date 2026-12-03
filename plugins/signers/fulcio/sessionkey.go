// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fulcio

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	_ "crypto/sha512" // registers the SHA-384 a P-384 proof of possession uses
	"errors"
	"io"
	"reflect"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// WithSessionKey makes Signer request its leaf for the ALPS 2 session key
// instead of a fresh key. The node holds that key in memory and requests the
// leaf itself (docs/design/planned/alps2-node-signer.md section 5.2, B7).
func WithSessionKey(key *ecdsa.PrivateKey) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.SessionKey = key
	}
}

// WithSigner makes Signer request its leaf for the key behind s, which never
// leaves its holder: the node's TPM key signs through crypto.Signer and its
// private half cannot be exported (alps2-node-spiffe.md N5). The leaf is
// refused unless it certifies s, and s must be an ECDSA P-256 key, because the
// proof of possession and the envelope signatures are ECDSA over SHA-256.
func WithSigner(s crypto.Signer) Option {
	return func(fsp *FulcioSignerProvider) {
		fsp.Key, fsp.keyGiven = s, true
	}
}

// isNilSigner is whether s holds no signer: a nil interface, or a nil pointer
// (or other nil-able value) behind one, whose methods would dereference nil.
func isNilSigner(s crypto.Signer) bool {
	if s == nil {
		return true
	}
	v := reflect.ValueOf(s)
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// proveSubject is Fulcio's proof of possession: the key's ECDSA signature over
// the hash of the token's subject, made through crypto.Signer.
//
// The hash follows the key's curve, because Fulcio checks the proof with the
// key's default algorithm (sigstore signature.LoadDefaultVerifier): the hash of
// the registry's signing (not verify-only) ECDSA entry for the key, SHA-256
// for P-256 and SHA-384 for P-384. Envelope signatures stay SHA-256 on either
// curve (cryptoSignerAdapter), which is what every shipped verifier checks.
func proveSubject(key crypto.Signer, subject string) ([]byte, error) {
	h, err := proofHash(key.Public())
	if err != nil {
		return nil, err
	}
	d := h.New()
	d.Write([]byte(subject))
	return key.Sign(rand.Reader, d.Sum(nil), h)
}

// proofHash is the registry hash of the ECDSA algorithm a new signer would
// choose for pub. A key no signing entry fits is refused before any request
// is sent, so a registry change never yields a proof Fulcio would reject.
func proofHash(pub crypto.PublicKey) (crypto.Hash, error) {
	for _, a := range cryptoutil.Algorithms() {
		if a.Family == cryptoutil.FamilyECDSA && !a.VerifyOnly && a.MatchKey(pub) && a.Hash().Available() {
			return a.Hash(), nil
		}
	}
	return 0, errors.New("fulcio: no signing algorithm in the registry fits the key to certify")
}

// cryptoSignerAdapter is a cryptoutil.Signer over a crypto.Signer, signing the
// SHA-256 of the message. cryptoutil.ECDSASigner needs the private key itself.
type cryptoSignerAdapter struct {
	key crypto.Signer
	pub *ecdsa.PublicKey
}

func newCryptoSignerAdapter(key crypto.Signer, pub *ecdsa.PublicKey) cryptoutil.Signer {
	return cryptoSignerAdapter{key: key, pub: pub}
}

func (a cryptoSignerAdapter) KeyID() (string, error) {
	return cryptoutil.GeneratePublicKeyID(a.pub, crypto.SHA256)
}

func (a cryptoSignerAdapter) Sign(r io.Reader) ([]byte, error) {
	digest, err := cryptoutil.Digest(r, crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return a.key.Sign(rand.Reader, digest, crypto.SHA256)
}

// CryptoSigner gives protocol adapters (cilock's Git CMS signer) the signing
// capability of the certified key; X509Signer.CryptoSigner forwards it only
// when the wrapped signer provides it. The wrapper hides the concrete type, so
// an in-memory *ecdsa.PrivateKey is never handed out.
func (a cryptoSignerAdapter) CryptoSigner() crypto.Signer {
	return signOnly{key: a.key}
}

// signOnly is a crypto.Signer that exposes Public and Sign and nothing else.
type signOnly struct{ key crypto.Signer }

func (s signOnly) Public() crypto.PublicKey { return s.key.Public() }

func (s signOnly) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(random, digest, opts)
}

func (a cryptoSignerAdapter) Verifier() (cryptoutil.Verifier, error) {
	return cryptoutil.NewECDSAVerifier(a.pub, crypto.SHA256), nil
}
