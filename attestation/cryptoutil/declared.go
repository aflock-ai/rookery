// Copyright 2026 The Witness Contributors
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

package cryptoutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
)

// ErrAlgorithmNotRegistered is returned for a declared algorithm id the
// registry does not list, the empty id included.
var ErrAlgorithmNotRegistered = errors.New("algorithm id is not in the registry")

// DeclaredVerifier checks signatures under exactly one registry algorithm, the
// one a trusted entry declared (crypto-agility.md §3.2, D-1). Neither the
// signature nor the key's type chooses the scheme: a P-384 key declared
// ecdsa-p384-sha384 refuses a SHA-256 signature, and an RSA key declared
// rsa-pss-sha256 refuses PKCS#1 v1.5.
type DeclaredVerifier struct {
	alg   Algorithm
	pub   crypto.PublicKey
	inner Verifier
}

// NewVerifierForAlgorithm returns a verifier for pub that checks signatures
// under the registry algorithm id and no other. It refuses an id the registry
// does not list (ErrAlgorithmNotRegistered), one this binary cannot verify
// under, and a key the id does not fit (Algorithm.MatchKey).
func NewVerifierForAlgorithm(id string, pub crypto.PublicKey) (*DeclaredVerifier, error) {
	alg, ok := LookupAlgorithm(id)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithmNotRegistered, id)
	}
	if !alg.Available() {
		return nil, fmt.Errorf("algorithm %s is not available in this binary", id)
	}
	if !alg.MatchKey(pub) {
		return nil, fmt.Errorf("a %T key does not fit declared algorithm %s", pub, id)
	}
	var inner Verifier
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		inner = NewECDSAVerifier(k, alg.hash)
	case ed25519.PublicKey:
		inner = NewED25519Verifier(k)
	case *rsa.PublicKey:
		var opts []RSAVerifierOption
		if alg.rsaScheme == SchemeRSAPKCS1v15 {
			opts = append(opts, WithPKCS1v15())
		}
		inner = NewRSAVerifierWithOptions(k, alg.hash, opts...)
	default:
		// MatchKey admits the three key types above and, on Go 1.27, an
		// ML-DSA key whose parameter set is the id's (mldsa.go).
		v, ok, err := newMLDSAVerifierFor(pub)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("no verifier for algorithm family %s (%s)", alg.Family, id)
		}
		inner = v
	}
	return &DeclaredVerifier{alg: alg, pub: pub, inner: inner}, nil
}

// NewVerifierFromPEMForAlgorithm parses a PEM PUBLIC KEY block and returns
// NewVerifierForAlgorithm(id, key). The block's Signature-Scheme header, when
// present, must agree with the id: only an rsa-pkcs1-* id admits the PKCS#1
// v1.5 header, and no id admits any other value. A declared rsa-pkcs1-* id
// needs no header. A certificate is not a public key and is refused.
func NewVerifierFromPEMForAlgorithm(id string, pemBytes []byte) (*DeclaredVerifier, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("declared algorithm needs a PEM public key block")
	}
	alg, ok := LookupAlgorithm(id)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrAlgorithmNotRegistered, id)
	}
	if scheme, named := block.Headers[SignatureSchemeHeader]; named {
		if scheme != SchemeRSAPKCS1v15 || alg.rsaScheme != SchemeRSAPKCS1v15 {
			return nil, fmt.Errorf("%s %q disagrees with declared algorithm %q", SignatureSchemeHeader, scheme, id)
		}
	}
	key, err := TryParsePEMBlock(block)
	if err != nil {
		return nil, err
	}
	return NewVerifierForAlgorithm(id, key)
}

// Algorithm is the registry entry this verifier checks signatures under.
func (v *DeclaredVerifier) Algorithm() Algorithm { return v.alg }

// KeyID names the key, never the scheme: the SHA-256 key ID the undeclared
// verifier gives the same key, so declaring an algorithm renames nothing.
func (v *DeclaredVerifier) KeyID() (string, error) {
	return GeneratePublicKeyID(v.pub, crypto.SHA256)
}

// Verify checks sig over body under the declared algorithm only.
func (v *DeclaredVerifier) Verify(body io.Reader, sig []byte) error {
	return v.inner.Verify(body, sig)
}

// Bytes is the key as PEM, as the undeclared verifier writes it.
func (v *DeclaredVerifier) Bytes() ([]byte, error) {
	return v.inner.Bytes()
}
