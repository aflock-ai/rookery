// Copyright 2021 The Witness Contributors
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
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"time"
)

type Verifier interface {
	KeyIdentifier
	Verify(body io.Reader, sig []byte) error
	Bytes() ([]byte, error)
}

type VerifierOption func(*verifierOptions)

type verifierOptions struct {
	roots         []*x509.Certificate
	intermediates []*x509.Certificate
	hash          crypto.Hash
	trustedTime   time.Time
}

func VerifyWithRoots(roots []*x509.Certificate) VerifierOption {
	return func(vo *verifierOptions) {
		vo.roots = roots
	}
}

func VerifyWithIntermediates(intermediates []*x509.Certificate) VerifierOption {
	return func(vo *verifierOptions) {
		vo.intermediates = intermediates
	}
}

func VerifyWithHash(h crypto.Hash) VerifierOption {
	return func(vo *verifierOptions) {
		vo.hash = h
	}
}

func VerifyWithTrustedTime(t time.Time) VerifierOption {
	return func(vo *verifierOptions) {
		vo.trustedTime = t
	}
}

func NewVerifier(pub interface{}, opts ...VerifierOption) (Verifier, error) {
	options := &verifierOptions{
		hash: crypto.SHA256,
	}

	for _, opt := range opts {
		opt(options)
	}

	switch key := pub.(type) {
	case *rsa.PublicKey:
		return NewRSAVerifier(key, options.hash), nil
	case *ecdsa.PublicKey:
		return NewECDSAVerifier(key, options.hash), nil
	case ed25519.PublicKey:
		return NewED25519Verifier(key), nil
	case *x509.Certificate:
		// Return a nil interface on error, never a typed-nil *X509Verifier.
		v, err := NewX509Verifier(key, options.intermediates, options.roots, options.trustedTime)
		if err != nil {
			return nil, err
		}
		return v, nil
	default:
		if v, ok, err := newMLDSAVerifierFor(pub); ok {
			return v, err
		}
		return nil, ErrUnsupportedKeyType{
			t: fmt.Sprintf("%T", pub),
		}
	}
}

func NewVerifierFromReader(r io.Reader, opts ...VerifierOption) (Verifier, error) {
	key, err := TryParseKeyFromReader(r)
	if err != nil {
		return nil, err
	}

	return NewVerifier(key, opts...)
}

// SignatureSchemeHeader is the PEM header a PUBLIC KEY block uses to name the
// signature scheme its key verifies under. Only an RSA key needs it, and only
// for RSASSA-PKCS1-v1_5 (SchemeRSAPKCS1v15), the padding KMS and Vault RSA
// keys sign with: a raw RSA key otherwise verifies RSASSA-PSS. The same header
// and value are read by judge-api/pkg/evidencetrust.
const SignatureSchemeHeader = "Signature-Scheme"

// NewVerifierFromPEM builds a verifier from PEM bytes the way
// NewVerifierFromReader does, honouring the block's Signature-Scheme header.
// A key verifies under exactly one scheme. A header naming anything but
// SchemeRSAPKCS1v15, or naming it on a block that is not an RSA public key,
// is an error: a trust anchor's padding is never guessed.
func NewVerifierFromPEM(pemBytes []byte, opts ...VerifierOption) (Verifier, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return NewVerifierFromReader(bytes.NewReader(pemBytes), opts...)
	}
	scheme, named := block.Headers[SignatureSchemeHeader]
	if !named {
		return NewVerifierFromReader(bytes.NewReader(pemBytes), opts...)
	}
	if scheme != SchemeRSAPKCS1v15 {
		return nil, fmt.Errorf("unsupported %s %q", SignatureSchemeHeader, scheme)
	}
	key, err := TryParsePEMBlock(block)
	if err != nil {
		return nil, err
	}
	rsaPub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("%s %q names an RSA scheme on a %T key", SignatureSchemeHeader, scheme, key)
	}
	options := &verifierOptions{hash: crypto.SHA256}
	for _, opt := range opts {
		opt(options)
	}
	return NewRSAVerifierWithOptions(rsaPub, options.hash, WithPKCS1v15()), nil
}
