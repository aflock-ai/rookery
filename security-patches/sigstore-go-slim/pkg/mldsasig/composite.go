// Copyright 2026 TestifySec, Inc.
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

package mldsasig

import (
	"crypto"
	"errors"
	"fmt"
	"io"

	"github.com/aflock-ai/rookery/compositesig"
	"github.com/sigstore/sigstore/pkg/signature"
)

// Composite ML-DSA (RFC 10073) through rookery/compositesig: a bundle
// signature covers the message itself with the empty context (Section 3.3).

// maxCompositeSignature bounds what is read before compositesig parses it:
// the largest variant's ML-DSA-87 component plus an Ecdsa-Sig-Value on P-384.
const maxCompositeSignature = 4627 + 104

// CompositeVerifier verifies composite ML-DSA signatures. It implements
// signature.Verifier.
type CompositeVerifier struct {
	pub *compositesig.PublicKey
}

var _ signature.Verifier = (*CompositeVerifier)(nil)

// NewCompositeVerifier returns a Verifier for pub.
func NewCompositeVerifier(pub *compositesig.PublicKey) (*CompositeVerifier, error) {
	if pub == nil || pub.Algorithm() == nil {
		return nil, errors.New("composite ml-dsa verifier: nil public key")
	}
	return &CompositeVerifier{pub: pub}, nil
}

// PublicKey returns the composite public key.
func (v *CompositeVerifier) PublicKey(...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return v.pub, nil
}

// VerifySignature verifies sig over the whole of message. It refuses
// options.WithDigest (ErrDigestOnly): RFC 10073 signs the message.
func (v *CompositeVerifier) VerifySignature(sig, message io.Reader, opts ...signature.VerifyOption) error {
	var digest []byte
	for _, o := range opts {
		o.ApplyDigest(&digest)
	}
	if digest != nil {
		return ErrDigestOnly
	}
	if sig == nil || message == nil {
		return errors.New("composite ml-dsa verify: nil signature or message")
	}
	s, err := io.ReadAll(io.LimitReader(sig, maxCompositeSignature+1))
	if err != nil {
		return fmt.Errorf("composite ml-dsa verify: reading signature: %w", err)
	}
	if len(s) > maxCompositeSignature {
		return compositesig.ErrInvalidSignature
	}
	m, err := io.ReadAll(message)
	if err != nil {
		return fmt.Errorf("composite ml-dsa verify: reading message: %w", err)
	}
	if err := compositesig.Verify(v.pub, m, s, ""); err != nil {
		return fmt.Errorf("composite ml-dsa verify: %w", err)
	}
	return nil
}
