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

//go:build go1.27

package mldsasig

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"

	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/signature"
)

// crypto/mldsa is new in Go 1.27; mldsa_go126.go stands in before it.

// ErrUnavailable: under GOFIPS140=v1.0.0 every crypto/mldsa constructor and
// Verify returns an error. The text matches rookery cryptoutil's
// ErrMLDSAUnavailable so one grep finds both.
var ErrUnavailable = errors.New("ML-DSA is unavailable in this binary: it was built with GOFIPS140=v1.0.0, whose FIPS module has no ML-DSA; rebuild with GOFIPS140=v1.26.0 or later")

// available probes crypto/mldsa once: any byte string of the right length is
// a valid ML-DSA-44 public key encoding (FIPS 204 §7.2 pkDecode).
var available = sync.OnceValue(func() bool {
	_, err := mldsa.NewPublicKey(mldsa.MLDSA44(), make([]byte, mldsa.MLDSA44().PublicKeySize()))
	return err == nil
})

// Verifier verifies pure ML-DSA signatures (FIPS 204 Algorithm 3, ctx empty).
// It implements signature.Verifier.
type Verifier struct {
	pub *mldsa.PublicKey
}

var _ signature.Verifier = (*Verifier)(nil)

// NewVerifier returns a Verifier for pub, or ErrUnavailable when this binary
// has no ML-DSA.
func NewVerifier(pub *mldsa.PublicKey) (*Verifier, error) {
	if pub == nil {
		return nil, errors.New("ml-dsa verifier: nil public key")
	}
	if !available() {
		return nil, ErrUnavailable
	}
	return &Verifier{pub: pub}, nil
}

// PublicKey returns the ML-DSA public key.
func (v *Verifier) PublicKey(...signature.PublicKeyOption) (crypto.PublicKey, error) {
	return v.pub, nil
}

// VerifySignature verifies sig over the whole of message. It refuses
// options.WithDigest (ErrDigestOnly) and any signature whose length is not
// the parameter set's (FIPS 204 Table 2), before reading the message.
func (v *Verifier) VerifySignature(sig, message io.Reader, opts ...signature.VerifyOption) error {
	var digest []byte
	for _, o := range opts {
		o.ApplyDigest(&digest)
	}
	if digest != nil {
		return ErrDigestOnly
	}
	if sig == nil || message == nil {
		return errors.New("ml-dsa verify: nil signature or message")
	}
	size := v.pub.Parameters().SignatureSize()
	s, err := io.ReadAll(io.LimitReader(sig, int64(size)+1))
	if err != nil {
		return fmt.Errorf("ml-dsa verify: reading signature: %w", err)
	}
	if len(s) != size {
		return fmt.Errorf("ml-dsa verify: %s signature is %d bytes, want %d", v.pub.Parameters(), len(s), size)
	}
	m, err := io.ReadAll(message)
	if err != nil {
		return fmt.Errorf("ml-dsa verify: reading message: %w", err)
	}
	// nil options: pure ML-DSA, empty context (FIPS 204 §5.3).
	if err := mldsa.Verify(v.pub, m, s, nil); err != nil {
		return fmt.Errorf("ml-dsa verify: %w", err)
	}
	return nil
}

func verifierFor(pub crypto.PublicKey) (signature.Verifier, bool, error) {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, false, nil
	}
	v, err := NewVerifier(k)
	if err != nil {
		return nil, true, err
	}
	return v, true, nil
}

func paramsFor(d protocommon.PublicKeyDetails) (mldsa.Parameters, bool) {
	switch d {
	case protocommon.PublicKeyDetails_ML_DSA_44:
		return mldsa.MLDSA44(), true
	case protocommon.PublicKeyDetails_ML_DSA_65:
		return mldsa.MLDSA65(), true
	case protocommon.PublicKeyDetails_ML_DSA_87:
		return mldsa.MLDSA87(), true
	}
	return mldsa.Parameters{}, false
}

// ParsePublicKey parses a trusted root's PKIX (RFC 5280 SubjectPublicKeyInfo)
// ML-DSA key and refuses it unless its parameter set is exactly the one the
// key details declare (RFC 9881 §2: the OID fixes the parameter set), so an
// ML-DSA-44 key never stands where a root says ML-DSA-65.
func ParsePublicKey(details protocommon.PublicKeyDetails, der []byte) (crypto.PublicKey, error) {
	want, ok := paramsFor(details)
	if !ok {
		return nil, fmt.Errorf("key details %s are not ML-DSA", details)
	}
	if !available() {
		return nil, ErrUnavailable
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	k, ok := key.(*mldsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key details declare %s, key is %T", details, key)
	}
	if k.Parameters() != want {
		return nil, fmt.Errorf("key details declare %s, key is %s", details, k.Parameters())
	}
	return k, nil
}
