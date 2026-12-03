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

// Package mldsasig is fork-owned (#24619): it lets sigstore-go verify ML-DSA
// (FIPS 204) signatures, which sigstore/sigstore v1.10.8's signature package
// cannot load. LoadDefaultVerifier hands an ML-DSA public key
// to this package's Verifier and every other key to sigstore/sigstore
// unchanged, so classical verification behaves exactly as upstream.
//
// Signatures are pure ML-DSA with the empty context (FIPS 204 §5.3,
// Algorithm 3 ML-DSA.Verify with ctx = ""), never HashML-DSA (§5.4): a
// signature made under any context, as HashML-DSA, or over a digest the
// verifier never sees does not verify.
package mldsasig

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"

	"github.com/aflock-ai/rookery/compositesig"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	"github.com/sigstore/sigstore/pkg/signature"
)

// ErrDigestOnly: pure ML-DSA signs the message itself, so a signature cannot
// be checked against a digest of it (sigstore's options.WithDigest).
var ErrDigestOnly = errors.New("ml-dsa signatures can only be verified against the message, not a digest of it")

// IsMLDSA reports whether a trusted root's key details name an ML-DSA key.
func IsMLDSA(d protocommon.PublicKeyDetails) bool {
	switch d {
	case protocommon.PublicKeyDetails_ML_DSA_44,
		protocommon.PublicKeyDetails_ML_DSA_65,
		protocommon.PublicKeyDetails_ML_DSA_87:
		return true
	}
	return false
}

// LoadDefaultVerifier is signature.LoadDefaultVerifier plus ML-DSA and
// composite ML-DSA keys.
func LoadDefaultVerifier(pub crypto.PublicKey, opts ...signature.LoadOption) (signature.Verifier, error) {
	if k, ok := pub.(*compositesig.PublicKey); ok {
		return NewCompositeVerifier(k)
	}
	if v, ok, err := verifierFor(pub); ok {
		return v, err
	}
	return signature.LoadDefaultVerifier(pub, opts...)
}

// LoadCertificateVerifier is LoadDefaultVerifier for a certificate's key. A
// binary without ML-DSA (GOFIPS140=v1.0.0, or Go before 1.27) parses an
// ML-DSA certificate with a nil key; this names that as ErrUnavailable
// instead of an unsupported-key error. crypto/x509 also parses a composite
// key (RFC 10073 Section 5.1) as nil; that key is read from the certificate's
// subjectPublicKeyInfo by compositesig, which refuses it the same way when
// this binary has no ML-DSA (compositesig.ErrMLDSAUnavailable).
func LoadCertificateVerifier(cert *x509.Certificate, opts ...signature.LoadOption) (signature.Verifier, error) {
	var spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil && compositesig.IsCompositeOID(spki.Algorithm.Algorithm) {
		k, err := compositesig.ParsePKIXPublicKey(cert.RawSubjectPublicKeyInfo)
		if err != nil {
			return nil, err
		}
		return NewCompositeVerifier(k)
	}
	if !available() {
		if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err == nil {
			for _, oid := range mldsaOIDs {
				if spki.Algorithm.Algorithm.Equal(oid) {
					return nil, ErrUnavailable
				}
			}
		}
	}
	return LoadDefaultVerifier(cert.PublicKey, opts...)
}

// mldsaOIDs are id-ml-dsa-44/65/87 (RFC 9881 §2).
var mldsaOIDs = []asn1.ObjectIdentifier{
	{2, 16, 840, 1, 101, 3, 4, 3, 17},
	{2, 16, 840, 1, 101, 3, 4, 3, 18},
	{2, 16, 840, 1, 101, 3, 4, 3, 19},
}
