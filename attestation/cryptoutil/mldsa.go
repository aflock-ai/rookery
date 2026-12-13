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

//go:build go1.27

package cryptoutil

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"io"
	"sync"
)

// ML-DSA (FIPS 204) needs crypto/mldsa, new in Go 1.27, so this file builds
// only there; mldsa_go126.go stands in before it (#24619). Signatures are pure
// ML-DSA with the empty context, never HashML-DSA: the signer signs the
// message itself and the verifier calls mldsa.Verify with nil options, so a
// signature under any other context or a pre-hash variant does not verify.

// awsKMSMLDSA is the one AWS KMS signing algorithm for every ML-DSA key spec.
const awsKMSMLDSA = "ML_DSA_SHAKE_256"

func init() {
	algorithms = append(algorithms,
		Algorithm{ID: "ml-dsa-44", Family: FamilyMLDSA, QuantumSafe: true, mldsa: "ML-DSA-44",
			X509: x509.MLDSA44, JOSE: "ML-DSA-44", COSE: -48, AWSKMS: awsKMSMLDSA},
		Algorithm{ID: "ml-dsa-65", Family: FamilyMLDSA, QuantumSafe: true, mldsa: "ML-DSA-65",
			X509: x509.MLDSA65, JOSE: "ML-DSA-65", COSE: -49, AWSKMS: awsKMSMLDSA},
		Algorithm{ID: "ml-dsa-87", Family: FamilyMLDSA, QuantumSafe: true, mldsa: "ML-DSA-87",
			X509: x509.MLDSA87, JOSE: "ML-DSA-87", COSE: -50, AWSKMS: awsKMSMLDSA},
	)
}

// mldsaAvailable reports whether crypto/mldsa works in this binary. Under the
// v1.0.0 module every constructor returns an error, so one is probed; any
// byte string of the right length is a valid ML-DSA-44 public key encoding.
var mldsaAvailable = sync.OnceValue(func() bool {
	_, err := mldsa.NewPublicKey(mldsa.MLDSA44(), make([]byte, mldsa.MLDSA44PublicKeySize))
	return err == nil
})

// FIPS 204 / RFC 9881 algorithm identifiers id-ml-dsa-44/65/87.
var mldsaOIDs = []asn1.ObjectIdentifier{
	{2, 16, 840, 1, 101, 3, 4, 3, 17},
	{2, 16, 840, 1, 101, 3, 4, 3, 18},
	{2, 16, 840, 1, 101, 3, 4, 3, 19},
}

func isMLDSAOID(oid asn1.ObjectIdentifier) bool {
	for _, o := range mldsaOIDs {
		if oid.Equal(o) {
			return true
		}
	}
	return false
}

type mldsaSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

type mldsaPKCS8 struct {
	Version    int
	Algorithm  pkix.AlgorithmIdentifier
	PrivateKey []byte
}

type mldsaTBS struct {
	Version            int `asn1:"optional,explicit,default:0,tag:0"`
	SerialNumber       asn1.RawValue
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Issuer             asn1.RawValue
	Validity           asn1.RawValue
	Subject            asn1.RawValue
	PublicKey          mldsaSPKI
}

type mldsaCertificate struct {
	TBSCertificate mldsaTBS
}

// mldsaUnavailableFor returns ErrMLDSAUnavailable when der is an ML-DSA
// public key, private key or certificate (by its key or its signature) and
// this binary has no ML-DSA, so the caller says why instead of "unsupported
// PEM". It returns nil whenever ML-DSA is available or der is anything else.
func mldsaUnavailableFor(der []byte) error {
	if mldsaAvailable() {
		return nil
	}
	var k mldsaSPKI
	if _, err := asn1.Unmarshal(der, &k); err == nil && isMLDSAOID(k.Algorithm.Algorithm) {
		return ErrMLDSAUnavailable
	}
	var p mldsaPKCS8
	if _, err := asn1.Unmarshal(der, &p); err == nil && isMLDSAOID(p.Algorithm.Algorithm) {
		return ErrMLDSAUnavailable
	}
	var c mldsaCertificate
	if _, err := asn1.Unmarshal(der, &c); err == nil &&
		(isMLDSAOID(c.TBSCertificate.PublicKey.Algorithm.Algorithm) || isMLDSAOID(c.TBSCertificate.SignatureAlgorithm.Algorithm)) {
		return ErrMLDSAUnavailable
	}
	return nil
}

func matchMLDSAKey(a Algorithm, pub crypto.PublicKey) bool {
	k, ok := pub.(*mldsa.PublicKey)
	return ok && k != nil && a.Family == FamilyMLDSA && k.Parameters().String() == a.mldsa
}

// mldsaVerifies reports whether sig is a pure ML-DSA signature (empty
// context) of message by pub, without recording a verification
// (IdentifyAlgorithm).
func mldsaVerifies(pub crypto.PublicKey, message, sig []byte) bool {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok || k == nil || !mldsaAvailable() || len(sig) != k.Parameters().SignatureSize() {
		return false
	}
	return mldsa.Verify(k, message, sig, nil) == nil
}

func newMLDSASignerFor(priv interface{}) (Signer, bool, error) {
	k, ok := priv.(*mldsa.PrivateKey)
	if !ok {
		return nil, false, nil
	}
	if k == nil {
		return nil, true, ErrUnsupportedKeyType{t: "nil *mldsa.PrivateKey"}
	}
	if !mldsaAvailable() {
		return nil, true, ErrMLDSAUnavailable
	}
	return NewMLDSASigner(k), true, nil
}

func newMLDSAVerifierFor(pub interface{}) (Verifier, bool, error) {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, false, nil
	}
	if k == nil {
		return nil, true, ErrUnsupportedKeyType{t: "nil *mldsa.PublicKey"}
	}
	if !mldsaAvailable() {
		return nil, true, ErrMLDSAUnavailable
	}
	return NewMLDSAVerifier(k), true, nil
}

type MLDSASigner struct {
	priv *mldsa.PrivateKey
}

func NewMLDSASigner(priv *mldsa.PrivateKey) *MLDSASigner {
	return &MLDSASigner{priv}
}

func (s *MLDSASigner) KeyID() (string, error) {
	return GeneratePublicKeyID(s.priv.PublicKey(), crypto.SHA256)
}

// Sign signs the whole message (pure ML-DSA, empty context, hedged).
func (s *MLDSASigner) Sign(r io.Reader) ([]byte, error) {
	msg, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return s.priv.Sign(nil, msg, nil)
}

func (s *MLDSASigner) Verifier() (Verifier, error) {
	return NewMLDSAVerifier(s.priv.PublicKey()), nil
}

// CryptoSigner exposes the key to protocol adapters (x509, CMS), as the
// other in-memory signers do.
func (s *MLDSASigner) CryptoSigner() crypto.Signer {
	return &cryptoSignerCapability{signer: s.priv}
}

type MLDSAVerifier struct {
	pub *mldsa.PublicKey
}

func NewMLDSAVerifier(pub *mldsa.PublicKey) *MLDSAVerifier {
	return &MLDSAVerifier{pub}
}

func (v *MLDSAVerifier) KeyID() (string, error) {
	return GeneratePublicKeyID(v.pub, crypto.SHA256)
}

func (v *MLDSAVerifier) Verify(r io.Reader, sig []byte) error {
	// A signature of the wrong size never verifies; refuse it before
	// buffering the message.
	if len(sig) != v.pub.Parameters().SignatureSize() {
		return ErrVerifyFailed{}
	}
	msg, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	if err := mldsa.Verify(v.pub, msg, sig, nil); err != nil {
		return ErrVerifyFailed{}
	}
	observeAlgorithm(inferAlgorithm(v.pub, 0, ""))
	return nil
}

func (v *MLDSAVerifier) Bytes() ([]byte, error) {
	return PublicPemBytes(v.pub)
}

// verifiedMLDSAAlgorithm is VerifiedAlgorithm's answer for an ML-DSA verifier.
func verifiedMLDSAAlgorithm(v Verifier) (string, bool) {
	m, ok := v.(*MLDSAVerifier)
	if !ok {
		return "", false
	}
	return inferAlgorithm(m.pub, 0, ""), true
}
