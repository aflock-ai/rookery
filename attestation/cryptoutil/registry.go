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
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/aflock-ai/rookery/attestation/log"
)

// Algorithm is one signature algorithm the platform can verify, named by a
// stable id (docs/design/planned/crypto-algorithm-registry.md, #24616).
//
// The registry is observe only today: verifiers record the id they verified
// under and nothing is refused by it. NewSigner and NewVerifier still choose
// by key type; they become lookups by a declared id once policy can declare
// one (crypto-agility.md §3.2), because a key alone cannot choose an id.
type Algorithm struct {
	// ID is the stable name, e.g. "ecdsa-p256-sha256". Stored evidence,
	// policies and metrics carry it; it is never renamed.
	ID string
	// Family is FamilyECDSA, FamilyEd25519, FamilyRSA or FamilyMLDSA.
	Family string
	// QuantumSafe is true for an algorithm a quantum computer is not known
	// to break: the ML-DSA entries (mldsa.go), and no other.
	QuantumSafe bool
	// VerifyOnly marks an id kept so existing evidence keeps verifying,
	// never one a new signer should choose.
	VerifyOnly bool

	curve     elliptic.Curve // ecdsa only
	hash      crypto.Hash    // zero for ed25519 and ml-dsa, which sign the message
	rsaScheme string         // SchemeRSAPSS or SchemeRSAPKCS1v15, rsa only
	mldsa     string         // FIPS 204 parameter set name, e.g. "ML-DSA-65"; ml-dsa only

	// Wire names. Empty (or zero for COSE) where the format names no
	// algorithm with exactly this curve and hash pairing.
	X509   x509.SignatureAlgorithm
	JOSE   string // RFC 7518 §3.1, RFC 8037
	COSE   int    // IANA COSE Algorithms registry
	AWSKMS string // AWS KMS SigningAlgorithmSpec
}

// Hash is the digest the algorithm signs over; zero for ed25519 and ml-dsa.
func (a Algorithm) Hash() crypto.Hash { return a.hash }

// Curve is the curve an ECDSA algorithm signs on; nil for other families.
// A signer that must make a key for an id takes the curve from here rather
// than naming one (crypto-agility.md §3.7).
func (a Algorithm) Curve() elliptic.Curve { return a.curve }

// GenerateKey makes a new private key that signs under a, so a caller that
// needs a fresh key names the algorithm by its registry id and not by an
// algorithm-specific API (crypto-agility.md §3.7). Only ECDSA ids that can
// sign are supported; any other is an error, never a key of another kind.
func (a Algorithm) GenerateKey(rand io.Reader) (crypto.Signer, error) {
	if a.Family != FamilyECDSA || a.VerifyOnly || a.curve == nil {
		return nil, fmt.Errorf("cryptoutil: cannot generate a signing key for algorithm %q", a.ID)
	}
	return ecdsa.GenerateKey(a.curve, rand)
}

// Available reports whether this binary can verify under the algorithm. The
// zero Algorithm, which a failed LookupAlgorithm returns, is not available.
// ML-DSA is not available in a binary built with GOFIPS140=v1.0.0, whose FIPS
// module stubs it; its signers and verifiers then return ErrMLDSAUnavailable.
func (a Algorithm) Available() bool {
	switch a.Family {
	case FamilyEd25519:
		return true
	case FamilyMLDSA:
		return mldsaAvailable()
	}
	return a.hash != 0 && a.hash.Available()
}

// MatchKey reports whether pub is a key this algorithm can verify with. It
// only checks fit; it cannot choose an id, since one RSA key fits every RSA
// id. The RSA modulus floor is a policy question, not a fit (rsa_floor.go).
func (a Algorithm) MatchKey(pub crypto.PublicKey) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		// Compare the curve's parameter singleton, not the Curve value: a key
		// built with elliptic.P256().Params() verifies on P-256 too. A copy of
		// the parameters is a different curve here and records unregistered.
		return a.Family == FamilyECDSA && k != nil && k.Curve != nil && k.Params() == a.curve.Params()
	case ed25519.PublicKey:
		return a.Family == FamilyEd25519 && len(k) == ed25519.PublicKeySize
	case *rsa.PublicKey:
		return a.Family == FamilyRSA && k != nil && k.N != nil
	}
	return matchMLDSAKey(a, pub)
}

// ErrMLDSAUnavailable is returned when the binary's FIPS 140-3 module has no
// ML-DSA: the Go Cryptographic Module v1.0.0 (GOFIPS140=v1.0.0) stubs it
// (mldsa.go). Declared here, outside the go1.27 build tag, so errors.Is
// against it compiles on every toolchain.
var ErrMLDSAUnavailable = errors.New("ML-DSA is unavailable in this binary: it was built with GOFIPS140=v1.0.0, whose FIPS module has no ML-DSA; rebuild with GOFIPS140=v1.26.0 or later")

// Algorithm families, as Algorithm.Family names them.
const (
	FamilyECDSA   = "ecdsa"
	FamilyEd25519 = "ed25519"
	FamilyRSA     = "rsa"
	FamilyMLDSA   = "ml-dsa"
)

var algorithms = []Algorithm{
	{ID: "ecdsa-p256-sha256", Family: FamilyECDSA, curve: elliptic.P256(), hash: crypto.SHA256,
		X509: x509.ECDSAWithSHA256, JOSE: "ES256", COSE: -7, AWSKMS: "ECDSA_SHA_256"},
	{ID: "ecdsa-p384-sha384", Family: FamilyECDSA, curve: elliptic.P384(), hash: crypto.SHA384,
		X509: x509.ECDSAWithSHA384, JOSE: "ES384", COSE: -35, AWSKMS: "ECDSA_SHA_384"},
	{ID: "ecdsa-p521-sha512", Family: FamilyECDSA, curve: elliptic.P521(), hash: crypto.SHA512,
		X509: x509.ECDSAWithSHA512, JOSE: "ES512", COSE: -36, AWSKMS: "ECDSA_SHA_512"},
	// rookery's NewSigner hashes SHA-256 on every curve (signer.go), so
	// evidence signed with P-384 and P-521 keys verifies under these.
	{ID: "ecdsa-p384-sha256", Family: FamilyECDSA, VerifyOnly: true, curve: elliptic.P384(), hash: crypto.SHA256,
		X509: x509.ECDSAWithSHA256},
	{ID: "ecdsa-p521-sha256", Family: FamilyECDSA, VerifyOnly: true, curve: elliptic.P521(), hash: crypto.SHA256,
		X509: x509.ECDSAWithSHA256},
	{ID: "ed25519", Family: FamilyEd25519,
		X509: x509.PureEd25519, JOSE: "EdDSA", COSE: -8, AWSKMS: "ED25519_SHA_512"},
	{ID: "rsa-pss-sha256", Family: FamilyRSA, hash: crypto.SHA256, rsaScheme: SchemeRSAPSS,
		X509: x509.SHA256WithRSAPSS, JOSE: "PS256", COSE: -37, AWSKMS: "RSASSA_PSS_SHA_256"},
	{ID: "rsa-pss-sha384", Family: FamilyRSA, hash: crypto.SHA384, rsaScheme: SchemeRSAPSS,
		X509: x509.SHA384WithRSAPSS, JOSE: "PS384", COSE: -38, AWSKMS: "RSASSA_PSS_SHA_384"},
	{ID: "rsa-pss-sha512", Family: FamilyRSA, hash: crypto.SHA512, rsaScheme: SchemeRSAPSS,
		X509: x509.SHA512WithRSAPSS, JOSE: "PS512", COSE: -39, AWSKMS: "RSASSA_PSS_SHA_512"},
	{ID: "rsa-pkcs1-sha256", Family: FamilyRSA, hash: crypto.SHA256, rsaScheme: SchemeRSAPKCS1v15,
		X509: x509.SHA256WithRSA, JOSE: "RS256", COSE: -257, AWSKMS: "RSASSA_PKCS1_V1_5_SHA_256"},
	{ID: "rsa-pkcs1-sha384", Family: FamilyRSA, hash: crypto.SHA384, rsaScheme: SchemeRSAPKCS1v15,
		X509: x509.SHA384WithRSA, JOSE: "RS384", COSE: -258, AWSKMS: "RSASSA_PKCS1_V1_5_SHA_384"},
	{ID: "rsa-pkcs1-sha512", Family: FamilyRSA, hash: crypto.SHA512, rsaScheme: SchemeRSAPKCS1v15,
		X509: x509.SHA512WithRSA, JOSE: "RS512", COSE: -259, AWSKMS: "RSASSA_PKCS1_V1_5_SHA_512"},
}

// Algorithms returns a copy of the registry.
func Algorithms() []Algorithm {
	return append([]Algorithm(nil), algorithms...)
}

// LookupAlgorithm returns the registry entry with the given id.
func LookupAlgorithm(id string) (Algorithm, bool) {
	for _, a := range algorithms {
		if a.ID == id {
			return a, true
		}
	}
	return Algorithm{}, false
}

const (
	// InferredAlgorithmPrefix marks an id the verifier inferred from the key
	// type and hash because nothing declared one (crypto-agility.md §3.1).
	// Every recorded id carries it until policy can declare an algorithm.
	InferredAlgorithmPrefix = "inferred:"
	// AlgorithmUnregistered names a verified shape the registry does not
	// list (e.g. ECDSA P-256 over SHA-1). One label for all of them, so a
	// signer's choice of key and hash cannot grow the label set.
	AlgorithmUnregistered = "unregistered"
)

// inferAlgorithm names the registry id a verification used, from the key, the
// hash the verifier was built with, and for RSA the scheme it checked.
func inferAlgorithm(pub crypto.PublicKey, hash crypto.Hash, rsaScheme string) string {
	for _, a := range algorithms {
		if !a.MatchKey(pub) {
			continue
		}
		switch a.Family {
		case FamilyEd25519, FamilyMLDSA:
			return InferredAlgorithmPrefix + a.ID
		case FamilyECDSA:
			if a.hash == hash {
				return InferredAlgorithmPrefix + a.ID
			}
		case FamilyRSA:
			if a.hash == hash && a.rsaScheme == rsaScheme {
				return InferredAlgorithmPrefix + a.ID
			}
		}
	}
	return InferredAlgorithmPrefix + AlgorithmUnregistered
}

var (
	algorithmVerificationsMu sync.Mutex
	algorithmVerifications   = map[string]int64{}
)

// observeAlgorithm records one signature that verified under id. It never
// refuses. Call it only after the signature verified.
func observeAlgorithm(id string) {
	algorithmVerificationsMu.Lock()
	algorithmVerifications[id]++
	algorithmVerificationsMu.Unlock()
	log.Debugf("signature verified (observe only, #24616): algorithm=%s", id)
}

// AlgorithmVerifications returns how many signatures this process has
// verified, by recorded algorithm id. Every key is InferredAlgorithmPrefix
// followed by a registry id or AlgorithmUnregistered.
func AlgorithmVerifications() map[string]int64 {
	algorithmVerificationsMu.Lock()
	defer algorithmVerificationsMu.Unlock()
	out := make(map[string]int64, len(algorithmVerifications))
	for k, n := range algorithmVerifications {
		out[k] = n
	}
	return out
}
