//go:build go1.27

package pkcs7

// Fork-owned (TestifySec, #24619): the crypto/mldsa half of RFC 9882
// (mldsa.go). Signatures are pure ML-DSA (FIPS 204 §5.2/§5.3) with the empty
// context, never HashML-DSA. RFC 9882 §3.1: "This document follows that
// convention and does not specify the use of ML-DSA's pre-hash mode
// ("HashML-DSA") in the CMS." §3.2: "When using ML-DSA as specified in this
// document, the context string is set to the empty string."
// x509.Certificate.CheckSignature verifies exactly that (mldsa.Verify with nil
// options) and refuses a key whose parameter set differs from the algorithm.

import (
	"crypto"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"sync"
)

// mldsaAvailable reports whether crypto/mldsa works in this binary. Under the
// FIPS 140-3 module v1.0.0 every constructor returns an error, so one is
// probed; any byte string of the right length is a valid ML-DSA-44 public key.
var mldsaAvailable = sync.OnceValue(func() bool {
	_, err := mldsa.NewPublicKey(mldsa.MLDSA44(), make([]byte, mldsa.MLDSA44PublicKeySize))
	return err == nil
})

func mldsaSignatureAlgorithm(oid asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	if !mldsaAvailable() {
		return x509.UnknownSignatureAlgorithm, ErrMLDSAUnavailable
	}
	switch {
	case oid.Equal(OIDSignatureMLDSA44):
		return x509.MLDSA44, nil
	case oid.Equal(OIDSignatureMLDSA65):
		return x509.MLDSA65, nil
	case oid.Equal(OIDSignatureMLDSA87):
		return x509.MLDSA87, nil
	}
	return x509.UnknownSignatureAlgorithm, fmt.Errorf("pkcs7: %s is not an ml-dsa signature algorithm", oid)
}

// mldsaOIDForPublicKey returns the RFC 9882 signatureAlgorithm for an ML-DSA
// public key; ok is false for any other key type.
func mldsaOIDForPublicKey(pub crypto.PublicKey) (asn1.ObjectIdentifier, bool, error) {
	k, ok := pub.(*mldsa.PublicKey)
	if !ok {
		return nil, false, nil
	}
	if k == nil || !mldsaAvailable() {
		return nil, true, ErrMLDSAUnavailable
	}
	switch k.Parameters() {
	case mldsa.MLDSA44():
		return OIDSignatureMLDSA44, true, nil
	case mldsa.MLDSA65():
		return OIDSignatureMLDSA65, true, nil
	case mldsa.MLDSA87():
		return OIDSignatureMLDSA87, true, nil
	}
	return nil, true, fmt.Errorf("pkcs7: unknown ml-dsa parameter set %s", k.Parameters())
}
