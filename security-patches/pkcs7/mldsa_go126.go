//go:build !go1.27

package pkcs7

// Fork-owned (TestifySec, #24619). Before Go 1.27 there is no crypto/mldsa:
// every ML-DSA SignerInfo is refused with ErrMLDSAUnavailable (mldsa.go).

import (
	"crypto"
	"crypto/x509"
	"encoding/asn1"
)

func mldsaAvailable() bool { return false }

func mldsaSignatureAlgorithm(oid asn1.ObjectIdentifier) (x509.SignatureAlgorithm, error) {
	return x509.UnknownSignatureAlgorithm, ErrMLDSAUnavailable
}

func mldsaOIDForPublicKey(crypto.PublicKey) (asn1.ObjectIdentifier, bool, error) {
	return nil, false, nil
}
