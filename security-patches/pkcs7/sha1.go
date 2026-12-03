package pkcs7

// Fork-owned (TestifySec, #24619): SHA-1 SignerInfo is neither produced nor
// verified. SHA-1 has practical chosen-prefix collisions (SHA-1 is a
// Shambles, 2020), so a SHA-1 signature over signed attributes can be moved
// onto colliding content. RFC 9155 deprecates SHA-1 signatures in TLS 1.2 for
// the same reason, and crypto/x509 stopped verifying SHA-1 certificate
// signatures in Go 1.18.

import (
	"encoding/asn1"
	"errors"
)

// isSHA1SignatureOID reports a SHA-1 based signatureAlgorithm OID.
func isSHA1SignatureOID(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(OIDEncryptionAlgorithmRSASHA1) || oid.Equal(OIDDigestAlgorithmECDSASHA1) || oid.Equal(OIDDigestAlgorithmDSASHA1)
}

// ErrSHA1Refused is returned for a SignerInfo whose digestAlgorithm or
// signatureAlgorithm is SHA-1 based: id-sha1, sha1WithRSAEncryption,
// ecdsa-with-SHA1, dsa-with-sha1, or rsaEncryption/id-ecPublicKey paired with
// id-sha1.
var ErrSHA1Refused = errors.New("pkcs7: SHA-1 SignerInfo is refused")

// ErrDSARefused is returned when asked to sign with a DSA key. Upstream's DSA
// SignerInfo was dsa-with-sha1 in practice (OpenSSL refuses the id-dsa plus
// SHA-256 pairing it produces otherwise), verification of DSA was never
// supported, and FIPS 186-5 withdrew DSA for signing.
var ErrDSARefused = errors.New("pkcs7: DSA SignerInfo is not produced")
