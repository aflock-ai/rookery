package pkcs7

// Fork-owned (TestifySec, #24619): ML-DSA SignerInfo per RFC 9882, "Use of
// the ML-DSA Signature Algorithm in the Cryptographic Message Syntax (CMS)".
// The crypto/mldsa half lives in mldsa_go127.go; mldsa_go126.go stands in
// before Go 1.27 and refuses every ML-DSA SignerInfo.

import (
	"encoding/asn1"
	"errors"
	"fmt"
)

// RFC 9882 §2 (from RFC 9881): id-ml-dsa-44/65/87 ::= { sigAlgs 17/18/19 }.
var (
	OIDSignatureMLDSA44 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}
	OIDSignatureMLDSA65 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	OIDSignatureMLDSA87 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}
)

// ErrMLDSAUnavailable is returned for any ML-DSA SignerInfo, produced or
// verified, by a binary that has no working ML-DSA: one built before Go 1.27
// or against the FIPS 140-3 Go Cryptographic Module v1.0.0, whose crypto/mldsa
// constructors always fail. It is never a fallback to a classical algorithm.
var ErrMLDSAUnavailable = errors.New("pkcs7: ml-dsa is unavailable in this binary (built before Go 1.27, or FIPS 140-3 module v1.0.0)")

func isMLDSAOID(oid asn1.ObjectIdentifier) bool {
	return oid.Equal(OIDSignatureMLDSA44) || oid.Equal(OIDSignatureMLDSA65) || oid.Equal(OIDSignatureMLDSA87)
}

// mldsaDigests is RFC 9882 §3.3 Table 1, "Suitable Digest Algorithms for
// ML-DSA", cut to the digests this package computes (SHA-2). SHA3 and SHAKE
// are refused because getHashForOID does not compute them.
//
// RFC 9882 §3.3: "SHA-512 [FIPS180] MUST be supported for use with the
// variants of ML-DSA in this document." and "Verifiers MAY reject a
// signature if the signer's choice of digest algorithm does not meet the
// security requirements of their choice of ML-DSA parameter set." This fork
// rejects, on sign and on verify: a digest weaker than the parameter set
// caps the signature's strength at the digest's.
var mldsaDigests = []struct {
	sig     asn1.ObjectIdentifier
	digests []asn1.ObjectIdentifier
}{
	{OIDSignatureMLDSA44, []asn1.ObjectIdentifier{OIDDigestAlgorithmSHA256, OIDDigestAlgorithmSHA384, OIDDigestAlgorithmSHA512}},
	{OIDSignatureMLDSA65, []asn1.ObjectIdentifier{OIDDigestAlgorithmSHA384, OIDDigestAlgorithmSHA512}},
	{OIDSignatureMLDSA87, []asn1.ObjectIdentifier{OIDDigestAlgorithmSHA512}},
}

// checkMLDSADigest refuses a digestAlgorithm that RFC 9882 Table 1 does not
// list for sig, or one carrying parameters. RFC 9882 §3.3: "When SHA-512 is
// used, the id-sha512 [RFC5754] digest algorithm identifier is used and the
// parameters field MUST be omitted."
func checkMLDSADigest(sig asn1.ObjectIdentifier, digest asn1.ObjectIdentifier, digestParams asn1.RawValue) error {
	if len(digestParams.FullBytes) != 0 {
		return fmt.Errorf("pkcs7: ml-dsa digestAlgorithm %s must have absent parameters (RFC 9882 §3.3)", digest)
	}
	for _, row := range mldsaDigests {
		if !row.sig.Equal(sig) {
			continue
		}
		for _, d := range row.digests {
			if d.Equal(digest) {
				return nil
			}
		}
		return fmt.Errorf("pkcs7: digest %s is not suitable for ml-dsa %s (RFC 9882 §3.3 Table 1)", digest, sig)
	}
	return fmt.Errorf("pkcs7: %s is not an ml-dsa signature algorithm", sig)
}
