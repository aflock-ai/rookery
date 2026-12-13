package pkcs7

// Fork-owned (TestifySec, #24619): SignerInfo signature algorithms implemented
// outside this module and registered by the caller. RFC 10082 composite
// ML-DSA lives in github.com/aflock-ai/rookery/compositesig/cms, which this
// module cannot import (its go directive stays at upstream's). Nothing is
// registered by default: a binary verifies composite SignerInfo only after it
// calls that package's Register.

import (
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"
)

// SignatureAlgorithm is a SignerInfo signatureAlgorithm this package does not
// implement itself. It signs the message the way RFC 10082 §3.3 and RFC 9882
// §3.2 do: the DER of the signed attributes, or the eContent when there are
// none, passed whole to crypto.Signer.Sign with crypto.Hash(0).
type SignatureAlgorithm struct {
	// OID is the signatureAlgorithm. It is written and accepted only with
	// absent parameters.
	OID asn1.ObjectIdentifier
	// Digest is the one digestAlgorithm the signature algorithm allows
	// (RFC 10082 §3.4 Table 1), written and accepted with absent parameters.
	Digest asn1.ObjectIdentifier
	// ForKey reports whether a signer's public key signs with OID.
	ForKey func(crypto.PublicKey) bool
	// Verify checks sig over msg with the key in the signer certificate's
	// DER SubjectPublicKeyInfo. It returns nil only for a valid signature.
	Verify func(spki, msg, sig []byte) error
}

var (
	extensionsMu sync.RWMutex
	extensions   []SignatureAlgorithm
)

// RegisterSignatureAlgorithm adds a signature algorithm. It refuses an OID the
// package implements itself or one already registered, a missing function,
// and a digest getHashForOID refuses (SHA-1 included).
func RegisterSignatureAlgorithm(a SignatureAlgorithm) error {
	return RegisterSignatureAlgorithms(a)
}

// RegisterSignatureAlgorithms installs the entire set atomically. If any
// entry is invalid or its OID is already present, the registry is unchanged.
func RegisterSignatureAlgorithms(algorithms ...SignatureAlgorithm) error {
	extensionsMu.Lock()
	defer extensionsMu.Unlock()

	next := make([]SignatureAlgorithm, len(extensions), len(extensions)+len(algorithms))
	copy(next, extensions)
	for _, a := range algorithms {
		if err := a.validate(next); err != nil {
			return err
		}
		a.OID = append(asn1.ObjectIdentifier(nil), a.OID...)
		a.Digest = append(asn1.ObjectIdentifier(nil), a.Digest...)
		next = append(next, a)
	}
	extensions = next
	return nil
}

func (a SignatureAlgorithm) validate(registered []SignatureAlgorithm) error {
	switch {
	case len(a.OID) == 0 || a.ForKey == nil || a.Verify == nil:
		return errors.New("pkcs7: a registered signature algorithm needs an OID, ForKey and Verify")
	case builtinSignatureOID(a.OID):
		return fmt.Errorf("pkcs7: signature algorithm %s is implemented by this package", a.OID)
	}
	if _, err := getHashForOID(a.Digest); err != nil {
		return fmt.Errorf("pkcs7: signature algorithm %s: digest %s: %w", a.OID, a.Digest, err)
	}
	for _, e := range registered {
		if e.OID.Equal(a.OID) {
			return fmt.Errorf("pkcs7: signature algorithm %s is already registered", a.OID)
		}
	}
	return nil
}

// builtinSignatureOID reports a signatureAlgorithm getSignatureAlgorithm (or
// its SHA-1 and DSA refusals) already answers for.
func builtinSignatureOID(oid asn1.ObjectIdentifier) bool {
	for _, b := range []asn1.ObjectIdentifier{
		OIDEncryptionAlgorithmRSA, OIDEncryptionAlgorithmRSASHA1, OIDEncryptionAlgorithmRSASHA256,
		OIDEncryptionAlgorithmRSASHA384, OIDEncryptionAlgorithmRSASHA512,
		OIDDigestAlgorithmECDSASHA1, OIDDigestAlgorithmECDSASHA256, OIDDigestAlgorithmECDSASHA384,
		OIDDigestAlgorithmECDSASHA512, OIDEncryptionAlgorithmECDSAP256, OIDEncryptionAlgorithmECDSAP384,
		OIDEncryptionAlgorithmECDSAP521, OIDDigestAlgorithmDSA, OIDDigestAlgorithmDSASHA1,
		OIDEncryptionAlgorithmEDDSA25519,
	} {
		if oid.Equal(b) {
			return true
		}
	}
	return isMLDSAOID(oid)
}

func extensionByOID(oid asn1.ObjectIdentifier) (SignatureAlgorithm, bool) {
	extensionsMu.RLock()
	defer extensionsMu.RUnlock()
	for _, e := range extensions {
		if e.OID.Equal(oid) {
			return e, true
		}
	}
	return SignatureAlgorithm{}, false
}

// extensionForKey returns the registered algorithm a signer's key signs with.
// A key two registrations both claim is refused, never resolved by order.
func extensionForKey(pub crypto.PublicKey) (SignatureAlgorithm, bool, error) {
	extensionsMu.RLock()
	defer extensionsMu.RUnlock()
	var found []SignatureAlgorithm
	for _, e := range extensions {
		if e.ForKey(pub) {
			found = append(found, e)
		}
	}
	switch len(found) {
	case 0:
		return SignatureAlgorithm{}, false, nil
	case 1:
		return found[0], true, nil
	}
	return SignatureAlgorithm{}, true, fmt.Errorf("pkcs7: %T is claimed by signature algorithms %s and %s", pub, found[0].OID, found[1].OID)
}

// checkDigest applies RFC 10082 §3.4: the digestAlgorithm "MUST be the same
// digest algorithm used by the Composite ML-DSA algorithm", and for id-sha256
// and id-sha512 "the parameters field MUST be omitted". §5 lets a verifier
// accept a mismatch; this one refuses it.
func (a SignatureAlgorithm) checkDigest(digest pkix.AlgorithmIdentifier) error {
	if !digest.Algorithm.Equal(a.Digest) || len(digest.Parameters.FullBytes) != 0 {
		return fmt.Errorf("pkcs7: signature algorithm %s needs digestAlgorithm %s with absent parameters, not %s (RFC 10082 §3.4)", a.OID, a.Digest, digest.Algorithm)
	}
	return nil
}

// verifyExtension verifies a SignerInfo whose signatureAlgorithm is
// registered; handled is false for any other SignerInfo.
func verifyExtension(ee *x509.Certificate, signer signerInfo, signed []byte) (handled bool, err error) {
	a, ok := extensionByOID(signer.DigestEncryptionAlgorithm.Algorithm)
	if !ok {
		return false, nil
	}
	// RFC 10082 §3.4: "the parameters field MUST be absent".
	if len(signer.DigestEncryptionAlgorithm.Parameters.FullBytes) != 0 {
		return true, fmt.Errorf("pkcs7: signatureAlgorithm %s must have absent parameters (RFC 10082 §3.4)", a.OID)
	}
	if err := a.checkDigest(signer.DigestAlgorithm); err != nil {
		return true, err
	}
	return true, a.Verify(ee.RawSubjectPublicKeyInfo, signed, signer.EncryptedDigest)
}
