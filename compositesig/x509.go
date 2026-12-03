// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package compositesig

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
)

// crypto/x509 parses a certificate or CSR whose key or signature is
// composite (it leaves PublicKey nil and SignatureAlgorithm unknown) but
// cannot check one. These helpers do, from the raw fields x509 keeps. In
// X.509 and PKCS #10 the composite context is empty (RFC 10073 Section 3.2,
// Appendix E's x5c).

// signedEnvelope is Certificate and CertificationRequest alike (RFC 5280
// Section 4.1, RFC 2986 Section 4.2): the signed bytes, the algorithm, the value.
type signedEnvelope struct {
	Signed    asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
	Signature asn1.BitString
}

// tbsPrefix reads a TBSCertificate up to its signature AlgorithmIdentifier;
// encoding/asn1 ignores the elements after it.
type tbsPrefix struct {
	Version   int `asn1:"optional,explicit,default:0,tag:0"`
	Serial    asn1.RawValue
	Algorithm pkix.AlgorithmIdentifier
}

// IsCompositeOID reports whether oid names one of Algorithms().
func IsCompositeOID(oid asn1.ObjectIdentifier) bool {
	_, err := AlgorithmByOID(oid)
	return err == nil
}

// CheckSignature verifies sig over signed for the composite signature
// algorithm algOID. The key must be of that same variant: a key of another
// variant, or any OID that is not composite, is a refusal.
func CheckSignature(algOID asn1.ObjectIdentifier, signed, sig []byte, pub *PublicKey) error {
	alg, err := AlgorithmByOID(algOID)
	if err != nil {
		return err
	}
	if pub == nil || pub.alg != alg {
		return fmt.Errorf("compositesig: %v signature needs a %s key", algOID, alg)
	}
	return Verify(pub, signed, sig, "")
}

// parseEnvelope splits a signed DER structure and requires its algorithm to
// be composite with parameters absent.
func parseEnvelope(der []byte) (signedEnvelope, error) {
	var e signedEnvelope
	if err := strictUnmarshal(der, &e); err != nil {
		return e, fmt.Errorf("compositesig: %w", err)
	}
	if e.Signature.BitLength != 8*len(e.Signature.Bytes) {
		return e, errors.New("compositesig: malformed signed structure")
	}
	if _, err := algorithmOf(e.Algorithm); err != nil {
		return e, err
	}
	return e, nil
}

// CheckCertificateSignatureFrom reports whether parent signed child, for a
// child whose signature algorithm is composite; any other child is passed to
// child.CheckSignatureFrom unchanged. It applies the same CA checks as
// crypto/x509 (basic constraints, keyCertSign) before the signature.
func CheckCertificateSignatureFrom(child, parent *x509.Certificate) error {
	if child == nil || parent == nil {
		return errors.New("compositesig: nil certificate")
	}
	var outer signedEnvelope
	if _, err := asn1.Unmarshal(child.Raw, &outer); err != nil {
		return fmt.Errorf("compositesig: certificate: %w", err)
	}
	if !IsCompositeOID(outer.Algorithm.Algorithm) {
		return child.CheckSignatureFrom(parent)
	}
	e, err := parseEnvelope(child.Raw)
	if err != nil {
		return err
	}
	var tbs tbsPrefix
	if _, err := asn1.Unmarshal(child.RawTBSCertificate, &tbs); err != nil {
		return fmt.Errorf("compositesig: TBSCertificate: %w", err)
	}
	// RFC 5280 Section 4.1.1.2: the inner and outer identifiers must match.
	if !tbs.Algorithm.Algorithm.Equal(e.Algorithm.Algorithm) || len(tbs.Algorithm.Parameters.FullBytes) != 0 {
		return errors.New("compositesig: inner and outer signature algorithms differ")
	}
	if !bytes.Equal(e.Signed.FullBytes, child.RawTBSCertificate) {
		return errors.New("compositesig: certificate does not sign its TBSCertificate")
	}
	if err := checkIssuer(parent); err != nil {
		return err
	}
	pub, err := ParsePKIXPublicKey(parent.RawSubjectPublicKeyInfo)
	if err != nil {
		return err
	}
	return CheckSignature(e.Algorithm.Algorithm, child.RawTBSCertificate, e.Signature.Bytes, pub)
}

// checkIssuer is crypto/x509's CheckSignatureFrom CA test: a version 3
// parent must be a CA, and a parent with key usage must allow keyCertSign.
func checkIssuer(parent *x509.Certificate) error {
	if parent.Version == 3 && !parent.BasicConstraintsValid || parent.BasicConstraintsValid && !parent.IsCA {
		return x509.ConstraintViolationError{}
	}
	if parent.KeyUsage != 0 && parent.KeyUsage&x509.KeyUsageCertSign == 0 {
		return x509.ConstraintViolationError{}
	}
	return nil
}

// CheckCSRSignature verifies a PKCS #10 request whose key and signature are
// composite (RFC 2986 Section 4.2); any other request is passed to
// csr.CheckSignature unchanged.
func CheckCSRSignature(csr *x509.CertificateRequest) error {
	if csr == nil {
		return errors.New("compositesig: nil certificate request")
	}
	var outer signedEnvelope
	if _, err := asn1.Unmarshal(csr.Raw, &outer); err != nil {
		return fmt.Errorf("compositesig: certificate request: %w", err)
	}
	if !IsCompositeOID(outer.Algorithm.Algorithm) {
		return csr.CheckSignature()
	}
	e, err := parseEnvelope(csr.Raw)
	if err != nil {
		return err
	}
	if !bytes.Equal(e.Signed.FullBytes, csr.RawTBSCertificateRequest) {
		return errors.New("compositesig: request does not sign its CertificationRequestInfo")
	}
	// RFC 2986 Section 4.1: version, subject, subjectPKInfo, [0] attributes.
	var info struct {
		Version int
		Subject asn1.RawValue
		SPKI    asn1.RawValue
	}
	if _, err := asn1.Unmarshal(e.Signed.FullBytes, &info); err != nil {
		return fmt.Errorf("compositesig: CertificationRequestInfo: %w", err)
	}
	if !bytes.Equal(info.SPKI.FullBytes, csr.RawSubjectPublicKeyInfo) {
		return errors.New("compositesig: request names another key than it signs")
	}
	pub, err := ParsePKIXPublicKey(info.SPKI.FullBytes)
	if err != nil {
		return err
	}
	return CheckSignature(e.Algorithm.Algorithm, e.Signed.FullBytes, e.Signature.Bytes, pub)
}
