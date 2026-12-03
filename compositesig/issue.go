// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package compositesig

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
)

// CreateCertificate issues a certificate whose subject key is the composite
// pub, signed by a CA whose own signer crypto/x509 supports (ECDSA, RSA,
// Ed25519, ML-DSA). crypto/x509 cannot marshal a composite key, so:
//
//  1. x509.CreateCertificate builds and signs the certificate with a fresh
//     throwaway P-256 public key in the subject key's place. That signed
//     placeholder certificate never leaves this function, and the
//     throwaway private key is discarded unused.
//  2. The TBSCertificate's subjectPublicKeyInfo is replaced with pub's
//     (RFC 5280 Section 4.1.2.7, RFC 10073 Section 5.1); nothing else changes.
//  3. The new TBSCertificate is signed with the same signer, hash and
//     options x509 used in step 1, under the same signatureAlgorithm.
//
// SubjectKeyId: x509 would derive it from the placeholder, so when the
// template has none this sets it first, to RFC 7093 Section 2 method 1 (the
// leftmost 160 bits of SHA-256 over pub's subjectPublicKey bits). A template
// SubjectKeyId is kept as given. AuthorityKeyId is the parent's SubjectKeyId
// (RFC 5280 Section 4.2.1.1); a template that names any other key, such as
// one copied from a certificate an earlier CA key issued, is refused.
//
// The result is checked before it is returned: x509.ParseCertificate parses
// it, its key is pub, and CheckSignatureFrom(parent) verifies it.
func CreateCertificate(r io.Reader, template, parent *x509.Certificate, pub *PublicKey, signer crypto.Signer) ([]byte, error) {
	if template == nil || parent == nil || pub == nil || signer == nil {
		return nil, errors.New("compositesig: CreateCertificate needs a template, parent, key and signer")
	}
	if r == nil {
		r = rand.Reader
	}
	spki, err := MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	tmpl, err := keyIDs(template, parent, pub)
	if err != nil {
		return nil, err
	}
	cert, opts, err := placeholderCertificate(r, tmpl, parent, signer)
	if err != nil {
		return nil, err
	}
	tbs, err := replaceSPKI(cert.Signed, spki)
	if err != nil {
		return nil, err
	}
	sig, err := resign(r, signer, opts, tbs)
	if err != nil {
		return nil, err
	}
	cert.Signed = asn1.RawValue{FullBytes: tbs}
	cert.Signature = asn1.BitString{Bytes: sig, BitLength: 8 * len(sig)}
	out, err := asn1.Marshal(cert)
	if err != nil {
		return nil, err
	}
	if err := checkIssued(out, spki, parent); err != nil {
		return nil, err
	}
	return out, nil
}

// keyIDs returns a copy of template with its key identifiers set: the
// AuthorityKeyId from parent, the SubjectKeyId from pub unless given.
func keyIDs(template, parent *x509.Certificate, pub *PublicKey) (*x509.Certificate, error) {
	tmpl := *template
	// x509 skips AuthorityKeyId when subject and issuer names match (a CA
	// rollover) and keeps a template's, so set it from the issuer here.
	if len(tmpl.AuthorityKeyId) > 0 && !bytes.Equal(tmpl.AuthorityKeyId, parent.SubjectKeyId) {
		return nil, fmt.Errorf("compositesig: template AuthorityKeyId %x is not the parent's SubjectKeyId %x", tmpl.AuthorityKeyId, parent.SubjectKeyId)
	}
	tmpl.AuthorityKeyId = parent.SubjectKeyId
	if len(tmpl.SubjectKeyId) == 0 {
		sum := sha256.Sum256(pub.Bytes())
		tmpl.SubjectKeyId = sum[:20]
	}
	return &tmpl, nil
}

// placeholderCertificate is step 1: crypto/x509 builds and signs tmpl with
// a throwaway subject key, and reports the signer options it chose.
func placeholderCertificate(r io.Reader, tmpl, parent *x509.Certificate, signer crypto.Signer) (signedEnvelope, crypto.SignerOpts, error) {
	var cert signedEnvelope
	placeholder, err := newPlaceholder()
	if err != nil {
		return cert, nil, err
	}
	rec := &recordingSigner{Signer: signer}
	der, err := x509.CreateCertificate(r, tmpl, parent, placeholder, rec)
	if err != nil {
		return cert, nil, err
	}
	if rec.calls != 1 {
		return cert, nil, fmt.Errorf("compositesig: x509 signed %d times, want 1", rec.calls)
	}
	if rest, err := asn1.Unmarshal(der, &cert); err != nil || len(rest) != 0 {
		return cert, nil, errors.New("compositesig: cannot re-read the certificate x509 built")
	}
	return cert, rec.opts, nil
}

// resign signs tbs as crypto/x509 signed the placeholder: hashed with the
// options' hash when it names one, else the message itself.
func resign(r io.Reader, signer crypto.Signer, opts crypto.SignerOpts, tbs []byte) ([]byte, error) {
	signed := tbs
	if h := opts.HashFunc(); h != 0 {
		hh := h.New()
		hh.Write(tbs)
		signed = hh.Sum(nil)
	}
	return signer.Sign(r, signed, opts)
}

// checkIssued is CreateCertificate's last step: the certificate parses,
// carries spki, and verifies under parent.
func checkIssued(der, spki []byte, parent *x509.Certificate) error {
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("compositesig: issued certificate does not parse: %w", err)
	}
	if !bytes.Equal(parsed.RawSubjectPublicKeyInfo, spki) {
		return errors.New("compositesig: issued certificate does not carry the composite key")
	}
	if !bytes.Equal(parsed.AuthorityKeyId, parent.SubjectKeyId) {
		return fmt.Errorf("compositesig: issued certificate names authority key %x, not the parent's %x", parsed.AuthorityKeyId, parent.SubjectKeyId)
	}
	if err := CheckCertificateSignatureFrom(parsed, parent); err != nil {
		return fmt.Errorf("compositesig: issued certificate does not verify: %w", err)
	}
	return nil
}

// newPlaceholder returns the throwaway subject key; a variable so the tests
// can see which key must not survive into the certificate.
var newPlaceholder = func() (crypto.PublicKey, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return &k.PublicKey, nil
}

// recordingSigner passes Sign through and keeps the options x509 chose.
type recordingSigner struct {
	crypto.Signer
	opts  crypto.SignerOpts
	calls int
}

func (s *recordingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.calls++
	if opts == nil {
		opts = crypto.Hash(0)
	}
	s.opts = opts
	return s.Signer.Sign(r, digest, opts)
}

// replaceSPKI returns tbs with its subjectPublicKeyInfo, the seventh element
// of a version 3 TBSCertificate (RFC 5280 Section 4.1), replaced by spki.
func replaceSPKI(tbs asn1.RawValue, spki []byte) ([]byte, error) {
	if tbs.Class != asn1.ClassUniversal || tbs.Tag != asn1.TagSequence || !tbs.IsCompound {
		return nil, errors.New("compositesig: TBSCertificate is not a SEQUENCE")
	}
	var elems [][]byte
	for rest := tbs.Bytes; len(rest) > 0; {
		var e asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &e); err != nil {
			return nil, err
		}
		elems = append(elems, e.FullBytes)
	}
	// version [0], serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
	if len(elems) < 7 || len(elems[0]) == 0 || elems[0][0] != 0xa0 {
		return nil, errors.New("compositesig: TBSCertificate is not version 3")
	}
	elems[6] = spki
	return asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(elems, nil)})
}
