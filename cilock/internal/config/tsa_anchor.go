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

package config

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// ErrTSAChainNotAnchored marks a fetched TSA chain that does not chain to a
// root in the trust the caller already holds. It is a refusal, not a transport
// failure: callers that treat fetch errors as best-effort must still stop on it.
var ErrTSAChainNotAnchored = errors.New("platform TSA chain is not anchored in the pinned trust bundle")

const pemCertificate = "CERTIFICATE"

var pemBegin = []byte("-----BEGIN")

// requireTSAChainAnchored refuses a TSA chain unless every certificate in it is
// vouched for by a self-signed root in anchorsPEM (#12617).
//
// The discovery trust bundle is pinned on first use (GHSA #5988); the TSA chain
// is fetched fresh on every verify. Without this check whoever controls the
// platform host after the pin could serve their own TSA root, backdate a
// timestamp, and make a signature from an expired (or leaked) leaf look valid.
// The platform derives its Fulcio CA and its TSA from one Root CA, so its real
// TSA chain always anchors in the pinned bundle.
//
// Each certificate in the chain must be one of:
//   - a self-issued certificate byte-equal to an anchor root;
//   - a CA certificate that verifies to an anchor root;
//   - a non-CA certificate whose only extended key usage is id-kp-timeStamping
//     and that verifies to an anchor root.
//
// The chain must hold at least one certificate and nothing but CERTIFICATE PEM
// blocks. A certificate anchors if some path from it to a pinned root is valid
// at some instant, not necessarily now: a chain whose leaf has since expired
// still anchors (old timestamps stay verifiable), and so does a leaf whose
// NotBefore precedes its issuer's.
func requireTSAChainAnchored(chainPEM, anchorsPEM []byte) error {
	anchors, err := selfSignedRoots(anchorsPEM)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTSAChainNotAnchored, err)
	}
	if len(anchors) == 0 {
		return fmt.Errorf("%w: the trust bundle holds no self-signed root", ErrTSAChainNotAnchored)
	}
	chain, err := strictPEMCertificates(chainPEM)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTSAChainNotAnchored, err)
	}
	if len(chain) == 0 {
		return fmt.Errorf("%w: the chain holds no certificate", ErrTSAChainNotAnchored)
	}
	rootPool := x509.NewCertPool()
	for _, a := range anchors {
		rootPool.AddCert(a)
	}
	intermediates := x509.NewCertPool()
	for _, c := range chain {
		if !bytes.Equal(c.RawSubject, c.RawIssuer) {
			intermediates.AddCert(c)
		}
	}
	// A path is valid over the overlap of its certificates' validity, which
	// starts at the latest NotBefore on the path. Every certificate's NotBefore
	// is a candidate, so the start of any path's overlap is among them.
	var times []time.Time
	for _, c := range append(append([]*x509.Certificate{}, chain...), anchors...) {
		times = append(times, c.NotBefore)
	}
	for _, c := range chain {
		if err := certAnchored(c, anchors, rootPool, intermediates, times); err != nil {
			return fmt.Errorf("%w: %q: %w", ErrTSAChainNotAnchored, c.Subject.String(), err)
		}
	}
	return nil
}

func certAnchored(c *x509.Certificate, anchors []*x509.Certificate, roots, intermediates *x509.CertPool, times []time.Time) error {
	if bytes.Equal(c.RawSubject, c.RawIssuer) {
		for _, a := range anchors {
			if a.Equal(c) {
				return nil
			}
		}
		return errors.New("self-issued certificate is not a pinned root")
	}
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageAny}
	if !c.IsCA {
		// x509.Verify admits a leaf with no EKU extension, or with anyExtendedKeyUsage,
		// for any requested usage, so the usage below alone proves nothing.
		// RFC 3161 section 2.3: the TSA certificate "MUST contain only one instance
		// of the extended key usage field extension ... with KeyPurposeID having
		// value: id-kp-timeStamping".
		if len(c.ExtKeyUsage) != 1 || c.ExtKeyUsage[0] != x509.ExtKeyUsageTimeStamping || len(c.UnknownExtKeyUsage) != 0 {
			return errors.New("leaf certificate's extended key usage is not exactly id-kp-timeStamping")
		}
		usage = []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}
	}
	var err error
	for _, at := range times {
		if _, err = c.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			CurrentTime:   at,
			KeyUsages:     usage,
		}); err == nil {
			return nil
		}
	}
	return err
}

// selfSignedRoots returns the certificates in bundle whose signature verifies
// under their own key. Other certificates (the Fulcio intermediate) are not
// anchors.
func selfSignedRoots(bundle []byte) ([]*x509.Certificate, error) {
	certs, err := strictPEMCertificates(bundle)
	if err != nil {
		return nil, fmt.Errorf("trust bundle: %w", err)
	}
	var roots []*x509.Certificate
	for _, c := range certs {
		if bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil {
			roots = append(roots, c)
		}
	}
	return roots, nil
}

// strictPEMCertificates parses every PEM block in data. A block of another type,
// a certificate that does not parse, or non-whitespace bytes outside the blocks
// is an error.
func strictPEMCertificates(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := data
	for {
		// pem.Decode skips leading junk, and a malformed block, silently.
		// Refuse both: data before the next BEGIN line must be whitespace, and
		// the count of BEGIN lines must equal the count of decoded blocks.
		if i := bytes.Index(rest, pemBegin); i >= 0 && len(bytes.TrimSpace(rest[:i])) != 0 {
			return nil, errors.New("non-PEM data before a certificate block")
		}
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		if bytes.Count(rest[:len(rest)-len(next)], pemBegin) != 1 {
			return nil, errors.New("malformed PEM block")
		}
		if block.Type != pemCertificate {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		certs = append(certs, c)
		rest = next
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trailing non-PEM data")
	}
	return certs, nil
}
