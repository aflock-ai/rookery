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

package root

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/aflock-ai/rookery/compositesig"
)

// Fork-owned (#24619). crypto/x509 cannot check a composite ML-DSA signature
// (RFC 10073 Section 3.2). For a chain holding one, verifyCompositeChain walks
// the CA's path: each link via compositesig.CheckCertificateSignatureFrom
// (x509's own check for a classical link; basicConstraints and keyCertSign),
// then x509.Verify's per-certificate checks (RFC 5280 Section 6.1). It refuses
// what it does not implement: name and policy constraints.

// compositeSigned reports whether cert's signatureAlgorithm is composite.
func compositeSigned(cert *x509.Certificate) bool {
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	_, err := asn1.Unmarshal(cert.Raw, &outer)
	return err == nil && compositesig.IsCompositeOID(outer.Algorithm.Algorithm)
}

// chainHasComposite: the leaf or an intermediate (not the anchor) is composite-signed.
func chainHasComposite(leaf *x509.Certificate, intermediates []*x509.Certificate) bool {
	return compositeSigned(leaf) || slices.ContainsFunc(intermediates, compositeSigned)
}

func (ca *FulcioCertificateAuthority) verifyCompositeChain(leaf *x509.Certificate, at time.Time) ([][]*x509.Certificate, error) {
	if ca.Root == nil {
		return nil, errors.New("composite chain: certificate authority has no root")
	}
	chain, err := ca.extendCompositeChain([]*x509.Certificate{leaf}, at)
	if err != nil {
		return nil, err
	}
	return [][]*x509.Certificate{chain}, nil
}

// extendCompositeChain tries every issuer of the chain's last certificate in
// turn and returns the first complete path to the root that passes every
// check, so an issuer that verifies but fails a check cannot mask another.
func (ca *FulcioCertificateAuthority) extendCompositeChain(chain []*x509.Certificate, at time.Time) ([]*x509.Certificate, error) {
	cur := chain[len(chain)-1]
	if cur.Equal(ca.Root) {
		// Only a path crypto/x509 could not check is this walker's to accept:
		// an all-classical path stays x509's verdict.
		if !slices.ContainsFunc(chain[:len(chain)-1], compositeSigned) {
			return nil, errors.New("composite chain: path has no composite-signed certificate")
		}
		for i, c := range chain {
			if err := checkCompositeChainCert(chain, i, at); err != nil {
				return nil, fmt.Errorf("composite chain: %q: %w", c.Subject, err)
			}
		}
		return chain, nil
	}
	err := fmt.Errorf("composite chain: no trusted issuer verifies %q", cur.Subject)
	// Each certificate at most once in a path, so the walk ends.
	for _, cand := range append(slices.Clone(ca.Intermediates), ca.Root) {
		if slices.ContainsFunc(chain, cand.Equal) || !bytes.Equal(cand.RawSubject, cur.RawIssuer) ||
			compositesig.CheckCertificateSignatureFrom(cur, cand) != nil {
			continue
		}
		var full []*x509.Certificate
		if full, err = ca.extendCompositeChain(append(slices.Clone(chain), cand), at); err == nil {
			return full, nil
		}
	}
	return nil, err
}

// checkCompositeChainCert is x509.Verify's per-certificate check for the
// certificate at index i of chain (0 is the leaf, the last the root).
func checkCompositeChainCert(chain []*x509.Certificate, i int, at time.Time) error {
	c, n := chain[i], len(chain)
	if at.Before(c.NotBefore) || at.After(c.NotAfter) {
		return x509.CertificateInvalidError{Cert: c, Reason: x509.Expired}
	}
	if len(c.UnhandledCriticalExtensions) > 0 {
		return x509.UnhandledCriticalExtension{}
	}
	if len(c.PermittedDNSDomains) > 0 || len(c.ExcludedDNSDomains) > 0 || len(c.PermittedIPRanges) > 0 ||
		len(c.ExcludedIPRanges) > 0 || len(c.PermittedEmailAddresses) > 0 || len(c.ExcludedEmailAddresses) > 0 ||
		len(c.PermittedURIDomains) > 0 || len(c.ExcludedURIDomains) > 0 || c.PermittedDNSDomainsCritical {
		return errors.New("name constraints are not supported in a composite chain")
	}
	if len(c.PolicyMappings) > 0 || c.RequireExplicitPolicy > 0 || c.RequireExplicitPolicyZero ||
		c.InhibitPolicyMapping > 0 || c.InhibitPolicyMappingZero || c.InhibitAnyPolicy > 0 || c.InhibitAnyPolicyZero {
		return errors.New("policy constraints are not supported in a composite chain")
	}
	if i > 0 {
		if i < n-1 && (!c.BasicConstraintsValid || !c.IsCA) {
			return x509.CertificateInvalidError{Cert: c, Reason: x509.NotAuthorizedToSign}
		}
		// RFC 5280 Section 4.2.1.9: the intermediates below this CA that are
		// not self-issued (a key rollover certificate is not counted).
		below := 0
		for _, ic := range chain[1:i] {
			if !bytes.Equal(ic.RawSubject, ic.RawIssuer) {
				below++
			}
		}
		if c.BasicConstraintsValid && c.MaxPathLen >= 0 && below > c.MaxPathLen {
			return x509.CertificateInvalidError{Cert: c, Reason: x509.TooManyIntermediates}
		}
	}
	// Extended key usage nests (as x509.Verify): a certificate that names any
	// must name code signing or anyExtendedKeyUsage.
	if len(c.ExtKeyUsage) > 0 || len(c.UnknownExtKeyUsage) > 0 {
		if !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageCodeSigning) && !slices.Contains(c.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return x509.CertificateInvalidError{Cert: c, Reason: x509.IncompatibleUsage}
		}
	}
	return nil
}
