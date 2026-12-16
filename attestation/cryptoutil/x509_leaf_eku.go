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
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// A signing leaf must carry codeSigning or no extended key usage at all
// (verifyChain). An enterprise PKI issues a person's PIV signature
// certificate for document and email signing, so it carries emailProtection
// or a document-signing OID instead, and its chain is refused before any
// functionary runs. A trusted root may declare the extended key usages a leaf
// chaining to it may carry instead (docs/design/planned/cilock-piv-pki-roots.md
// §4.1). The allowance is the root's alone: a leaf chaining to any other root
// still needs codeSigning, and a declaration for a certificate that is not one
// of the verifier's trusted roots admits nothing.

var (
	oidExtKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidExtKeyUsageAny      = asn1.ObjectIdentifier{2, 5, 29, 37, 0}
	oidExtKeyUsageCodeSign = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 3}
)

// ErrLeafExtKeyUsage is a chain that a root's extended key usage allowance
// was tried on and did not admit.
var ErrLeafExtKeyUsage = errors.New("signing leaf's extended key usage is not allowed by its root")

// rootLeafEKUs is one trusted root's allowance.
type rootLeafEKUs struct {
	root *x509.Certificate
	oids []asn1.ObjectIdentifier
}

// ParseExtKeyUsageOIDs parses dotted-decimal extended key usage OIDs. An
// empty, malformed or repeated entry is an error: a declaration that does not
// parse must refuse the policy, never shrink to what did.
func ParseExtKeyUsageOIDs(dotted []string) ([]asn1.ObjectIdentifier, error) {
	out := make([]asn1.ObjectIdentifier, 0, len(dotted))
	for _, s := range dotted {
		oid, err := parseDottedOID(s)
		if err != nil {
			return nil, fmt.Errorf("extended key usage %q: %w", s, err)
		}
		if slices.ContainsFunc(out, oid.Equal) {
			return nil, fmt.Errorf("extended key usage %q is listed twice", s)
		}
		out = append(out, oid)
	}
	return out, nil
}

func parseDottedOID(s string) (asn1.ObjectIdentifier, error) {
	arcs := strings.Split(s, ".")
	if len(arcs) < 2 {
		return nil, errors.New("not a dotted-decimal OID")
	}
	oid := make(asn1.ObjectIdentifier, len(arcs))
	for i, a := range arcs {
		if a == "" || (len(a) > 1 && a[0] == '0') || strings.TrimLeft(a, "0123456789") != "" {
			return nil, errors.New("not a dotted-decimal OID")
		}
		n, err := strconv.Atoi(a)
		if err != nil {
			return nil, errors.New("arc out of range")
		}
		oid[i] = n
	}
	if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
		return nil, errors.New("not a valid OID")
	}
	return oid, nil
}

// WithLeafExtKeyUsages declares the extended key usages a signing leaf that
// chains to root may carry instead of codeSigning. It admits nothing unless
// root is one of the verifier's trusted roots.
func WithLeafExtKeyUsages(root *x509.Certificate, oids ...asn1.ObjectIdentifier) X509VerifierOption {
	return func(v *X509Verifier) {
		v.leafEKUs = append(v.leafEKUs, rootLeafEKUs{root: root, oids: slices.Clone(oids)})
	}
}

// declaredEKUChains builds the leaf's chains under each trusted root that
// declares an allowance (only those equal to only, when only is not nil) and
// keeps the chains whose extended key usages that allowance admits. It is
// tried only after the codeSigning chain was refused.
func (v *X509Verifier) declaredEKUChains(only *x509.Certificate) ([][]*x509.Certificate, error) {
	var chains [][]*x509.Certificate
	lastErr := ErrLeafExtKeyUsage
	for _, d := range v.leafEKUs {
		if d.root == nil || len(d.oids) == 0 || !slices.ContainsFunc(v.roots, d.root.Equal) {
			continue
		}
		if only != nil && !only.Equal(d.root) {
			continue
		}
		found, err := v.cert.Verify(x509.VerifyOptions{
			CurrentTime:   v.trustedTime,
			Roots:         certificatesToPool([]*x509.Certificate{d.root}),
			Intermediates: certificatesToPool(v.intermediates),
			// Purposes are checked below, against OIDs Go has no name for.
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		if err != nil {
			lastErr = err
			continue
		}
		for _, chain := range found {
			if err := chainAllowsPurpose(chain, d.oids); err != nil {
				lastErr = err
				continue
			}
			chains = append(chains, chain)
		}
	}
	if len(chains) == 0 {
		return nil, lastErr
	}
	return chains, nil
}

// chainAllowsPurpose reports whether some purpose (codeSigning or a declared
// OID) is permitted by the leaf and by every CA certificate above it that
// carries an extended key usage, as Go nests codeSigning. anyExtendedKeyUsage
// on a CA permits every purpose, as in Go. A leaf carrying it never gets
// here: Go's codeSigning check admits such a leaf, as it did before any
// allowance existed.
func chainAllowsPurpose(chain []*x509.Certificate, declared []asn1.ObjectIdentifier) error {
	purposes := append([]asn1.ObjectIdentifier{oidExtKeyUsageCodeSign}, declared...)
	leaf, present, err := extKeyUsageOIDs(chain[0])
	if err != nil {
		return err
	}
	if present {
		purposes = slices.DeleteFunc(purposes, func(p asn1.ObjectIdentifier) bool { return !slices.ContainsFunc(leaf, p.Equal) })
	}
	for _, ca := range chain[1:] {
		usages, present, err := extKeyUsageOIDs(ca)
		if err != nil {
			return err
		}
		if !present || slices.ContainsFunc(usages, oidExtKeyUsageAny.Equal) {
			continue
		}
		purposes = slices.DeleteFunc(purposes, func(p asn1.ObjectIdentifier) bool { return !slices.ContainsFunc(usages, p.Equal) })
	}
	if len(purposes) == 0 {
		return fmt.Errorf("%w: leaf %q", ErrLeafExtKeyUsage, chain[0].Subject.String())
	}
	return nil
}

// extKeyUsageOIDs reads a certificate's extended key usage extension as OIDs,
// including those crypto/x509 has no name for.
func extKeyUsageOIDs(c *x509.Certificate) ([]asn1.ObjectIdentifier, bool, error) {
	for _, e := range c.Extensions {
		if !e.Id.Equal(oidExtKeyUsage) {
			continue
		}
		var oids []asn1.ObjectIdentifier
		rest, err := asn1.Unmarshal(e.Value, &oids)
		if err != nil || len(rest) > 0 {
			return nil, true, fmt.Errorf("%w: unreadable extended key usage on %q", ErrLeafExtKeyUsage, c.Subject.String())
		}
		return oids, true, nil
	}
	return nil, false, nil
}
