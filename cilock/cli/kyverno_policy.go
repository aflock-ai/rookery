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

package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/config"
	"github.com/sigstore/sigstore-go/pkg/root"
)

// The trust half of cilock kyverno policy --keyless
// (docs/design/planned/kyverno-keyless-platform-vsa.md §2): the platform's
// Fulcio and TSA chains, read from its discovery document and assembled into
// the sigstore trusted root the rendered policy carries inline.

type keylessTrust struct {
	issuer      string
	fulcio      []*x509.Certificate
	tsaChain    []*x509.Certificate
	trustedRoot []byte
}

// discoverKeylessTrust reads the platform's Fulcio and TSA chains from its
// discovery document and builds the inline trusted root from them.
func discoverKeylessTrust(platformURL string) (keylessTrust, error) {
	d, err := config.Discover(platformURL)
	if err != nil {
		return keylessTrust{}, err
	}
	if d.Signing == nil || strings.TrimSpace(d.Signing.TrustBundlePEM) == "" {
		return keylessTrust{}, errors.New("discovery names no signing.trust_bundle_pem: the platform publishes no Fulcio chain to trust")
	}
	tsaPEM, err := config.FetchTSACertChain(platformURL, d, []byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return keylessTrust{}, err
	}
	if len(tsaPEM) == 0 {
		return keylessTrust{}, errors.New("discovery names no signing.tsa_cert_chain_url: without the TSA, Kyverno cannot verify an expired keyless certificate")
	}
	fulcio, err := parseCertsPEM([]byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return keylessTrust{}, fmt.Errorf("signing.trust_bundle_pem: %w", err)
	}
	tsa, err := parseCertsPEM(tsaPEM)
	if err != nil {
		return keylessTrust{}, fmt.Errorf("TSA chain: %w", err)
	}
	tr, err := keylessTrustedRoot(fulcio, tsa)
	if err != nil {
		return keylessTrust{}, err
	}
	return keylessTrust{issuer: d.Signing.FulcioOIDCIssuer, fulcio: fulcio, tsaChain: tsa, trustedRoot: tr}, nil
}

// parseCertsPEM reads every CERTIFICATE block and refuses any other block,
// anything that does not parse, and an empty input.
func parseCertsPEM(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := p
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %q block is not a certificate", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("holds no PEM certificate")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("holds data that is not a PEM certificate after the last certificate")
	}
	return out, nil
}

func selfSigned(c *x509.Certificate) bool {
	return c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

// chainUnder orders the certificates from leaf-most to the one root signs,
// requiring that every one of them chains to that root through the others.
// A certificate outside the chain is an error: a trust bundle the policy
// would silently not use is a bundle somebody misread.
func chainUnder(rootCert *x509.Certificate, certs []*x509.Certificate) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	parent := rootCert
	left := append([]*x509.Certificate(nil), certs...)
	for len(left) > 0 {
		next := -1
		for i, c := range left {
			if bytes.Equal(c.RawIssuer, parent.RawSubject) && c.CheckSignatureFrom(parent) == nil {
				next = i
				break
			}
		}
		if next < 0 {
			return nil, fmt.Errorf("%q does not chain to %q", left[0].Subject.String(), rootCert.Subject.String())
		}
		chain = append([]*x509.Certificate{left[next]}, chain...)
		parent = left[next]
		left = append(left[:next], left[next+1:]...)
	}
	return chain, nil
}

// keylessTrustedRoot builds the sigstore trusted root Kyverno's
// ImageValidatingPolicy takes as attestors[].cosign.trustedRoot: one Fulcio
// CA (exactly one self-signed root, every other certificate chaining to it)
// and one TSA (a leaf, any intermediates, a root). No logs.
func keylessTrustedRoot(fulcio, tsa []*x509.Certificate) ([]byte, error) {
	fca, err := fulcioAuthority(fulcio)
	if err != nil {
		return nil, fmt.Errorf("signing.trust_bundle_pem: %w", err)
	}
	ta, err := tsaAuthority(tsa)
	if err != nil {
		return nil, fmt.Errorf("TSA chain: %w", err)
	}
	tr, err := root.NewTrustedRoot(root.TrustedRootMediaType01, []root.CertificateAuthority{fca}, nil, []root.TimestampingAuthority{ta}, nil)
	if err != nil {
		return nil, err
	}
	b, err := tr.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func fulcioAuthority(certs []*x509.Certificate) (*root.FulcioCertificateAuthority, error) {
	var roots, rest []*x509.Certificate
	for _, c := range certs {
		switch {
		case !c.IsCA:
			return nil, fmt.Errorf("%q is not a CA certificate", c.Subject.String())
		case selfSigned(c):
			roots = append(roots, c)
		default:
			rest = append(rest, c)
		}
	}
	if len(roots) != 1 {
		return nil, fmt.Errorf("holds %d self-signed roots, want exactly 1", len(roots))
	}
	inters, err := chainUnder(roots[0], rest)
	if err != nil {
		return nil, err
	}
	return &root.FulcioCertificateAuthority{Root: roots[0], Intermediates: inters, ValidityPeriodStart: roots[0].NotBefore}, nil
}

func tsaAuthority(certs []*x509.Certificate) (*root.SigstoreTimestampingAuthority, error) {
	var roots, cas, leaves []*x509.Certificate
	for _, c := range certs {
		switch {
		case !c.IsCA:
			leaves = append(leaves, c)
		case selfSigned(c):
			roots = append(roots, c)
		default:
			cas = append(cas, c)
		}
	}
	if len(roots) != 1 || len(leaves) != 1 {
		return nil, fmt.Errorf("the TSA chain holds %d self-signed roots and %d leaf certificates, want exactly 1 of each", len(roots), len(leaves))
	}
	chain, err := chainUnder(roots[0], append(cas, leaves[0]))
	if err != nil {
		return nil, err
	}
	if chain[0] != leaves[0] {
		return nil, errors.New("the TSA leaf is not at the end of its chain")
	}
	return &root.SigstoreTimestampingAuthority{Root: roots[0], Intermediates: chain[1:], Leaf: leaves[0], ValidityPeriodStart: roots[0].NotBefore}, nil
}
