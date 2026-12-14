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

package cievidence

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/aflock-ai/rookery/attestation/timestamp"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// TrustFromPlatform is the platform's CA and TSA from its discovery document,
// the TSA chain anchored to the published bundle the way `cilock verify` binds
// them (design D-A7: the trust is the platform's, never the agent's).
func TrustFromPlatform(platform string) (Trust, error) {
	d, err := config.Discover(platform)
	if err != nil || d.Signing == nil || strings.TrimSpace(d.Signing.TrustBundlePEM) == "" {
		return Trust{}, errors.New("the platform publishes no signing trust bundle")
	}
	certs, err := parseCerts([]byte(d.Signing.TrustBundlePEM))
	if err != nil {
		return Trust{}, err
	}
	var tr Trust
	tr.Roots, tr.Intermediates = rootsAndIntermediates(certs)
	tsaPEM, err := config.FetchTSACertChain(platform, d, []byte(d.Signing.TrustBundlePEM))
	if err != nil || len(tsaPEM) == 0 {
		return Trust{}, errors.New("the platform's timestamp chain could not be read")
	}
	tsa, err := parseCerts(tsaPEM)
	if err != nil {
		return Trust{}, err
	}
	tr.Timestampers = []timestamp.TimestampVerifier{timestamp.NewVerifier(timestamp.VerifyWithCerts(tsa))}
	return tr, nil
}

// rootsAndIntermediates splits a trust bundle: a root is a CA whose issuer is
// its subject and whose own key verifies its signature; everything else is an
// intermediate. Matching names alone would make a CA rollover certificate,
// signed by the previous key, an independent root.
func rootsAndIntermediates(certs []*x509.Certificate) (roots, intermediates []*x509.Certificate) {
	for _, c := range certs {
		if c.IsCA && bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil {
			roots = append(roots, c)
		} else {
			intermediates = append(intermediates, c)
		}
	}
	return roots, intermediates
}

// parseCerts reads every PEM block of p as a certificate; any other block, a
// certificate that does not parse, or no certificate at all is an error.
func parseCerts(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var b *pem.Block
		b, p = pem.Decode(p)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, errors.New("a trust bundle holds a block that is not a certificate")
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("a trust certificate does not parse")
		}
		out = append(out, c)
	}
	if len(bytes.TrimSpace(p)) != 0 {
		return nil, errors.New("a trust bundle holds bytes that are not a PEM block")
	}
	if len(out) == 0 {
		return nil, errors.New("a trust bundle holds no certificate")
	}
	return out, nil
}
