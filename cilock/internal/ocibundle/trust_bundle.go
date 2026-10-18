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

package ocibundle

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/aflock-ai/rookery/attestation/dsse"
)

// TrustBundle is the set of CA certificates the verifier of a bundle will be
// configured with: for the hosted platform, discovery's
// signing.trust_bundle_pem. An intermediate the envelope carries may be left
// out of the bundle only when this set holds the same DER bytes, so the
// verifier can still build the chain the envelope carried
// (docs/design/cilock-oci-attach.md §8b point 2).
type TrustBundle struct {
	der [][]byte
}

// ParseTrustBundle reads PEM CA certificates. It refuses anything else: no
// certificate at all, a block that is not a CERTIFICATE, a certificate that
// does not parse or is not a CA, and anything but whitespace after the last
// block (a truncated block reads as that). Text before a block is allowed, as
// PEM bundles carry comments there.
func ParseTrustBundle(p []byte) (*TrustBundle, error) {
	tb := &TrustBundle{}
	rest := p
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != dsse.PemTypeCertificate {
			return nil, fmt.Errorf("trust bundle: a %q block is not a certificate", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("trust bundle: parse certificate %d: %w", len(tb.der)+1, err)
		}
		if !c.BasicConstraintsValid || !c.IsCA {
			return nil, fmt.Errorf("trust bundle: %q is not a CA certificate", c.Subject.String())
		}
		tb.der = append(tb.der, block.Bytes)
	}
	if len(tb.der) == 0 {
		return nil, errors.New("trust bundle holds no certificates")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("trust bundle: data that is not a PEM certificate after the last certificate")
	}
	return tb, nil
}

// holds reports whether the bundle carries exactly these DER bytes.
func (tb *TrustBundle) holds(der []byte) bool {
	if tb == nil {
		return false
	}
	for _, d := range tb.der {
		if bytes.Equal(d, der) {
			return true
		}
	}
	return false
}

// Options changes what FromEnvelopeWith may leave out.
type Options struct {
	// TrustBundle, when set, lets an intermediate the bundle holds byte for
	// byte be omitted. Nothing else is omitted on its account.
	TrustBundle *TrustBundle
}
