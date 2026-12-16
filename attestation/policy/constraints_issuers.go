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

package policy

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Listing a root's issuing CAs as intermediates helps build the chain but
// restricts nothing: an envelope may carry any CA certificate that chains to
// the named root. The issuers pin names the CA keys that may have signed the
// leaf (docs/design/planned/cilock-piv-pki-roots.md §4.4), by the SHA-256 of
// their SubjectPublicKeyInfo, so it binds the key that signed and not a name.

// checkIssuers enforces Issuers: the leaf's signature must verify under one
// of the verifier's intermediates or roots whose SPKI digest is listed. A
// malformed entry, "*" included, refuses: a pin that does not parse names
// no key.
func (cc CertConstraint) checkIssuers(verifier *cryptoutil.X509Verifier) error {
	if len(cc.Issuers) == 0 {
		return nil
	}
	for _, pin := range cc.Issuers {
		if !isSPKIDigest(pin) {
			return fmt.Errorf("issuers entry %q is not a lower-case hex SHA-256 of a CA's SubjectPublicKeyInfo", pin)
		}
	}
	leaf := verifier.Certificate()
	candidates := append(slices.Clone(verifier.Intermediates()), verifier.Roots()...)
	for _, ca := range candidates {
		if !slices.Contains(cc.Issuers, spkiDigest(ca)) {
			continue
		}
		// The CA's key signed the leaf: bound to the signature, not to the
		// issuer name the leaf claims.
		if ca.IsCA && leaf.CheckSignatureFrom(ca) == nil {
			return nil
		}
	}
	return fmt.Errorf("cert %q was not signed by a CA key the constraint pins", leaf.Subject.String())
}

func spkiDigest(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

func isSPKIDigest(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
