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

// Package assurance reads the authenticator assurance level the platform's
// Fulcio fork stamps on a keyless leaf. It is a thin face over
// attestation/assurance, the one strict parser the policy engine, judge-api
// and jade also use (#12619).
package assurance

import (
	"crypto/x509"

	shared "github.com/aflock-ai/rookery/attestation/assurance"
)

// OIDLeafAssurance is the fork-local extension
// (subtrees/fulcio/pkg/identity/email/principal.go,
// OIDAuthenticatorAssuranceLevel): a non-critical DER UTF8String holding the
// signing token's acr claim, absent when the token carried none.
var OIDLeafAssurance = shared.OID

// ShortAAL collapses an acr value to "aal1", "aal2" or "aal3", or "" when it
// names no level this build knows. The bare short form maps to itself,
// because leaves minted before the URN existed carry it. Anything else is no
// level, never a guess.
func ShortAAL(acr string) string { return shared.ShortAAL(acr) }

// FromLeaf returns the acr value the leaf records and whether it records one.
// An extension that is not one primitive DER UTF8String (PrintableString and
// the other string types included), or is empty, is an error, never an
// absence, and so is an extension that appears more than once: a leaf stating
// two levels states none, whichever occurrence a reader happened to take.
func FromLeaf(leaf *x509.Certificate) (acr string, present bool, err error) {
	return shared.ACR(leaf.Extensions)
}
