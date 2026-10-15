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

// Package assurance is the one strict reader of the platform Fulcio's leaf
// assurance extension. The policy engine, cilock, judge-api and jade all read
// it through here, so no reader can grant a level another refuses (#12619).
package assurance

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"unicode/utf8"
)

// OID is the fork-local extension the platform Fulcio stamps on a signing leaf
// (subtrees/fulcio/pkg/identity/email/principal.go,
// OIDAuthenticatorAssuranceLevel): a non-critical DER UTF8String holding the
// signing token's acr claim, absent when the token carried none.
var OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 100}

// The short levels Level returns.
const (
	AAL1 = "aal1"
	AAL2 = "aal2"
	AAL3 = "aal3"
)

// acrToShort maps every value the platform has minted to its level: the URN
// it mints today and the bare form leaves minted before the URN carry.
var acrToShort = map[string]string{
	"urn:testifysec:params:acr:nist-800-63b:aal1": AAL1,
	"urn:testifysec:params:acr:nist-800-63b:aal2": AAL2,
	"urn:testifysec:params:acr:nist-800-63b:aal3": AAL3,
	AAL1: AAL1, AAL2: AAL2, AAL3: AAL3,
}

// ShortAAL collapses an acr value to "aal1", "aal2" or "aal3", or "" when it
// names no level this build knows. Matching is exact: no case folding, no
// trimming.
func ShortAAL(acr string) string { return acrToShort[acr] }

// ACR returns the acr value the extensions record and whether the assurance
// extension is present. Present but not exactly one primitive DER UTF8String
// holding valid, non-empty UTF-8 with nothing after it is an error, and so is
// a second occurrence: a leaf stating two values states none. The value is not
// checked against the known levels; Level does that.
//
// encoding/asn1 decodes PrintableString, IA5String, T61String and BMPString
// into a Go string even with the "utf8" parameter, so the tag is checked on the
// raw value instead.
func ACR(exts []pkix.Extension) (acr string, present bool, err error) {
	for _, e := range exts {
		if !e.Id.Equal(OID) {
			continue
		}
		if present {
			return "", true, errors.New("the certificate carries the assurance extension more than once")
		}
		present = true
		var raw asn1.RawValue
		rest, uerr := asn1.Unmarshal(e.Value, &raw)
		if uerr != nil || len(rest) != 0 || raw.Class != asn1.ClassUniversal ||
			raw.Tag != asn1.TagUTF8String || raw.IsCompound || !utf8.Valid(raw.Bytes) {
			return "", true, errors.New("the certificate's assurance extension is not one DER UTF8String")
		}
		if len(raw.Bytes) == 0 {
			return "", true, errors.New("the certificate's assurance extension is empty")
		}
		acr = string(raw.Bytes)
	}
	return acr, present, nil
}

// Level returns the short level the extensions record. Absent is ("", nil).
// Present and unreadable, repeated, empty, or naming no known level is an
// error, never a default level.
func Level(exts []pkix.Extension) (string, error) {
	acr, present, err := ACR(exts)
	if err != nil || !present {
		return "", err
	}
	level := ShortAAL(acr)
	if level == "" {
		return "", fmt.Errorf("the certificate's assurance extension names no known level: %q", acr)
	}
	return level, nil
}
