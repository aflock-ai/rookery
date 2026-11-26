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

// Package personid is the one strict reader of the platform Fulcio's person
// extension (docs/design/planned/one-identity-per-person.md section 5, #22524).
// It mirrors package assurance: the policy engine and every other verifier read
// the extension through here, so no reader can accept a person another refuses.
package personid

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
)

// OID is the fork-local, non-critical extension the platform Fulcio will stamp
// on a human signing leaf: one DER UTF8String, Prefix followed by a canonical
// lower-case UUID. Nothing mints it yet (FULCIO_PERSON_EXTENSION is the next PR).
var OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 101}

// Prefix starts every person id.
const Prefix = "urn:judge:person:"

// Valid reports whether s is Prefix followed by a canonical UUID: 8-4-4-4-12
// lower-case hex digits. Nothing else is a person id: no upper case, no braces,
// no surrounding space.
func Valid(s string) bool {
	u, ok := strings.CutPrefix(s, Prefix)
	if !ok || len(u) != 36 {
		return false
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}

// Read returns the person id the extensions record and whether the extension
// is present. Present means one valid id (nil error) or a refusal (non-nil
// error, empty id) when the extension repeats, is not exactly one primitive DER
// UTF8String with nothing after it, or does not hold a Valid id. A leaf naming
// two people, or naming one badly, names no one; a caller must never read the
// refusal as absent.
func Read(exts []pkix.Extension) (id string, present bool, err error) {
	for _, e := range exts {
		if !e.Id.Equal(OID) {
			continue
		}
		if present {
			return "", true, errors.New("the certificate carries the person extension more than once")
		}
		present = true
		var v asn1.RawValue
		rest, uerr := asn1.Unmarshal(e.Value, &v)
		if uerr != nil || len(rest) != 0 || v.Class != asn1.ClassUniversal ||
			v.Tag != asn1.TagUTF8String || v.IsCompound {
			return "", true, errors.New("the certificate's person extension is not one DER UTF8String")
		}
		if !Valid(string(v.Bytes)) {
			return "", true, fmt.Errorf("the certificate's person extension (%d bytes) is not %s<lower-case uuid>", len(v.Bytes), Prefix)
		}
		id = string(v.Bytes)
	}
	return id, present, nil
}
