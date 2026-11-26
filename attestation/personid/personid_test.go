// jade:ring local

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

package personid

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

const good = "urn:judge:person:0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b"

func ext(t *testing.T, v string) pkix.Extension {
	t.Helper()
	der, err := asn1.MarshalWithParams(v, "utf8")
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: OID, Value: der}
}

func raw(der ...byte) pkix.Extension { return pkix.Extension{Id: OID, Value: der} }

// TestReadThreeStates is the matrix from one-identity-per-person.md section 5:
// absent, one valid URN, or refused. A refusal never yields a value.
func TestReadThreeStates(t *testing.T) {
	other := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 100}, Value: []byte{0x0c, 0x04, 'a', 'a', 'l', '2'}}
	retag := func(tag byte) pkix.Extension {
		e := ext(t, good)
		e.Value = append([]byte{tag}, e.Value[1:]...)
		return e
	}
	printable, _ := asn1.MarshalWithParams(good, "printable")
	ia5, _ := asn1.MarshalWithParams(good, "ia5")
	cases := []struct {
		name    string
		exts    []pkix.Extension
		id      string
		present bool
	}{
		{"absent", nil, "", false},
		{"only other extensions", []pkix.Extension{other}, "", false},
		{"valid", []pkix.Extension{other, ext(t, good)}, good, true},
		{"repeated, same value", []pkix.Extension{ext(t, good), ext(t, good)}, "", true},
		{"repeated, two values", []pkix.Extension{ext(t, good), ext(t, "urn:judge:person:11111111-2222-4333-8444-555555555555")}, "", true},
		{"empty UTF8String", []pkix.Extension{ext(t, "")}, "", true},
		{"PrintableString", []pkix.Extension{raw(printable...)}, "", true},
		{"IA5String", []pkix.Extension{raw(ia5...)}, "", true},
		{"context-specific tag 12", []pkix.Extension{retag(0x8c)}, "", true},
		{"constructed UTF8String", []pkix.Extension{retag(0x2c)}, "", true},
		{"not DER", []pkix.Extension{raw(0xff, 0x00)}, "", true},
		{"trailing bytes", []pkix.Extension{raw(append(ext(t, good).Value, 0x00)...)}, "", true},
		{"invalid UTF-8", []pkix.Extension{raw(0x0c, 0x02, 0xc3, 0x28)}, "", true},
		{"bare uuid", []pkix.Extension{ext(t, "0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b")}, "", true},
		{"upper-case uuid", []pkix.Extension{ext(t, "urn:judge:person:0F8E2A4C-1B3D-4E5F-8A9B-0C1D2E3F4A5B")}, "", true},
		{"upper-case prefix", []pkix.Extension{ext(t, "URN:judge:person:0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b")}, "", true},
		{"short uuid", []pkix.Extension{ext(t, "urn:judge:person:0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5")}, "", true},
		{"braced uuid", []pkix.Extension{ext(t, "urn:judge:person:{0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b}")}, "", true},
		{"hex where a hyphen belongs", []pkix.Extension{ext(t, "urn:judge:person:0f8e2a4c-1b3d-4e5f08a9b-0c1d2e3f4a5b")}, "", true},
		{"no hyphens", []pkix.Extension{ext(t, "urn:judge:person:0f8e2a4c1b3d4e5f8a9b0c1d2e3f4a5b")}, "", true},
		{"non-hex", []pkix.Extension{ext(t, "urn:judge:person:0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5g")}, "", true},
		{"glob in value", []pkix.Extension{ext(t, "urn:judge:person:*")}, "", true},
		{"trailing space", []pkix.Extension{ext(t, good+" ")}, "", true},
		{"other urn", []pkix.Extension{ext(t, "urn:judge:user:0f8e2a4c-1b3d-4e5f-8a9b-0c1d2e3f4a5b")}, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			id, present, err := Read(c.exts)
			if id != c.id || present != c.present {
				t.Fatalf("Read = (%q, %v, %v), want (%q, %v)", id, present, err, c.id, c.present)
			}
			if refused := c.present && c.id == ""; refused != (err != nil) {
				t.Fatalf("err = %v, want an error: %v", err, refused)
			}
		})
	}
}

func TestValid(t *testing.T) {
	if !Valid(good) || Valid("") || Valid(good[:len(good)-1]) || Valid(good+"0") {
		t.Fatal("Valid disagrees with the URN form")
	}
}
