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

// Package assurancetest is the one table every reader of the leaf assurance
// extension runs, so the readers in judge-api, jade, cilock and the policy
// engine cannot drift apart (#12619). It builds its DER by hand and spells the
// OID itself, so it tests the parser rather than restating it.
package assurancetest

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

// OID is the fork-local assurance extension, spelled independently of the
// parser under test.
var OID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 100}

// Case is one leaf's extension list and the level every reader must derive.
// Level "" means no level: absent, or present and refused. Present says whether
// the assurance extension appears at all, which separates "not recorded" from
// "refused".
type Case struct {
	Name    string
	Exts    []pkix.Extension
	Level   string
	Present bool
}

// tlv encodes one primitive universal DER element. Short form only; every
// value here is under 128 bytes.
func tlv(tag byte, body []byte) []byte {
	n := len(body)
	if n < 0 || n > 127 {
		panic("assurancetest: tlv body needs the long length form")
	}
	return append([]byte{tag, byte(n)}, body...)
}

func ext(value []byte) pkix.Extension { return pkix.Extension{Id: OID, Value: value} }

func utf8(s string) pkix.Extension { return ext(tlv(0x0c, []byte(s))) }

// Cases enumerates the value space: every known encoding, then every way the
// extension can be wrong. Only a single primitive DER UTF8String naming a known
// level, with nothing after it, yields a level.
func Cases() []Case {
	other := pkix.Extension{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}, Value: tlv(0x0c, []byte("https://issuer"))}
	return []Case{
		{Name: "absent", Level: ""},
		{Name: "other extensions only", Exts: []pkix.Extension{other}, Level: ""},
		{Name: "bare aal1", Exts: []pkix.Extension{utf8("aal1")}, Level: "aal1", Present: true},
		{Name: "bare aal2", Exts: []pkix.Extension{utf8("aal2")}, Level: "aal2", Present: true},
		{Name: "bare aal3", Exts: []pkix.Extension{utf8("aal3")}, Level: "aal3", Present: true},
		{Name: "urn aal1", Exts: []pkix.Extension{utf8("urn:testifysec:params:acr:nist-800-63b:aal1")}, Level: "aal1", Present: true},
		{Name: "urn aal2", Exts: []pkix.Extension{other, utf8("urn:testifysec:params:acr:nist-800-63b:aal2")}, Level: "aal2", Present: true},
		{Name: "urn aal3", Exts: []pkix.Extension{utf8("urn:testifysec:params:acr:nist-800-63b:aal3")}, Level: "aal3", Present: true},

		{Name: "empty utf8string", Exts: []pkix.Extension{utf8("")}, Present: true},
		{Name: "empty extension value", Exts: []pkix.Extension{ext(nil)}, Present: true},
		{Name: "unknown level", Exts: []pkix.Extension{utf8("aal4")}, Present: true},
		{Name: "unknown urn", Exts: []pkix.Extension{utf8("urn:example:aal2")}, Present: true},
		{Name: "upper case", Exts: []pkix.Extension{utf8("AAL2")}, Present: true},
		{Name: "leading space", Exts: []pkix.Extension{utf8(" aal2")}, Present: true},
		{Name: "trailing nul inside the string", Exts: []pkix.Extension{utf8("aal2\x00")}, Present: true},
		{Name: "invalid utf-8", Exts: []pkix.Extension{ext(tlv(0x0c, []byte{0xff, 'a', 'a', 'l'}))}, Present: true},

		{Name: "printablestring", Exts: []pkix.Extension{ext(tlv(0x13, []byte("aal2")))}, Present: true},
		{Name: "ia5string", Exts: []pkix.Extension{ext(tlv(0x16, []byte("aal2")))}, Present: true},
		{Name: "t61string", Exts: []pkix.Extension{ext(tlv(0x14, []byte("aal2")))}, Present: true},
		{Name: "bmpstring", Exts: []pkix.Extension{ext(tlv(0x1e, []byte{0, 'a', 0, 'a', 0, 'l', 0, '2'}))}, Present: true},
		{Name: "octet string", Exts: []pkix.Extension{ext(tlv(0x04, []byte("aal2")))}, Present: true},
		{Name: "constructed utf8string", Exts: []pkix.Extension{ext(tlv(0x2c, tlv(0x0c, []byte("aal2"))))}, Present: true},
		{Name: "sequence of utf8string", Exts: []pkix.Extension{ext(tlv(0x30, tlv(0x0c, []byte("aal2"))))}, Present: true},
		{Name: "context-tagged", Exts: []pkix.Extension{ext(tlv(0x8c, []byte("aal2")))}, Present: true},

		{Name: "trailing byte", Exts: []pkix.Extension{ext(append(tlv(0x0c, []byte("aal2")), 0x00))}, Present: true},
		{Name: "trailing element", Exts: []pkix.Extension{ext(append(tlv(0x0c, []byte("aal2")), tlv(0x0c, []byte("aal3"))...))}, Present: true},
		{Name: "truncated", Exts: []pkix.Extension{ext([]byte{0x0c, 0x04, 'a', 'a'})}, Present: true},
		{Name: "non-minimal length", Exts: []pkix.Extension{ext(append([]byte{0x0c, 0x81, 0x04}, "aal2"...))}, Present: true},
		{Name: "garbage", Exts: []pkix.Extension{ext([]byte{0xff, 0x00})}, Present: true},

		{Name: "duplicate, same level", Exts: []pkix.Extension{utf8("aal2"), utf8("aal2")}, Present: true},
		{Name: "duplicate, two levels", Exts: []pkix.Extension{utf8("aal3"), utf8("aal1")}, Present: true},
		{Name: "duplicate, valid then malformed", Exts: []pkix.Extension{utf8("aal2"), ext(tlv(0x13, []byte("aal2")))}, Present: true},
		{Name: "duplicate, malformed then valid", Exts: []pkix.Extension{ext(tlv(0x13, []byte("aal3"))), utf8("aal2")}, Present: true},
	}
}
