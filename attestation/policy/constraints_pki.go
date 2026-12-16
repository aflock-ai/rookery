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
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Identifiers an enterprise PKI puts in a person's certificate
// (docs/design/planned/cilock-piv-pki-roots.md §4.3). They are read only from
// a leaf whose chain verified, and they mean something only within the CA
// namespace that issued them, so a constraint naming one must also name its
// roots: with roots "*" the same EDIPI from any CA the policy trusts for
// anything else would pass.

var (
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidUPN            = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidCommonName     = asn1.ObjectIdentifier{2, 5, 4, 3}
)

const edipiDigits = 10

// checkPKIIdentifiers enforces EDIPIs and Subjects against the verified leaf.
func (cc CertConstraint) checkPKIIdentifiers(cert *x509.Certificate) error {
	if len(cc.EDIPIs) == 0 && len(cc.Subjects) == 0 {
		return nil
	}
	if len(cc.Roots) == 0 || hasAllowAll(cc.Roots) {
		return fmt.Errorf("edipis and subjects need the functionary's roots named by ID, not %q: an identifier means nothing outside the CA that issued it", cc.Roots)
	}
	if len(cc.EDIPIs) > 0 {
		if err := matchIdentifier("edipi", cc.EDIPIs, edipiOf(cert)); err != nil {
			return err
		}
	}
	if len(cc.Subjects) > 0 {
		subject, err := subjectDN(cert)
		if err != nil {
			return err
		}
		if err := matchIdentifier("subject", cc.Subjects, subject); err != nil {
			return err
		}
	}
	return nil
}

// matchIdentifier admits value when it is not empty and is one of allowed,
// or allowed holds "*". No globs: an identifier is matched whole.
func matchIdentifier(attribute string, allowed []string, value string) error {
	if value == "" {
		return fmt.Errorf("cert has no %s, and the constraint requires one of %q", attribute, allowed)
	}
	if hasAllowAll(allowed) || slices.Contains(allowed, value) {
		return nil
	}
	return fmt.Errorf("cert %s %q is not one of %q", attribute, value, allowed)
}

// dnAttributeNames are the RFC 4514 §3 short names, which
// pkix.RDNSequence.String lacks for DC and UID (it prints those as an OID
// and hex, so an author copying "DC=example" would never match).
var dnAttributeNames = []struct {
	oid  asn1.ObjectIdentifier
	name string
}{
	{asn1.ObjectIdentifier{2, 5, 4, 3}, "CN"}, {asn1.ObjectIdentifier{2, 5, 4, 5}, "SERIALNUMBER"},
	{asn1.ObjectIdentifier{2, 5, 4, 6}, "C"}, {asn1.ObjectIdentifier{2, 5, 4, 7}, "L"},
	{asn1.ObjectIdentifier{2, 5, 4, 8}, "ST"}, {asn1.ObjectIdentifier{2, 5, 4, 9}, "STREET"},
	{asn1.ObjectIdentifier{2, 5, 4, 10}, "O"}, {asn1.ObjectIdentifier{2, 5, 4, 11}, "OU"},
	{asn1.ObjectIdentifier{2, 5, 4, 17}, "POSTALCODE"},
	{asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}, "DC"},
	{asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, "UID"},
}

func dnAttributeName(oid asn1.ObjectIdentifier) (string, bool) {
	for _, n := range dnAttributeNames {
		if n.oid.Equal(oid) {
			return n.name, true
		}
	}
	return "", false
}

type dnAttribute struct {
	Type  asn1.ObjectIdentifier
	Value asn1.RawValue
}

// subjectDN renders the leaf's subject as an RFC 4514 string: the last
// encoded RDN first, short names for the types above, a value in one of the
// string types escaped (§2.4), and any other type or value as OID=#hex of
// its DER, so two different subjects never render alike.
func subjectDN(cert *x509.Certificate) (string, error) {
	var rdns []asn1.RawValue
	if rest, err := asn1.Unmarshal(cert.RawSubject, &rdns); err != nil || len(rest) > 0 {
		return "", fmt.Errorf("cert subject is unreadable")
	}
	parts := make([]string, 0, len(rdns))
	for i := len(rdns) - 1; i >= 0; i-- {
		var set []dnAttribute
		if rest, err := asn1.UnmarshalWithParams(rdns[i].FullBytes, &set, "set"); err != nil || len(rest) > 0 || len(set) == 0 {
			return "", fmt.Errorf("cert subject is unreadable")
		}
		values := make([]string, 0, len(set))
		for _, a := range set {
			values = append(values, dnAttributeString(a))
		}
		parts = append(parts, strings.Join(values, "+"))
	}
	return strings.Join(parts, ","), nil
}

func dnAttributeString(a dnAttribute) string {
	name, known := dnAttributeName(a.Type)
	v, isString := dnStringValue(a.Value)
	if !known || !isString {
		return a.Type.String() + "=#" + hex.EncodeToString(a.Value.FullBytes)
	}
	var b strings.Builder
	for i, c := range v {
		switch {
		case strings.ContainsRune(`,+"\<>;`, c), c == '#' && i == 0, c == ' ' && (i == 0 || i == len(v)-1):
			b.WriteByte('\\')
			b.WriteRune(c)
		case c == 0:
			b.WriteString(`\00`)
		default:
			b.WriteRune(c)
		}
	}
	return name + "=" + b.String()
}

// dnStringValue decodes a DirectoryString value: UTF8String, PrintableString,
// IA5String, or BMPString (UTF-16BE, no surrogates). Anything else, or
// malformed text, is not a string, so it renders as hex.
func dnStringValue(v asn1.RawValue) (string, bool) {
	if v.Class != asn1.ClassUniversal || v.IsCompound {
		return "", false
	}
	switch v.Tag {
	case asn1.TagUTF8String, asn1.TagPrintableString, asn1.TagIA5String:
		return string(v.Bytes), utf8.Valid(v.Bytes)
	case asn1.TagBMPString:
		if len(v.Bytes)%2 != 0 {
			return "", false
		}
		units := make([]uint16, 0, len(v.Bytes)/2)
		for i := 0; i < len(v.Bytes); i += 2 {
			u := uint16(v.Bytes[i])<<8 | uint16(v.Bytes[i+1])
			if utf16.IsSurrogate(rune(u)) {
				return "", false
			}
			units = append(units, u)
		}
		return string(utf16.Decode(units)), true
	}
	return "", false
}

// edipiOf is the leaf's EDIPI: the ten digits after the last "." of each
// subject CN (LAST.FIRST.MIDDLE.1234567890), and those of a "<digits>@mil"
// UPN in the subject alternative name. Every CN counts, not only the last one
// Go keeps in Subject.CommonName. All present must name the same EDIPI; two
// different ones, a CN that is not a string, or none, is "".
func edipiOf(cert *x509.Certificate) string {
	var found []string
	for _, a := range cert.Subject.Names {
		if !a.Type.Equal(oidCommonName) {
			continue
		}
		cn, ok := a.Value.(string)
		if !ok {
			return ""
		}
		if i := strings.LastIndexByte(cn, '.'); i > 0 && isEDIPI(cn[i+1:]) {
			found = append(found, cn[i+1:])
		}
	}
	upns, err := upnsOf(cert)
	if err != nil {
		return ""
	}
	for _, upn := range upns {
		local, domain, ok := strings.Cut(upn, "@")
		if ok && strings.EqualFold(domain, "mil") && isEDIPI(local) {
			found = append(found, local)
		}
	}
	slices.Sort(found)
	found = slices.Compact(found)
	if len(found) != 1 {
		return ""
	}
	return found[0]
}

func isEDIPI(s string) bool {
	if len(s) != edipiDigits {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// upnsOf reads the Microsoft UPN otherName values from the leaf's subject
// alternative name; crypto/x509 does not parse otherName. An unreadable
// extension is an error, so the caller reads no EDIPI rather than half of one.
func upnsOf(cert *x509.Certificate) ([]string, error) {
	var upns []string
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &names); err != nil || len(rest) > 0 {
			return nil, fmt.Errorf("unreadable subject alternative name")
		}
		for rest := names.Bytes; len(rest) > 0; {
			var gn asn1.RawValue
			var err error
			if rest, err = asn1.Unmarshal(rest, &gn); err != nil {
				return nil, fmt.Errorf("unreadable subject alternative name")
			}
			upn, ok, err := upnOf(gn)
			if err != nil {
				return nil, err
			}
			if ok {
				upns = append(upns, upn)
			}
		}
	}
	return upns, nil
}

// upnOf reads one GeneralName: an otherName [0] holding exactly a type OID
// and an explicit [0] holding exactly one UTF8String. Anything else in an
// otherName of the UPN type is malformed, never a UPN; another name type or
// otherName type is skipped. A primitive [0] is no other name type: it is a
// malformed otherName, so the whole SAN is unreadable.
func upnOf(gn asn1.RawValue) (string, bool, error) {
	if gn.Class != asn1.ClassContextSpecific || gn.Tag != 0 {
		return "", false, nil
	}
	if !gn.IsCompound {
		return "", false, fmt.Errorf("unreadable otherName")
	}
	var typeID asn1.ObjectIdentifier
	value, err := asn1.Unmarshal(gn.Bytes, &typeID)
	if err != nil {
		return "", false, fmt.Errorf("unreadable otherName")
	}
	if !typeID.Equal(oidUPN) {
		return "", false, nil
	}
	var wrapper asn1.RawValue
	if extra, err := asn1.Unmarshal(value, &wrapper); err != nil || len(extra) > 0 ||
		wrapper.Class != asn1.ClassContextSpecific || wrapper.Tag != 0 || !wrapper.IsCompound {
		return "", false, fmt.Errorf("unreadable UPN")
	}
	upn, ok := onlyUTF8String(wrapper.Bytes)
	if !ok {
		return "", false, fmt.Errorf("unreadable UPN")
	}
	return upn, true, nil
}

// onlyUTF8String reads b as exactly one UTF8String. encoding/asn1 decodes
// any string type into a Go string, so the tag is checked here.
func onlyUTF8String(b []byte) (string, bool) {
	var s asn1.RawValue
	if extra, err := asn1.Unmarshal(b, &s); err != nil || len(extra) > 0 {
		return "", false
	}
	if s.Class != asn1.ClassUniversal || s.Tag != asn1.TagUTF8String || s.IsCompound || !utf8.Valid(s.Bytes) {
		return "", false
	}
	return string(s.Bytes), true
}
