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

package nodeevidence

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"unicode/utf16"
	"unicode/utf8"
)

// BoundaryDigest is boundary_sha256: SHA-256 of the RFC 8785 (JCS) encoding
// of the profile object with its boundary_sha256 member removed. The
// producer (C1) and the verifier (B4) both call this; neither re-derives it.
// A nil list digests as an empty one; a string that is not valid UTF-8 is
// refused (json.Marshal would silently rewrite it to U+FFFD).
func BoundaryDigest(p Profile) (string, error) {
	strs := []string{p.Kind, p.Unit, p.TemplateSHA256}
	p.Dropins = slices.Clone(p.Dropins)
	if p.Dropins == nil {
		p.Dropins = []Dropin{}
	}
	for i, d := range p.Dropins {
		if d.Directives == nil {
			p.Dropins[i].Directives = []Directive{}
		}
		strs = append(strs, d.Path, d.SHA256)
		for _, x := range d.Directives {
			strs = append(strs, x.Section, x.Key, x.Value)
		}
	}
	for _, s := range strs {
		if !utf8.ValidString(s) {
			return "", errors.New("boundary digest: profile string is not valid UTF-8")
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", err
	}
	delete(obj, "boundary_sha256")
	return jcsDigest(obj)
}

// ArgvDigest is agent.argv_sha256: SHA-256 of JCS of the argv array, in order.
func ArgvDigest(argv []string) (string, error) { return jcsDigest(anys(argv)) }

// EnvNamesDigest is agent.env_names_sha256: SHA-256 of JCS of the sorted,
// de-duplicated environment variable names. Values never enter it.
func EnvNamesDigest(names []string) (string, error) {
	s := slices.Clone(names)
	sort.Strings(s)
	return jcsDigest(anys(slices.Compact(s)))
}

// SPKIDigest is the digest every key subject and key field uses: lower-case
// hex SHA-256 of the key's DER SubjectPublicKeyInfo.
func SPKIDigest(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:]), nil
}

func anys(ss []string) []any {
	out := make([]any, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func jcsDigest(v any) (string, error) {
	var b bytes.Buffer
	if err := jcs(&b, v); err != nil {
		return "", err
	}
	sum := sha256.Sum256(b.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// jcs writes RFC 8785 for the value space these digests use: objects,
// arrays, strings, booleans and null. A number is refused rather than
// guessed at: none of the digested objects carries one.
func jcs(b *bytes.Buffer, v any) error {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(map[bool]string{true: "true", false: "false"}[t])
	case string:
		return jcsString(b, t)
	case []any:
		return jcsArray(b, t)
	case map[string]any:
		return jcsObject(b, t)
	default:
		return fmt.Errorf("jcs: unsupported value %T", v)
	}
	return nil
}

func jcsArray(b *bytes.Buffer, a []any) error {
	b.WriteByte('[')
	for i, e := range a {
		if i > 0 {
			b.WriteByte(',')
		}
		if err := jcs(b, e); err != nil {
			return err
		}
	}
	b.WriteByte(']')
	return nil
}

// jcsObject orders members by their names' UTF-16 code units (RFC 8785
// section 3.2.3), which differs from byte order above U+FFFF.
func jcsObject(b *bytes.Buffer, m map[string]any) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return slices.Compare(utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))) < 0
	})
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		if err := jcsString(b, k); err != nil {
			return err
		}
		b.WriteByte(':')
		if err := jcs(b, m[k]); err != nil {
			return err
		}
	}
	b.WriteByte('}')
	return nil
}

// jcsString is RFC 8785 section 3.2.2.2: escape quote, backslash and the C0
// controls (short forms where JSON has them), everything else verbatim.
func jcsString(b *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errors.New("jcs: string is not valid UTF-8")
	}
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return nil
}
