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

package fleetchange

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The decoder's refusals, enumerated over the value space a record can
// carry rather than the cases a producer writes.

// doc is final() as the producer encodes it, with one spelling swapped.
func doc(t *testing.T, old, new string) []byte {
	t.Helper()
	good, err := json.Marshal(final())
	require.NoError(t, err)
	require.Contains(t, string(good), old, "the mutation must apply")
	require.NotEqual(t, old, new, "the mutation must change something")
	return []byte(strings.Replace(string(good), old, new, 1))
}

// u is the JSON escape \u<hex>, built at run time: an editor that reads
// the sequence in source and writes the character it names turns the case
// into an identity mutation (it happened).
func u(hex string) string { return `\` + "u" + hex }

// esc is s with every rune written as a \u escape (BMP only).
func esc(s string) string {
	var sb strings.Builder
	for _, r := range s {
		sb.WriteString(u(fmt.Sprintf("%04x", r)))
	}
	return sb.String()
}

// edit is final() with one value replaced by shape, where a spelling swap
// cannot express the change.
func edit(t *testing.T, mutate func(d map[string]any)) []byte {
	t.Helper()
	good, err := json.Marshal(final())
	require.NoError(t, err)
	var d map[string]any
	require.NoError(t, json.Unmarshal(good, &d))
	mutate(d)
	b, err := json.Marshal(d)
	require.NoError(t, err)
	return b
}

// A key is the field's json name byte for byte. An escape that decodes to
// the name, a NUL, a cased alias, padding, a key the record has no field
// for, or a repeat is refused at every level.
func TestDecodeKeysMatchByteForByte(t *testing.T) {
	cases := map[string][2]string{
		"escaped spelling":                    {`"exit":`, `"ex` + esc("i") + `t":`},
		"escaped spelling in a nested object": {`"sha256":`, `"sha` + esc("256") + `":`},
		"escaped spelling at the top":         {`"version":`, `"` + esc("v") + `ersion":`},
		"escaped quote in the key":            {`"exit":`, `"exit\"":`},
		"NUL escape in the key":               {`"exit":`, `"exit\u0000":`},
		"cased alias":                         {`"exit":`, `"Exit":`},
		"trailing space in the key":           {`"exit":`, `"exit ":`},
		"leading space in the key":            {`"exit":`, `" exit":`},
		"unknown key":                         {`"exit":`, `"exit_code":`},
		"repeated key":                        {`"exit":0`, `"exit":0,"exit":0`},
		"repeated key, different values":      {`"exit":0`, `"exit":1,"exit":0`},
		"repeated key at the top":             {`"version":"0.1"`, `"version":"0.1","version":"0.1"`},
		"a key that is not a string":          {`"exit":`, `1:`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(doc(t, c[0], c[1]))
			require.Error(t, err)
		})
	}
}

// An int field takes an integer literal and nothing else. The JSON number
// grammar admits fractions and exponents, and encoding/json's int path takes
// "-0" as 0; the producer formats an int with strconv and writes none of
// them, and on exit, where -1 is "no status came back", a sign on zero is
// a claim the producer never makes. 256 decodes and Validate refuses it.
func TestDecodeIntTakesOnlyAnIntegerLiteral(t *testing.T) {
	for _, lit := range []string{"1", "-1", "255", " 7 ", "\n2"} {
		p, err := Decode(doc(t, `"exit":0`, `"exit":`+lit))
		require.NoError(t, err, "literal %q", lit)
		require.Equal(t, strings.TrimSpace(lit), fmt.Sprint(p.Steps[0].Exit))
	}
	refused := []string{"-0", "1.0", "0.0", "-0.0", "1e0", "1E0", "1e-0", "1.5e2", "0.5", "-1.0",
		`"0"`, `""`, "true", "false", "null", "[0]", "{}", "[]",
		"99999999999999999999", "-99999999999999999999", "01", "-01", "+1", "0x1", ".5", "1.", "--1",
		"NaN", "Infinity", "-", "256", "-2"}
	for _, lit := range refused {
		_, err := Decode(doc(t, `"exit":0`, `"exit":`+lit))
		require.Error(t, err, "literal %q", lit)
	}
	// Every int field, not only exit: the rule is the field's kind.
	argvBytes := fmt.Sprintf(`"argv_bytes":%d`, final().Plan[0].ArgvBytes)
	for _, c := range [][2]string{{`"bytes":21`, `"bytes":-0`}, {`"redactions":0`, `"redactions":0.0`}, {argvBytes, argvBytes + "e0"}} {
		_, err := Decode(doc(t, c[0], c[1]))
		require.Error(t, err, "%s", c[1])
	}
}

// null is never a value: the producer omits an empty optional field and
// writes every other one, so a null anywhere in the record is not its
// record. Inside detail, which is the producer's own JSON, null is content.
func TestDecodeNullIsNeverAValue(t *testing.T) {
	detail := `"detail":{"plan":["a","b"],"free_before":1,"free_after":2}`
	cases := map[string][]byte{
		"optional raw field":       doc(t, detail, `"detail":null`),
		"optional bool field":      doc(t, detail, `"detail_truncated":null,`+detail),
		"optional time on a start": nil,
		"nested object":            edit(t, func(d map[string]any) { d["host"] = nil }),
		"array":                    edit(t, func(d map[string]any) { d["plan"].([]any)[0].(map[string]any)["argv"] = nil }),
		"array element":            doc(t, `"argv":["sh"`, `"argv":[null`),
		"time":                     doc(t, `"started_at":"2026-11-03T15:14:19Z"`, `"started_at":null`),
		"the record itself":        []byte("null"),
	}
	b, err := json.Marshal(start())
	require.NoError(t, err)
	cases["optional time on a start"] = bytes.Replace(b, []byte(`"result":"starting"`), []byte(`"ended_at":null,"result":"starting"`), 1)
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(b)
			require.Error(t, err)
		})
	}
	p, err := Decode(doc(t, detail, `"detail":{"a":null,"b":[null]}`))
	require.NoError(t, err)
	require.JSONEq(t, `{"a":null,"b":[null]}`, string(p.Detail))
}

// A record is UTF-8 with no byte order mark. encoding/json would read an
// invalid sequence as U+FFFD and sign a text the file does not hold, so the
// bytes are checked before the first token. An escaped NUL inside a value
// is a character: output is root-shell bytes and the producer escapes it.
func TestDecodeRefusesABOMAndInvalidUTF8(t *testing.T) {
	good, err := json.Marshal(final())
	require.NoError(t, err)
	bom := "\xEF\xBB\xBF"
	cases := map[string][]byte{
		"BOM before the record":           append([]byte(bom), good...),
		"BOM after the record":            append(append([]byte{}, good...), bom...),
		"NUL after the record":            append(append([]byte{}, good...), 0),
		"invalid UTF-8 in a string":       doc(t, `"text":"table`, "\"text\":\"\xfftable"),
		"overlong NUL in a string":        doc(t, `"text":"table`, "\"text\":\"\xc0\x80table"),
		"raw control byte in a string":    doc(t, `"text":"table`, "\"text\":\"\x01table"),
		"invalid UTF-8 between tokens":    doc(t, `"exit":0`, "\"exit\":\xff0"),
		"invalid UTF-8 in a key":          doc(t, `"exit":`, "\"ex\xffit\":"),
		"truncated multi-byte at the end": append(append([]byte{}, good...), 0xE2, 0x80),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(b)
			require.Error(t, err)
		})
	}
	p, err := Decode(doc(t, `"text":"table`, `"text":"\u0000table`))
	require.NoError(t, err)
	require.Equal(t, "\x00table inet filter {}\n", p.Steps[0].Output.Text)
	p, err = Decode(doc(t, `"text":"table`, `"text":"`+u("d83d")+u("de00")+esc("é")+`\`+`/table`))
	require.NoError(t, err)
	require.Equal(t, "\U0001F600é/table inet filter {}\n", p.Steps[0].Output.Text)
}

// A \u escape of a surrogate is one of a pair or nothing: encoding/json
// reads a lone one as U+FFFD and would sign a text the file does not hold.
func TestDecodeRefusesALoneSurrogateEscape(t *testing.T) {
	for _, s := range []string{u("dc00"), u("d83d"), u("d83d") + u("0041"), u("d83d") + "x", u("d83d") + u("de00") + u("de00"),
		u("12"), u("12G4"), `\` + "x41", `\` + "U0041", `\` + "a", `\` + "'", `\` + "0"} {
		_, err := Decode(doc(t, `"text":"table`, `"text":"`+s+`table`))
		require.Error(t, err, "escape %s", s)
	}
}

// Nesting is bounded at 32 open containers, the record's own object
// included; detail is the only open-shaped field and the producer's detail
// is flat. encoding/json allows 10,000.
func TestDecodeBoundsNestingDepth(t *testing.T) {
	detail := `"detail":{"plan":["a","b"],"free_before":1,"free_after":2}`
	nest := func(n int, open, inner, closing string) []byte {
		return doc(t, detail, `"detail":`+strings.Repeat(open, n)+inner+strings.Repeat(closing, n))
	}
	_, err := Decode(nest(31, "[", "", "]"))
	require.NoError(t, err, "31 inside the record is 32")
	_, err = Decode(nest(32, "[", "", "]"))
	require.ErrorContains(t, err, "deep")
	_, err = Decode(nest(32, `{"a":`, "1", "}"))
	require.ErrorContains(t, err, "deep")
	_, err = Decode(edit(t, func(d map[string]any) {
		var v any = "x"
		for range 40 {
			v = []any{v}
		}
		d["host"] = v
	}))
	require.Error(t, err)
}

// Each field takes the one JSON kind its Go kind names; the record's own
// object and nothing else at the top; the stream ends at the record.
func TestDecodeRefusesAValueOfTheWrongKind(t *testing.T) {
	rfc := `"started_at":"2026-11-03T15:14:19Z"`
	cases := map[string][]byte{
		"string given a number":   doc(t, `"version":"0.1"`, `"version":0.1`),
		"string given an array":   doc(t, `"result":"ran"`, `"result":["ran"]`),
		"bool given a string":     doc(t, `"rollback":false`, `"rollback":"false"`),
		"bool given a number":     doc(t, `"rollback":false`, `"rollback":0`),
		"int given a bool":        doc(t, `"exit":0`, `"exit":false`),
		"object given an array":   edit(t, func(d map[string]any) { d["host"] = []any{} }),
		"object given a string":   edit(t, func(d map[string]any) { d["steps"].([]any)[0].(map[string]any)["output"] = "x" }),
		"array given an object":   edit(t, func(d map[string]any) { d["steps"] = map[string]any{} }),
		"array given a string":    edit(t, func(d map[string]any) { d["plan"].([]any)[0].(map[string]any)["argv"] = "sh -c" }),
		"array element of a kind": doc(t, `"argv":["sh"`, `"argv":[0`),
		"time given a number":     doc(t, rfc, `"started_at":1762182859`),
		"time not RFC 3339":       doc(t, rfc, `"started_at":"2026-11-03 15:14:19"`),
		"time with an escape":     doc(t, rfc, `"started_at":"2026-11-03T15:14:19`+esc("Z")+`"`),
		"record is an array":      []byte(`[]`),
		"record is a string":      []byte(`"x"`),
		"record is empty":         []byte(``),
		"record is whitespace":    []byte(" \n"),
		"record is unterminated":  []byte(`{"version":"0.1"`),
		"record is cut short": func() []byte {
			b, _ := json.Marshal(final())
			return b[:len(b)-3]
		}(),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Decode(b)
			require.Error(t, err)
		})
	}
}
