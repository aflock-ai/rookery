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

package cilockd

import (
	"encoding/json"
	"strings"
	"testing"
)

// #25802 item 3: encoding/json turns malformed UTF-8 and an unpaired
// surrogate escape into U+FFFD before safeText runs, so an argument could pass
// as a different string than the bytes sent. The raw request is refused first.

// badUTF8 is every way a JSON string can fail to be one exact Unicode string:
// raw bytes utf8.Valid refuses and escapes that name a lone surrogate.
var badUTF8 = map[string]string{
	"raw 0xff":                  "a\xffb",
	"raw truncated two-byte":    "a\xc3",
	"raw overlong slash":        "\xc0\xaf",
	"raw encoded surrogate":     "\xed\xa0\x80",
	"raw above U+10FFFF":        "\xf4\x90\x80\x80",
	"raw continuation only":     "\x80",
	"lone high":                 `\ud800`,
	"lone high upper hex":       `\uD83D`,
	"lone low":                  `\udc00`,
	"high then text":            `\ud800x`,
	"high then non-low escape":  `\ud800A`,
	"high then high":            `\ud800\ud800`,
	"low then high":             `\udc00\ud800`,
	"high then escaped newline": `\ud800\n`,
}

// goodUTF8 must still pass: a valid pair, a plain escape, an escaped
// backslash before a literal "u", and raw multi-byte text.
var goodUTF8 = map[string]string{
	"pair":                `\ud83d\ude00`,
	"bmp escape":          `\u00e9`,
	"escaped backslash u": `\\ud800`,
	"raw e-acute":         "\xc3\xa9",
	"raw four-byte":       "\xf0\x9f\x98\x80",
}

// ciRunPositions places s (already JSON string content) in every string a
// ci_run request carries, member names included.
func ciRunPositions(s string) map[string]string {
	return map[string]string{
		"argv[0]":      `{"argv":["go` + s + `"]}`,
		"argv[1]":      `{"argv":["go","` + s + `"]}`,
		"step":         `{"argv":["go"],"step":"u` + s + `"}`,
		"attestor":     `{"argv":["go"],"attestors":[{"name":"c` + s + `"}]}`,
		"option name":  `{"argv":["go"],"attestors":[{"name":"sarif","options":{"r` + s + `":"x"}}]}`,
		"option value": `{"argv":["go"],"attestors":[{"name":"sarif","options":{"report-path":"x` + s + `"}}]}`,
		"env name":     `{"argv":["go"],"env":{"C` + s + `":"x"}}`,
		"env value":    `{"argv":["go"],"env":{"CI":"x` + s + `"}}`,
		"member name":  `{"argv":["go"],"st` + s + `ep":"unit"}`,
	}
}

func TestCIRunRefusesRawInvalidUTF8(t *testing.T) {
	for form, s := range badUTF8 {
		for pos, raw := range ciRunPositions(s) {
			if _, _, ok := runArgs(json.RawMessage(raw)); ok {
				t.Errorf("%s in %s: ci_run admitted %q", form, pos, raw)
			}
		}
		if _, _, _, ok := resultArgs(json.RawMessage(`{"run_id":"r` + s + `"}`)); ok {
			t.Errorf("%s: ci_result admitted it in run_id", form)
		}
	}
}

func TestCIRunAdmitsExactUnicode(t *testing.T) {
	for form, s := range goodUTF8 {
		for _, pos := range []string{"argv[1]", "step", "option value", "env value"} {
			raw := ciRunPositions(s)[pos]
			if _, _, ok := runArgs(json.RawMessage(raw)); !ok {
				t.Errorf("%s in %s: ci_run refused %q", form, pos, raw)
			}
		}
	}
}

// Through the daemon, as raw bytes on the wire: no form starts a run.
func TestCIRunRefusesRawInvalidUTF8OnTheWire(t *testing.T) {
	r := &recRunner{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
	for form, s := range badUTF8 {
		for _, pos := range []string{"argv[1]", "step"} {
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ci_run","arguments":` + ciRunPositions(s)[pos] + `}}`
			_, resp := mcpPost(t, addr, legacy(""), body)
			if res, ok := resp["result"].(map[string]any); ok && res["isError"] != true {
				t.Errorf("%s in %s: answered %v", form, pos, res)
			}
		}
	}
	if r.count() != 0 {
		t.Fatalf("malformed UTF-8 started %d runs", r.count())
	}
}

// The daemon bounds strings in bytes; JSON Schema's maxLength counts
// characters. A served string schema may state maxLength only where a
// pattern holds it to ASCII, so characters and bytes agree; every other bound
// is stated in bytes in its description.
func TestCISchemaStatesByteBounds(t *testing.T) {
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(newFakeWorkspace(), &recRunner{})})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	seen := 0
	var walk func(tool, at string, s any)
	walk = func(tool, at string, s any) {
		switch v := s.(type) {
		case map[string]any:
			if v[jsonType] == jsonString {
				seen++
				_, hasMax := v[jsonMaxLen]
				pat, _ := v["pattern"].(string)
				desc, _ := v[jsonDesc].(string)
				if hasMax && !strings.HasPrefix(pat, "^[") {
					t.Errorf("%s %s: maxLength without an ASCII pattern counts characters, the daemon counts bytes", tool, at)
				}
				if !hasMax && !strings.Contains(desc, "bytes") {
					t.Errorf("%s %s: a string bound not stated in bytes: %q", tool, at, desc)
				}
			}
			for k, c := range v {
				walk(tool, at+"/"+k, c)
			}
		case []any:
			for _, c := range v {
				walk(tool, at+"[]", c)
			}
		}
	}
	for _, tool := range list.Tools {
		if isCITool(tool.Name) {
			walk(tool.Name, "", tool.InputSchema)
		}
	}
	if seen < 6 {
		t.Fatalf("walked %d string schemas; the CI tools were not served", seen)
	}
}

// The step bound is bytes, as the schema now says: 64 two-byte runes fit
// exactly, one more byte does not.
func TestCIStepBoundIsBytes(t *testing.T) {
	fits := strings.Repeat("é", maxCIStepName/2)
	if _, _, ok := runArgs(json.RawMessage(`{"argv":["go"],"step":"` + fits + `"}`)); !ok {
		t.Fatalf("a %d-byte step was refused", len(fits))
	}
	if _, _, ok := runArgs(json.RawMessage(`{"argv":["go"],"step":"` + fits + `x"}`)); ok {
		t.Fatalf("a %d-byte step was admitted", len(fits)+1)
	}
}
