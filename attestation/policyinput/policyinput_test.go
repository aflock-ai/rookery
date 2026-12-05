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

package policyinput

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

var (
	hex40 = strings.Repeat("a", 40)
	hex64 = strings.Repeat("b", 64)
)

// The three examples are spec/shapes/examples.json (pushgate-change-groups,
// 2026-12-05) with the shortened placeholder digests written out in full.
func declaredWork() map[string]any {
	return map[string]any{
		"work": []any{
			map[string]any{"kind": "issue", "ref": "#24850", "tracker": "github.com/testifysec/judge"},
			map[string]any{"kind": "issue", "ref": "ENG-123", "tracker": "linear"},
		},
		"session": "spiffe://testifysec/agent/a7caaddc/session/0c9e",
		"tool":    map[string]any{"name": "cilock", "version": "2.1.0"},
		"content": "full",
	}
}

func policyAddition() map[string]any {
	return map[string]any{
		"class":   "design-signed",
		"reason":  "Design for webhook retries is ready; sign before I build.",
		"inputs":  []any{map[string]any{"name": "doc:docs/design/webhook-retries.md", "digest": map[string]any{"sha256": hex64}}},
		"tool":    map[string]any{"name": "cilock", "version": "2.1.0"},
		"content": "full",
	}
}

func policyException() map[string]any {
	return map[string]any{
		"repo":    "github.com/testifysec/judge",
		"head":    hex40,
		"tree":    strings.Repeat("c", 40),
		"base":    strings.Repeat("d", 40),
		"step":    "code-review",
		"finding": "F2",
		"policy":  map[string]any{"sha256": hex64},
		"reason":  "The API contract says 400 is never retryable (docs/api.md:88). Rounds 2 to 4 repeat F2.",
		"expires": "2026-12-06T17:00:00Z",
		"inputs":  []any{map[string]any{"name": "review-round:4", "digest": map[string]any{"sha256": hex64}}},
		"content": "full",
	}
}

type mutation func(m map[string]any)

func set(k string, v any) mutation { return func(m map[string]any) { m[k] = v } }
func drop(k string) mutation       { return func(m map[string]any) { delete(m, k) } }
func first(m map[string]any, k string) map[string]any {
	return m[k].([]any)[0].(map[string]any)
}

// vector is one predicate body, whether this package must accept it, and the
// predicate type it is for.
type vector struct {
	name   string
	typ    string
	base   func() map[string]any
	mutate mutation
	ok     bool
}

func vectors() []vector {
	dw, pa, pe := DeclaredWorkType, PolicyAdditionType, PolicyExceptionType
	v := []vector{
		// declared-work
		{"dw example", dw, declaredWork, nil, true},
		{"dw task", dw, declaredWork, set("work", []any{map[string]any{"kind": "task", "ref": "t-7"}}), true},
		{"dw none alone", dw, declaredWork, set("work", []any{map[string]any{"kind": "none", "ref": "none"}}), true},
		{"dw digests, no tool, no session", dw, declaredWork, func(m map[string]any) { m["content"] = "digests"; delete(m, "tool"); delete(m, "session") }, true},
		{"dw no work", dw, declaredWork, drop("work"), false},
		{"dw empty work", dw, declaredWork, set("work", []any{}), false},
		{"dw unknown kind", dw, declaredWork, func(m map[string]any) { first(m, "work")["kind"] = "epic" }, false},
		{"dw empty ref", dw, declaredWork, func(m map[string]any) { first(m, "work")["ref"] = "" }, false},
		{"dw no ref", dw, declaredWork, func(m map[string]any) { delete(first(m, "work"), "ref") }, false},
		{"dw empty tracker", dw, declaredWork, func(m map[string]any) { first(m, "work")["tracker"] = "" }, false},
		{"dw none with a ref", dw, declaredWork, set("work", []any{map[string]any{"kind": "none", "ref": "#1"}}), false},
		{"dw none beside an issue", dw, declaredWork, func(m map[string]any) {
			m["work"] = append(m["work"].([]any), map[string]any{"kind": "none", "ref": "none"})
		}, false},
		{"dw unknown work field", dw, declaredWork, func(m map[string]any) { first(m, "work")["url"] = "x" }, false},
		{"dw unknown field", dw, declaredWork, set("requirement", "x"), false},
		{"dw no content", dw, declaredWork, drop("content"), false},
		{"dw bad content", dw, declaredWork, set("content", "some"), false},
		{"dw tool without version", dw, declaredWork, set("tool", map[string]any{"name": "cilock"}), false},
		{"dw tool extra field", dw, declaredWork, set("tool", map[string]any{"name": "cilock", "version": "1", "x": "y"}), false},
		{"dw null session", dw, declaredWork, set("session", nil), false},
		{"dw empty session", dw, declaredWork, set("session", ""), false},

		// policy-addition
		{"pa example", pa, policyAddition, nil, true},
		{"pa digests drops reason", pa, policyAddition, func(m map[string]any) { m["content"] = "digests"; delete(m, "reason") }, true},
		{"pa no inputs, no tool", pa, policyAddition, func(m map[string]any) { delete(m, "inputs"); delete(m, "tool") }, true},
		{"pa empty inputs", pa, policyAddition, set("inputs", []any{}), true},
		{"pa input with uri and a second digest", pa, policyAddition, set("inputs", []any{map[string]any{
			"name": "doc:a", "uri": "https://example.com/a", "digest": map[string]any{"sha256": hex64, "sha1": hex40},
		}}), true},
		{"pa reason at the cap", pa, policyAddition, set("reason", strings.Repeat("é", 2000)), true},
		{"pa no class", pa, policyAddition, drop("class"), false},
		{"pa empty class", pa, policyAddition, set("class", ""), false},
		{"pa full without reason", pa, policyAddition, drop("reason"), false},
		{"pa empty reason", pa, policyAddition, set("reason", ""), false},
		{"pa digests keeps reason", pa, policyAddition, set("content", "digests"), false},
		{"pa reason over the cap", pa, policyAddition, set("reason", strings.Repeat("é", 2001)), false},
		{"pa input digest short", pa, policyAddition, func(m map[string]any) { first(m, "inputs")["digest"] = map[string]any{"sha256": "77ab"} }, false},
		{"pa input digest uppercase", pa, policyAddition, func(m map[string]any) {
			first(m, "inputs")["digest"] = map[string]any{"sha256": strings.ToUpper(hex64)}
		}, false},
		{"pa input digest no sha256", pa, policyAddition, func(m map[string]any) { first(m, "inputs")["digest"] = map[string]any{"sha1": hex40} }, false},
		{"pa input digest not an object", pa, policyAddition, func(m map[string]any) { first(m, "inputs")["digest"] = hex64 }, false},
		{"pa input no name", pa, policyAddition, func(m map[string]any) { delete(first(m, "inputs"), "name") }, false},
		{"pa input extra field", pa, policyAddition, func(m map[string]any) { first(m, "inputs")["note"] = "x" }, false},
		{"pa commit field is not the predicate's", pa, policyAddition, set("commit", hex40), false},
		{"pa null inputs", pa, policyAddition, set("inputs", nil), false},
		{"pa empty uri", pa, policyAddition, func(m map[string]any) { first(m, "inputs")["uri"] = "" }, false},

		// policy-exception
		{"pe example", pe, policyException, nil, true},
		{"pe minimal", pe, policyException, func(m map[string]any) {
			for _, k := range []string{"finding", "policy", "reason", "inputs"} {
				delete(m, k)
			}
		}, true},
		{"pe digests drops reason", pe, policyException, func(m map[string]any) { m["content"] = "digests"; delete(m, "reason") }, true},
		{"pe fractional expiry", pe, policyException, set("expires", "2026-12-06T17:00:00.5+02:00"), true},
		{"pe digests keeps reason", pe, policyException, set("content", "digests"), false},
		{"pe short head", pe, policyException, set("head", "f92fdb1ce8"), false},
		{"pe uppercase tree", pe, policyException, set("tree", strings.ToUpper(hex40)), false},
		{"pe sha256 base", pe, policyException, set("base", hex64), false},
		{"pe no base", pe, policyException, drop("base"), false},
		{"pe no repo", pe, policyException, drop("repo"), false},
		{"pe empty step", pe, policyException, set("step", ""), false},
		{"pe no step", pe, policyException, drop("step"), false},
		{"pe empty finding", pe, policyException, set("finding", ""), false},
		{"pe empty reason", pe, policyException, set("reason", ""), false},
		{"pe digests with an empty reason", pe, policyException, func(m map[string]any) { m["content"] = "digests"; m["reason"] = "" }, false},
		{"pe no expiry", pe, policyException, drop("expires"), false},
		{"pe expiry not a time", pe, policyException, set("expires", "tomorrow"), false},
		{"pe expiry date only", pe, policyException, set("expires", "2026-12-06"), false},
		{"pe expiry lowercase t and z", pe, policyException, set("expires", "2026-12-06t17:00:00z"), false},
		{"pe expiry comma fraction", pe, policyException, set("expires", "2026-12-06T17:00:00,5Z"), false},
		{"pe repo with a space", pe, policyException, set("repo", "github.com/a b"), false},
		{"pe repo with a quote", pe, policyException, set("repo", `github.com/a"b`), false},
		{"pe repo not ascii", pe, policyException, set("repo", "github.com/\u00e9"), false},
		{"pe policy digest empty algorithm", pe, policyException, set("policy", map[string]any{"sha256": hex64, "": "x"}), false},
		{"pe policy digest empty", pe, policyException, set("policy", map[string]any{}), false},
		{"pe policy digest null", pe, policyException, set("policy", nil), false},
		{"pe reason over the cap", pe, policyException, set("reason", strings.Repeat("x", 2001)), false},
		{"pe tool is not the exception's", pe, policyException, set("tool", map[string]any{"name": "cilock", "version": "1"}), false},
		{"pe two steps", pe, policyException, set("step", []any{"a", "b"}), false},
	}
	return v
}

func (v vector) raw(t *testing.T) []byte {
	t.Helper()
	m := v.base()
	if v.mutate != nil {
		v.mutate(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func parse(typ string, raw []byte) error {
	var err error
	switch typ {
	case DeclaredWorkType:
		_, err = ParseDeclaredWork(raw)
	case PolicyAdditionType:
		_, err = ParsePolicyAddition(raw)
	case PolicyExceptionType:
		_, err = ParsePolicyException(raw)
	}
	return err
}

func TestParseAcceptsAndRefusesEachVector(t *testing.T) {
	for _, v := range vectors() {
		t.Run(v.name, func(t *testing.T) {
			err := parse(v.typ, v.raw(t))
			if v.ok && err != nil {
				t.Fatalf("refused a valid predicate: %v", err)
			}
			if !v.ok && err == nil {
				t.Fatal("accepted an invalid predicate")
			}
		})
	}
}

func compileSchema(t *testing.T, typ string) *jsonschema.Schema {
	t.Helper()
	raw, ok := Schema(typ)
	if !ok {
		t.Fatalf("no schema for %s", typ)
	}
	c := jsonschema.NewCompiler()
	c.Draft = jsonschema.Draft2020
	c.AssertFormat = true
	if err := c.AddResource(typ, bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(typ)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// The checked-in schema and the Go parser are two statements of one shape.
// Every vector must get the same answer from both, so neither drifts alone.
func TestSchemaAgreesWithParse(t *testing.T) {
	schemas := map[string]*jsonschema.Schema{}
	for _, typ := range Types() {
		schemas[typ] = compileSchema(t, typ)
	}
	for _, v := range vectors() {
		t.Run(v.name, func(t *testing.T) {
			raw := v.raw(t)
			var doc any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			schemaErr := schemas[v.typ].Validate(doc)
			if (schemaErr == nil) != v.ok {
				t.Fatalf("schema says valid=%v, want %v: %v", schemaErr == nil, v.ok, schemaErr)
			}
		})
	}
}

func TestSchemaIDIsThePredicateType(t *testing.T) {
	if got := len(Types()); got != 3 {
		t.Fatalf("%d types, want 3", got)
	}
	for _, typ := range Types() {
		raw, _ := Schema(typ)
		var s struct {
			ID string `json:"$id"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		if s.ID != typ {
			t.Fatalf("schema $id %q for type %q", s.ID, typ)
		}
	}
	if _, ok := Schema("https://testifysec.com/attestations/policy-exception/v0.2"); ok {
		t.Fatal("a schema for a type this package does not define")
	}
}

func TestParseRefusesTrailingDataAndNonObjects(t *testing.T) {
	raw, _ := json.Marshal(policyException())
	for name, in := range map[string][]byte{
		"trailing object": append(append([]byte{}, raw...), []byte(` {}`)...),
		"array":           []byte(`[]`),
		"null":            []byte(`null`),
		"empty":           nil,
	} {
		if _, err := ParsePolicyException(in); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

func TestParsedFieldsRoundTrip(t *testing.T) {
	raw, _ := json.Marshal(policyException())
	pe, err := ParsePolicyException(raw)
	if err != nil {
		t.Fatal(err)
	}
	if pe.Step != "code-review" || pe.Head != hex40 || pe.Policy["sha256"] != hex64 || pe.Content != ContentFull {
		t.Fatalf("fields: %+v", pe)
	}
	if want := time.Date(2026, 12, 6, 17, 0, 0, 0, time.UTC); !pe.Expires.Equal(want) {
		t.Fatalf("expires %v", pe.Expires)
	}
	out, err := json.Marshal(pe)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParsePolicyException(out)
	if err != nil {
		t.Fatalf("re-parse of the marshalled predicate: %v\n%s", err, out)
	}
	if again.Reason != pe.Reason || len(again.Inputs) != 1 {
		t.Fatalf("round trip lost fields: %+v", again)
	}

	raw, _ = json.Marshal(policyAddition())
	pa, err := ParsePolicyAddition(raw)
	if err != nil {
		t.Fatal(err)
	}
	if pa.Class != "design-signed" || pa.Tool == nil || pa.Tool.Name != "cilock" {
		t.Fatalf("fields: %+v", pa)
	}
	if out, _ = json.Marshal(pa); parse(PolicyAdditionType, out) != nil {
		t.Fatalf("re-parse: %s", out)
	}

	raw, _ = json.Marshal(declaredWork())
	dw, err := ParseDeclaredWork(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(dw.Work) != 2 || dw.Work[1].Kind != WorkIssue || dw.Work[1].Tracker != "linear" {
		t.Fatalf("fields: %+v", dw)
	}
	if out, _ = json.Marshal(dw); parse(DeclaredWorkType, out) != nil {
		t.Fatalf("re-parse: %s", out)
	}
}

func TestParseRefusesCaseFoldedAndRepeatedMembers(t *testing.T) {
	raw := string(mustMarshal(t, policyException()))
	for name, in := range map[string]string{
		"Step beside step":     strings.Replace(raw, `"step":"code-review"`, `"step":"code-review","Step":"deploy"`, 1),
		"Step instead of step": strings.Replace(raw, `"step":`, `"Step":`, 1),
		"step twice":           strings.Replace(raw, `"step":"code-review"`, `"step":"code-review","step":"deploy"`, 1),
		"digest member twice":  strings.Replace(raw, `"policy":{"sha256":"`, `"policy":{"sha256":"`+hex64+`","sha256":"`, 1),
		"Name in an input":     strings.Replace(raw, `"name":"review-round:4"`, `"Name":"review-round:4"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if in == raw {
				t.Fatal("the edit did not apply")
			}
			if _, err := ParsePolicyException([]byte(in)); err == nil {
				t.Fatalf("accepted %s", in)
			}
		})
	}
}

func TestParseRefusesDeepNesting(t *testing.T) {
	deep := `{"class":"x","reason":"r","content":"full","inputs":[{"name":"n","digest":{"sha256":"` + hex64 + `"},"uri":` +
		strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + `}]}`
	if _, err := ParsePolicyAddition([]byte(deep)); err == nil || !strings.Contains(err.Error(), "deeper") {
		t.Fatalf("err %v", err)
	}
}

func TestValidateRefusesAnEmptyDigestValue(t *testing.T) {
	raw, _ := json.Marshal(policyAddition())
	pa, err := ParsePolicyAddition(raw)
	if err != nil {
		t.Fatal(err)
	}
	pa.Inputs[0].Digest["sha1"] = ""
	if pa.Validate() == nil {
		t.Fatal("a digest with an empty sha1 value validated")
	}
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
