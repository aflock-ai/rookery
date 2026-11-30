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

package commandrun

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v5"
)

// Schema() describes the bytes the producer signs, the v0.2 wire shape with
// _meta first, and not the internal CommandRun struct.
// docs/design/commandrun-keep-arg.md, "What the predicate carries today": a
// wire-shape change "should fix Schema() to reflect the wire type in the same
// diff". The predicate is the real marshal output (MarshalJSON), with and
// without _meta.argvKept, so a field the wire carries and the schema omits
// fails here: invopop emits additionalProperties:false.
func TestSchemaValidatesTheSignedV02Predicate(t *testing.T) {
	plain := New()
	plain.Cmd = []string{"mvn", "clean", mavenGoal, "install"}
	plain.Processes = []ProcessInfo{{ProcessID: 1, Program: "/usr/bin/mvn", Cmdline: "mvn clean install"}}
	m := uint8(0)
	_ = m
	plain.Processes[0].Probes = []PathProbe{
		{Path: "/a", Syscall: "stat", Result: "ok:file"},
		{Path: "/b", Syscall: "access", Result: ProbeOK, Mode: 0},
		{Path: "/c", Syscall: "access", Result: "EACCES", Mode: 1},
		{Path: "/d", Syscall: "readlink", Result: ProbeOK, Target: strings.Repeat("ab", 32)},
	}
	plain.Processes[0].Listings = []DirListing{{Path: "/", Digest: strings.Repeat("cd", 32), Entries: 2}}
	plain.redactRecordedCommand()

	kept := keepArgRun(t, mavenGoal, "install")
	kept.Cmd = []string{"mvn", "clean", mavenGoal, "install"}
	kept.redactRecordedCommand()

	raw, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource("command-run.schema.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	compiled, err := c.Compile("command-run.schema.json")
	if err != nil {
		t.Fatalf("compile Schema(): %v", err)
	}

	for name, rc := range map[string]*CommandRun{"without argvKept": plain, "with argvKept": kept} {
		body, err := json.Marshal(rc)
		if err != nil {
			t.Fatal(err)
		}
		if name == "with argvKept" && !strings.Contains(string(body), `"argvKept"`) {
			t.Fatalf("precondition: the predicate carries no argvKept: %s", body)
		}
		var doc any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		if err := compiled.Validate(doc); err != nil {
			t.Errorf("%s: the signed predicate does not validate against Schema(): %v", name, err)
		}
	}

	// The schema still constrains: null is admitted only where encoding/json
	// writes it (a nil slice, map or pointer without omitempty), and the
	// argvKept record keeps its shape.
	body, err := json.Marshal(kept)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"exitcode null", func(d map[string]any) { d["exitcode"] = nil }},
		{"cmd null (cmd is omitempty, never null)", func(d map[string]any) { d["cmd"] = nil }},
		{"digests not an array", func(d map[string]any) { d["digests"] = "x" }},
		{"an unknown top-level key", func(d map[string]any) { d["argvKept"] = map[string]any{} }},
		{"cmdIndexes not integers", func(d map[string]any) {
			d["_meta"].(map[string]any)["argvKept"].(map[string]any)["cmdIndexes"] = []any{"5"}
		}},
		{"an unknown argvKept key", func(d map[string]any) {
			d["_meta"].(map[string]any)["argvKept"].(map[string]any)["kept"] = true
		}},
	} {
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatal(err)
		}
		tc.mutate(doc)
		if err := compiled.Validate(doc); err == nil {
			t.Errorf("%s: Schema() admitted a document the producer never signs", tc.name)
		}
	}

	for _, field := range []string{`"_meta"`, `"argvKept"`, `"cmdIndexes"`, `"declared"`} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("the published schema does not describe %s", field)
		}
	}
}

// A write span's schema takes what its decoder takes: the seven columns, or
// the six a trace from before the created column carries, so a consumer
// that validates against the schema reads an older trace too (Codex on
// #19583). Five and eight columns are refused by both.
func TestWriteSpanSchemaTakesTheSixColumnsTheDecoderTakes(t *testing.T) {
	raw, err := json.Marshal(V02WriteSpan{}.JSONSchema())
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.Draft = jsonschema.Draft2020
	if err := c.AddResource("write-span.schema.json", bytes.NewReader(raw)); err != nil {
		t.Fatal(err)
	}
	compiled, err := c.Compile("write-span.schema.json")
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	for _, row := range []struct {
		json string
		ok   bool
	}{
		{`[1,2,3,4,5,0,1]`, true},
		{`[1,2,3,4,5,0]`, true},
		{`[1,2,3,4,5]`, false},
		{`[1,2,3,4,5,0,1,0]`, false},
	} {
		var v any
		if err := json.Unmarshal([]byte(row.json), &v); err != nil {
			t.Fatal(err)
		}
		var s V02WriteSpan
		decoded := s.UnmarshalJSON([]byte(row.json)) == nil
		valid := compiled.Validate(v) == nil
		if decoded != row.ok || valid != row.ok {
			t.Errorf("%s: decoder took it %v, schema took it %v, want %v", row.json, decoded, valid, row.ok)
		}
	}
}
