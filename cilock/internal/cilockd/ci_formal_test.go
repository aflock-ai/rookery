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

// formal:differential
//
// Binds the Lean model of cilockd's CI tools (`cilockd` in
// formal/pushgate-policy-ceremony/PolicyCeremony/Run.lean, #25347) to the
// tools the daemon serves. ci_adds_no_authority is proved for the modeled
// tools only, so a served CI tool the model does not name is unproved surface.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

const ciModelRel = "formal/pushgate-policy-ceremony/PolicyCeremony/Run.lean"

var ciModelRow = regexp.MustCompile(`^\s*(?:\[\s*)?⟨"([a-z0-9_]+)",\s*\.(read|propose),.*⟩\s*(?:,|\])$`)

// parseCIModel returns each tool `cilockd` names with its kind. The
// definition runs from `def cilockd : List Tool :=` to the first blank line,
// every line in it must be a row, and its last row must close the list.
func parseCIModel(src string) (map[string]string, error) {
	const head = "\ndef cilockd : List Tool :=\n"
	i := strings.Index(src, head)
	if i < 0 || strings.Count(src, head) != 1 {
		return nil, fmt.Errorf("want exactly one %q", strings.TrimSpace(head))
	}
	body := src[i+len(head):]
	if j := strings.Index(body, "\n\n"); j >= 0 {
		body = body[:j]
	}
	if !strings.HasSuffix(strings.TrimSpace(body), "]") {
		return nil, errors.New("cilockd does not close its list before the first blank line")
	}
	model := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		m := ciModelRow.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("line %q in cilockd is not a ⟨\"name\", .kind, …⟩ row", line)
		}
		if _, dup := model[m[1]]; dup {
			return nil, fmt.Errorf("%s is modeled twice", m[1])
		}
		model[m[1]] = m[2]
	}
	if len(model) == 0 {
		return nil, errors.New("cilockd names no tool")
	}
	return model, nil
}

// unmodeledCITools compares the served CI tools (name to readOnlyHint) with
// the model: a served tool the model lacks, a modeled tool not served, a
// read-modeled tool served without readOnlyHint, and a tool served without
// readOnlyHint that the model does not mark propose.
func unmodeledCITools(served map[string]bool, model map[string]string) []string {
	var problems []string
	for name, readOnly := range served {
		kind, ok := model[name]
		switch {
		case !ok:
			problems = append(problems, name+" is served but not in the Lean model's cilockd list; model it in Run.lean so ci_adds_no_authority covers it")
		case kind == "read" && !readOnly:
			problems = append(problems, name+" is modeled as a read but served without readOnlyHint")
		case !readOnly && kind != "propose":
			problems = append(problems, name+" is served without readOnlyHint and is not modeled as propose")
		case readOnly && kind != "read":
			problems = append(problems, name+" is served read-only but modeled as "+kind)
		}
	}
	for name := range model {
		if _, ok := served[name]; !ok {
			problems = append(problems, name+" is in the Lean model but not served; the model is stale")
		}
	}
	sort.Strings(problems)
	return problems
}

// ciModelPath finds the model by walking up from the test's directory. The
// rookery mirror carries no formal model and skips; in a judge checkout the
// model is a tracked input of this test, so `jade check
// formal-differential-inputs` fails when it goes missing.
func ciModelPath(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		p := filepath.Join(dir, filepath.FromSlash(ciModelRel))
		if _, err := os.Stat(p); err == nil {
			return p
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Skip("no formal model above this directory; the rookery mirror carries none")
		}
		dir = parent
	}
}

func servedCITools(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(newFakeWorkspace(), &recRunner{})})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			Annotations *struct {
				ReadOnlyHint bool `json:"readOnlyHint"`
			} `json:"annotations"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	served := map[string]bool{}
	for _, tool := range list.Tools {
		if isCITool(tool.Name) {
			served[tool.Name] = tool.Annotations != nil && tool.Annotations.ReadOnlyHint
		}
	}
	return served
}

// The served CI tools are exactly the Lean model's, each with the annotation
// its modeled kind requires.
func TestCIToolsAreModeled(t *testing.T) {
	src, err := os.ReadFile(ciModelPath(t))
	if err != nil {
		t.Fatal(err)
	}
	model, err := parseCIModel(string(src))
	if err != nil {
		t.Fatalf("%s: %v", ciModelRel, err)
	}
	served := servedCITools(t)
	if len(served) != len(CIToolNames) {
		t.Fatalf("served %d CI tools, want %d; the check would prove less than it says", len(served), len(CIToolNames))
	}
	for _, p := range unmodeledCITools(served, model) {
		t.Error(p)
	}
}

func TestUnmodeledCIToolsRefuses(t *testing.T) {
	model := map[string]string{"ci_result": "read", "ci_run": "propose", "ci_gone": "read"}
	served := map[string]bool{"ci_result": false, "ci_run": true, "ci_sign": false}
	got := unmodeledCITools(served, model)
	want := []string{
		"ci_gone is in the Lean model but not served; the model is stale",
		"ci_result is modeled as a read but served without readOnlyHint",
		"ci_run is served read-only but modeled as propose",
		"ci_sign is served but not in the Lean model's cilockd list; model it in Run.lean so ci_adds_no_authority covers it",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got\n%q\nwant\n%q", got, want)
	}
	if _, err := parseCIModel("def hosted : List Tool :=\n"); err == nil {
		t.Fatal("a source with no cilockd definition parsed")
	}
}

var (
	leanRequestField  = regexp.MustCompile(`^  ([a-z_]+) : `)
	leanRequestFields = regexp.MustCompile(`(?m)^def requestFields : List String := \[([^\]]*)\]$`)
)

// parseLeanRequest returns the fields of `structure Request where` in Run.lean,
// one `  name : Type` per line up to the first line that is not one.
func parseLeanRequest(src string) ([]string, error) {
	const head = "\nstructure Request where\n"
	i := strings.Index(src, head)
	if i < 0 || strings.Count(src, head) != 1 {
		return nil, fmt.Errorf("want exactly one %q", strings.TrimSpace(head))
	}
	var fields []string
	for _, line := range strings.Split(src[i+len(head):], "\n") {
		m := leanRequestField.FindStringSubmatch(line)
		if m == nil {
			break
		}
		fields = append(fields, m[1])
	}
	if len(fields) == 0 {
		return nil, errors.New("Request has no field")
	}
	return fields, nil
}

// The Lean Request is exactly ci_run's served input schema, so
// request_names_no_authority is about the fields the daemon really takes.
func TestCIRunRequestIsModeled(t *testing.T) {
	src, err := os.ReadFile(ciModelPath(t))
	if err != nil {
		t.Fatal(err)
	}
	model, err := parseLeanRequest(string(src))
	if err != nil {
		t.Fatalf("%s: %v", ciModelRel, err)
	}
	raw, err := ListToolsAsServed(Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(true), CI: NewCITools(newFakeWorkspace(), &recRunner{})})
	if err != nil {
		t.Fatal(err)
	}
	var list struct {
		Tools []struct {
			Name        string `json:"name"`
			InputSchema struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	var served []string
	for _, tool := range list.Tools {
		if tool.Name == toolCIRun {
			for p := range tool.InputSchema.Properties {
				served = append(served, p)
			}
		}
	}
	named := leanRequestFields.FindStringSubmatch(string(src))
	if named == nil {
		t.Fatalf("%s: no one-line `def requestFields : List String := [...]`", ciModelRel)
	}
	parts := strings.Split(named[1], ",")
	listed := make([]string, 0, len(parts))
	for _, f := range parts {
		listed = append(listed, strings.Trim(strings.TrimSpace(f), `"`))
	}
	if !reflect.DeepEqual(listed, model) {
		t.Fatalf("requestFields %v is not Request's fields %v; request_names_no_authority would be about another list", listed, model)
	}
	sort.Strings(served)
	sort.Strings(model)
	if len(served) == 0 || !reflect.DeepEqual(served, model) {
		t.Fatalf("ci_run serves %v, the Lean Request has %v", served, model)
	}
}

func TestParseLeanRequestRefuses(t *testing.T) {
	got, err := parseLeanRequest("x\nstructure Request where\n  argv : List String\n  wait_ms : Nat\n\n/-- doc -/\n")
	if err != nil || !reflect.DeepEqual(got, []string{"argv", "wait_ms"}) {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, bad := range []string{"no structure", "\nstructure Request where\n\n", "\nstructure Request where\n  a : Nat\n\nstructure Request where\n  b : Nat\n"} {
		if _, err := parseLeanRequest(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}
