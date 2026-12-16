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

package agentsessionusage

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/plugins/attestors/agent-session-usage/usagecount"
)

const (
	rootSession  = "c7d74a43-a7b3-51b8-9711-cea6dc0255e2"
	childSession = "5a1f0c2e-3b4d-5e6f-8a9b-0c1d2e3f4a5b"
	root7        = "3560191803028444b232018ac047fdb561c09c23a7a6876c85e08b5e4d48e9f3"
)

// valid is an honest record: the root at size 7 and one child at size 3.
func valid() Attestor {
	return Attestor{
		Rollup: Rollup{Session: rootSession, TreeHead: Head{Size: 7, Root: root7}, Source: usagecount.UsageClaudeMessage,
			Usage:     map[string]usagecount.Tokens{"claude-opus-4": {Input: 92, Output: 14517, CacheRead: 3178677, CacheWrite: 83286}},
			Responses: 3, Unreadable: 1},
		Children: []Rollup{{Session: childSession, Epoch: 1, TreeHead: Head{Size: 3, Root: strings.Repeat("ab", 32)},
			Source: usagecount.UsageClaudeMessage, Usage: map[string]usagecount.Tokens{"unknown": {Output: 1}}, Responses: 1}},
		ChildrenComplete: true,
	}
}

func TestAnHonestRecordBuildsInEveryShape(t *testing.T) {
	rootOnly := valid()
	rootOnly.Children, rootOnly.ChildrenComplete = nil, false
	noUsage := rootOnly
	noUsage.Source, noUsage.Usage, noUsage.Responses = "", nil, 0
	empty := noUsage
	empty.TreeHead, empty.Unreadable = Head{Size: 0, Root: emptyRoot}, 0
	allDone := rootOnly
	allDone.ChildrenComplete = true
	for name, a := range map[string]Attestor{"with a child": valid(), "root only": rootOnly, "no usage": noUsage,
		"empty log": empty, "complete, no children": allDone} {
		got, err := NewUsage(a)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if got.Children == nil || !got.filled {
			t.Errorf("%s: children %v filled %v", name, got.Children, got.filled)
		}
	}
}

// TestEveryForgedDimensionIsRefused walks every field check() reads.
func TestEveryForgedDimensionIsRefused(t *testing.T) {
	tooMany := make([]Rollup, MaxChildren+1)
	for i := range tooMany {
		tooMany[i] = valid().Children[0]
		tooMany[i].Session = rootSession[:34] + string("0123456789abcdef"[i/16]) + string("0123456789abcdef"[i%16])
	}
	cases := map[string]func(*Attestor){
		"session upper case":         func(a *Attestor) { a.Session = strings.ToUpper(rootSession) },
		"session empty":              func(a *Attestor) { a.Session = "" },
		"epoch negative":             func(a *Attestor) { a.Epoch = -1 },
		"size at 2^53":               func(a *Attestor) { a.TreeHead.Size = 1 << 53 },
		"root not hex":               func(a *Attestor) { a.TreeHead.Root = strings.Repeat("g", 64) },
		"root upper hex":             func(a *Attestor) { a.TreeHead.Root = strings.ToUpper(root7) },
		"size 0, root not empty":     func(a *Attestor) { a.TreeHead.Size, a.Responses, a.Unreadable = 0, 0, 0 },
		"responses negative":         func(a *Attestor) { a.Responses = -1 },
		"unreadable negative":        func(a *Attestor) { a.Unreadable = -1 },
		"more counted than records":  func(a *Attestor) { a.Responses, a.Unreadable = 6, 2 },
		"source without usage":       func(a *Attestor) { a.Usage, a.Responses = nil, 0 },
		"responses without usage":    func(a *Attestor) { a.Usage, a.Source = nil, "" },
		"usage without source":       func(a *Attestor) { a.Source = "" },
		"unknown source":             func(a *Attestor) { a.Source = "claude-guess" },
		"usage empty":                func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{} },
		"fewer responses than model": func(a *Attestor) { a.Usage["haiku"] = usagecount.Tokens{Input: 1}; a.Responses = 1 },
		"model with markup":          func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"<b>": {Input: 1}} },
		"model empty":                func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"": {Input: 1}} },
		"model too long":             func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{strings.Repeat("m", 129): {Input: 1}} },
		"input negative":             func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"m": {Input: -1}} },
		"output at 2^53":             func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"m": {Output: 1 << 53}} },
		"cache read negative":        func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"m": {CacheRead: -1}} },
		"cache write at 2^53":        func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"m": {CacheWrite: 1 << 53}} },
		"model all zero":             func(a *Attestor) { a.Usage = map[string]usagecount.Tokens{"m": {}} },
		"more than 64 children":      func(a *Attestor) { a.Children = tooMany },
		"children while incomplete":  func(a *Attestor) { a.ChildrenComplete = false },
		"child malformed":            func(a *Attestor) { a.Children[0].TreeHead.Root = "" },
		"child forged count":         func(a *Attestor) { a.Children[0].Usage = map[string]usagecount.Tokens{"m": {Input: -5}} },
		"child is the root":          func(a *Attestor) { a.Children[0].Session = rootSession },
		"child listed twice":         func(a *Attestor) { a.Children = append(a.Children, a.Children[0]) },
	}
	for name, mutate := range cases {
		a := valid()
		mutate(&a)
		if _, err := NewUsage(a); err == nil {
			t.Errorf("%s: a forged record was accepted", name)
		}
	}
	// The bound itself is admitted: 64 children, numbers just below 2^53.
	a := valid()
	a.Children = tooMany[:MaxChildren]
	a.Usage = map[string]usagecount.Tokens{"m": {Input: 1<<53 - 1}}
	if _, err := NewUsage(a); err != nil {
		t.Errorf("the bound was refused: %v", err)
	}
}

// TestACountedWindowIsARecord: what usagecount.Count returns for a transcript
// is a record NewUsage signs, so cilock's count never fails its own check.
func TestACountedWindowIsARecord(t *testing.T) {
	lines := [][]byte{
		[]byte(`{"type":"user","message":{"content":"hi"}}`),
		[]byte(`{"type":"assistant","message":{"id":"m1","model":"opus","usage":{"input_tokens":3,"output_tokens":1}}}`),
		[]byte(`{"type":"assistant","message":{"id":"m1","model":"opus","usage":{"input_tokens":3,"output_tokens":9}}}`),
		[]byte(`{"type":"assistant","message":{"id":"m2","model":"<synthetic>","usage":{"output_tokens":2.5}}}`),
	}
	c := usagecount.Count(usagecount.HarnessClaudeCode, lines)
	a := Attestor{Rollup: Rollup{Session: rootSession, TreeHead: Head{Size: uint64(len(lines)), Root: root7},
		Source: c.Source, Usage: c.ByModel, Responses: c.Responses, Unreadable: c.Unreadable}}
	got, err := NewUsage(a)
	if err != nil {
		t.Fatal(err)
	}
	if got.Usage["opus"] != (usagecount.Tokens{Input: 3, Output: 9}) || got.Responses != 1 || got.Unreadable != 1 {
		t.Fatalf("record %+v", got.Rollup)
	}
}

func TestTheRegistryAttestorRefusesToAttest(t *testing.T) {
	got, err := attestation.GetAttestors([]string{Name})
	if err != nil || len(got) != 1 || got[0].Type() != Type {
		t.Fatalf("agent-session-usage is not registered as %s: %v", Type, err)
	}
	prev := replay
	replay = nil
	t.Cleanup(func() { replay = prev })
	if err := got[0].Attest(nil); !errors.Is(err, ErrNotFilled) {
		t.Fatalf("an unfilled agent-session-usage attested: %v", err)
	}
}

// TestNoTextReachesThePredicate: the predicate's keys are exactly the
// design's, so no field can carry transcript text.
func TestNoTextReachesThePredicate(t *testing.T) {
	got, err := NewUsage(valid())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(got)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	if keys := sortedKeys(m); !slices.Equal(keys, []string{"children", "childrenComplete", "epoch", "responses", "session", "source", "treeHead", "unreadable", "usage"}) {
		t.Fatalf("predicate keys %v", keys)
	}
	var u map[string]map[string]json.RawMessage
	_ = json.Unmarshal(m["usage"], &u)
	if keys := sortedKeys(u["claude-opus-4"]); !slices.Equal(keys, []string{"cacheRead", "cacheWrite", "input", "output"}) {
		t.Fatalf("token keys %v", keys)
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// Attestor only: any of these interfaces would let agent-chosen data shape
// what a policy resolves or verifies (package doc).
func TestImplementsAttestorOnly(t *testing.T) {
	var a any = New()
	for name, ok := range map[string]bool{
		"Subjecter": is[attestation.Subjecter](a), "Materialer": is[attestation.Materialer](a),
		"Producer": is[attestation.Producer](a), "BackReffer": is[attestation.BackReffer](a),
		"Exporter": is[attestation.Exporter](a),
	} {
		if ok {
			t.Errorf("agent-session-usage implements %s", name)
		}
	}
}

func is[T any](a any) bool { _, ok := a.(T); return ok }

func TestDetectorYAMLParses(t *testing.T) {
	d, err := detection.ParseDetectorYAML(detectorYAML)
	if err != nil {
		t.Fatalf("detector.yaml: %v", err)
	}
	if d.Name != Name {
		t.Errorf("name mismatch: yaml=%q plugin=%q", d.Name, Name)
	}
}

// The published schema carries the root's inlined fields, the children and
// the closed source set check() enforces.
func TestSchemaCarriesThePredicate(t *testing.T) {
	b, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range append([]string{"session", "treeHead", "usage", "children", "childrenComplete", "cacheRead"}, Sources...) {
		if !strings.Contains(string(b), `"`+v+`"`) {
			t.Errorf("schema does not carry %q", v)
		}
	}
}
