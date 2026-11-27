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

package agentsession

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
)

const (
	sid    = "0193b2c4-1a2b-7c3d-8e4f-5a6b7c8d9e0f"
	harn   = "3f2a1b0c-9d8e-4f7a-8b6c-5d4e3f2a1b0c"
	parent = "0193b2c4-1a2b-7c3d-8e4f-000000000001"
	digest = "4b1d0c5e9a8f7e6d5c4b3a2918273645546372819a0b1c2d3e4f5a6b7c8d9e0f"
)

func at() time.Time { return time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC) }

func base(checkpoint string) *Attestor {
	a := New()
	a.now = at
	a.Checkpoint = checkpoint
	a.Session = Session{ID: sid, Harness: harn}
	a.Capture = Capture{Tier: "hooks", Adapter: "claude-code"}
	return a
}

func TestEveryCheckpointBuilds(t *testing.T) {
	for _, cp := range Checkpoints {
		a := base(cp)
		switch cp {
		case "input-bound":
			a.cfgInputs = []string{"prompt=github:testifysec/judge#22919"}
		case "waiting":
			a.WaitingOn = "human"
		case "dispatch", "joined":
			a.Job = "mint-agh-docs.42"
		}
		if err := a.build(); err != nil {
			t.Errorf("%s: %v", cp, err)
		}
		if !a.ObservedAt.Equal(at()) || a.Caveat != Caveat {
			t.Errorf("%s: observedAt or caveat not set", cp)
		}
	}
}

func TestRefusals(t *testing.T) {
	cases := map[string]func(*Attestor){
		"unknown checkpoint":     func(a *Attestor) { a.Checkpoint = "approved" },
		"session not a uuid":     func(a *Attestor) { a.Session.ID = "../../etc" },
		"uppercase uuid":         func(a *Attestor) { a.Session.ID = strings.ToUpper(sid) },
		"harness not a uuid":     func(a *Attestor) { a.Session.Harness = "APPROVED BY SECURITY" },
		"parent is self":         func(a *Attestor) { a.Session.Parent = sid },
		"unknown tier":           func(a *Attestor) { a.Capture.Tier = "verified" },
		"adapter with a path":    func(a *Attestor) { a.Capture.Adapter = "claude/../code" },
		"input with no via":      func(a *Attestor) { a.cfgInputs = []string{"github:testifysec/judge#1"} },
		"input with unknown via": func(a *Attestor) { a.cfgInputs = []string{"assignment=github:testifysec/judge#1"} },
		"input ref is a url":     func(a *Attestor) { a.cfgInputs = []string{"prompt=https://github.com/x/y/issues/1"} },
		"input ref is prose":     func(a *Attestor) { a.cfgInputs = []string{"prompt=fix the login bug"} },
		"input named twice":      func(a *Attestor) { a.cfgInputs = []string{"prompt=jira:PROJ-7", "prompt=jira:PROJ-7"} },
		"design path with ..": func(a *Attestor) {
			a.cfgInputs = []string{"explicit=design:docs/design/../README.md@" + strings.Repeat("a", 40)}
		},
		"prompt text, not a digest":   func(a *Attestor) { a.cfgPrompts = []string{"please fix the login bug"} },
		"uppercase digest":            func(a *Attestor) { a.cfgPrompts = []string{strings.ToUpper(digest)} },
		"waiting-on outside waiting":  func(a *Attestor) { a.WaitingOn = "human" },
		"job outside dispatch/joined": func(a *Attestor) { a.Job = "mint.1" },
	}
	for name, mutate := range cases {
		a := base("start")
		mutate(a)
		if err := a.build(); err == nil {
			t.Errorf("%s: built, want a refusal", name)
		}
	}
	for name, a := range map[string]*Attestor{
		"input-bound with no input":  base("input-bound"),
		"waiting with no waiting-on": base("waiting"),
		"dispatch with no job":       base("dispatch"),
	} {
		if err := a.build(); err == nil {
			t.Errorf("%s: built, want a refusal", name)
		}
	}
}

func TestEveryRefGrammarAccepted(t *testing.T) {
	for _, ref := range []string{
		"github:testifysec/judge#22919",
		"linear:ENG-42",
		"jira:PROJ_X-7",
		"design:docs/design/planned/agent-work-provenance.md@" + strings.Repeat("a", 40),
	} {
		a := base("input-bound")
		a.cfgInputs = []string{"explicit=" + ref}
		if err := a.build(); err != nil {
			t.Errorf("%s: %v", ref, err)
		}
	}
}

// The record never carries text: only refs and 64-hex digests reach the JSON.
func TestNoTextReachesThePredicate(t *testing.T) {
	a := base("input-bound")
	a.cfgInputs = []string{"prompt=github:testifysec/judge#22919"}
	a.cfgPrompts = []string{digest}
	if err := a.build(); err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"checkpoint", "session", "capture", "inputs", "promptDigests", "observedAt", "caveat"} {
		if _, ok := m[k]; !ok {
			t.Errorf("predicate is missing %q", k)
		}
	}
	for k := range m {
		if strings.HasPrefix(k, "cfg") || k == "now" {
			t.Errorf("unexported config %q leaked into the predicate", k)
		}
	}
}

// Attestor only: any of these interfaces would let agent-chosen data shape
// what a policy resolves or verifies (package doc).
func TestImplementsAttestorOnly(t *testing.T) {
	var a any = New()
	if _, ok := a.(attestation.Subjecter); ok {
		t.Error("agent-session implements Subjecter")
	}
	if _, ok := a.(attestation.Materialer); ok {
		t.Error("agent-session implements Materialer")
	}
	if _, ok := a.(attestation.Producer); ok {
		t.Error("agent-session implements Producer")
	}
	if _, ok := a.(attestation.BackReffer); ok {
		t.Error("agent-session implements BackReffer")
	}
	if _, ok := a.(attestation.Exporter); ok {
		t.Error("agent-session implements Exporter")
	}
}

func TestRegistered(t *testing.T) {
	got, err := attestation.GetAttestors([]string{Name})
	if err != nil || len(got) != 1 || got[0].Type() != Type {
		t.Fatalf("agent-session is not registered as %s: %v", Type, err)
	}
}

func TestDetectorYAMLParses(t *testing.T) {
	d, err := detection.ParseDetectorYAML(detectorYAML)
	if err != nil {
		t.Fatalf("detector.yaml: %v", err)
	}
	if d.Name != Name {
		t.Errorf("name mismatch: yaml=%q plugin=%q", d.Name, Name)
	}
}

// The published schema carries the same closed sets build() enforces, so a
// schema consumer refuses what Attest refuses.
func TestSchemaEnumsMatchBuild(t *testing.T) {
	b, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	for _, set := range [][]string{Checkpoints, Tiers, Vias, WaitingOn} {
		for _, v := range set {
			if !strings.Contains(doc, `"`+v+`"`) {
				t.Errorf("schema does not list %q", v)
			}
		}
	}
	if strings.Contains(doc, `"approved"`) {
		t.Error("schema lists a value build() refuses")
	}
}
