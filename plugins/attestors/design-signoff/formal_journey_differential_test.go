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

package designsignoff

// formal:differential
//
// Replays the design sign-off journey model (formal/design-signoff-ux,
// vectors/journey.json: 1120 runs, the realizable single and double changes from one
// good run, decisions and answers included) against the attestor. Each run becomes a real repository and a
// real flag set; the attestor must accept exactly the runs the model uploads
// and, on a refusal, name one of the requirements the model says fail. Which
// one is not pinned: the model proves the set, not the check order.
//
// What the attestor cannot see is mapped, not skipped: agentCred has no
// effect once the run is --human (the model's agent_never_completes), and a
// cancelled or idle login (DSO-21, DSO-22) belongs to cilock's --human
// browser login, so a run failing only those must pass the attestor. reread
// edits the embedded text between Attest and CheckBeforeSigning, the
// statement builder's check (DSO-23).
//
// The vectors live in the Judge monorepo, so this test skips when rookery is
// built on its own, unless JADE_FORMAL_DIFFERENTIAL=1.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	ds "github.com/aflock-ai/rookery/attestation/designsignoff"
)

const formalJourneyVectors = "../../../../../formal/design-signoff-ux/vectors/journey.json"

type journeyRun struct {
	Paths      int    `json:"paths"`
	PathKind   string `json:"pathKind"`
	Remote     bool   `json:"remote"`
	Human      bool   `json:"human"`
	AgentCred  bool   `json:"agentCred"`
	Dirty      bool   `json:"dirty"`
	UTF8       bool   `json:"utf8"`
	Size       int    `json:"size"`
	Reread     bool   `json:"reread"`
	Decision   string `json:"decision"`
	Meaning    string `json:"meaning"`
	Conditions []struct {
		ID      string `json:"id"`
		TextLen int    `json:"textLen"`
	} `json:"conditions"`
	SignerEmailEmpty bool   `json:"signerEmailEmpty"`
	Supersedes       string `json:"supersedes"`
	Login            string `json:"login"`
	Decisions        string `json:"decisions"`
	Answers          []struct {
		ID       string `json:"id"`
		Choice   string `json:"choice"`
		NoteLen  int    `json:"noteLen"`
		NoteUTF8 bool   `json:"noteUtf8"`
	} `json:"answers"`
}

type journeyCase struct {
	Name      string     `json:"name"`
	Run       journeyRun `json:"run"`
	Trace     []string   `json:"trace"`
	Expect    string     `json:"expect"`
	RefusedBy *string    `json:"refusedBy"`
	Failing   []string   `json:"failing"`
}

// loginRefusals are decided by cilock's --human login, after the attestor.
var loginRefusals = []string{"loginCancelled", "idleTimeout"}

func TestFormalJourneyDifferential(t *testing.T) {
	raw, err := os.ReadFile(formalJourneyVectors)
	if err != nil {
		if os.Getenv("JADE_FORMAL_DIFFERENTIAL") == "1" {
			t.Fatalf("formal:differential: JADE_FORMAL_DIFFERENTIAL=1 but the model's vectors are unreadable: %v", err)
		}
		t.Skipf("formal:differential: vectors not on disk (%v); set JADE_FORMAL_DIFFERENTIAL=1 to make this fatal", err)
	}
	var f struct {
		Generator string        `json:"generator"`
		Cases     []journeyCase `json:"cases"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		t.Fatalf("journey.json no longer has the shape this test reads (update both together): %v", err)
	}
	if len(f.Cases) != 1120 {
		t.Fatalf("journey.json has %d cases; the model proves 1120 (cases_length)", len(f.Cases))
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			err := replayJourney(t, c.Run)
			want := slices.DeleteFunc(slices.Clone(c.Failing), func(r string) bool { return slices.Contains(loginRefusals, r) })
			if (c.Expect == "uploaded") != (len(c.Failing) == 0) {
				t.Fatalf("vector is inconsistent: expect %s with failing %v", c.Expect, c.Failing)
			}
			switch {
			case len(want) == 0 && err != nil:
				t.Fatalf("the model passes this run through the attestor (failing %v), the attestor refused: %v", c.Failing, err)
			case len(want) > 0 && err == nil:
				t.Fatalf("the model refuses this run with one of %v, the attestor accepted it", want)
			case len(want) > 0 && !slices.Contains(want, ds.RefusalCode(err)):
				t.Fatalf("the attestor refused with %q (%v); the model's failing requirements are %v", ds.RefusalCode(err), err, want)
			}
		})
	}
}

// replayJourney builds the run's repository and flags, then runs Attest and,
// if it passed, CheckBeforeSigning.
func replayJourney(t *testing.T, r journeyRun) error {
	dir := t.TempDir()
	run(t, dir, "init", "-q", "-b", "main")
	if r.Remote {
		run(t, dir, "remote", "add", "origin", "https://github.com/example/repo.git")
	}
	write(t, filepath.Join(dir, "README.md"), []byte("repo\n"))
	doc := journeyDoc(r)
	switch r.PathKind {
	case "blob":
		write(t, filepath.Join(dir, docPath), doc)
	case "absent":
	case "symlink":
		write(t, filepath.Join(dir, "specs/target.md"), doc)
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, docPath)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../target.md", filepath.Join(dir, docPath)); err != nil {
			t.Fatal(err)
		}
	case "submodule":
	default:
		t.Fatalf("unknown pathKind %q", r.PathKind)
	}
	run(t, dir, "add", "-A")
	if r.PathKind == "submodule" {
		run(t, dir, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("ab", 20)+","+docPath)
	}
	run(t, dir, "commit", "-q", "-m", "doc")
	if r.Dirty && r.PathKind == "blob" {
		write(t, filepath.Join(dir, docPath), append(append([]byte{}, doc...), '\n'))
	}

	a := configured(func(a *Attestor) {
		a.cfgPaths = map[int][]string{0: nil, 1: {docPath}, 2: {docPath, "specs/other.md"}}[r.Paths]
		a.cfgDecision = map[string]string{"unknown": "maybe"}[r.Decision]
		if a.cfgDecision == "" {
			a.cfgDecision = r.Decision
		}
		a.cfgMeaning = map[string]string{"unknown": "lgtm"}[r.Meaning]
		if a.cfgMeaning == "" {
			a.cfgMeaning = r.Meaning
		}
		if r.SignerEmailEmpty {
			a.cfgSignerEmail = ""
		}
		a.cfgSupersedes = map[string]string{"none": "", "hex64": strings.Repeat("ab", 32), "malformed": "not-a-gitoid"}[r.Supersedes]
	})
	if len(r.Conditions) > 0 {
		conds := make([]string, 0, len(r.Conditions))
		for _, c := range r.Conditions {
			conds = append(conds, fmt.Sprintf(`{"id":%q,"text":%q,"verifiable":true}`, c.ID, strings.Repeat("x", c.TextLen)))
		}
		write(t, filepath.Join(dir, "conditions.json"), []byte("["+strings.Join(conds, ",")+"]"))
		a.cfgConditions = "conditions.json"
	}
	if len(r.Answers) > 0 {
		answers := make([]string, 0, len(r.Answers))
		for _, ans := range r.Answers {
			// Written by hand, not json.Marshal: a note that is not UTF-8
			// must reach the parser as those bytes, not as U+FFFD.
			answers = append(answers, fmt.Sprintf(`{"id":%q,"choice":%q,"note":"%s"}`, ans.ID, ans.Choice, invalidUnless(ans.NoteUTF8, strings.Repeat("x", ans.NoteLen))))
		}
		write(t, filepath.Join(dir, "answers.json"), []byte("["+strings.Join(answers, ",")+"]"))
		a.cfgAnswers = "answers.json"
	}

	opts := []attestation.AttestationContextOption{attestation.WithWorkingDir(dir)}
	if r.Human {
		opts = append(opts, attestation.WithHumanSigner())
	}
	ctx, err := attestation.NewContext("design-signoff", []attestation.Attestor{a}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Attest(ctx); err != nil {
		return err
	}
	if r.Reread {
		a.Content = strings.ToUpper(a.Content) + "!"
	}
	return a.CheckBeforeSigning()
}

// journeyDoc is the document: the run's decisions section, then padding to
// size bytes (the section alone when it is already that long, so size 0 is
// the section alone), ending in an invalid UTF-8 byte when utf8 is false. A
// 0-byte document cannot be invalid UTF-8; the model's cases_realizable no
// longer emits that pairing, and should it return it is the single byte 0xff.
func journeyDoc(r journeyRun) []byte {
	section := map[string]string{
		"none":        "",
		"D1":          "## Decisions for Cole\n\n- **D-1.** Fold. Recommended.\n",
		"D1-D2":       "## Decisions for Cole\n\n- **D-1.** Fold. Recommended.\n- **D-2.** Keep v0.1. Recommended.\n",
		"unmarked":    "## Decisions for Cole\n\nFold, and keep v0.1; neither is marked.\n",
		"dupId":       "## Decisions for Cole\n\n- **D-1.** Fold.\n- **D-1.** Fold again.\n",
		"twoHeadings": "## Decisions for Cole\n\n- **D-1.** Fold.\n\n## Open decisions\n\n- **D-2.** Keep v0.1.\n",
	}[r.Decisions]
	doc := []byte(section)
	if r.Size > len(doc) {
		doc = append(doc, bytes.Repeat([]byte("a"), r.Size-len(doc))...)
	}
	if !r.UTF8 {
		if len(doc) == 0 {
			return []byte{0xff}
		}
		doc[len(doc)-1] = 0xff
	}
	return doc
}

// invalidUnless returns s, or s with its last byte (or a lone byte) made
// 0xff when ok is false.
func invalidUnless(ok bool, s string) string {
	if ok {
		return s
	}
	if s == "" {
		return "\xff"
	}
	return s[:len(s)-1] + "\xff"
}
