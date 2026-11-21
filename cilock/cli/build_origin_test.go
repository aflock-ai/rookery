// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// The origin goes to the platform as repository metadata, so a credential in
// it must be gone before the request is built.
func TestOriginURLDropsTheGitCredential(t *testing.T) {
	root := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "https://user:s3cret-token@github.com/org/repo.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", root}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	got := originURL(root)
	if strings.Contains(got, "s3cret") || strings.Contains(got, "user") || got != "https://github.com/org/repo.git" {
		t.Fatalf("originURL = %q, want https://github.com/org/repo.git", got)
	}
}

func TestWithoutCredentials(t *testing.T) {
	for in, want := range map[string]string{
		"https://github.com/org/repo.git":            "https://github.com/org/repo.git",
		"https://ghp_token@github.com/org/repo":      "https://github.com/org/repo",
		"https://x-access-token:t@github.com/org/r":  "https://github.com/org/r",
		"ssh://git:pw@example.com:2222/org/repo.git": "ssh://example.com:2222/org/repo.git",
		"git@github.com:org/repo.git":                "git@github.com:org/repo.git",
		"user:pw@example.com:org/repo.git":           "example.com:org/repo.git",
		"":                                           "",
	} {
		if got := withoutCredentials(in); got != want {
			t.Errorf("withoutCredentials(%q) = %q, want %q", in, got, want)
		}
	}
}

// A policy with a target this checkout refused never reports passed, in JSON
// or in text, and the refused target is in the report with its reason.
func TestReportCarriesTheTargetsRefusedHere(t *testing.T) {
	r := withFaults(&buildReport{Passed: true, Targets: []buildTarget{{Target: "api", Status: statusReused}}},
		[]targetFault{{Target: "Web", Why: "name must be lowercase"}})
	var b bytes.Buffer
	if err := json.NewEncoder(&b).Encode(r); err != nil {
		t.Fatal(err)
	}
	var back struct {
		Passed    bool          `json:"passed"`
		NotJudged []targetFault `json:"not_judged"`
	}
	if err := json.Unmarshal(b.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if back.Passed || len(back.NotJudged) != 1 || back.NotJudged[0].Target != "Web" || back.NotJudged[0].Why == "" {
		t.Fatalf("report %s", b.String())
	}
	var text bytes.Buffer
	printReport(&text, r)
	if !strings.HasPrefix(text.String(), "FAIL") {
		t.Fatalf("text report %q, want FAIL", text.String())
	}
	if r := withFaults(&buildReport{Passed: true}, nil); !r.Passed {
		t.Fatal("no refused target turned a passing report into a failure")
	}
}
