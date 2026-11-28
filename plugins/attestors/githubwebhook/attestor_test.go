// jade:ring local

// Copyright 2026 The Rookery Contributors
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

package githubwebhook

import (
	"crypto"
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Every push subject is named for the value it digests: the email subject
// carries the email in its name, so a policy keyed on author:email:<address>
// finds it, and the username never appears under the email key.
func TestPushSubjectsAreNamedByTheValueTheyDigest(t *testing.T) {
	const (
		sha      = "0123456789abcdef0123456789abcdef01234567"
		username = "octocat"
		email    = "octocat@example.com"
	)
	a := &Attestor{
		Event: EventPush,
		Payload: map[string]any{
			"commits": []any{
				map[string]any{
					"id":     sha,
					"author": map[string]any{"username": username, "email": email},
				},
			},
		},
	}

	subjects := a.Subjects()

	want := map[string]string{
		"commit:" + sha + ":author:username:" + username: username,
		"commit:" + sha + ":author:email:" + email:       email,
	}
	for name, value := range want {
		got, ok := subjects[name]
		if !ok {
			t.Errorf("subject %q missing; subjects: %v", name, subjectNames(subjects))
			continue
		}
		wantDigest, err := cryptoutil.CalculateDigestSetFromBytes([]byte(value), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(wantDigest) {
			t.Errorf("subject %q digests something other than %q", name, value)
		}
	}

	if _, ok := subjects["commit:"+sha+":author:email:"+username]; ok {
		t.Errorf("email subject is keyed by the username")
	}
}

func subjectNames(subjects map[string]cryptoutil.DigestSet) []string {
	names := make([]string, 0, len(subjects))
	for name := range subjects {
		names = append(names, name)
	}
	return names
}

// A workflow_job delivery binds to the run, the job and the commit it ran
// against, so a hosted-runner job record joins to its commit and to the other
// jobs of the same run without opening the payload.
func TestWorkflowJobSubjectsBindRunJobAndCommit(t *testing.T) {
	const sha = "89abcdef0123456789abcdef0123456789abcdef"
	a := &Attestor{
		Event: EventWorkflowJob,
		Payload: map[string]any{
			"action": "completed",
			"workflow_job": map[string]any{
				"id":                float64(52000000123),
				"run_id":            float64(18000000456),
				"head_sha":          sha,
				"status":            "completed",
				"runner_group_name": "GitHub Actions",
			},
		},
	}

	subjects := a.Subjects()

	for name, value := range map[string]string{
		"workflowjob:52000000123": "52000000123",
		"workflowrun:18000000456": "18000000456",
	} {
		got, ok := subjects[name]
		if !ok {
			t.Errorf("subject %q missing; subjects: %v", name, subjectNames(subjects))
			continue
		}
		want, err := cryptoutil.CalculateDigestSetFromBytes([]byte(value), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err != nil {
			t.Fatal(err)
		}
		if !got.Equal(want) {
			t.Errorf("subject %q digests something other than %q", name, value)
		}
	}

	head, ok := subjects["workflowjobheadsha:"+sha]
	if !ok {
		t.Fatalf("head sha subject missing; subjects: %v", subjectNames(subjects))
	}
	if head[cryptoutil.DigestValue{Hash: crypto.SHA1}] != sha {
		t.Errorf("head sha subject carries %v, want sha1 %s", head, sha)
	}
}

// A workflow_job body without a job object yields only the generic subjects;
// it must not invent identifiers.
func TestWorkflowJobWithoutJobObjectAddsNoJobSubjects(t *testing.T) {
	a := &Attestor{Event: EventWorkflowJob, Payload: map[string]any{"action": "completed"}}
	for name := range a.Subjects() {
		if name != "event:"+EventWorkflowJob {
			t.Errorf("unexpected subject %q", name)
		}
	}
}

// An id is decoded the way Attest decodes it, through encoding/json into a
// float64. 2^53+1 arrives as 2^53, so anything from 2^53 up could name a
// different job and must yield no job subject; 2^53-1 is exact.
func TestWorkflowJobIDsBeyondFloatPrecisionAreRefused(t *testing.T) {
	for raw, want := range map[string]bool{
		"9007199254740991": true,
		"9007199254740992": false,
		"9007199254740993": false,
	} {
		var payload map[string]any
		body := `{"workflow_job":{"id":` + raw + `,"run_id":1,"head_sha":"89abcdef0123456789abcdef0123456789abcdef"}}`
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatal(err)
		}
		a := &Attestor{Event: EventWorkflowJob, Payload: payload}
		_, got := a.Subjects()["workflowjob:"+raw]
		if got != want {
			t.Errorf("id %s: workflowjob subject present = %v, want %v; subjects: %v", raw, got, want, subjectNames(a.Subjects()))
		}
		if !want {
			for name := range a.Subjects() {
				if strings.HasPrefix(name, "workflowjob:") {
					t.Errorf("id %s produced subject %q", raw, name)
				}
			}
		}
	}
}

// A check_suite delivery binds the suite to the commit it ran on. The suite id
// is digested as its decimal text, the head sha as sha1, the same way
// workflow_job binds its job.
func TestCheckSuiteSubjectsBindSuiteAndHeadCommit(t *testing.T) {
	const sha = "fedcba9876543210fedcba9876543210fedcba98"
	var payload map[string]any
	body := `{"action":"completed","check_suite":{"id":41000000789,"head_sha":"` + sha + `","status":"completed","conclusion":"success","app":{"slug":"github-actions"}}}`
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatal(err)
	}
	a := &Attestor{Event: EventCheckSuite, Payload: payload}

	subjects := a.Subjects()

	suite, ok := subjects["checksuite:41000000789"]
	if !ok {
		t.Fatalf("suite subject missing; subjects: %v", subjectNames(subjects))
	}
	want, err := cryptoutil.CalculateDigestSetFromBytes([]byte("41000000789"), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	if err != nil {
		t.Fatal(err)
	}
	if !suite.Equal(want) {
		t.Errorf("suite subject digests something other than the suite id")
	}
	head, ok := subjects["checksuiteheadsha:"+sha]
	if !ok {
		t.Fatalf("head sha subject missing; subjects: %v", subjectNames(subjects))
	}
	if head[cryptoutil.DigestValue{Hash: crypto.SHA1}] != sha {
		t.Errorf("head sha subject carries %v, want sha1 %s", head, sha)
	}
}

// A check_suite body the attestor cannot read yields no suite subjects: no
// suite object, an id that is not an exact positive integer, or a head sha
// that is not a 40-character lowercase hex object name.
func TestCheckSuiteUnreadableSuiteAddsNoSuiteSubjects(t *testing.T) {
	for name, body := range map[string]string{
		"no suite object":    `{"action":"completed"}`,
		"string id":          `{"check_suite":{"id":"7","head_sha":"fedcba9876543210fedcba9876543210fedcba98"}}`,
		"id past 2^53":       `{"check_suite":{"id":9007199254740993,"head_sha":"fedcba9876543210fedcba9876543210fedcba98"}}`,
		"missing head sha":   `{"check_suite":{"id":7}}`,
		"short head sha":     `{"check_suite":{"id":7,"head_sha":"fedcba98"}}`,
		"uppercase head sha": `{"check_suite":{"id":7,"head_sha":"FEDCBA9876543210FEDCBA9876543210FEDCBA98"}}`,
	} {
		var payload map[string]any
		if err := json.Unmarshal([]byte(body), &payload); err != nil {
			t.Fatal(err)
		}
		a := &Attestor{Event: EventCheckSuite, Payload: payload}
		for subject := range a.Subjects() {
			if strings.HasPrefix(subject, "checksuite") {
				t.Errorf("%s: produced subject %q", name, subject)
			}
		}
	}
}
