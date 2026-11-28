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

package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// `cilock policy assignments --repo`
// (docs/design/planned/cilock-policy-bind-ux.md, section C).

// stubGateRead stands in for the gate and records the login it was read with.
func stubGateRead(t *testing.T, a *gateAssignment, err error) *string {
	t.Helper()
	prev := readGateAssignment
	t.Cleanup(func() { readGateAssignment = prev })
	token := new(string)
	readGateAssignment = func(_ context.Context, _, _, tok string) (*gateAssignment, error) {
		*token = tok
		return a, err
	}
	return token
}

func stubLabels(t *testing.T, labels map[string]gateReleaseLabel) *[]string {
	t.Helper()
	prev := releaseLabelsFor
	t.Cleanup(func() { releaseLabelsFor = prev })
	asked := &[]string{}
	releaseLabelsFor = func(_ context.Context, _ *policySession, ids []string) map[string]gateReleaseLabel {
		*asked = append(*asked, ids...)
		return labels
	}
	return asked
}

func twoReleaseRow() *gateAssignment {
	a := assignmentWith(7, rel(waitRelease, "block"), rel(otherRel, "warn"))
	a.Presets, a.PresetModes, a.ReadAt = []string{"signed"}, map[string]string{"signed": "block"}, "2026-11-28T12:00:00Z"
	return a
}

func TestPolicyAssignmentsPrintsGenerationReleasesModesNamesAndPresets(t *testing.T) {
	stubSession(t, bindPlatform)
	token := stubGateRead(t, twoReleaseRow(), nil)
	opened := stubReviewOpener(t)
	asked := stubLabels(t, map[string]gateReleaseLabel{waitRelease: {Definition: "judge-trivy", Tag: "v2"}})

	out, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", bindRepo, "--platform-url", bindPlatform)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if *token != "test-session-token" {
		t.Fatalf("the gate was read with %q, not the person's login", *token)
	}
	for _, want := range []string{"generation 7", "2026-11-28T12:00:00Z", waitRelease, "block", "judge-trivy", "v2", otherRel, "warn", "signed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if len(*asked) != 2 {
		t.Errorf("asked the platform to name %v, want the two assigned releases", *asked)
	}
	if len(*opened) != 0 {
		t.Errorf("a read opened %v", *opened)
	}
	// Sorted by release id, not by the order the gate listed them in.
	if strings.Index(out, otherRel) > strings.Index(out, waitRelease) {
		t.Errorf("releases are not in id order:\n%s", out)
	}
}

func TestPolicyAssignmentsStillPrintsWhenNoNamesCanBeFound(t *testing.T) {
	stubSession(t, bindPlatform)
	stubGateRead(t, twoReleaseRow(), nil)
	stubLabels(t, nil)
	out, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", bindRepo, "--platform-url", bindPlatform)
	if err != nil {
		t.Fatalf("a name lookup must never fail the read: %v\n%s", err, out)
	}
	if !strings.Contains(out, waitRelease) || !strings.Contains(out, "block") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestPolicyAssignmentsJSON(t *testing.T) {
	stubSession(t, bindPlatform)
	stubGateRead(t, twoReleaseRow(), nil)
	stubLabels(t, map[string]gateReleaseLabel{waitRelease: {Definition: "judge-trivy", Tag: "v2"}})
	out, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", bindRepo, "--platform-url", bindPlatform, "--json")
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	var doc assignmentsJSON
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.Repository != bindRepo || doc.Generation != 7 || doc.ReleasesUnreadable || len(doc.Releases) != 2 || len(doc.Presets) != 1 {
		t.Fatalf("doc = %+v", doc)
	}
	// otherRel sorts before waitRelease.
	if doc.Releases[0].ReleaseID != otherRel || doc.Releases[0].Definition != "" ||
		doc.Releases[1].ReleaseID != waitRelease || doc.Releases[1].Definition != "judge-trivy" || doc.Releases[1].Tag != "v2" || doc.Releases[1].Mode != "block" {
		t.Fatalf("releases = %+v", doc.Releases)
	}
	if doc.Presets[0] != (assignmentPresetJSON{ID: "signed", Mode: "block"}) {
		t.Fatalf("presets = %+v", doc.Presets)
	}
}

// Exit 2 is "could not tell", the same code --wait uses: an unreachable gate
// is never printed as an empty assignment.
func TestPolicyAssignmentsExits2WhenTheGateCannotAnswer(t *testing.T) {
	stubSession(t, bindPlatform)
	stubGateRead(t, nil, assignmentUnknown("the gate answered 503"))
	stubLabels(t, nil)
	out, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", bindRepo, "--platform-url", bindPlatform)
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d (%v), want 2\n%s", code, err, out)
	}
	if strings.Contains(out, "No release is assigned") {
		t.Fatalf("an unreadable gate was reported as an empty one:\n%s", out)
	}
}

func TestPolicyAssignmentsExits2WhenTheGateCannotReadTheReleaseList(t *testing.T) {
	stubSession(t, bindPlatform)
	stubGateRead(t, &gateAssignment{ConnectionID: bindRepo, Generation: 4, ReleasesUnreadable: true}, nil)
	stubLabels(t, nil)
	out, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", bindRepo, "--platform-url", bindPlatform)
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d (%v), want 2\n%s", code, err, out)
	}
	if !strings.Contains(out, "cannot read this repository's release list") || strings.Contains(out, "No release is assigned") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestPolicyAssignmentsRefusesAnInexactRepoBeforeAnyRead(t *testing.T) {
	stubSession(t, bindPlatform)
	reads := 0
	prev := readGateAssignment
	t.Cleanup(func() { readGateAssignment = prev })
	readGateAssignment = func(context.Context, string, string, string) (*gateAssignment, error) {
		reads++
		return nil, nil
	}
	for _, repo := range []string{"https://github.com/testifysec/judge", "github.com/TestifySec/judge", "github.com/testifysec/../x", "evil.example/a/b"} {
		_, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", repo, "--platform-url", bindPlatform)
		if code := exitCodeFor(err); code != 64 {
			t.Errorf("%s: exit %d (%v), want 64", repo, code, err)
		}
	}
	if reads != 0 {
		t.Fatalf("the gate was read %d times for an inexact route", reads)
	}
}

func TestPolicyAssignmentsNeedsALogin(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	_, err := runCmd(t, PolicyAssignmentsCmd(), "--repo", bindRepo, "--platform-url", bindPlatform)
	if err == nil || !strings.Contains(err.Error(), "cilock login") {
		t.Fatalf("err = %v", err)
	}
	if code := exitCodeFor(err); code != 2 {
		t.Fatalf("exit %d, want 2: no login means the gate could not be read", code)
	}
}

// The real label lookup: one GraphQL read by id, nothing else, and a platform
// that errors yields no names rather than an error.
func TestReleaseLabelsForAsksThePlatformByIdAndToleratesItsFailure(t *testing.T) {
	var vars map[string]any
	fail := false
	srv := newPolicyTestServer(t, func(q string, v map[string]any, w http.ResponseWriter) bool {
		if !strings.Contains(q, "CilockReleaseLabels") {
			return false
		}
		vars = v
		if fail {
			_, _ = io.WriteString(w, `{"errors":[{"message":"boom"}]}`)
			return true
		}
		_, _ = io.WriteString(w, `{"data":{"policyReleases":{"edges":[{"node":{"id":"`+waitRelease+`","tag":"v2","policyDefinition":{"name":"judge-trivy"}}}]}}}`)
		return true
	})
	stubSession(t, srv.URL)
	sess, err := resolvePolicySession(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	got := releaseLabelsFor(context.Background(), sess, []string{waitRelease, otherRel})
	if got[waitRelease] != (gateReleaseLabel{Definition: "judge-trivy", Tag: "v2"}) {
		t.Fatalf("labels = %+v", got)
	}
	if _, ok := got[otherRel]; ok {
		t.Fatalf("a release the platform did not return was given a name: %+v", got)
	}
	if ids, _ := vars["ids"].([]any); len(ids) != 2 {
		t.Fatalf("variables = %v", vars)
	}
	fail = true
	if got := releaseLabelsFor(context.Background(), sess, []string{waitRelease}); len(got) != 0 {
		t.Fatalf("a failed lookup returned names: %+v", got)
	}
}
