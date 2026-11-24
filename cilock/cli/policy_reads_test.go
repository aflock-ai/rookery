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
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

const releasesFixture = `{"data":{"policyReleases":{"totalCount":3,"edges":[
 {"node":{"id":"rel-4","tag":"v4","createdAt":"2026-11-24T17:55:35Z","provenance":"approval:tok-1",
   "user":{"email":"cole@example.com"},"createdBy":null,
   "dsse":{"gitoidSha256":"gid-4","payloadType":"https://aflock.ai/policy/v0.2","payloadDigests":[{"algorithm":"sha256","value":"aaaa"}]}}},
 {"node":{"id":"rel-3","tag":"v3","createdAt":"2026-11-23T14:53:58Z","provenance":null,
   "user":null,"createdBy":{"email":"bot@example.com"},
   "dsse":{"gitoidSha256":"gid-3","payloadType":"https://aflock.ai/policy/v0.1","payloadDigests":[{"algorithm":"sha256","value":"bbbb"}]}}}
]}}}`

func TestPolicyReleases_ListsTheDefinitionsReleases(t *testing.T) {
	var gotName any
	srv := newPolicyTestServer(t, func(q string, vars map[string]any, w http.ResponseWriter) bool {
		if !strings.Contains(q, "CilockPolicyReleases") || strings.Contains(q, "mutation") {
			return false
		}
		gotName = vars["name"]
		_, _ = io.WriteString(w, releasesFixture)
		return true
	})
	stubSession(t, srv.URL)

	out, err := runCmd(t, PolicyReleasesCmd(), "judge-reviewed-push", "--platform-url", srv.URL)
	if err != nil {
		t.Fatalf("releases: %v\n%s", err, out)
	}
	if gotName != "judge-reviewed-push" {
		t.Fatalf("queried definition %v", gotName)
	}
	for _, want := range []string{"rel-4", "v4", "aaaa", "cole@example.com", "2026-11-24T17:55:35Z", "approved",
		"rel-3", "bot@example.com", "no-approval-on-record", "Showing the newest 2 of 3", "waiting for its approval"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}

	out, err = runCmd(t, PolicyReleasesCmd(), "judge-reviewed-push", "--platform-url", srv.URL, "--json")
	if err != nil {
		t.Fatalf("releases --json: %v", err)
	}
	var doc policyReleasesJSON
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.Total != 3 || !doc.Truncated || len(doc.Releases) != 2 {
		t.Fatalf("doc = %+v", doc)
	}
	r := doc.Releases[0]
	if r.ID != "rel-4" || r.PolicySHA256 != "aaaa" || r.Gitoid != "gid-4" || r.Status != "approved" || r.Provenance != "approval:tok-1" {
		t.Fatalf("release = %+v", r)
	}
	if doc.Releases[1].Status != releaseStatusUnattested {
		t.Fatalf("a release with no approval on record reads %q", doc.Releases[1].Status)
	}
}

func TestPolicyReleases_EmptyNamesThePendingCase(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"data":{"policyReleases":{"totalCount":0,"edges":[]}}}`)
		return strings.Contains(q, "CilockPolicyReleases")
	})
	stubSession(t, srv.URL)
	out, err := runCmd(t, PolicyReleasesCmd(), "nope", "--platform-url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "No releases published under nope") || !strings.Contains(out, "waiting for its approval") {
		t.Fatalf("output:\n%s", out)
	}
}

// A platform error is an error, never "no releases".
func TestPolicyReleases_PlatformErrorIsNotAnEmptyList(t *testing.T) {
	srv := newPolicyTestServer(t, func(_ string, _ map[string]any, w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"errors":[{"message":"boom"}],"data":null}`)
		return true
	})
	stubSession(t, srv.URL)
	out, err := runCmd(t, PolicyReleasesCmd(), "x", "--platform-url", srv.URL)
	if err == nil || strings.Contains(out, "No releases") {
		t.Fatalf("err=%v out=%s", err, out)
	}
}

// A server-supplied value cannot forge a row or drive the terminal.
func TestPolicyReleases_EscapesPlatformText(t *testing.T) {
	srv := newPolicyTestServer(t, func(_ string, _ map[string]any, w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"data":{"policyReleases":{"totalCount":1,"edges":[{"node":{"id":"r","tag":"v1\nFORGED\u001b[2J","createdAt":"t"}}]}}}`)
		return true
	})
	stubSession(t, srv.URL)
	out, err := runCmd(t, PolicyReleasesCmd(), "x", "--platform-url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "\nFORGED") || strings.Contains(out, "\x1b") {
		t.Fatalf("unescaped platform text:\n%q", out)
	}
}

const bindingsFixture = `{"data":{"policyBindings":{"totalCount":3,"edges":[
 {"node":{"id":"b-1","createdAt":"2026-11-20T00:00:00Z","activatedAt":"2026-11-21T00:00:00Z","mode":"warn",
   "policyDefinition":{"name":"judge-reviewed-push"},"policyRelease":{"id":"rel-4","tag":"v4"},
   "product":{"id":"p-1","name":"Judge"},"productRepository":{"url":"https://github.com/testifysec/judge"}}},
 {"node":{"id":"b-2","createdAt":"2026-11-08T00:00:00Z","activatedAt":null,"mode":null,
   "policyDefinition":{"name":"pillar-library/inventory.sbom"},"policyRelease":null,
   "product":{"id":"p-1","name":"Judge"},"productRepository":null}},
 {"node":{"id":"b-3","createdAt":"2026-09-23T00:00:00Z","activatedAt":null,"mode":null,
   "policyDefinition":{"name":"weekly-regional-dr"},"policyRelease":{"id":"rel-dr","tag":"v2"},
   "product":{"id":"p-1","name":"Judge"},"productRepository":null}}
]}}}`

func TestPolicyBindingsPushgate_ListsTheRepositorysBindings(t *testing.T) {
	var vars map[string]any
	srv := newPolicyTestServer(t, func(q string, v map[string]any, w http.ResponseWriter) bool {
		if !strings.Contains(q, "CilockRepositoryBindings") || strings.Contains(q, "mutation") {
			return false
		}
		vars = v
		_, _ = io.WriteString(w, bindingsFixture)
		return true
	})
	stubSession(t, srv.URL)

	out, err := runCmd(t, PolicyBindingsCmd(), "pushgate", "--repo", "github.com/testifysec/judge", "--platform-url", srv.URL, "--json")
	if err != nil {
		t.Fatalf("bindings: %v\n%s", err, out)
	}
	if vars["u1"] != "https://github.com/testifysec/judge" || vars["u2"] != "https://github.com/testifysec/judge.git" {
		t.Fatalf("matched repository by %v", vars)
	}
	var doc repositoryBindingsJSON
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if doc.Total != 3 || doc.Truncated || len(doc.Bindings) != 3 || doc.EdgeAssignmentsRead {
		t.Fatalf("doc = %+v", doc)
	}
	want := []struct{ state, mode, scope string }{
		{bindingStateActivated, "warn", "repository"},
		{bindingStateNoRelease, "block", "product"},
		{bindingStateNotActivated, "block", "product"},
	}
	for i, w := range want {
		b := doc.Bindings[i]
		if b.State != w.state || b.Mode != w.mode || b.Scope != w.scope {
			t.Errorf("binding %d = %+v, want %+v", i, b, w)
		}
	}
	if doc.Bindings[0].ReleaseID != "rel-4" || doc.Bindings[0].Tag != "v4" || !doc.Bindings[0].ModeSet || doc.Bindings[1].ModeSet {
		t.Fatalf("bindings = %+v", doc.Bindings)
	}

	out, err = runCmd(t, PolicyBindingsCmd(), "pushgate", "--repo", "github.com/testifysec/judge", "--platform-url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"b-1", "rel-4", "judge-reviewed-push", "warn", "activated", "block (unset)", "not-activated", "Gates page"} {
		if !strings.Contains(out, s) {
			t.Errorf("text lacks %q:\n%s", s, out)
		}
	}
}

// Nothing bound still says where it cannot look.
func TestPolicyBindingsPushgate_EmptyNamesWhatItCannotSee(t *testing.T) {
	srv := newPolicyTestServer(t, func(q string, _ map[string]any, w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"data":{"policyBindings":{"totalCount":0,"edges":[]}}}`)
		return strings.Contains(q, "CilockRepositoryBindings")
	})
	stubSession(t, srv.URL)
	out, err := runCmd(t, PolicyBindingsCmd(), "pushgate", "--repo", "github.com/acme/widget", "--platform-url", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "No platform policy bindings") || !strings.Contains(out, "not readable with a cilock session") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestPolicyBindingsPushgate_RefusesAnInexactRepoBeforeAnyCall(t *testing.T) {
	calls := 0
	srv := newPolicyTestServer(t, func(string, map[string]any, http.ResponseWriter) bool { calls++; return false })
	stubSession(t, srv.URL)
	for _, repo := range []string{"https://github.com/testifysec/judge", "github.com/TestifySec/judge", "evil.example/a/b", "github.com/a/b\"}"} {
		if _, err := runCmd(t, PolicyBindingsCmd(), "pushgate", "--repo", repo, "--platform-url", srv.URL); err == nil {
			t.Errorf("accepted --repo %q", repo)
		}
	}
	if calls != 0 {
		t.Fatalf("a refused repo reached the platform %d time(s)", calls)
	}
}

func TestPolicyReadCommandsAreRegistered(t *testing.T) {
	names := map[string]bool{}
	for _, c := range PolicyCmd().Commands() {
		names[c.Name()] = true
	}
	if !names["releases"] || !names["bindings"] {
		t.Fatalf("policy subcommands: %v", names)
	}
}
