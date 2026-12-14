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
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// The platform's publish endpoint accepts exactly its own rendering of the
// approve page's lines (summary_not_platforms otherwise), and hydration
// returns that rendering as approval_lines. cilock relays them verbatim and
// renders nothing: its own copy of the renderer drifted when the platform
// moved to one line per step, and every `policy publish` was refused.
//
// testdata/hydrate_approval_lines.response.json is a real hydration response,
// written by the platform's handler in judge-api
// (TestPolicyHydrate_ApprovalLinesArePublishable) and checked there to be the
// current rendering of its bytes; that test also publishes those lines
// through the platform's check. This side proves cilock sends them unchanged.

// approvalLinesPlatform serves the recorded hydration response and records
// every device-flow request body, then answers it 404 so the run ends at the
// approval request.
type approvalLinesPlatform struct {
	*httptest.Server
	mu           sync.Mutex
	deviceBodies []string
}

func newApprovalLinesPlatform(t *testing.T, hydration []byte) *approvalLinesPlatform {
	t.Helper()
	p := &approvalLinesPlatform{}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/pushgate/policies/hydrate", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(hydration)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/judge-configuration" {
			body, _ := io.ReadAll(r.Body)
			p.mu.Lock()
			p.deviceBodies = append(p.deviceBodies, string(body))
			p.mu.Unlock()
		}
		http.NotFound(w, r)
	})
	p.Server = httptest.NewServer(mux)
	t.Cleanup(p.Close)
	return p
}

type recordedHydration struct {
	TenantID      string    `json:"tenant_id"`
	ApprovalLines *[]string `json:"approval_lines"`
}

func readRecordedHydration(t *testing.T) ([]byte, []byte, recordedHydration) {
	t.Helper()
	source, err := os.ReadFile(filepath.Join("testdata", "hydrate_approval_lines.source.json"))
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join("testdata", "hydrate_approval_lines.response.json"))
	require.NoError(t, err)
	var rec recordedHydration
	require.NoError(t, json.Unmarshal(raw, &rec))
	require.NotNil(t, rec.ApprovalLines, "the recorded response carries approval_lines")
	require.NotEmpty(t, *rec.ApprovalLines)
	return source, raw, rec
}

// runRecordedPublish runs `policy publish --as-human` for source against a
// platform answering hydration with response.
func runRecordedPublish(t *testing.T, source, response []byte, tenantID string) (*approvalLinesPlatform, string, error) {
	t.Helper()
	isolateAgentConfig(t)
	p := newApprovalLinesPlatform(t, response)
	orig := publishHumanSignIn
	publishHumanSignIn = func(string) (*auth.Credential, error) {
		return &auth.Credential{PlatformURL: p.URL, Token: "fresh-sign-in", TenantID: tenantID}, nil
	}
	t.Cleanup(func() { publishHumanSignIn = orig })
	src := filepath.Join(t.TempDir(), "policy.json")
	require.NoError(t, os.WriteFile(src, source, 0o600))
	cmd := PolicyPublishCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"-f", src, "-d", "gates", "-t", "v1", "--platform-url", p.URL, "--as-human"})
	err := cmd.Execute()
	return p, out.String(), err
}

func TestPolicyPublish_RelaysThePlatformsApprovalLinesVerbatim(t *testing.T) {
	source, raw, rec := readRecordedHydration(t)
	p, out, err := runRecordedPublish(t, source, raw, rec.TenantID)
	// The fixture answers the device flow 404: the run got as far as asking.
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404")

	p.mu.Lock()
	defer p.mu.Unlock()
	require.NotEmpty(t, p.deviceBodies, "the person's approval is requested")
	var sent struct {
		Approval policyPublishApproval `json:"approval"`
	}
	require.NoError(t, json.Unmarshal([]byte(p.deviceBodies[0]), &sent))
	assert.Equal(t, *rec.ApprovalLines, sent.Approval.Summary,
		"the approval carries the platform's approval_lines exactly, the text the publish endpoint requires")
	for _, line := range *rec.ApprovalLines {
		assert.Contains(t, out, line, "the person sees each line before approving")
	}
}

// The lines come from approval_lines alone, never from summary: a line the
// summary does not imply still reaches the preview and the approval, so a
// local renderer that happened to agree with today's fixture would fail here.
func TestPolicyPublish_ApprovalLinesAreNotDerivedFromSummary(t *testing.T) {
	source, raw, rec := readRecordedHydration(t)
	lines := append([]string(nil), *rec.ApprovalLines...)
	lines[1] = "step \"a-lint\" checks: a line only the platform's approval_lines carry"
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &doc))
	encoded, err := json.Marshal(lines)
	require.NoError(t, err)
	doc["approval_lines"] = encoded
	changed, err := json.Marshal(doc)
	require.NoError(t, err)

	p, out, err := runRecordedPublish(t, source, changed, rec.TenantID)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "404")
	assert.Contains(t, out, lines[1], "the preview shows the platform's line")
	p.mu.Lock()
	defer p.mu.Unlock()
	require.NotEmpty(t, p.deviceBodies)
	var sent struct {
		Approval policyPublishApproval `json:"approval"`
	}
	require.NoError(t, json.Unmarshal([]byte(p.deviceBodies[0]), &sent))
	assert.Equal(t, lines, sent.Approval.Summary)
}

// A platform that does not return approval_lines predates them. cilock does
// not guess the text in its place: it stops, names why, and asks nobody to
// approve anything.
func TestPolicyPublish_RefusesAHydrationWithoutApprovalLines(t *testing.T) {
	source, raw, rec := readRecordedHydration(t)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &doc))
	for name, mutate := range map[string]func(map[string]json.RawMessage){
		"absent": func(d map[string]json.RawMessage) { delete(d, "approval_lines") },
		"null":   func(d map[string]json.RawMessage) { d["approval_lines"] = json.RawMessage("null") },
	} {
		t.Run(name, func(t *testing.T) {
			d := map[string]json.RawMessage{}
			for k, v := range doc {
				d[k] = v
			}
			mutate(d)
			older, err := json.Marshal(d)
			require.NoError(t, err)
			p, _, err := runRecordedPublish(t, source, older, rec.TenantID)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "approval_lines")
			assert.Contains(t, err.Error(), "/api/tools")
			p.mu.Lock()
			defer p.mu.Unlock()
			assert.Empty(t, p.deviceBodies, "nobody is asked to approve text cilock would have had to invent")
		})
	}
}
