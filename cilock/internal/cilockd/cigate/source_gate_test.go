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

package cigate

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/policy"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/stretchr/testify/require"
)

// platformFake is the platform as the gate source sees it: the hosted MCP's
// pushgate_repo_policy answer, and the stored policy envelope. It checks which
// token each door is shown, so a token for one never reaches the other.
type platformFake struct {
	t        *testing.T
	answer   map[string]any
	envelope []byte
	gitoid   string
	mcpTok   string
	uploadTk string
}

func (p *platformFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/mcp":
		if r.Header.Get("Authorization") != "Bearer "+p.mcpTok {
			http.Error(w, "the hosted MCP wants the MCP token", http.StatusUnauthorized)
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Method string `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		require.NoError(p.t, json.Unmarshal(raw, &req))
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "tools/list" { // the relay lists the hosted catalog before it calls a tool
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{
				"tools": []any{map[string]any{"name": "pushgate_repo_policy", "inputSchema": map[string]any{"type": "object"}}}}})
			return
		}
		require.Equal(p.t, "tools/call", req.Method)
		require.Equal(p.t, "pushgate_repo_policy", req.Params.Name, "the daemon asks the one hosted tool")
		require.Equal(p.t, "acme/api", req.Params.Arguments["repo"])
		require.Len(p.t, req.Params.Arguments, 3, "repo, commit and ref, nothing the agent chose")
		text, _ := json.Marshal(p.answer)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{
			"content": []any{map[string]any{"type": "text", "text": string(text)}}, "structuredContent": p.answer}})
	case r.Method == http.MethodGet && r.URL.Path == "/archivista/download/"+p.gitoid:
		if r.Header.Get("Authorization") != "Bearer "+p.uploadTk {
			http.Error(w, "the store wants the upload token", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write(p.envelope)
	default:
		http.NotFound(w, r)
	}
}

func gitRepoAt(t *testing.T, origin string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput() // #nosec G204 -- fixed test arguments
		require.NoError(t, err, string(out))
	}
	run("init", "-q", "-b", "main")
	run("config", "user.email", "a@b.c")
	run("config", "user.name", "x")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README"), []byte("hi\n"), 0o644)) // #nosec G306 -- a test file
	run("add", "-A")
	run("commit", "-q", "-m", "init")
	run("remote", "add", "origin", origin)
	return dir
}

type gateCase struct {
	src       *Source
	platform  *platformFake
	workspace context.Context
}

// newGateCase builds the gate source against a fake platform serving a policy
// with one pinned step, signed by whoever sign says.
func newGateCase(t *testing.T, leafEmails, leafURIs []string, acr string) gateCase {
	t.Helper()
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, leafEmails, leafURIs, acr)
	body, err := json.Marshal(map[string]any{"expires": "2099-01-01T00:00:00Z",
		"steps": map[string]policy.Step{"unit": pinStep(pinModule(regoList([]string{"go", "test", "./..."})))}})
	require.NoError(t, err)
	raw, digest, tr, _ := signPolicy(t, body, signerFor(t, ca, leaf, key))
	tr.Roots = []*x509.Certificate{ca.cert}
	sum := sha256.Sum256(raw)
	gitoid := hex.EncodeToString(sum[:])
	p := &platformFake{t: t, envelope: raw, gitoid: gitoid, mcpTok: "mcp-token", uploadTk: "upload-token",
		answer: map[string]any{"state": "available", "policies": []any{map[string]any{
			"name": "gate", "mode": "block", "definition_id": "def", "release_id": "rel",
			"policy_gitoid": gitoid, "policy_digest": digest, "availability": "supported"}}}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	src := &Source{Platform: srv.URL,
		Bearer:      func(context.Context) (string, error) { return "upload-token", nil },
		MCPBearer:   func(context.Context) (string, error) { return "mcp-token", nil },
		Hosted:      &cilockd.Relay{Endpoint: srv.URL + "/mcp", Platform: srv.URL},
		TrustSource: func() (Trust, error) { return tr, nil }}
	dir := gitRepoAt(t, "https://github.com/acme/api.git")
	return gateCase{src: src, platform: p, workspace: cilockd.WithWorkspace(context.Background(), dir)}
}

func (c gateCase) gate() (cilockd.CIGate, error) {
	return c.src.Gate(c.workspace, mcptools.Caller{})
}

// The whole read, against a fake platform: the workspace's repository, the
// hosted assignment, the stored envelope, the verification and the resolver.
func TestGateReadsVerifiesAndResolvesAnAssignedRelease(t *testing.T) {
	c := newGateCase(t, []string{"cole@example.com"}, nil, "aal2")
	g, err := c.gate()
	require.NoError(t, err)
	require.Equal(t, "acme/api", g.Repo)
	require.True(t, g.Clean)
	require.Len(t, g.Steps, 1)
	require.Equal(t, "unit", g.Steps[0].Name)
	require.Nil(t, g.Steps[0].NotRunnable)
	require.Equal(t, []string{"go", "test", "./..."}, g.Steps[0].Argv)
	require.Equal(t, c.platform.gitoid, g.Release.Gitoid)
}

// The checks that stand between an assignment and a runnable step: each failure
// leaves no step at all, and the refusals the agent sees are the documented ones.
func TestGateExposesNoStepWhenTheReleaseCannotBeVerifiedOrRead(t *testing.T) {
	type tc struct {
		name string
		mut  func(*gateCase)
		code string // the CIError code; empty means "could not read", a plain error
	}
	other := sha256.Sum256([]byte("another policy"))
	for _, c := range []tc{
		{"digest differs from the assignment's", func(g *gateCase) {
			p := g.platform.answer["policies"].([]any)[0].(map[string]any)
			p["policy_digest"] = hex.EncodeToString(other[:])
		}, cilockd.CodeCIPolicyUnverified},
		{"signed by a workload identity", nil, ""}, // built below with another leaf
		{"the store has no such policy", func(g *gateCase) { g.platform.gitoid = strings.Repeat("0", 64) }, ""},
		{"the store wants another token", func(g *gateCase) { g.platform.uploadTk = "someone-elses" }, ""},
		{"Pushgate does not guard the repository", func(g *gateCase) { g.platform.answer = map[string]any{"state": "disconnected"} }, cilockd.CodeCINoGate},
		{"only warn-mode releases", func(g *gateCase) {
			g.platform.answer["policies"].([]any)[0].(map[string]any)["mode"] = "warn"
		}, cilockd.CodeCINoGate},
		{"an unenforceable release", func(g *gateCase) {
			g.platform.answer["policies"].([]any)[0].(map[string]any)["availability"] = "unsupported"
		}, cilockd.CodeCIPolicyUnverified},
		{"a gitoid that is not a gitoid", func(g *gateCase) {
			g.platform.answer["policies"].([]any)[0].(map[string]any)["policy_gitoid"] = "../../etc/passwd"
		}, cilockd.CodeCIPolicyUnverified},
	} {
		var gc gateCase
		if c.mut == nil { // the policy is signed by an agent principal, not a person
			gc = newGateCase(t, []string{"a@example.com"}, []string{"spiffe://platform/tenant/t/agent/a"}, "aal2")
			c.code = cilockd.CodeCIPolicyUnverified
		} else {
			gc = newGateCase(t, []string{"cole@example.com"}, nil, "aal2")
			c.mut(&gc)
		}
		g, err := gc.gate()
		require.Error(t, err, c.name)
		require.Empty(t, g.Steps, "%s: a refused read exposes no step", c.name)
		var ce *cilockd.CIError
		if c.code == "" {
			require.NotErrorAs(t, err, &ce, "%s: could not read is not a verified answer", c.name)
		} else {
			require.ErrorAs(t, err, &ce, c.name)
			require.Equal(t, c.code, ce.Code, c.name)
		}
	}
}

// An enforced release that defines no step is a gate with nothing to run, not a
// reason to index into an empty list.
func TestGateWithAReleaseThatDefinesNoStep(t *testing.T) {
	c := newGateCase(t, []string{"cole@example.com"}, nil, "aal2")
	body, err := json.Marshal(map[string]any{"expires": "2099-01-01T00:00:00Z", "steps": map[string]policy.Step{}})
	require.NoError(t, err)
	ca := newTestCA(t)
	leaf, key := ca.leaf(t, []string{"cole@example.com"}, nil, "aal2")
	raw, digest, tr, _ := signPolicy(t, body, signerFor(t, ca, leaf, key))
	tr.Roots = []*x509.Certificate{ca.cert}
	sum := sha256.Sum256(raw)
	c.platform.envelope = raw
	c.platform.gitoid = hex.EncodeToString(sum[:])
	p := c.platform.answer["policies"].([]any)[0].(map[string]any)
	p["policy_gitoid"], p["policy_digest"] = c.platform.gitoid, digest
	c.src.TrustSource = func() (Trust, error) { return tr, nil }
	g, err := c.gate()
	require.NoError(t, err)
	require.Empty(t, g.Steps)
	require.Equal(t, c.platform.gitoid, g.Release.Gitoid)
}
