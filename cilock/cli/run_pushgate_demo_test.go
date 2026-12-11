// jade:ring local
// Copyright 2026 The Witness Contributors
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
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation/demokey"
	"github.com/stretchr/testify/require"
)

// demoRepo is a one-commit repository holding a check script and a planted
// FAKE AWS key, so the secret scan has something to find.
func demoRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "check.sh"), []byte("#!/bin/sh\necho \"1 check passed\"\n"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "config.ini"), []byte("aws_access_key_id = AKIAQ7R2X4L6M3N5W2T7\n"), 0o644))
	for _, args := range [][]string{
		{"init", "-q", "-b", "main"},
		{"add", "-A"},
		{"-c", "user.name=demo", "-c", "user.email=demo@example.invalid", "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false", "commit", "-qm", "demo"},
	} {
		c := exec.Command("git", args...)
		c.Dir = dir
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := c.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	return dir
}

func TestPushgateDemo(t *testing.T) {
	t.Setenv("HOME", t.TempDir()) // a stranger: no stored platform session
	t.Setenv("CILOCK_SKIP_VERSION_CHECK", "1")
	// A GitHub Actions job with id-token: write whose token endpoint does not
	// answer, as on the self-hosted CI runners. The demo signs with the demo key
	// and nothing else, so the runner's identity is neither requested nor sent.
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "http://127.0.0.1:1/")
	t.Setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "x")
	var mu sync.Mutex
	var uploads [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPost || r.URL.Path != "/sb/upload" || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusTeapot)
			return
		}
		mu.Lock()
		uploads = append(uploads, b)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"gitoid":"` + strings.Repeat("0", 64) + `"}`))
	}))
	defer srv.Close()

	t.Run("hidden from help", func(t *testing.T) {
		cmd := RunCmd()
		f := cmd.Flags().Lookup("pushgate-demo")
		require.NotNil(t, f)
		require.True(t, f.Hidden)
		require.NotContains(t, cmd.UsageString(), "pushgate-demo")
	})

	t.Run("signs with the demo key, uploads once, records the demo attestors, findings carry no secret", func(t *testing.T) {
		dir := demoRepo(t)
		cmd := RunCmd()
		var stderr bytes.Buffer
		cmd.SetErr(&stderr)
		cmd.SetArgs([]string{"--pushgate-demo", srv.URL + "/sb", "--step", "hygiene", "--workingdir", dir, "--", "sh", "check.sh"})
		require.NoError(t, cmd.ExecuteContext(t.Context()))
		require.Contains(t, stderr.String(), "pushgate demo: signed with the public demo key; this proves nothing about who ran it. Uploading to "+srv.URL+"/sb")

		mu.Lock()
		defer mu.Unlock()
		require.Len(t, uploads, 1)
		var env struct {
			Payload    string `json:"payload"`
			Signatures []struct {
				KeyID string `json:"keyid"`
			} `json:"signatures"`
		}
		require.NoError(t, json.Unmarshal(uploads[0], &env))
		require.Len(t, env.Signatures, 1)
		require.Equal(t, demokey.KeyID(), env.Signatures[0].KeyID)
		payload, err := base64.StdEncoding.DecodeString(env.Payload)
		require.NoError(t, err)
		var st struct {
			Predicate struct {
				Attestations []struct {
					Type        string          `json:"type"`
					Attestation json.RawMessage `json:"attestation"`
				} `json:"attestations"`
			} `json:"predicate"`
		}
		require.NoError(t, json.Unmarshal(payload, &st))
		got := map[string]json.RawMessage{}
		for _, a := range st.Predicate.Attestations {
			parts := strings.Split(a.Type, "/")
			got[parts[len(parts)-2]] = a.Attestation
		}
		// secretscan emits cred-leak/v0.2 (#14387): its type URL names cred-leak.
		for _, want := range []string{"git", "alps-evidence", "cred-leak", "command-run", "material", "product"} {
			require.Contains(t, got, want)
		}
		require.NotContains(t, got, "environment", "the demo never records environment variables")
		scan := string(got["cred-leak"])
		require.Contains(t, scan, "aws-access-token")
		require.NotContains(t, scan, "config.ini", "a location names no file: a file name can carry a credential (#25595)")
		require.Contains(t, scan, `"locations":"subject-ordinal"`)
		require.Contains(t, scan, `"fingerprint":"hmac-sha256:`, "a per-run keyed fingerprint stands in for the secret")
		require.NotContains(t, scan, "AKIA", "no part of the secret")
		require.NotContains(t, scan, `"secret"`, "no digest of the secret")
		require.NotContains(t, scan, `"match"`, "no snippet of the secret")
	})

	t.Run("never mints or sends the runner's CI OIDC token", func(t *testing.T) {
		var minted atomic.Int32
		oidc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			minted.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"value":"runner-workflow-oidc"}`))
		}))
		defer oidc.Close()
		t.Setenv("ACTIONS_ID_TOKEN_REQUEST_URL", oidc.URL+"/req")
		mu.Lock()
		uploads = nil
		mu.Unlock()

		cmd := RunCmd()
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--pushgate-demo", srv.URL + "/sb", "--step", "hygiene", "--workingdir", demoRepo(t), "--", "sh", "check.sh"})
		require.NoError(t, cmd.ExecuteContext(t.Context()))
		require.Zero(t, minted.Load(), "the demo asked the runner for its OIDC token")
		mu.Lock()
		defer mu.Unlock()
		require.Len(t, uploads, 1, "the upload carried an Authorization header")
	})

	t.Run("refuses a key or signer of its own", func(t *testing.T) {
		dir := demoRepo(t)
		key := filepath.Join(dir, "..", "own.key")
		require.NoError(t, os.WriteFile(key, []byte(demokey.PrivatePEM), 0o600))
		cmd := RunCmd()
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--pushgate-demo", srv.URL + "/sb", "-k", key, "--step", "hygiene", "--workingdir", dir, "--", "true"})
		err := cmd.ExecuteContext(t.Context())
		require.ErrorContains(t, err, "drop --signer-file-key-path")
	})

	t.Run("needs a URL", func(t *testing.T) {
		cmd := RunCmd()
		cmd.SetErr(io.Discard)
		cmd.SetArgs([]string{"--pushgate-demo", "try.pushgate.dev/x", "--step", "s", "--", "true"})
		require.ErrorContains(t, cmd.ExecuteContext(t.Context()), "needs the sandbox URL")
	})
}

// --pushgate-demo is CLI-only: the MCP surface an agent's tools are built from
// never offers it, on run or any other tool.
func TestPushgateDemoIsNotAnMCPArgument(t *testing.T) {
	b, err := os.ReadFile("mcp_surface.json")
	require.NoError(t, err)
	require.NotContains(t, string(b), "pushgate-demo")
	require.NotContains(t, string(b), "pushgate_demo")
}
