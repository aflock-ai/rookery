// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock agent bearer --resource` asks the exchange for the agent's MCP
// access token (docs/design/planned/mcp-agent-tokens.md 5).

// mcpPlatform answers the exchange with an upload bearer and, when the request
// named a resource, an MCP token, and records every request body.
type mcpPlatform struct {
	*httptest.Server
	mu     sync.Mutex
	bodies []map[string]string
}

func (p *mcpPlatform) requests() []map[string]string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]string(nil), p.bodies...)
}

func newMCPPlatform(t *testing.T, withMCPToken bool) *mcpPlatform {
	t.Helper()
	p := &mcpPlatform{}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]string
		_ = json.Unmarshal(raw, &body)
		p.mu.Lock()
		p.bodies = append(p.bodies, body)
		p.mu.Unlock()
		answer := map[string]string{
			"token": agentTestJWT(agentTestSPIFFEID), "token_type": "oidc", "spiffe_id": agentTestSPIFFEID,
			"upload_token": "test-upload-bearer",
		}
		if withMCPToken && body["resource"] != "" {
			answer["mcp_token"] = "test-mcp-token"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(p.Close)
	return p
}

func runAgentBearerArgs(t *testing.T, args ...string) (stdout string, err error) {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := AgentCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(append([]string{"bearer"}, args...))
	err = cmd.Execute()
	return out.String(), err
}

// runRootBearer runs `cilock agent bearer` through the root command, where
// the --json alias to --format json is added.
func runRootBearer(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	root := New()
	root.SetOut(&out)
	root.SetErr(&errOut)
	root.SetArgs(append([]string{"agent", "bearer"}, args...))
	err := root.Execute()
	return out.String(), err
}

func TestAgentBearerResourcePrintsTheMCPToken(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL, "--resource", platform.URL+"/mcp")
	require.NoError(t, err)
	assert.Equal(t, "test-mcp-token\n", stdout, "the MCP token, never the upload bearer")
	reqs := platform.requests()
	require.Len(t, reqs, 1)
	assert.Equal(t, platform.URL+"/mcp", reqs[0]["resource"])
}

func TestAgentBearerWithoutResourceSendsNoResource(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL)
	require.NoError(t, err)
	assert.Equal(t, "test-upload-bearer\n", stdout)
	reqs := platform.requests()
	require.Len(t, reqs, 1)
	assert.NotContains(t, reqs[0], "resource", "an exchange without --resource is byte for byte what it was")
}

// A resource on another origin is refused before any network call: another
// host, another scheme, another port, userinfo, a relative or empty-host value.
func TestAgentBearerResourceOnAnotherOriginIsRefusedBeforeAnyCall(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))
	other := newMCPPlatform(t, true)

	for name, resource := range map[string]string{
		"another host":     "https://evil.example.test/mcp",
		"another listener": other.URL + "/mcp",
		"another scheme":   "https" + platform.URL[len("http"):] + "/mcp",
		"userinfo":         "http://u@" + platform.URL[len("http://"):] + "/mcp",
		"relative":         "/mcp",
		"no host":          "http:///mcp",
		"not a url":        "%zz",
	} {
		stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL, "--resource", resource)
		require.Error(t, err, name)
		assert.Empty(t, stdout, name)
	}
	assert.Empty(t, platform.requests(), "no request reached the platform")
	assert.Empty(t, other.requests(), "no request reached the other host")
}

func TestAgentBearerFormatHeadersPrintsExactlyOneJSONObject(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL, "--resource", platform.URL+"/mcp", "--format", "headers")
	require.NoError(t, err)
	assert.Equal(t, `{"Authorization":"Bearer test-mcp-token"}`+"\n", stdout)

	dec := json.NewDecoder(bytes.NewReader([]byte(stdout)))
	var got map[string]string
	require.NoError(t, dec.Decode(&got))
	assert.Equal(t, map[string]string{"Authorization": "Bearer test-mcp-token"}, got)
	assert.False(t, dec.More(), "one object and nothing after it")
}

func TestAgentBearerUnknownFormatIsRefusedBeforeAnyCall(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL, "--format", "yaml")
	require.Error(t, err)
	assert.Empty(t, stdout)
	assert.Empty(t, platform.requests())
}

// The terminal refusal holds for both formats and with a resource.
func TestAgentBearerResourceNeverWritesToATerminal(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))
	prev := agentBearerIsTerminal
	agentBearerIsTerminal = func(io.Writer) bool { return true }
	t.Cleanup(func() { agentBearerIsTerminal = prev })

	for _, format := range []string{"token", "headers"} {
		stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL, "--resource", platform.URL+"/mcp", "--format", format)
		require.Error(t, err, format)
		assert.Contains(t, err.Error(), "terminal")
		assert.Empty(t, stdout)
	}
	assert.Empty(t, platform.requests(), "nothing is exchanged for a token that would land on a screen")
}

// A platform that answers without an MCP token is an error naming the agent;
// the upload bearer is never printed in its place.
func TestAgentBearerResourceNeverFallsBackToTheUploadBearer(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, false)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	stdout, err := runAgentBearerArgs(t, "--platform-url", platform.URL, "--resource", platform.URL+"/mcp")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "a-1")
	assert.Empty(t, stdout)
	assert.NotContains(t, err.Error(), "test-upload-bearer")
}

// A header helper that runs `--resource "$MCP_RESOURCE"` with the variable
// empty must fail, never print the upload bearer; and --format headers is for
// MCP clients, so it needs a resource. Each case prints nothing and reaches
// the platform zero times.
func TestAgentBearerNeverPrintsTheUploadBearerForAnMCPHeader(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))

	for name, args := range map[string][]string{
		"empty resource":                  {"--resource", ""},
		"empty resource equals form":      {"--resource="},
		"blank resource":                  {"--resource", "   "},
		"empty resource with headers":     {"--resource", "", "--format", "headers"},
		"headers without resource":        {"--format", "headers"},
		"headers with blank resource":     {"--format", "headers", "--resource", " "},
		"headers on the platform default": {"--format=headers"},
	} {
		stdout, err := runAgentBearerArgs(t, append([]string{"--platform-url", platform.URL}, args...)...)
		require.Error(t, err, name)
		assert.Empty(t, stdout, name)
	}
	// The same through the root command, with the --json alias too.
	stdout, err := runRootBearer(t, "--platform-url", platform.URL, "--resource", "", "--json")
	require.Error(t, err)
	assert.Empty(t, stdout)
	assert.Empty(t, platform.requests(), "no request reached the platform")
}

// json is a real format here, and --json is its alias through the root
// command: one object holding the same token the default format would print.
func TestAgentBearerJSONFormatAndAlias(t *testing.T) {
	isolateAgentConfig(t)
	platform := newMCPPlatform(t, true)
	saveTestAgent(t, platform.URL, time.Now().Add(time.Hour))
	resource := platform.URL + "/mcp"

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"format json, upload bearer":  {[]string{"--format", "json"}, `{"token":"test-upload-bearer"}` + "\n"},
		"alias, upload bearer":        {[]string{"--json"}, `{"token":"test-upload-bearer"}` + "\n"},
		"format json with resource":   {[]string{"--format", "json", "--resource", resource}, `{"token":"test-mcp-token"}` + "\n"},
		"alias with resource":         {[]string{"--json", "--resource", resource}, `{"token":"test-mcp-token"}` + "\n"},
		"alias and format json agree": {[]string{"--json", "--format", "json"}, `{"token":"test-upload-bearer"}` + "\n"},
	} {
		stdout, err := runRootBearer(t, append([]string{"--platform-url", platform.URL}, tc.args...)...)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want, stdout, name)
	}

	// --json with another format is a usage error, and reaches nothing.
	before := len(platform.requests())
	stdout, err := runRootBearer(t, "--platform-url", platform.URL, "--json", "--format", "headers", "--resource", resource)
	require.Error(t, err)
	assert.Empty(t, stdout)
	assert.Len(t, platform.requests(), before)
}

// A --resource with userinfo is refused without echoing it: the error reaches
// a header helper's logs, and the URL may carry a password.
func TestAgentBearerResourceErrorsNeverEchoTheURL(t *testing.T) {
	for _, bad := range []string{
		"https://user:s3cr3t-pass@platform.example.com/mcp",
		"https://evil.example.test/mcp?token=s3cr3t-pass",
		"not a url s3cr3t-pass",
	} {
		err := checkResourceOrigin("https://platform.example.com", bad)
		if err == nil {
			t.Fatalf("checkResourceOrigin(%q) accepted it", bad)
		}
		if strings.Contains(err.Error(), "s3cr3t-pass") {
			t.Fatalf("the error echoes the URL: %v", err)
		}
	}
}

// An explicitly empty --format is refused before any exchange, never taken
// as the default: in a header helper it is an unset variable.
func TestAgentBearerRefusesAnEmptyFormat(t *testing.T) {
	err := checkBearerArgs("https://platform.example.com", "https://platform.example.com/mcp", true, "")
	if err == nil {
		t.Fatal("an empty --format was accepted")
	}
}
