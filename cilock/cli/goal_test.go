// jade:ring local
// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// `cilock goal` is the goal loop as one command per step, each carrying the
// bearer `cilock token` would write.

type goalSeen struct {
	method, path, escaped, auth, ctype string
	query                              map[string][]string
	body                               map[string]string
}

func goalPlatform(t *testing.T, status int, answer string) (*httptest.Server, *goalSeen) {
	t.Helper()
	seen := &goalSeen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.method, seen.path, seen.escaped = r.Method, r.URL.Path, r.URL.EscapedPath()
		seen.auth, seen.ctype = r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		seen.query = r.URL.Query()
		if b, _ := io.ReadAll(r.Body); len(b) > 0 {
			require.NoError(t, json.Unmarshal(b, &seen.body))
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return srv, seen
}

func runGoal(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	cmd := GoalCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs(args)
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	err := cmd.Execute()
	return out.String(), err
}

func saveGoalSession(t *testing.T, platformURL, product string) {
	t.Helper()
	require.NoError(t, auth.Save(auth.Credential{
		PlatformURL: platformURL, Token: "stored-human-session", AuthMode: auth.AuthModeBrowser,
		TenantID: "t-sess", ProductID: product, ExpiresAt: time.Now().Add(time.Hour),
	}))
}

func TestGoalNextReadsTheAgentListWithTheSessionProduct(t *testing.T) {
	isolateAgentConfig(t)
	srv, seen := goalPlatform(t, http.StatusOK, `{"items":[{"id":"i-1"}]}`)
	saveGoalSession(t, srv.URL, "p-sess")

	out, err := runGoal(t, "next", "--platform-url", srv.URL, "--exclude", "i-0", "--exclude", "a,b")
	require.NoError(t, err)
	assert.JSONEq(t, `{"items":[{"id":"i-1"}]}`, out)
	assert.Equal(t, http.MethodGet, seen.method)
	assert.Equal(t, "/api/goal", seen.path)
	assert.Equal(t, "Bearer stored-human-session", seen.auth)
	assert.Equal(t, []string{"p-sess"}, seen.query["product"], "the product `cilock use` bound")
	assert.Equal(t, []string{"t-sess"}, seen.query["tenant"])
	assert.Equal(t, []string{"1"}, seen.query["next"])
	assert.Equal(t, []string{"agent"}, seen.query["actor"])
	assert.Equal(t, []string{"i-0", "a,b"}, seen.query["exclude"], "one parameter per id: an id may hold a comma")
}

func TestGoalCheckoutSendsTheItemAsJSON(t *testing.T) {
	isolateAgentConfig(t)
	srv, seen := goalPlatform(t, http.StatusCreated, `{"id":"c-1","state":"held"}`)
	saveGoalSession(t, srv.URL, "p-sess")

	out, err := runGoal(t, "checkout", "i-1", "--subject", "w-1", "--platform-url", srv.URL, "--product", "p-flag")
	require.NoError(t, err)
	assert.Contains(t, out, `"c-1"`)
	assert.Equal(t, "/api/goal/checkout", seen.path)
	assert.Equal(t, "application/json", seen.ctype)
	assert.Equal(t, map[string]string{"tenant": "t-sess", "product": "p-flag", "item": "i-1", "subject": "w-1"}, seen.body,
		"a flag beats the session; empty fields are left out")
}

func TestGoalReleaseNeedsAnOutcome(t *testing.T) {
	isolateAgentConfig(t)
	srv, seen := goalPlatform(t, http.StatusOK, `{}`)
	saveGoalSession(t, srv.URL, "p-sess")

	_, err := runGoal(t, "release", "c-1", "--platform-url", srv.URL)
	require.Error(t, err)
	assert.Empty(t, seen.path, "nothing is sent without an outcome")

	_, err = runGoal(t, "release", "c-1", "--outcome", "done", "--platform-url", srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "/api/goal/checkout/c-1/release", seen.path)
	assert.Equal(t, "done", seen.body["outcome"])
}

// The checkout id is a path segment; one that tries to leave it stays in it.
func TestGoalHeartbeatEscapesTheCheckoutID(t *testing.T) {
	isolateAgentConfig(t)
	srv, seen := goalPlatform(t, http.StatusOK, `{}`)
	saveGoalSession(t, srv.URL, "p-sess")

	_, err := runGoal(t, "heartbeat", "../../x", "--platform-url", srv.URL)
	require.NoError(t, err)
	assert.Equal(t, "/api/goal/checkout/..%2F..%2Fx/heartbeat", seen.escaped, "sent as one escaped segment")
}

// A refusal prints the answer (the loop reads it) and exits non-zero with the
// status and the platform's reason.
func TestGoalRefusalNamesTheStatus(t *testing.T) {
	isolateAgentConfig(t)
	srv, _ := goalPlatform(t, http.StatusConflict, `{"error":"held by another agent"}`)
	saveGoalSession(t, srv.URL, "p-sess")

	out, err := runGoal(t, "checkout", "i-1", "--platform-url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 409")
	assert.Contains(t, err.Error(), "held by another agent")
	assert.Contains(t, out, "held by another agent")
}

// The process exit code of a refusal is cilock's failure code, as documented.
func TestGoalRefusalExitsWithTheFailureCode(t *testing.T) {
	isolateAgentConfig(t)
	srv, _ := goalPlatform(t, http.StatusConflict, `{"error":"held"}`)
	saveGoalSession(t, srv.URL, "p-sess")

	_, err := runGoal(t, "checkout", "i-1", "--platform-url", srv.URL)
	require.Error(t, err)
	assert.Equal(t, exitFailure, exitCodeFor(err))
}

// A redirect (a sign-in page in front of the platform) is never followed: a
// checkout POST must not become a GET of HTML that looks like success.
func TestGoalDoesNotFollowARedirect(t *testing.T) {
	isolateAgentConfig(t)
	var methods []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		if r.URL.Path == "/login" {
			_, _ = io.WriteString(w, "<html>sign in</html>")
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	saveGoalSession(t, srv.URL, "p-sess")

	_, err := runGoal(t, "checkout", "i-1", "--platform-url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "HTTP 302")
	assert.Equal(t, []string{"POST /api/goal/checkout"}, methods)
}

// A sign-in page a proxy serves with 200, or a checkout answer without an id,
// is not a checkout: the command fails and prints nothing.
func TestGoalSuccessNeedsThePlatformsAnswer(t *testing.T) {
	for name, answer := range map[string]string{
		"html 200":  "<html>sign in</html>",
		"no id":     `{"state":"held"}`,
		"empty id":  `{"id":""}`,
		"empty 200": "",
		"null 200":  "null",
	} {
		t.Run(name, func(t *testing.T) {
			isolateAgentConfig(t)
			srv, _ := goalPlatform(t, http.StatusOK, answer)
			saveGoalSession(t, srv.URL, "p-sess")

			out, err := runGoal(t, "checkout", "i-1", "--platform-url", srv.URL)
			require.Error(t, err)
			assert.Empty(t, out)

			out, err = runGoal(t, "next", "--platform-url", srv.URL)
			if name == "no id" || name == "empty id" {
				require.NoError(t, err, "next answers no id")
				return
			}
			require.Error(t, err)
			assert.Empty(t, out)
		})
	}
}

func TestGoalWithoutAProductSaysHowToChooseOne(t *testing.T) {
	isolateAgentConfig(t)
	srv, seen := goalPlatform(t, http.StatusOK, `{}`)
	saveGoalSession(t, srv.URL, "")

	_, err := runGoal(t, "next", "--platform-url", srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--product")
	assert.Contains(t, err.Error(), "cilock use")
	assert.Empty(t, seen.path)
}

// An enrolled agent is who the loop runs as: its bearer, not the person's.
func TestGoalCallsAsTheEnrolledAgent(t *testing.T) {
	isolateAgentConfig(t)
	var goalAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/credential-exchange" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token": agentTestJWT(agentTestSPIFFEID), "token_type": "oidc",
				"spiffe_id": agentTestSPIFFEID, "upload_token": "test-upload-bearer",
			})
			return
		}
		goalAuth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"items":[]}`)
	}))
	t.Cleanup(srv.Close)
	saveGoalSession(t, srv.URL, "p-sess")
	saveTestAgent(t, srv.URL, time.Now().Add(time.Hour))

	_, err := runGoal(t, "next", "--platform-url", srv.URL, "--product", "p-a")
	require.NoError(t, err)
	assert.Equal(t, "Bearer test-upload-bearer", goalAuth)
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk quota exceeded") }

// A checkout the platform made whose id could not be written is lost to the
// caller, so the command fails.
func TestGoalCheckoutFailsWhenTheAnswerCannotBeWritten(t *testing.T) {
	isolateAgentConfig(t)
	srv, _ := goalPlatform(t, http.StatusCreated, `{"id":"c-1"}`)
	saveGoalSession(t, srv.URL, "p-sess")

	cmd := GoalCmd()
	cmd.SetOut(failingWriter{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"checkout", "i-1", "--platform-url", srv.URL})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	err := cmd.Execute()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disk quota")
}

// An answer over the bound is an error, never cut JSON printed as whole.
func TestGoalAnswerOverTheBoundIsAnError(t *testing.T) {
	isolateAgentConfig(t)
	srv, _ := goalPlatform(t, http.StatusOK, strings.Repeat("x", goalMaxBody+1))
	saveGoalSession(t, srv.URL, "p-sess")

	out, err := runGoal(t, "next", "--platform-url", srv.URL)
	require.Error(t, err)
	assert.Empty(t, out)
}

// With an enrolled agent, the tenant sent is the agent's, never the tenant
// of a person's session on the same machine, and the product must be named.
func TestGoalSendsTheAgentsTenantWithTheAgentsBearer(t *testing.T) {
	isolateAgentConfig(t)
	var body map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/credential-exchange" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"token": agentTestJWT(agentTestSPIFFEID), "token_type": "oidc",
				"spiffe_id": agentTestSPIFFEID, "upload_token": "test-upload-bearer",
			})
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = io.WriteString(w, `{"id":"c-1"}`)
	}))
	t.Cleanup(srv.Close)
	saveGoalSession(t, srv.URL, "p-sess") // the person's session: tenant t-sess
	saveTestAgent(t, srv.URL, time.Now().Add(time.Hour))

	_, err := runGoal(t, "checkout", "i-1", "--platform-url", srv.URL)
	require.Error(t, err, "an agent carries no product; the person's is not borrowed")

	_, err = runGoal(t, "checkout", "i-1", "--platform-url", srv.URL, "--product", "p-a")
	require.NoError(t, err)
	assert.Equal(t, "t-1", body["tenant"], "the agent's tenant")
	assert.Equal(t, "p-a", body["product"])
}
