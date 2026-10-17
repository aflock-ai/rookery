// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// Setup-link redemption, written from the side of someone who wants the link
// sent somewhere else or the answer to carry something connect would store.

const redeemSecret = "pgredeem-0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5"

func TestPushgateSetupLinkIsOnlyTheTrustedOriginsPromptLink(t *testing.T) {
	trusted, err := parseTrustedPushgateOrigin("https://pushgate.dev")
	require.NoError(t, err)
	l, err := parsePushgateSetupLink(" https://pushgate.dev/gh/acme/api.v2/agent-setup/prompt.md?agent=cred-1&setup=tok ", trusted)
	require.NoError(t, err)
	require.Equal(t, pushgateSetupLink{owner: "acme", repo: "api.v2", agent: "cred-1", setup: "tok",
		redeemURL: "https://pushgate.dev/gh/acme/api.v2/agent-setup/redeem"}, l)

	for _, link := range []string{
		"https://evil.example/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s",
		"https://pushgate.dev.evil.example/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s",
		"http://pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s",
		"https://u:p@pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s",
		"https://pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s#x",
		"https://pushgate.dev/gh/acme/api/agent-setup/other.md?agent=a&setup=s",
		"https://pushgate.dev/gh/acme/../agent-setup/prompt.md?agent=a&setup=s",
		"https://pushgate.dev/gh/acme/api/extra/agent-setup/prompt.md?agent=a&setup=s",
		"https://pushgate.dev/gh/ac%2Fme/api/agent-setup/prompt.md?agent=a&setup=s",
		"https://pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a",
		"https://pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s&setup=t",
		"https://pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a&setup=s&x=1",
		"https://pushgate.dev/gh/acme/api/agent-setup/prompt.md?agent=a%0A&setup=s",
	} {
		_, err := parsePushgateSetupLink(link, trusted)
		require.Error(t, err, link)
		require.Contains(t, err.Error(), "nothing was sent", link)
	}
}

func TestPushgateRedeemPostsTheLinkValuesAndNeverFollowsARedirect(t *testing.T) {
	var got map[string]string
	var redirected bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/gh/acme/api/agent-setup/redeem":
			if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&got)
			_ = json.NewEncoder(w).Encode(map[string]any{"credential": redeemSecret, "credential_id": "c", "connection_id": "x",
				"repository_id": "9001", "push_url": "https://pushgate.dev/gh/acme/api.git", "delivery": true})
		case "/gh/acme/moved/agent-setup/redeem":
			http.Redirect(w, r, "/elsewhere", http.StatusTemporaryRedirect)
		case "/elsewhere":
			redirected = true
		case "/gh/acme/spent/agent-setup/redeem":
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"error":"setup link already used\u001b[31m"}`))
		}
	}))
	t.Cleanup(srv.Close)
	orig := pushgateConnectHTTPClient
	t.Cleanup(func() { pushgateConnectHTTPClient = orig })
	client := *srv.Client()
	client.CheckRedirect = orig.CheckRedirect
	pushgateConnectHTTPClient = &client

	r, err := redeemPushgateSetupLink(t.Context(), pushgateSetupLink{agent: "cred-1", setup: "tok", redeemURL: srv.URL + "/gh/acme/api/agent-setup/redeem"})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"agent": "cred-1", "setup": "tok"}, got)
	require.Equal(t, redeemSecret, r.Credential)
	require.True(t, r.Delivery)
	require.NotContains(t, r.String(), redeemSecret, "%v never prints the credential")

	_, err = redeemPushgateSetupLink(t.Context(), pushgateSetupLink{redeemURL: srv.URL + "/gh/acme/moved/agent-setup/redeem"})
	require.Error(t, err)
	require.False(t, redirected, "the setup token is never resent to a redirect target")

	_, err = redeemPushgateSetupLink(t.Context(), pushgateSetupLink{redeemURL: srv.URL + "/gh/acme/spent/agent-setup/redeem"})
	require.EqualError(t, err, "Pushgate did not redeem the setup link (HTTP 410): setup link already used[31m; ask your human for a fresh setup link")
}

// The push URL must be the credential-less gate URL of the repository the link
// named, on the trusted origin; the credential and identities must be usable.
func TestPushgateRedemptionIsValidatedBeforeAnythingIsStored(t *testing.T) {
	trusted, err := parseTrustedPushgateOrigin("https://pushgate.dev")
	require.NoError(t, err)
	link := pushgateSetupLink{owner: "acme", repo: "api"}
	good := pushgateRedemption{Credential: redeemSecret, CredentialID: "c", ConnectionID: "x", RepositoryID: "9001",
		PushURL: "https://pushgate.dev/gh/acme/api.git"}
	u, err := validateRedemption(good, link, trusted)
	require.NoError(t, err)
	require.Equal(t, "https://pushgate.dev/gh/acme/api.git", u.String())

	same := good
	same.PushURL = "https://pushgate.dev/gh/Acme/API.git"
	_, err = validateRedemption(same, link, trusted)
	require.NoError(t, err, "GitHub names are case-insensitive")

	for name, mutate := range map[string]func(*pushgateRedemption){
		"short credential":     func(r *pushgateRedemption) { r.Credential = "short" },
		"newline in it":        func(r *pushgateRedemption) { r.Credential += "\nx" },
		"space in it":          func(r *pushgateRedemption) { r.Credential += " x" },
		"no repository id":     func(r *pushgateRedemption) { r.RepositoryID = "" },
		"leading zero id":      func(r *pushgateRedemption) { r.RepositoryID = "0901" },
		"non-decimal id":       func(r *pushgateRedemption) { r.RepositoryID = "9001a" },
		"no credential id":     func(r *pushgateRedemption) { r.CredentialID = "" },
		"no connection id":     func(r *pushgateRedemption) { r.ConnectionID = "" },
		"userinfo in push url": func(r *pushgateRedemption) { r.PushURL = "https://u:p@pushgate.dev/gh/acme/api.git" },
		"another origin":       func(r *pushgateRedemption) { r.PushURL = "https://evil.example/gh/acme/api.git" },
		"another repository":   func(r *pushgateRedemption) { r.PushURL = "https://pushgate.dev/gh/acme/other.git" },
		"a query":              func(r *pushgateRedemption) { r.PushURL = "https://pushgate.dev/gh/acme/api.git?x" },
		"a fragment":           func(r *pushgateRedemption) { r.PushURL = "https://pushgate.dev/gh/acme/api.git#x" },
		"no .git":              func(r *pushgateRedemption) { r.PushURL = "https://pushgate.dev/gh/acme/api" },
		"deeper path":          func(r *pushgateRedemption) { r.PushURL = "https://pushgate.dev/gh/acme/x/api.git" },
	} {
		r := good
		mutate(&r)
		_, err := validateRedemption(r, link, trusted)
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), redeemSecret, name)
	}
}

func TestPushgateRedemptionMustBeInTheEnrolledScope(t *testing.T) {
	orig := lookupEnrolledAgent
	t.Cleanup(func() { lookupEnrolledAgent = orig })
	listed := &auth.AgentCredential{Scope: &auth.AgentScope{Mode: auth.AgentScopeListed,
		Repositories: []auth.ScopedRepository{{ID: "1234"}, {ID: "9001"}}}}
	var asked []string
	lookupEnrolledAgent = func(platform string) (*auth.AgentCredential, error) {
		asked = append(asked, platform)
		return listed, nil
	}
	require.NoError(t, checkEnrolledScope("https://platform.example", "9001"))
	require.ErrorContains(t, checkEnrolledScope("https://other.example", "9002"), "does not include repository 9002")
	require.Equal(t, []string{"https://platform.example", "https://other.example"}, asked, "the scope is the selected platform's agent")

	// No agent, or an agent without a listed scope, is not a refusal.
	lookupEnrolledAgent = func(string) (*auth.AgentCredential, error) { return nil, nil }
	require.NoError(t, checkEnrolledScope("https://platform.example", "9002"))
	// An agent store that cannot be read is a refusal, not an absence.
	lookupEnrolledAgent = func(string) (*auth.AgentCredential, error) { return nil, os.ErrPermission }
	require.Error(t, checkEnrolledScope("https://platform.example", "9001"))
}

func TestPushgateConnectOriginComesFromDiscovery(t *testing.T) {
	orig := discoverPushgateOrigin
	t.Cleanup(func() { discoverPushgateOrigin = orig })
	discoverPushgateOrigin = func(string) (string, error) { return "https://pushgate.dev", nil }
	platform, trusted, err := resolveConnectOrigin("https://platform.example")
	require.NoError(t, err)
	require.Equal(t, "https://platform.example", platform)
	require.Equal(t, &url.URL{Scheme: "https", Host: "pushgate.dev"}, trusted)

	for _, origin := range []string{"http://pushgate.dev", "https://pushgate.dev/x", "https://u@pushgate.dev"} {
		discoverPushgateOrigin = func(string) (string, error) { return origin, nil }
		_, _, err := resolveConnectOrigin("https://platform.example")
		require.Error(t, err, origin)
	}
	discoverPushgateOrigin = func(string) (string, error) { return "", errors.New("down") }
	_, _, err = resolveConnectOrigin("https://platform.example")
	require.ErrorContains(t, err, "nothing was sent")
	_, _, err = resolveConnectOrigin("http://platform.example")
	require.Error(t, err)
	require.False(t, strings.Contains(err.Error(), "discover"), "an insecure platform is refused before discovery")
}
