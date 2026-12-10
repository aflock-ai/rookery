// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cijobtoken"
	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/aflock-ai/rookery/cilock/internal/options"
	"github.com/aflock-ai/rookery/platformauth"
	"github.com/stretchr/testify/require"
)

// docs/design/planned/gitlab-ci-tenant-binding.md section 7.5: in a GitLab CI
// job with no token-bearing session, a platform verify runs as the job. The
// product comes from the binding exchange made with the login-audience token
// (as `cilock run` does), and the bearer of every door call is the token the
// job declared for the Archivista audience, the one its trust credential
// names. A token for any other audience is never sent.

const ciVerifyPlatform = "https://judge.courts.example"

type ciVerifyStubs struct {
	tokens     map[string]string // audience -> raw token
	binding    platformauth.Binding
	bindingErr error
	bearer     string // the bearer the binding exchange was given
	asked      []string
}

func stubCIVerify(t *testing.T, s *ciVerifyStubs) {
	t.Helper()
	isolateAgentConfig(t)
	t.Setenv("GITLAB_CI", "true")
	t.Setenv("CI_SERVER_URL", "https://gitlab.courts.example")
	t.Setenv("CI_JOB_ID", "77")
	prevTok, prevBind := ciJobTokenFn, ciResolveBindingFn
	t.Cleanup(func() { ciJobTokenFn, ciResolveBindingFn = prevTok, prevBind })
	ciJobTokenFn = func(aud string) (cijobtoken.Token, error) {
		s.asked = append(s.asked, aud)
		raw, ok := s.tokens[aud]
		if !ok {
			return cijobtoken.Token{}, fmt.Errorf("no ID token for audience %s: declare it under id_tokens", aud)
		}
		return cijobtoken.Token{Var: "V", Raw: raw}, nil
	}
	ciResolveBindingFn = func(platformURL, bearer, selector string) (platformauth.Binding, error) {
		s.bearer = bearer
		return s.binding, s.bindingErr
	}
}

func TestPlatformVerifyInAGitLabJobRunsAsTheJob(t *testing.T) {
	s := &ciVerifyStubs{
		tokens: map[string]string{
			ciVerifyPlatform + "/login":      "login-token",
			ciVerifyPlatform + "/archivista": "archivista-token",
			"sigstore":                       "fulcio-token",
		},
		binding: platformauth.Binding{TenantID: "t-1", ProductID: "p-1", ProductName: "dockets"},
	}
	stubCIVerify(t, s)

	session, err := resolveVerifySession(ciVerifyPlatform + "/")
	require.NoError(t, err)
	require.Equal(t, "login-token", s.bearer, "the product comes from the login-audience token")
	require.Equal(t, "archivista-token", session.cred.Token, "the door's bearer is the token the trust credential names")
	require.Equal(t, "p-1", session.cred.ProductID)
	require.Equal(t, "dockets", session.cred.ProductName)
	require.Equal(t, "t-1", session.cred.TenantID)
	require.NotContains(t, s.asked, "sigstore", "the signing token is never selected for a verify")
}

func TestPlatformVerifyInAGitLabJobRefusesWithoutWhatItNeeds(t *testing.T) {
	for name, s := range map[string]*ciVerifyStubs{
		"no login token":      {tokens: map[string]string{ciVerifyPlatform + "/archivista": "a"}, binding: platformauth.Binding{ProductID: "p"}},
		"no archivista token": {tokens: map[string]string{ciVerifyPlatform + "/login": "l"}, binding: platformauth.Binding{ProductID: "p"}},
		"binding refused":     {tokens: map[string]string{ciVerifyPlatform + "/login": "l", ciVerifyPlatform + "/archivista": "a"}, bindingErr: errors.New("repository_not_mapped")},
		"no product":          {tokens: map[string]string{ciVerifyPlatform + "/login": "l", ciVerifyPlatform + "/archivista": "a"}, binding: platformauth.Binding{TenantID: "t"}},
	} {
		stubCIVerify(t, s)
		_, err := resolveVerifySession(ciVerifyPlatform)
		require.Error(t, err, name)
		require.Contains(t, err.Error(), "GitLab CI job", name)
	}
}

// In a GitLab job the job's own identity decides, never a saved login: a
// reused runner can hold another project's session, whose product and
// bearer would answer for this job's commit. Outside a GitLab job the saved
// login is the session, as before.
func TestPlatformVerifyInAGitLabJobIgnoresASavedLogin(t *testing.T) {
	s := &ciVerifyStubs{
		tokens: map[string]string{
			ciVerifyPlatform + "/login":      "login-token",
			ciVerifyPlatform + "/archivista": "archivista-token",
		},
		binding: platformauth.Binding{TenantID: "t-1", ProductID: "p-1", ProductName: "dockets"},
	}
	stubCIVerify(t, s)
	require.NoError(t, auth.Save(auth.Credential{PlatformURL: ciVerifyPlatform, Token: "other-project-session", TenantID: "t-9", ProductID: "p-9",
		AuthMode: auth.AuthModeBrowser, ExpiresAt: time.Now().Add(time.Hour)}))
	session, err := resolveVerifySession(ciVerifyPlatform)
	require.NoError(t, err)
	require.True(t, session.ciJob)
	require.Equal(t, "archivista-token", session.cred.Token, "the job's token, never the saved session")
	require.Equal(t, "p-1", session.cred.ProductID, "the job's product, never the saved one")

	t.Setenv("GITLAB_CI", "")
	s.asked = nil
	session, err = resolveVerifySession(ciVerifyPlatform)
	require.NoError(t, err)
	require.False(t, session.ciJob)
	require.Equal(t, "other-project-session", session.cred.Token, "outside a job the saved login is the session")
	require.Empty(t, s.asked, "no job token is read outside a job")

	isolateAgentConfig(t)
	_, err = resolveVerifySession(ciVerifyPlatform)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cilock login")
}

// A verify refused for the missing scope (a project trusted before CI verify)
// names the remedy: add the scope in the platform card for this project.
func TestPlatformVerifyNamesTheCardWhenTheTrustLacksVerify(t *testing.T) {
	t.Setenv("CI_PROJECT_ID", "4242")
	t.Setenv("CI_SERVER_URL", "https://gitlab.courts.example")
	gate := &platformGate{Outcomes: []bindingOutcome{{
		Binding: options.BoundPolicy{BindingID: "b-1"},
		Err:     errors.New(`platform verify: missing required scope "attestation:verify"`),
	}}}
	job := &policySession{platformURL: ciVerifyPlatform, ciJob: true, cred: &auth.Credential{TenantID: "t-1"}}
	hint := ciVerifyScopeHint(gate, job)
	require.Contains(t, hint, "attestation:verify")
	require.True(t, strings.Contains(hint, "gitlabProject=4242") && strings.Contains(hint, "tenant=t-1"), hint)

	saved := &policySession{platformURL: ciVerifyPlatform, cred: &auth.Credential{TenantID: "t-1"}}
	require.Empty(t, ciVerifyScopeHint(gate, saved), "a saved login's refusal is not the project's trust")

	gate.Outcomes[0].Err = errors.New("timeout")
	require.Empty(t, ciVerifyScopeHint(gate, job))
}

// Re-running `cilock trust gitlab` against a project trusted before CI verify
// meets the platform's CONFLICT on the scopes; the CLI cannot widen a
// credential, so it points at the card that can.
func TestTrustGitLabScopeConflictPointsAtTheCard(t *testing.T) {
	conflict := &options.TrustConflictError{Message: "platform rejected trust: exists with a different scopes", Fields: []string{"scopes"}}
	o := &options.TrustOptions{PlatformURL: ciVerifyPlatform, Provider: "gitlab", Slug: "4242"}
	r := &options.ResolvedTrust{TenantID: "t-1", IssuerURL: "https://gitlab.courts.example", Scopes: []string{"attestation:upload", "attestation:verify"}}
	err := gitLabTrustConflictHint(conflict, o, r)
	require.ErrorIs(t, err, conflict)
	require.Contains(t, err.Error(), "attestation:upload, attestation:verify", "names the scopes it asked for")
	require.Contains(t, err.Error(), "gitlabProject=4242")

	for name, c := range map[string]struct {
		err      error
		provider string
	}{
		"github":            {conflict, "github"},
		"another field":     {&options.TrustConflictError{Message: "m", Fields: []string{"subject"}}, "gitlab"},
		"not a conflict":    {errors.New("forbidden"), "gitlab"},
		"scopes and others": {&options.TrustConflictError{Message: "m", Fields: []string{"scopes", "audience"}}, "gitlab"},
	} {
		oo := *o
		oo.Provider = c.provider
		got := gitLabTrustConflictHint(c.err, &oo, r)
		require.Equal(t, c.err.Error(), got.Error(), name)
	}
}
