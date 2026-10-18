// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// #11995: a run that signs as an agent in one tenant, in a clone that pushes
// through a Pushgate connection in another, warns before the build. Every
// push URL of every remote is compared; nothing else warns.

const (
	tenantMine  = "09048fc1-0000-4000-8000-000000000001"
	tenantOther = "bb84a7e4-0000-4000-8000-000000000002"
)

type tenantWarnClone struct {
	t    *testing.T
	repo string
}

func newTenantWarnClone(t *testing.T) *tenantWarnClone {
	t.Helper()
	setupConnect(t) // isolated HOME, git config scopes and cilock state dir
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	repo = filepath.Join(repo, "clone")
	gitIn(t, "", "init", "-q", repo)
	t.Chdir(repo)
	return &tenantWarnClone{t: t, repo: repo}
}

// connect adds a remote whose push URL is a redeemed Pushgate credential
// recorded with tenant ("" records none, as an older Pushgate answered).
func (c *tenantWarnClone) connect(remote, repoURL, tenant string) {
	c.t.Helper()
	require.NoError(c.t, auth.SavePushgateCredential(auth.PushgateCredential{
		Key: repoURL, Password: connectSecret, RepositoryID: "9001", CredentialID: "cred-1", TenantID: tenant,
	}))
	c.addPushURL(remote, pushgateURLPrefix+repoURL)
}

func (c *tenantWarnClone) addPushURL(remote, pushURL string) {
	c.t.Helper()
	if !slices.Contains(strings.Fields(gitIn(c.t, c.repo, "remote")), remote) {
		gitIn(c.t, c.repo, "remote", "add", remote, "https://github.com/acme/"+remote+".git")
		gitIn(c.t, c.repo, "remote", "set-url", "--push", remote, pushURL)
		return
	}
	gitIn(c.t, c.repo, "remote", "set-url", "--push", "--add", remote, pushURL)
}

func warnOutput(signingTenant string) string {
	var out bytes.Buffer
	warnPushTenantMismatch(context.Background(), &out, signingTenant)
	return out.String()
}

// tenantMismatchLine and tenantUnknownLine are what one output line must say:
// a foreign tenant named as the connection's, or a connection key with no
// tenant on record.
func tenantMismatchLine(tenant string) string {
	return "warning: this run signs as an agent in tenant " + tenantMine +
		", but this clone pushes through a Pushgate connection in tenant " + tenant + ";"
}

func tenantUnknownLine(key string) string {
	return "note: the Pushgate connection for " + key + " has no tenant on record, so cilock cannot check"
}

func TestPushTenantWarningNamesEveryForeignOrUnknownConnection(t *testing.T) {
	const api = "https://pushgate.example:443/gh/acme/api.git"
	cases := []struct {
		name    string
		arrange func(c *tenantWarnClone)
		signing string
		want    []string // one entry per output line, in order
	}{
		{"same tenant is silent", func(c *tenantWarnClone) {
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", tenantMine)
		}, tenantMine, nil},
		{"other tenant on the pushgate remote warns", func(c *tenantWarnClone) {
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", tenantOther)
		}, tenantMine, []string{tenantMismatchLine(tenantOther)}},
		{"other tenant on origin's push URL warns", func(c *tenantWarnClone) {
			c.connect("origin", "https://pushgate.example/gh/acme/api.git", tenantOther)
		}, tenantMine, []string{tenantMismatchLine(tenantOther)}},
		{"a second push URL on one remote is compared too", func(c *tenantWarnClone) {
			c.connect("origin", "https://pushgate.example/gh/acme/api.git", tenantMine)
			require.NoError(c.t, auth.SavePushgateCredential(auth.PushgateCredential{
				Key: "https://pushgate.example/gh/acme/web.git", Password: connectSecret, TenantID: tenantOther,
			}))
			c.addPushURL("origin", pushgateURLPrefix+"https://pushgate.example/gh/acme/web.git")
		}, tenantMine, []string{tenantMismatchLine(tenantOther)}},
		{"two remotes, one foreign, warns once for it", func(c *tenantWarnClone) {
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", tenantMine)
			c.connect("mirror", "https://pushgate.example/gh/acme/mirror.git", tenantOther)
		}, tenantMine, []string{tenantMismatchLine(tenantOther)}},
		// The old contract: a connection redeemed from a Pushgate that returned no
		// tenant, or stored by a cilock that kept none, is unknown, never a match.
		{"a connection with no tenant on record says it cannot check", func(c *tenantWarnClone) {
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", "")
		}, tenantMine, []string{tenantUnknownLine(api)}},
		{"an unknown connection beside a matching one is still reported", func(c *tenantWarnClone) {
			c.connect("origin", "https://pushgate.example/gh/acme/web.git", tenantMine)
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", "")
		}, tenantMine, []string{tenantUnknownLine(api)}},
		{"a foreign and an unknown connection are both reported", func(c *tenantWarnClone) {
			c.connect("origin", "https://pushgate.example/gh/acme/web.git", tenantOther)
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", "")
		}, tenantMine, []string{tenantMismatchLine(tenantOther), tenantUnknownLine(api)}},
		{"a push URL with no stored credential is not a connection", func(c *tenantWarnClone) {
			c.addPushURL("pushgate", pushgateURLPrefix+"https://pushgate.example/gh/acme/api.git")
		}, tenantMine, nil},
		{"a run that does not sign as an agent is silent", func(c *tenantWarnClone) {
			c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", tenantOther)
		}, "", nil},
		{"no remotes is silent", func(*tenantWarnClone) {}, tenantMine, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newTenantWarnClone(t)
			tc.arrange(c)
			out := warnOutput(tc.signing)
			if len(tc.want) == 0 {
				require.Empty(t, out)
				return
			}
			lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
			require.Len(t, lines, len(tc.want), out)
			for i, want := range tc.want {
				require.Contains(t, lines[i], want)
			}
			require.NotContains(t, out, connectSecret, "the output must never print the credential")
		})
	}
}

// A store cilock cannot read says the check did not run, never a match and
// never a guessed mismatch.
func TestPushTenantWarningSaysItCannotCheckAnUnreadableStore(t *testing.T) {
	c := newTenantWarnClone(t)
	c.connect("pushgate", "https://pushgate.example/gh/acme/api.git", tenantOther)
	path, err := auth.PushgateCredentialsPath()
	require.NoError(t, err)
	require.NoError(t, os.Chmod(path, 0o644))
	out := warnOutput(tenantMine)
	require.Equal(t, 1, strings.Count(out, "\n"), out)
	require.Contains(t, out, "could not read its Pushgate credential store, so it cannot check")
	require.NotContains(t, out, "warning:")
}

func TestPushgateConnectStoresTheConnectionTenant(t *testing.T) {
	e := setupConnect(t)
	e.gate.tenantID = tenantOther
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	require.Equal(t, tenantOther, storedCredential(t, e.gate.repoURL()).TenantID)
}

func TestPushgateConnectRefusesAMalformedTenant(t *testing.T) {
	for _, bad := range []string{"-rf", "a b", "tenant/../x", "t\nwarning: forged", strings.Repeat("a", 65)} {
		t.Run(bad, func(t *testing.T) {
			e := setupConnect(t)
			e.gate.tenantID = bad
			_, err := runConnect(t, e.gate.link())
			require.ErrorContains(t, err, "malformed tenant")
			_, statErr := os.Stat(filepath.Join(e.stateDir, "pushgate-credentials.json"))
			require.True(t, os.IsNotExist(statErr), "nothing may be stored")
		})
	}
}
