// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// `cilock pushgate disconnect` (#12816) removes the stored credential and the
// push URL connect set, and nothing else.

func runDisconnect(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := pushgateDisconnectCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	if err != nil {
		out.WriteString(err.Error())
	}
	return out.String(), err
}

// gitConfigOrEmpty is `git config --get-all key`, "" when the key is unset.
func gitConfigOrEmpty(t *testing.T, dir, key string) string {
	t.Helper()
	out, _ := exec.Command("git", "-C", dir, "config", "--get-all", key).Output() //nolint:gosec // G204: test
	return string(bytes.TrimSpace(out))
}

// Every way connect can wire a clone is undone exactly, and everything connect
// did not write survives: origin's fetch URL, a remote the user added with the
// same pushgate:: URL, and a pushgate remote the user had before connect.
func TestPushgateDisconnectUndoesExactlyWhatConnectWrote(t *testing.T) {
	cases := []struct {
		name     string
		delivery bool
		before   func(t *testing.T, e *connectEnv)
		after    func(t *testing.T, e *connectEnv)
	}{
		{name: "pushgate remote connect added", after: func(t *testing.T, e *connectEnv) {
			_, err := exec.Command("git", "-C", e.repo, "remote", "get-url", pushgateRemoteName).Output() //nolint:gosec // G204: test
			require.Error(t, err, "the pushgate remote connect added is gone")
		}},
		{name: "origin push URL with delivery", delivery: true, after: func(t *testing.T, e *connectEnv) {
			require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.origin.pushurl"))
			require.Equal(t, "https://github.com/acme/api.git", gitIn(t, e.repo, "remote", "get-url", "--push", "origin"))
		}},
		{name: "pushgate remote the user had before", before: func(t *testing.T, e *connectEnv) {
			gitIn(t, e.repo, "remote", "add", pushgateRemoteName, "https://mirror.example/acme/api.git")
		}, after: func(t *testing.T, e *connectEnv) {
			require.Equal(t, "https://mirror.example/acme/api.git", gitIn(t, e.repo, "remote", "get-url", pushgateRemoteName),
				"a remote connect did not add keeps its URL")
			require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.pushgate.pushurl"))
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := setupConnect(t)
			e.gate.delivery = c.delivery
			if c.before != nil {
				c.before(t, e)
			}
			out, err := runConnect(t, e.gate.link())
			require.NoError(t, err, out)
			target := "pushgate::" + e.gate.repoURL()
			gitIn(t, e.repo, "remote", "add", "mine", target)
			require.NotNil(t, storedCredential(t, e.gate.repoURL()))

			out, err = runDisconnect(t)
			require.NoError(t, err, out)
			require.Contains(t, out, "Removed the push credential for")
			require.Nil(t, storedCredential(t, e.gate.repoURL()))
			require.Equal(t, target, gitIn(t, e.repo, "remote", "get-url", "mine"), "a remote connect never writes is untouched")
			require.Equal(t, "https://github.com/acme/api.git", gitIn(t, e.repo, "remote", "get-url", "origin"))
			c.after(t, e)

			// Run again: nothing left, and it says so.
			out, err = runDisconnect(t)
			require.NoError(t, err, out)
			require.Contains(t, out, "nothing to remove")
		})
	}
}

// The pushgate remote goes whole only when it holds nothing connect did not
// write (review #14031). Connect A added it; connect B then set its push URL;
// disconnecting A leaves B's push URL, B's credential, a key the user added and
// the branch that tracks the remote.
func TestPushgateDisconnectKeepsAPushgateRemoteThatHoldsAnythingElse(t *testing.T) {
	for _, extra := range []string{"pushurl", "tagopt"} {
		t.Run(extra, func(t *testing.T) {
			e := setupConnect(t)
			out, err := runConnect(t, e.gate.link())
			require.NoError(t, err, out)
			other := e.gate.srv.URL + "/gh/acme/other.git"
			saveHelperCredential(t, other, "pg-other-credential")
			if extra == "pushurl" {
				gitIn(t, e.repo, "config", "--add", "remote.pushgate.pushurl", "pushgate::"+other)
			} else {
				gitIn(t, e.repo, "config", "remote.pushgate.tagopt", "--no-tags")
			}
			gitIn(t, e.repo, "config", "branch.main.remote", pushgateRemoteName)

			out, err = runDisconnect(t, e.gate.repoURL())
			require.NoError(t, err, out)
			require.Nil(t, storedCredential(t, e.gate.repoURL()))
			require.NotNil(t, storedCredential(t, other), "the other repository's credential stays")
			require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.pushgate.url"), "only A's URL leaves")
			require.Equal(t, "+refs/heads/*:refs/remotes/pushgate/*", gitConfigOrEmpty(t, e.repo, "remote.pushgate.fetch"))
			require.Equal(t, pushgateRemoteName, gitConfigOrEmpty(t, e.repo, "branch.main.remote"))
			if extra == "pushurl" {
				require.Equal(t, "pushgate::"+other, gitConfigOrEmpty(t, e.repo, "remote.pushgate.pushurl"))
			} else {
				require.Equal(t, "--no-tags", gitConfigOrEmpty(t, e.repo, "remote.pushgate.tagopt"))
			}
		})
	}
}

// Two real connects in one clone (gate A adds the pushgate remote, gate B
// replaces its push URLs): B leaves A's URL and credential alone, disconnecting
// B removes only B's, and disconnecting A then removes the section A's remote
// add wrote, now holding nothing else.
func TestPushgateDisconnectAfterTwoConnectsInOneClone(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	a, b := e.gate, newFakeGate(t)
	discoverPushgateOrigin = func(string) (string, error) { return b.srv.URL, nil }
	client := *b.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	pushgateConnectHTTPClient = &client
	out, err = runConnect(t, b.link())
	require.NoError(t, err, out)
	require.Equal(t, "pushgate::"+a.repoURL(), gitConfigOrEmpty(t, e.repo, "remote.pushgate.url"), "connect B kept A's URL")
	require.Equal(t, "pushgate::"+b.repoURL(), gitConfigOrEmpty(t, e.repo, "remote.pushgate.pushurl"))

	out, err = runDisconnect(t, b.repoURL())
	require.NoError(t, err, out)
	require.Nil(t, storedCredential(t, b.repoURL()))
	require.NotNil(t, storedCredential(t, a.repoURL()))
	require.Equal(t, "pushgate::"+a.repoURL(), gitConfigOrEmpty(t, e.repo, "remote.pushgate.url"))
	require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.pushgate.pushurl"))

	out, err = runDisconnect(t)
	require.NoError(t, err, out)
	require.Contains(t, out, "Removed the pushgate remote connect added.")
	require.Nil(t, storedCredential(t, a.repoURL()))
}

// A section edited by hand after connect, and a value written twice: a URL
// the user replaced is not connect's and stays, and a value set more than once
// (twice in one key, and again in origin's) is removed everywhere without error.
func TestPushgateDisconnectHandEditedAndRepeatedValues(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	target := "pushgate::" + e.gate.repoURL()
	gitIn(t, e.repo, "config", "remote.pushgate.url", "https://mirror.example/acme/api.git")
	gitIn(t, e.repo, "config", "--add", "remote.pushgate.pushurl", target)
	gitIn(t, e.repo, "config", "--add", "remote.pushgate.pushurl", target)
	gitIn(t, e.repo, "config", "--add", "remote.origin.pushurl", target)

	out, err = runDisconnect(t)
	require.NoError(t, err, out)
	require.Nil(t, storedCredential(t, e.gate.repoURL()))
	require.Equal(t, "https://mirror.example/acme/api.git", gitConfigOrEmpty(t, e.repo, "remote.pushgate.url"))
	require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.pushgate.pushurl"))
	require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.origin.pushurl"))
}

// A writer that adds to the pushgate remote between disconnect's reads and its
// first config change keeps what it wrote (review #14031 round 2): disconnect
// removes only the exact values it read, never a whole section.
func TestPushgateDisconnectKeepsWhatAConcurrentWriterAdds(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	other := "pushgate::" + e.gate.srv.URL + "/gh/acme/other.git"
	inner, wrote := runConnectGit, false
	runConnectGit = func(ctx context.Context, args ...string) (string, error) {
		if !wrote && (slices.Contains(args, "--unset-all") || slices.Contains(args, "--remove-section")) {
			wrote = true
			gitIn(t, e.repo, "config", "--add", "remote.pushgate.pushurl", other)
		}
		return inner(ctx, args...)
	}
	out, err = runDisconnect(t)
	require.NoError(t, err, out)
	require.True(t, wrote, "the writer ran between the reads and the first change")
	require.Equal(t, other, gitConfigOrEmpty(t, e.repo, "remote.pushgate.pushurl"), "the concurrent writer's push URL survives")
	require.Empty(t, gitConfigOrEmpty(t, e.repo, "remote.pushgate.url"))
}

// Every entry disconnect can act on is acted on only if it was observed
// (review #14031 round 3). Over each one deleted on its own beforehand (the
// pushgate URL, its fetch refspec, its push URL, origin's push URL, the stored
// credential), disconnect succeeds, removes what remains of connect's, and
// leaves a user remote and the branch naming pushgate intact.
func TestPushgateDisconnectWithAnyOneEntryAlreadyGone(t *testing.T) {
	gone := map[string]func(t *testing.T, e *connectEnv){
		"pushgate url":     func(t *testing.T, e *connectEnv) { gitIn(t, e.repo, "config", "--unset", "remote.pushgate.url") },
		"fetch refspec":    func(t *testing.T, e *connectEnv) { gitIn(t, e.repo, "config", "--unset", "remote.pushgate.fetch") },
		"pushgate pushurl": func(t *testing.T, e *connectEnv) { gitIn(t, e.repo, "config", "--unset", "remote.pushgate.pushurl") },
		"origin pushurl":   func(t *testing.T, e *connectEnv) { gitIn(t, e.repo, "config", "--unset", "remote.origin.pushurl") },
		"credential": func(t *testing.T, e *connectEnv) {
			removed, err := auth.RemovePushgateCredential(e.gate.repoURL())
			require.True(t, removed)
			require.NoError(t, err)
		},
	}
	for name, remove := range gone {
		t.Run(name, func(t *testing.T) {
			e := setupConnect(t)
			out, err := runConnect(t, e.gate.link())
			require.NoError(t, err, out)
			target := "pushgate::" + e.gate.repoURL()
			gitIn(t, e.repo, "config", "remote.pushgate.pushurl", target)
			gitIn(t, e.repo, "config", "remote.origin.pushurl", target)
			gitIn(t, e.repo, "remote", "add", "mine", target)
			gitIn(t, e.repo, "config", "branch.main.remote", pushgateRemoteName)
			remove(t, e)

			out, err = runDisconnect(t)
			require.NoError(t, err, out)
			require.Nil(t, storedCredential(t, e.gate.repoURL()))
			for _, key := range []string{"remote.pushgate.url", "remote.pushgate.pushurl", "remote.origin.pushurl"} {
				require.Empty(t, gitConfigOrEmpty(t, e.repo, key), "%s is connect's and is gone", key)
			}
			require.Equal(t, target, gitConfigOrEmpty(t, e.repo, "remote.mine.url"))
			require.Equal(t, pushgateRemoteName, gitConfigOrEmpty(t, e.repo, "branch.main.remote"))
			require.Equal(t, "https://github.com/acme/api.git", gitConfigOrEmpty(t, e.repo, "remote.origin.url"))
		})
	}
}

// A config change that fails keeps the credential: it is removed last.
func TestPushgateDisconnectKeepsTheCredentialWhenAnUnsetFails(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	inner := runConnectGit
	runConnectGit = func(ctx context.Context, args ...string) (string, error) {
		if slices.Contains(args, "--unset-all") {
			return "", errors.New("injected: config is locked")
		}
		return inner(ctx, args...)
	}
	out, err = runDisconnect(t)
	require.Error(t, err)
	require.Contains(t, out, "the push credential was kept")
	require.NotNil(t, storedCredential(t, e.gate.repoURL()))
}

// Nothing connected and nothing stored is exit 0, said plainly.
func TestPushgateDisconnectWithNothingStoredSaysSo(t *testing.T) {
	e := setupConnect(t)
	out, err := runDisconnect(t)
	require.NoError(t, err, out)
	require.Contains(t, out, "nothing to remove")

	out, err = runDisconnect(t, e.gate.repoURL())
	require.NoError(t, err, out)
	require.Contains(t, out, "No push credential is stored for")
	_, statErr := os.Stat(filepath.Join(e.stateDir, "pushgate-credentials.json"))
	require.True(t, os.IsNotExist(statErr), "disconnect created a store")
}

// A store disconnect cannot read fails loud, and the clone's config is left as
// it was: the push URL stays until the credential is known to be gone.
func TestPushgateDisconnectRefusesAnUnreadableStoreAndKeepsTheConfig(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	store := filepath.Join(e.stateDir, "pushgate-credentials.json")
	require.NoError(t, os.WriteFile(store, []byte("{not json"), 0o600))

	out, err = runDisconnect(t)
	require.Error(t, err)
	require.NotContains(t, out, "nothing to remove")
	require.Contains(t, out, "nothing in this clone's config was changed")
	require.Equal(t, "pushgate::"+e.gate.repoURL(), gitIn(t, e.repo, "remote", "get-url", "--push", pushgateRemoteName))
}

// The URL form removes a credential whose clone is gone, from outside any
// checkout, and refuses an argument that is not a gate repository URL.
func TestPushgateDisconnectByURLOutsideAClone(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	t.Chdir(t.TempDir())

	out, err = runDisconnect(t)
	require.Error(t, err, "no argument outside a clone names nothing")
	require.Contains(t, out, "not inside a git checkout")
	require.NotNil(t, storedCredential(t, e.gate.repoURL()))

	out, err = runDisconnect(t, "https://user:pg-secret-in-url@pushgate.example/gh/acme/api.git")
	require.Error(t, err)
	require.NotContains(t, out, "pg-secret-in-url", "a credential in the argument is never echoed")

	out, err = runDisconnect(t, "pushgate::"+e.gate.repoURL())
	require.NoError(t, err, out)
	require.Nil(t, storedCredential(t, e.gate.repoURL()))
}
