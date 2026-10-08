// jade:ring local

// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// #11683: `cilock pushgate status` looked up the CURRENT branch's ref, so a
// push to another remote ref (git push pushgate HEAD:refs/heads/other) read as
// a bare not_found. These tests drive the command with a faked git and a fake
// status endpoint and record which ref it asked about.

type refScenario struct {
	symbolicRef string            // "" means detached HEAD
	config      map[string]string // git config --get <key>
	tracking    []string          // refs under refs/remotes/ pointing at HEAD
	fetch       []string          // remote.pushgate.fetch; nil means git's default refspec
	gitDest     string            // git's %(push:...):%(upstream:...) answer for the branch; "" means none
	state       string            // what the endpoint answers
}

// runStatusScenario runs `cilock pushgate status` with args and returns the ref
// the endpoint was asked about and the command's stdout.
func runStatusScenario(t *testing.T, sc refScenario, args ...string) (string, string, error) {
	t.Helper()
	originalGit, originalDiscover, originalClient := runPushgateGit, discoverPushgateOrigin, pushgateStatusHTTPClient
	t.Cleanup(func() {
		runPushgateGit, discoverPushgateOrigin, pushgateStatusHTTPClient = originalGit, originalDiscover, originalClient
	})
	state := sc.state
	if state == "" {
		state = "delivered"
	}
	var asked string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.Query().Get("ref")
		body := map[string]any{
			"version": "v1", "ref": asked, "commit": statusTestCommit,
			"state": state, "terminal": state != "not_found", // not_found is non-terminal: the push may still arrive
		}
		if state == "delivered" {
			body["verdict"], body["push_id"], body["attempts"] = "accepted", "push-1", 1
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	base, err := url.Parse(srv.URL)
	require.NoError(t, err)
	discoverPushgateOrigin = func(string) (string, error) { return srv.URL, nil }
	pushgateStatusHTTPClient = srv.Client()
	pushgateStatusHTTPClient.CheckRedirect = originalClient.CheckRedirect
	runPushgateGit = func(_ context.Context, args ...string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case joined == "symbolic-ref --quiet HEAD":
			if sc.symbolicRef == "" {
				return "", fmt.Errorf("detached")
			}
			return sc.symbolicRef, nil
		case joined == "rev-parse HEAD^{commit}":
			return statusTestCommit, nil
		case joined == "remote get-url --push pushgate":
			u := *base
			u.User = url.UserPassword("pushgate", "repository-secret")
			u.Path = "/gh/acme/api.git"
			return u.String(), nil
		case joined == "remote":
			return "pushgate", nil
		case joined == "config --get-all remote.pushgate.fetch":
			if sc.fetch == nil {
				return "+refs/heads/*:refs/remotes/pushgate/*", nil
			}
			return strings.Join(sc.fetch, "\n"), nil
		case strings.HasPrefix(joined, "config --get "):
			if v, ok := sc.config[strings.TrimPrefix(joined, "config --get ")]; ok {
				return v, nil
			}
			return "", fmt.Errorf("unset")
		case strings.HasPrefix(joined, "for-each-ref --points-at "+statusTestCommit+" --format="):
			// Honour the pattern the caller asked for, as git does: the last
			// argument. Old callers formatted %(refname); new ones add
			// %(symref), which is empty for every ref here.
			pattern := args[len(args)-1]
			withSymref := strings.Contains(joined, "%(symref)")
			var hits []string
			for _, r := range sc.tracking {
				if strings.HasPrefix(r, pattern) {
					if withSymref {
						r += " "
					}
					hits = append(hits, r)
				}
			}
			return strings.Join(hits, "\n"), nil
		case strings.HasPrefix(joined, "for-each-ref --format=%(push:remotename)"):
			if sc.gitDest == "" {
				return "", fmt.Errorf("no mapping")
			}
			return sc.gitDest, nil
		default:
			return "", fmt.Errorf("not configured: %s", joined)
		}
	}
	cmd := pushgateStatusCmd()
	cmd.SetArgs(args)
	var stdout bytes.Buffer
	cmd.SetOut(&stdout)
	err = cmd.Execute()
	return asked, stdout.String(), err
}

func TestPushgateStatusFollowsGitsPushMapping(t *testing.T) {
	// The branch pushes to refs/heads/other (git says so: %(push:remotename),
	// %(push) and %(push:remoteref)), and that tracking ref holds the commit.
	asked, out, err := runStatusScenario(t, refScenario{
		symbolicRef: "refs/heads/feature",
		gitDest:     "pushgate:refs/remotes/pushgate/other:refs/heads/other:::",
		tracking:    []string{"refs/remotes/pushgate/other"},
	})
	require.NoError(t, err)
	require.Equal(t, "refs/heads/other", asked, "the branch pushes to refs/heads/other; status must ask about that ref")
	require.Contains(t, out, "refs/remotes/pushgate/other (where git pushes this branch)", "the output must say where the ref came from")
}

func TestPushgateStatusFollowsTheUpstreamMergeRef(t *testing.T) {
	// Git maps the branch's upstream itself: %(upstream:remotename),
	// %(upstream) and %(upstream:remoteref).
	asked, _, err := runStatusScenario(t, refScenario{
		symbolicRef: "refs/heads/feature",
		gitDest:     ":::pushgate:refs/remotes/pushgate/review/feature:refs/heads/review/feature",
		tracking:    []string{"refs/remotes/pushgate/review/feature", "refs/remotes/pushgate/unrelated"},
	})
	require.NoError(t, err)
	require.Equal(t, "refs/heads/review/feature", asked)
}

// The no-guess rule (#11689): without git's own mapping nothing is inferred,
// however suggestive the tracking refs at the commit are.
func TestPushgateStatusNeverInfersWithoutGitsMapping(t *testing.T) {
	cases := []struct {
		name string
		sc   refScenario
	}{
		{"one tracking ref at the commit, no git mapping", refScenario{
			symbolicRef: "refs/heads/feature", tracking: []string{"refs/remotes/pushgate/other"}}},
		{"several tracking refs at the commit, no git mapping", refScenario{
			symbolicRef: "refs/heads/feature", tracking: []string{"refs/remotes/pushgate/a", "refs/remotes/pushgate/b"}}},
		{"a non-default fetch refspec's tracking ref, no git mapping", refScenario{
			symbolicRef: "refs/heads/feature", fetch: []string{"+refs/heads/*:refs/remotes/pushgate/cache/*"},
			tracking: []string{"refs/remotes/pushgate/cache/other"}}},
		{"git maps the branch, but that tracking ref is not at the commit", refScenario{
			symbolicRef: "refs/heads/feature", gitDest: "pushgate:refs/remotes/pushgate/other:refs/heads/other:::",
			tracking: []string{"refs/remotes/pushgate/elsewhere"}}},
		{"git maps the branch to another remote", refScenario{
			symbolicRef: "refs/heads/feature", gitDest: "origin:refs/remotes/origin/other:refs/heads/other:::",
			tracking: []string{"refs/remotes/origin/other"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asked, out, err := runStatusScenario(t, c.sc)
			require.NoError(t, err)
			require.Equal(t, "refs/heads/feature", asked, "no git mapping: keep the current branch, never guess")
			require.NotContains(t, out, "ref from:")
		})
	}
}

func TestPushgateStatusKeepsTheCurrentBranchWhenGitSaysSo(t *testing.T) {
	asked, out, err := runStatusScenario(t, refScenario{
		symbolicRef: "refs/heads/feature",
		gitDest:     "pushgate:refs/remotes/pushgate/feature:refs/heads/feature:::",
		tracking:    []string{"refs/remotes/pushgate/feature", "refs/remotes/pushgate/other"},
	})
	require.NoError(t, err)
	require.Equal(t, "refs/heads/feature", asked)
	require.NotContains(t, out, "ref from:", "the current branch needs no explanation")
}

func TestPushgateStatusExplicitRefWins(t *testing.T) {
	asked, _, err := runStatusScenario(t, refScenario{
		symbolicRef: "refs/heads/feature",
		tracking:    []string{"refs/remotes/pushgate/other"},
	}, "--ref", "refs/heads/chosen")
	require.NoError(t, err)
	require.Equal(t, "refs/heads/chosen", asked)
}

func TestPushgateStatusDetachedHeadNeverInfersABranch(t *testing.T) {
	// A checked-out tag shares its commit with a branch tip, so a branch's
	// remote-tracking ref at this commit says nothing about what was pushed.
	asked, _, err := runStatusScenario(t, refScenario{tracking: []string{"refs/remotes/pushgate/release"}})
	require.ErrorContains(t, err, "--ref")
	require.Empty(t, asked, "nothing may be looked up for a detached HEAD without --ref")
}

func TestPushgateStatusNotFoundNamesTheRefAndSuggestsRef(t *testing.T) {
	_, out, err := runStatusScenario(t, refScenario{symbolicRef: "refs/heads/feature", state: "not_found"})
	require.NoError(t, err)
	require.Contains(t, out, "refs/heads/feature")
	require.Regexp(t, `no .*record.*refs/heads/feature`, out)
	require.Contains(t, out, "--ref", "a not_found must say how to ask about another ref")
}
