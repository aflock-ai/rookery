// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// `cilock pushgate connect` on O2 (docs/design/pushgate-connect-architecture.md):
// redeem, store, set ONE push URL, pushgate::<gate URL>, and write no
// credential.* key. What a push does with that URL is the transport's tests
// and the end-to-end push test; these pin what connect itself writes, sends
// and prints.

const connectSecret = "pgconnect-0a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7"

// fakeGate is the Pushgate redemption route.
type fakeGate struct {
	srv       *httptest.Server
	mu        sync.Mutex
	requests  int
	redeemed  map[string]string
	secret    string
	delivery  bool
	repoID    string
	pushOwner string
	tenantID  string
}

func newFakeGate(t *testing.T) *fakeGate {
	t.Helper()
	g := &fakeGate{secret: connectSecret, repoID: "9001", pushOwner: "acme"}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.requests++
		if r.Method != http.MethodPost || r.URL.Path != "/gh/acme/api/agent-setup/redeem" ||
			r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&g.redeemed)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"credential": g.secret, "credential_id": "cred-1", "connection_id": "github.com/acme/api",
			"repository_id": g.repoID, "push_url": g.srv.URL + "/gh/" + g.pushOwner + "/api.git", "delivery": g.delivery,
			"tenant_id": g.tenantID,
		})
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *fakeGate) link() string {
	return g.srv.URL + "/gh/acme/api/agent-setup/prompt.md?agent=cred-1&setup=setup-token-1"
}

func (g *fakeGate) count() int { g.mu.Lock(); defer g.mu.Unlock(); return g.requests }

func (g *fakeGate) repoURL() string { return g.srv.URL + "/gh/acme/api.git" }

// connectEnv isolates every git config scope and records every git argv
// connect runs.
type connectEnv struct {
	repo, stateDir string
	gate           *fakeGate
	argv           *[][]string
}

func setupConnect(t *testing.T) *connectEnv {
	t.Helper()
	if runtime.GOOS == goosWindows {
		t.Skip("connect refuses on Windows until git-remote-pushgate is measured there (#11537)")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	e := &connectEnv{gate: newFakeGate(t), argv: &[][]string{}}
	e.stateDir = helperStateDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "xdg"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(home, ".gitconfig"))
	repo, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	e.repo = filepath.Join(repo, "api")
	gitIn(t, "", "init", "-q", e.repo)
	gitIn(t, e.repo, "remote", "add", "origin", "https://github.com/acme/api.git")
	t.Chdir(e.repo)

	origDiscover, origClient, origLook, origGit, origAgent := discoverPushgateOrigin, pushgateConnectHTTPClient, lookPathTransport, runConnectGit, lookupEnrolledAgent
	t.Cleanup(func() {
		discoverPushgateOrigin, pushgateConnectHTTPClient, lookPathTransport, runConnectGit, lookupEnrolledAgent = origDiscover, origClient, origLook, origGit, origAgent
	})
	discoverPushgateOrigin = func(string) (string, error) { return e.gate.srv.URL, nil }
	client := *e.gate.srv.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	pushgateConnectHTTPClient = &client
	lookPathTransport = func() (string, error) { return "/usr/local/bin/git-remote-pushgate", nil }
	lookupEnrolledAgent = func(string) (*auth.AgentCredential, error) { return nil, nil }
	runConnectGit = func(ctx context.Context, args ...string) (string, error) {
		*e.argv = append(*e.argv, append([]string(nil), args...))
		return origGit(ctx, args...)
	}
	return e
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	out, err := exec.Command("git", args...).CombinedOutput() //nolint:gosec // G204: test-controlled arguments
	require.NoError(t, err, "git %v: %s", args, out)
	return strings.TrimSpace(string(out))
}

// runConnect runs the cobra command and returns everything it printed.
func runConnect(t *testing.T, link string) (string, error) {
	t.Helper()
	cmd := pushgateConnectCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs([]string{"--platform-url", "https://platform.example", link})
	err := cmd.Execute()
	if err != nil {
		out.WriteString(err.Error())
	}
	return out.String(), err
}

func storedCredential(t *testing.T, repoURL string) *auth.PushgateCredential {
	t.Helper()
	key, err := auth.PushgateCredentialKeyFromURL(repoURL)
	require.NoError(t, err)
	rec, err := auth.LookupPushgateCredential(key)
	require.NoError(t, err)
	return rec
}

// requireNowhereOnDisk walks dir and fails if any file holds secret.
func requireNowhereOnDisk(t *testing.T, dir, secret string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p) //nolint:gosec // G304: test walks its own temp dir
		if rerr == nil {
			require.NotContains(t, string(b), secret, "credential found in %s", p)
		}
		return nil
	}))
}

func TestPushgateConnectSetsOnePushURLAndNoCredentialConfig(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	target := "pushgate::" + e.gate.repoURL()

	require.Equal(t, target, gitIn(t, e.repo, "remote", "get-url", "--push", "--all", pushgateRemoteName))
	require.Equal(t, "https://github.com/acme/api.git", gitIn(t, e.repo, "remote", "get-url", "--push", "--all", "origin"),
		"without delivery origin is left alone")
	_, err = exec.Command("git", "-C", e.repo, "config", "--get-regexp", "^credential").Output() //nolint:gosec // G204: test
	require.Error(t, err, "connect writes no credential.* key")

	// The credential is in the store, owner-only, and nowhere else.
	require.NotContains(t, out, connectSecret)
	for _, args := range *e.argv {
		require.NotContains(t, strings.Join(args, " "), connectSecret, "credential in git argv")
	}
	requireNowhereOnDisk(t, e.repo, connectSecret)
	info, err := os.Stat(filepath.Join(e.stateDir, "pushgate-credentials.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	rec := storedCredential(t, e.gate.repoURL())
	require.NotNil(t, rec)
	require.Equal(t, connectSecret, rec.Password)
	require.Equal(t, "9001", rec.RepositoryID)
	require.Equal(t, map[string]string{"agent": "cred-1", "setup": "setup-token-1"}, e.gate.redeemed)
	require.Contains(t, out, "git push pushgate -> "+target)
	require.NotContains(t, out, "does not go only", "nothing to report on a clean clone")
	require.NotContains(t, out, "carries a credential")
	require.Contains(t, out, "stored in "+filepath.Join(e.stateDir, "pushgate-credentials.json"))
}

// "-" reads the setup link from stdin, so a caller that holds it (a fleet run
// relaying it over ssh's stdin) never puts a single-use capability in any
// process's argv, where another local user could read it and redeem it first.
// Only the first line counts; an empty one is refused before anything is sent.
func TestPushgateConnectReadsTheLinkFromStdin(t *testing.T) {
	e := setupConnect(t)
	cmd := pushgateConnectCmd()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(e.gate.link() + "\r\nignored second line\n"))
	cmd.SetArgs([]string{"--platform-url", "https://platform.example", "-"})
	require.NoError(t, cmd.Execute(), out.String())
	require.NotNil(t, storedCredential(t, e.gate.repoURL()))
	require.Equal(t, map[string]string{"agent": "cred-1", "setup": "setup-token-1"}, e.gate.redeemed)

	for _, in := range []string{"", "\n", "   \n"} {
		e := setupConnect(t)
		cmd := pushgateConnectCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetIn(strings.NewReader(in))
		cmd.SetArgs([]string{"--platform-url", "https://platform.example", "-"})
		require.Error(t, cmd.Execute(), "an empty stdin %q was accepted", in)
		require.Empty(t, e.gate.redeemed, "a link was redeemed from empty stdin %q", in)
	}
}

// With delivery, every push URL origin had is replaced by the one gate URL,
// and its fetch URL stays on GitHub. An old userinfo push URL is gone from
// origin; one left on another remote is reported by its key, never its text.
func TestPushgateConnectWithDeliveryReplacesEveryOriginPushURL(t *testing.T) {
	e := setupConnect(t)
	e.gate.delivery = true
	old := "pgold-11112222333344445555666677778888"
	withCred := strings.Replace(e.gate.repoURL(), "http://", "http://pushgate:"+old+"@", 1)
	gitIn(t, e.repo, "config", "--add", "remote.origin.pushurl", withCred)
	gitIn(t, e.repo, "config", "--add", "remote.origin.pushurl", "https://github.com/acme/api.git")
	gitIn(t, e.repo, "remote", "add", "legacy", withCred)

	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	require.Equal(t, "pushgate::"+e.gate.repoURL(), gitIn(t, e.repo, "remote", "get-url", "--push", "--all", "origin"))
	require.Equal(t, "https://github.com/acme/api.git", gitIn(t, e.repo, "remote", "get-url", "origin"))
	require.Contains(t, out, "git push origin -> pushgate::")
	require.Contains(t, out, "Note: remote.legacy.url carries a credential in its URL;")
	require.NotContains(t, out, old, "the old credential is never printed")
}

// Routing is reported, not promised (design decision 3): connect replaces only
// the push URLs in this clone's own config, so a push URL any other scope adds
// (global, included, worktree) is named, by remote and never by its text, and
// connect still succeeds.
func TestPushgateConnectReportsAPushURLItDidNotSet(t *testing.T) {
	direct := "https://github.com/acme/api.git"
	for name, plant := range map[string]func(e *connectEnv){
		"global": func(e *connectEnv) {
			gitIn(t, "", "config", "--global", "remote.origin.pushurl", direct)
		},
		"included": func(e *connectEnv) {
			inc := filepath.Join(t.TempDir(), "inc.gitconfig")
			gitIn(t, "", "config", "--file", inc, "remote.origin.pushurl", direct)
			gitIn(t, e.repo, "config", "include.path", inc)
		},
		"worktree": func(e *connectEnv) {
			gitIn(t, e.repo, "config", "extensions.worktreeConfig", "true")
			gitIn(t, e.repo, "config", "--worktree", "remote.origin.pushurl", direct)
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := setupConnect(t)
			e.gate.delivery = true
			plant(e)
			out, err := runConnect(t, e.gate.link())
			require.NoError(t, err, out)
			require.Contains(t, out, "Note: from this worktree `git push origin` does not go only to pushgate::"+e.gate.repoURL())
			require.Contains(t, out, "`git remote get-url --push --all origin` lists where it goes")
			require.NotContains(t, out, "github.com", "the report names no URL git returned")
		})
	}
}

// connect prints no URL text git returned, so no value can carry its
// credential into the output: not one net/url refuses (a bad escape), and not
// one holding a newline that would split a line-based read before the '@'
// (#13277 review rounds 1 and 2). Both are still found and reported by key.
func TestPushgateConnectNeverPrintsAConfiguredURL(t *testing.T) {
	e := setupConnect(t)
	const secret = "pgunparsed-0a1b2c3d4e5f6071"
	host := strings.TrimPrefix(e.gate.srv.URL, "http://")
	badEscape := "https://pushgate:" + secret + "@" + host + "/gh/acme/api.git%ZZ"
	split := "https://pushgate:" + secret + "\n@" + host + "/gh/acme/api.git"
	gitIn(t, e.repo, "remote", "add", "pushgate", "https://example.invalid/x.git")
	gitIn(t, e.repo, "config", "extensions.worktreeConfig", "true")
	gitIn(t, e.repo, "config", "--worktree", "--add", "remote.pushgate.pushurl", badEscape)
	gitIn(t, e.repo, "config", "--worktree", "--add", "remote.pushgate.pushurl", split)
	gitIn(t, e.repo, "config", "remote.legacy.url", badEscape)
	gitIn(t, e.repo, "config", "remote.split.url", split)

	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	require.NotContains(t, out, secret)
	require.NotContains(t, out, "@", "no URL text from git reaches the output")
	require.Contains(t, out, "does not go only to")
	require.Contains(t, out, "Note: remote.legacy.url carries a credential in its URL;")
	require.Contains(t, out, "Note: remote.split.url carries a credential in its URL;")
}

func TestGateURLWithUserinfoCountsWhatItCannotParse(t *testing.T) {
	trusted, err := parseTrustedPushgateOrigin("https://pushgate.dev")
	require.NoError(t, err)
	for raw, want := range map[string]bool{
		"https://u:s3cret@pushgate.dev/gh/a/b.git":           true,
		"pushgate::https://u:s3cret@pushgate.dev/gh/a/b.git": true,
		"https://u:s3cret@github.com/a/b.git":                false,
		"https://pushgate.dev/gh/a/b.git":                    false,
		"https://u:s3cret@pushgate.dev/gh/a/b.git%ZZ":        true,
		"https://u:s3cret\n@pushgate.dev/gh/a/b.git":         true,
		"https://u:s3cret@github.com/a/b.git%ZZ":             true,
		"https://pushgate.dev/gh/a/b.git%ZZ":                 false,
	} {
		require.Equal(t, want, gateURLWithUserinfo(raw, trusted), raw)
	}
}

func TestPushgateConnectSendsNothingForALinkOnAnotherOrigin(t *testing.T) {
	e := setupConnect(t)
	for _, link := range []string{
		strings.Replace(e.gate.link(), "127.0.0.1", "localhost", 1),
		e.gate.srv.URL + "/gh/acme/api/agent-setup/prompt.md?agent=a",
	} {
		_, err := runConnect(t, link)
		require.Error(t, err, link)
	}
	require.Zero(t, e.gate.count(), "a refused link must cost zero requests")
}

// Everything connect can check without the credential is checked before the
// single-use link is spent.
func TestPushgateConnectSpendsNoLinkWhenItCannotFinish(t *testing.T) {
	t.Run("no git-remote-pushgate on PATH", func(t *testing.T) {
		e := setupConnect(t)
		lookPathTransport = func() (string, error) { return "", exec.ErrNotFound }
		out, err := runConnect(t, e.gate.link())
		require.Error(t, err)
		require.Contains(t, out, "git-remote-pushgate is not on PATH")
		require.Zero(t, e.gate.count())
	})
	t.Run("a store others can read", func(t *testing.T) {
		e := setupConnect(t)
		path := filepath.Join(e.stateDir, "pushgate-credentials.json")
		require.NoError(t, os.WriteFile(path, []byte(`{"credentials":{}}`), 0o644)) //nolint:gosec // G306: the unsafe mode is the test
		require.NoError(t, os.Chmod(path, 0o644))                                   //nolint:gosec // G302: as above
		_, err := runConnect(t, e.gate.link())
		require.Error(t, err)
		require.Zero(t, e.gate.count())
	})
	t.Run("a state directory that takes no new files", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root writes through directory permissions")
		}
		e := setupConnect(t)
		// An isolated CILOCK_STATE_DIR must be 0700 already, so the default
		// store under the user config directory is the one that can be read-only.
		prev, had := os.LookupEnv("CILOCK_STATE_DIR")
		require.NoError(t, os.Unsetenv("CILOCK_STATE_DIR"))
		t.Cleanup(func() {
			if had {
				_ = os.Setenv("CILOCK_STATE_DIR", prev)
			}
		})
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(home, "config"))
		base, err := os.UserConfigDir()
		require.NoError(t, err)
		dir := filepath.Join(base, "cilock")
		require.NoError(t, os.MkdirAll(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o500))       //nolint:gosec // G302: the read-only mode is the test
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) }) //nolint:gosec // G302: restore so the temp dir can be removed
		out, err := runConnect(t, e.gate.link())
		require.Error(t, err)
		require.Contains(t, out, "does not accept new files")
		require.Zero(t, e.gate.count(), "a save that would fail costs no redemption")
	})
	t.Run("not a git checkout", func(t *testing.T) {
		e := setupConnect(t)
		t.Chdir(t.TempDir())
		_, err := runConnect(t, e.gate.link())
		require.Error(t, err)
		require.Zero(t, e.gate.count())
	})
}

// A failed config write after the redemption keeps the credential (nothing
// releases it but the transport, for this URL) and names the one command.
func TestPushgateConnectKeepsTheCredentialWhenTheConfigWriteFails(t *testing.T) {
	e := setupConnect(t)
	e.gate.delivery = true
	orig := runConnectGit
	runConnectGit = func(ctx context.Context, args ...string) (string, error) {
		if len(args) > 0 && args[0] == "config" && strings.Contains(strings.Join(args, " "), "pushurl") {
			return "", errors.New("config is locked")
		}
		return orig(ctx, args...)
	}
	out, err := runConnect(t, e.gate.link())
	require.Error(t, err)
	require.Contains(t, out, "run `git config --local --replace-all remote.origin.pushurl pushgate::"+e.gate.repoURL()+"`")
	require.NotContains(t, out, connectSecret)
	require.NotNil(t, storedCredential(t, e.gate.repoURL()), "the credential stays stored")
}

// Connecting again replaces the record: there is no helper chain in config to
// keep an old credential out of reach of.
func TestPushgateConnectAgainReplacesTheCredential(t *testing.T) {
	e := setupConnect(t)
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	e.gate.secret = "pgconnect-rotated-ffeeddccbbaa99887766554433221100"
	out, err = runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	require.Equal(t, e.gate.secret, storedCredential(t, e.gate.repoURL()).Password)
	require.Equal(t, "pushgate::"+e.gate.repoURL(), gitIn(t, e.repo, "remote", "get-url", "--push", "--all", pushgateRemoteName))
}

func TestPushgateConnectRefusesARepositoryOutsideTheEnrolledScope(t *testing.T) {
	e := setupConnect(t)
	lookupEnrolledAgent = func(string) (*auth.AgentCredential, error) {
		return &auth.AgentCredential{Scope: &auth.AgentScope{Mode: auth.AgentScopeListed,
			Repositories: []auth.ScopedRepository{{ID: "1234"}}}}, nil
	}
	before, err := os.ReadFile(filepath.Join(e.repo, ".git", "config"))
	require.NoError(t, err)
	out, err := runConnect(t, e.gate.link())
	require.Error(t, err)
	require.Contains(t, out, "scope does not include repository 9001")
	after, err := os.ReadFile(filepath.Join(e.repo, ".git", "config"))
	require.NoError(t, err)
	require.Equal(t, before, after, "nothing may be configured")
	require.Nil(t, storedCredential(t, e.gate.repoURL()), "nothing may be stored")
}

// A push URL for another repository is refused before anything is stored; one
// that differs only in case is the same GitHub repository.
func TestPushgateConnectValidatesTheRedemption(t *testing.T) {
	e := setupConnect(t)
	e.gate.pushOwner = "other"
	_, err := runConnect(t, e.gate.link())
	require.Error(t, err)
	_, err = os.Stat(filepath.Join(e.stateDir, "pushgate-credentials.json"))
	require.True(t, os.IsNotExist(err), "nothing may be stored")

	e.gate.pushOwner = "Acme"
	out, err := runConnect(t, e.gate.link())
	require.NoError(t, err, out)
	require.Equal(t, "pushgate::"+e.gate.srv.URL+"/gh/Acme/api.git", gitIn(t, e.repo, "remote", "get-url", "--push", pushgateRemoteName))
}
