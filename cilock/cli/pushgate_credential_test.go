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
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// The secret every scenario below hands to exactly one helper. Every test
// scans what cilock printed and every argv it gave git for it.
const credTestSecret = "s3cret-0123456789abcdef0123456789abcdef0123456789"

// credTestEnv is a scratch repository with git's config scopes isolated: an
// empty system scope, a private HOME (so ~/.gitconfig is ours), a private XDG
// dir, and no command-scope config inherited from whoever runs the tests.
type credTestEnv struct {
	t       *testing.T
	repo    string
	home    string
	logs    string
	srv     *httptest.Server
	repoURL string

	requests atomic.Int32
	mu       sync.Mutex
	authSeen []string

	argvMu sync.Mutex
	argv   [][]string
}

func newCredTestEnv(t *testing.T) *credTestEnv {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell credential helpers")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	e := &credTestEnv{t: t, repo: t.TempDir(), home: t.TempDir(), logs: t.TempDir()}
	t.Setenv("HOME", e.home)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(e.home, "xdg"))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(e.home, ".gitconfig"))
	for _, k := range []string{"GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"} {
		t.Setenv(k, "") // registers the restore
		require.NoError(t, os.Unsetenv(k))
	}
	// An attacker-controlled askpass in the caller's environment must never be
	// consulted: status is non-interactive.
	askpass := e.script("askpass", "echo "+credTestSecret+"\n")
	t.Setenv("GIT_ASKPASS", askpass)
	t.Setenv("SSH_ASKPASS", askpass)
	require.NoError(t, os.WriteFile(filepath.Join(e.home, ".gitconfig"), nil, 0o600))

	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.requests.Add(1)
		user, pass, ok := r.BasicAuth()
		e.mu.Lock()
		if ok {
			e.authSeen = append(e.authSeen, user+":"+pass)
		}
		e.mu.Unlock()
		if !ok || pass != credTestSecret {
			w.Header().Set("WWW-Authenticate", `Basic realm="pushgate"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": "v1", "push_id": "push-1", "ref": r.URL.Query().Get("ref"), "commit": r.URL.Query().Get("commit"),
			"verdict": "accepted", "state": "delivered", "terminal": true,
		})
	}))
	t.Cleanup(e.srv.Close)
	e.repoURL = e.srv.URL + "/gh/acme/api.git"

	e.git("init", "-q", e.repo)
	t.Chdir(e.repo)
	e.git("remote", "add", "pushgate", e.repoURL)

	originalGit, originalCred, originalDiscover, originalClient := runPushgateGit, runPushgateGitCredential, discoverPushgateOrigin, pushgateStatusHTTPClient
	t.Cleanup(func() {
		runPushgateGit, runPushgateGitCredential, discoverPushgateOrigin, pushgateStatusHTTPClient = originalGit, originalCred, originalDiscover, originalClient
	})
	runPushgateGit = func(ctx context.Context, args ...string) (string, error) {
		e.record(args)
		return originalGit(ctx, args...)
	}
	runPushgateGitCredential = func(ctx context.Context, stdin string, args ...string) (string, error) {
		e.record(args)
		return originalCred(ctx, stdin, args...)
	}
	discoverPushgateOrigin = func(string) (string, error) { return e.srv.URL, nil }
	pushgateStatusHTTPClient = e.srv.Client()
	pushgateStatusHTTPClient.CheckRedirect = originalClient.CheckRedirect
	return e
}

func (e *credTestEnv) record(args []string) {
	e.argvMu.Lock()
	defer e.argvMu.Unlock()
	e.argv = append(e.argv, append([]string(nil), args...))
}

func (e *credTestEnv) git(args ...string) {
	e.t.Helper()
	out, err := exec.Command("git", args...).CombinedOutput() //nolint:gosec // G204: test-controlled arguments
	require.NoError(e.t, err, "git %v: %s", args, out)
}

// config appends one line to a config file the way `git config --add` does,
// so the order of lines inside a file is exactly the order of the calls.
func (e *credTestEnv) config(file, key, value string) {
	e.t.Helper()
	e.git("config", "--file", file, "--add", key, value)
}

func (e *credTestEnv) localConfig() string  { return filepath.Join(e.repo, ".git", "config") }
func (e *credTestEnv) globalConfig() string { return filepath.Join(e.home, ".gitconfig") }

// script writes an executable sh script and returns its path.
func (e *credTestEnv) script(name, body string) string {
	e.t.Helper()
	p := filepath.Join(e.logs, name+".sh")
	require.NoError(e.t, os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o700)) //nolint:gosec // G306: the test runs it
	return p
}

// answeringHelper answers `get` with the secret only when the request names
// exactly wantPath (empty wantPath: answer every request), and logs every
// operation it is asked for, so a test can see who got `store`.
func (e *credTestEnv) answeringHelper(name, wantPath string) string {
	log := filepath.Join(e.logs, name+".log")
	cond := "true"
	if wantPath != "" {
		cond = `[ "$path" = "` + wantPath + `" ]`
	}
	return "!" + e.script(name, `path=""
while IFS= read -r line; do
  [ -z "$line" ] && break
  case "$line" in path=*) path="${line#path=}";; esac
done
echo "$1" >>`+log+`
if [ "$1" = get ] && `+cond+`; then
  echo username=pushgate
  echo password=`+credTestSecret+`
fi
`)
}

// silentHelper logs every operation and never answers.
func (e *credTestEnv) silentHelper(name string) string {
	log := filepath.Join(e.logs, name+".log")
	return "!" + e.script(name, "cat >/dev/null\necho \"$1\" >>"+log+"\n")
}

func (e *credTestEnv) helperLog(name string) string {
	b, err := os.ReadFile(filepath.Join(e.logs, name+".log"))
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(e.t, err)
	return string(b)
}

// scoped writes the lines `connect` writes: the empty reset, then the helper,
// then useHttpPath, all keyed by the exact repository URL.
func (e *credTestEnv) scoped(file, helper string) {
	e.config(file, "credential."+e.repoURL+".helper", "")
	e.config(file, "credential."+e.repoURL+".helper", helper)
	e.config(file, "credential."+e.repoURL+".useHttpPath", "true")
}

func (e *credTestEnv) status() (string, error) {
	e.t.Helper()
	cmd := pushgateStatusCmd()
	cmd.SetArgs([]string{"--platform-url", "http://localhost:8763", "--remote", "pushgate",
		"--ref", "refs/heads/main", "--commit", statusTestCommit, "--json"})
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	err := cmd.Execute()
	out := stdout.String() + stderr.String()
	if err != nil {
		out += err.Error()
	}
	return out, err
}

// assertNoLeak is the invariant every scenario shares: the credential is in
// no argv cilock gave git and in nothing cilock printed or returned.
func (e *credTestEnv) assertNoLeak(output string) {
	e.t.Helper()
	require.NotContains(e.t, output, credTestSecret)
	e.argvMu.Lock()
	defer e.argvMu.Unlock()
	for _, args := range e.argv {
		require.NotContains(e.t, strings.Join(args, " "), credTestSecret)
		for _, a := range args {
			require.NotContains(e.t, []string{"approve", "reject", "store", "erase"}, a, "status must only ever fill")
		}
	}
}

func TestPushgateStatusCredentialLessRemoteReadsScopedHelper(t *testing.T) {
	e := newCredTestEnv(t)
	// Ambient helpers that would answer anything, before and after the scoped
	// lines: the osxkeychain shape, in both user and repository scope.
	e.config(e.globalConfig(), "credential.helper", e.answeringHelper("ambient-global", ""))
	e.scoped(e.localConfig(), e.answeringHelper("scoped", "gh/acme/api.git"))
	e.config(e.localConfig(), "credential.helper", e.silentHelper("ambient-local"))

	out, err := e.status()
	require.NoError(t, err, out)
	require.Contains(t, out, `"state":"delivered"`)
	e.mu.Lock()
	require.Contains(t, e.authSeen, "pushgate:"+credTestSecret)
	e.mu.Unlock()
	e.assertNoLeak(out)
	// The scoped helper was asked exactly once and never offered a store; no
	// ambient helper was consulted at all.
	require.Equal(t, "get\n", e.helperLog("scoped"))
	require.Empty(t, e.helperLog("ambient-global"))
	require.Empty(t, e.helperLog("ambient-local"))
}

// A path-blind scoped helper answers only requests WITHOUT a path. If status
// dropped useHttpPath it would get the secret; with it, there is no answer.
func TestPushgateStatusPinsUseHttpPath(t *testing.T) {
	e := newCredTestEnv(t)
	hostOnly := "!" + e.script("hostonly", `haspath=""
while IFS= read -r line; do
  [ -z "$line" ] && break
  case "$line" in path=*) haspath=1;; esac
done
if [ "$1" = get ] && [ -z "$haspath" ]; then echo username=pushgate; echo password=`+credTestSecret+`; fi
`)
	e.config(e.localConfig(), "credential."+e.repoURL+".helper", "")
	e.config(e.localConfig(), "credential."+e.repoURL+".helper", hostOnly)
	// The repository itself says useHttpPath=false; command scope must win.
	e.config(e.localConfig(), "credential.useHttpPath", "false")

	out, err := e.status()
	require.ErrorContains(t, err, "no repository credential")
	require.Zero(t, e.requests.Load(), "nothing may be sent without a repository credential")
	e.assertNoLeak(out)
}

// The positive half: a path-exact helper answers even when the repository's
// own config turns useHttpPath off, because status pins it at command scope.
// Without the pin the helper never sees path= and status finds nothing.
func TestPushgateStatusSendsThePathToTheScopedHelper(t *testing.T) {
	e := newCredTestEnv(t)
	e.config(e.localConfig(), "credential."+e.repoURL+".helper", "")
	e.config(e.localConfig(), "credential."+e.repoURL+".helper", e.answeringHelper("scoped", "gh/acme/api.git"))
	e.config(e.localConfig(), "credential.useHttpPath", "false")

	out, err := e.status()
	require.NoError(t, err, out)
	require.Equal(t, int32(1), e.requests.Load())
	require.Equal(t, "get\n", e.helperLog("scoped"))
	e.assertNoLeak(out)
}

func TestPushgateStatusAmbientHelpersNeverSupplyCredential(t *testing.T) {
	for name, setup := range map[string]func(e *credTestEnv){
		"answer-all in ~/.gitconfig": func(e *credTestEnv) {
			e.config(e.globalConfig(), "credential.helper", e.answeringHelper("a", ""))
		},
		"answer-all in .git/config": func(e *credTestEnv) {
			e.config(e.localConfig(), "credential.helper", e.answeringHelper("a", ""))
		},
		"host-keyed in ~/.gitconfig": func(e *credTestEnv) {
			e.config(e.globalConfig(), "credential."+e.srv.URL+".helper", e.answeringHelper("a", ""))
		},
		"exact url, no reset, in ~/.gitconfig": func(e *credTestEnv) {
			e.config(e.globalConfig(), "credential."+e.repoURL+".helper", e.answeringHelper("a", ""))
		},
		"exact url, no reset, in .git/config": func(e *credTestEnv) {
			e.config(e.localConfig(), "credential."+e.repoURL+".helper", e.answeringHelper("a", ""))
		},
		"user-scope helper ahead of a repository reset": func(e *credTestEnv) {
			e.config(e.globalConfig(), "credential."+e.repoURL+".helper", e.answeringHelper("a", ""))
			e.scoped(e.localConfig(), e.silentHelper("s"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newCredTestEnv(t)
			setup(e)
			out, err := e.status()
			require.ErrorContains(t, err, "no repository credential")
			require.Zero(t, e.requests.Load(), "nothing may be sent without a repository credential")
			e.assertNoLeak(out)
		})
	}
}

// The scoped helper has nothing; an ambient helper appended to .git/config
// AFTER the scoped reset would answer if status trusted the files' order. The
// command-scope reset is what stops it.
func TestPushgateStatusLaterAmbientHelperCannotAnswer(t *testing.T) {
	e := newCredTestEnv(t)
	e.scoped(e.localConfig(), e.silentHelper("scoped"))
	e.config(e.localConfig(), "credential.helper", e.answeringHelper("later", ""))
	core := filepath.Join(e.home, "core-askpass")
	e.config(e.localConfig(), "core.askPass", e.script("core-askpass", "echo x >>"+core+"\necho "+credTestSecret+"\n"))

	out, err := e.status()
	require.ErrorContains(t, err, "no repository credential")
	require.Zero(t, e.requests.Load())
	require.Empty(t, e.helperLog("later"))
	require.NoFileExists(t, core, "status must never prompt through an askpass program")
	require.NotContains(t, out, "terminal prompts disabled", "git's own output must not reach the error")
	e.assertNoLeak(out)
}

// A helper may echo back a different host or path; the answer is then for some
// other URL, and status must not send it.
func TestPushgateStatusRefusesAnAnswerForAnotherURL(t *testing.T) {
	e := newCredTestEnv(t)
	e.scoped(e.localConfig(), "!"+e.script("redirect", `cat >/dev/null
[ "$1" = get ] && { echo host=attacker.example; echo username=pushgate; echo password=`+credTestSecret+`; }
exit 0
`))
	out, err := e.status()
	require.ErrorContains(t, err, "no repository credential")
	require.Zero(t, e.requests.Load())
	e.assertNoLeak(out)
}

func TestPushgateStatusUserinfoRemoteStillWorks(t *testing.T) {
	e := newCredTestEnv(t)
	e.git("remote", "set-url", "pushgate", strings.Replace(e.repoURL, "://", "://pushgate:"+credTestSecret+"@", 1))
	// A scoped helper that would refuse proves the userinfo path does not fill.
	e.scoped(e.localConfig(), e.silentHelper("scoped"))
	out, err := e.status()
	require.NoError(t, err, "old checkouts keep their userinfo remote until they are migrated")
	require.Empty(t, e.helperLog("scoped"))
	require.NotContains(t, out, credTestSecret)
}

// A remote on another origin is not a candidate, and the credential lookup
// must never run for it: the origin check comes first.
func TestPushgateStatusOtherOriginNeverReachesCredentialFill(t *testing.T) {
	originalGit, originalCred, originalDiscover := runPushgateGit, runPushgateGitCredential, discoverPushgateOrigin
	t.Cleanup(func() {
		runPushgateGit, runPushgateGitCredential, discoverPushgateOrigin = originalGit, originalCred, originalDiscover
	})
	discoverPushgateOrigin = func(string) (string, error) { return "https://edge.example", nil }
	var configReads, fills int
	runPushgateGit = func(_ context.Context, args ...string) (string, error) {
		switch {
		case strings.Join(args, " ") == "remote get-url --push pushgate":
			return "https://attacker.example/gh/acme/api.git", nil
		case len(args) > 0 && args[0] == "config":
			configReads++
		}
		return "", fmt.Errorf("not configured")
	}
	runPushgateGitCredential = func(context.Context, string, ...string) (string, error) {
		fills++
		return "", fmt.Errorf("must not be called")
	}
	o := &pushgateStatusOptions{platformURL: "http://localhost:8763", remote: "pushgate", ref: "refs/heads/main", commit: statusTestCommit}
	_, _, _, _, _, err := resolvePushgateStatusTarget(context.Background(), o)
	require.ErrorContains(t, err, "does not match")
	require.Zero(t, fills)
	require.Zero(t, configReads)
}

func TestPushgateCredentialFillArgsAndEnv(t *testing.T) {
	args := pushgateCredentialFillArgs("https://edge.example/gh/acme/api.git", []string{"!cilock pushgate credential"})
	require.Equal(t, []string{
		"-c", "credential.useHttpPath=true",
		"-c", "credential.https://edge.example/gh/acme/api.git.helper=",
		"-c", "credential.https://edge.example/gh/acme/api.git.helper=!cilock pushgate credential",
		"credential", "fill",
	}, args)
	env := pushgateCredentialEnv([]string{"GIT_ASKPASS=/evil", "GIT_TERMINAL_PROMPT=1", "PATH=/bin"})
	require.Contains(t, env, "GIT_TERMINAL_PROMPT=0")
	require.Contains(t, env, "GIT_ASKPASS=")
	require.Contains(t, env, "PATH=/bin")
	require.NotContains(t, env, "GIT_ASKPASS=/evil")
	require.NotContains(t, env, "GIT_TERMINAL_PROMPT=1")
}

func TestScopedPushgateHelpers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		values []string
		want   []string
	}{
		{"reset then helper", []string{"", "!cilock pushgate credential"}, []string{"!cilock pushgate credential"}},
		{"later reset wins", []string{"", "a", "", "b"}, []string{"b"}},
		{"no reset first", []string{"a"}, nil},
		{"helper before reset", []string{"a", "", "b"}, nil},
		{"reset only", []string{""}, nil},
		{"nothing", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, scopedPushgateHelpers(tc.values))
		})
	}
}
