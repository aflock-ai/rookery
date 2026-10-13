// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// #11944 option A: the helper answers git for exactly one repository URL, from
// a 0600 store, and leaks the credential nowhere else. Written from the side of
// somebody trying to get it out: another host, another path, a missing path, a
// store others can read, git's own store and erase, and every byte cilock
// writes to stderr.

const helperRepoURL = "https://pushgate.dev/gh/acme/api.git"
const helperSecret = "pgsecret-7f3a9c0b1d2e4f5a6b7c8d9e0f1a2b3c4d5e6f708192a3b4"

// helperStateDir points cilock at a private, canonical 0700 state directory.
func helperStateDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Chmod(dir, 0o700))
	t.Setenv("CILOCK_STATE_DIR", dir)
	return dir
}

func saveHelperCredential(t *testing.T, url, secret string) {
	t.Helper()
	require.NoError(t, auth.SavePushgateCredential(auth.PushgateCredential{
		Key: url, Username: "pushgate", Password: secret, RepositoryID: "9001", CredentialID: "cred-1",
	}))
}

// runHelper runs the cobra command the way git does and returns what it
// printed on each stream.
func runHelper(t *testing.T, op, request string) (stdout, stderr string) {
	t.Helper()
	cmd := pushgateCredentialCmd()
	var out, errw bytes.Buffer
	cmd.SetIn(strings.NewReader(request))
	cmd.SetOut(&out)
	cmd.SetErr(&errw)
	cmd.SetArgs([]string{op})
	require.NoError(t, cmd.Execute(), "the helper must never fail git")
	return out.String(), errw.String()
}

func TestPushgateCredentialGetAnswersOnlyTheExactRepository(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)

	out, errOut := runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\n\n")
	require.Equal(t, "username=pushgate\npassword="+helperSecret+"\n", out)
	require.Empty(t, errOut)

	// git's HTTP transport repeats its array keys on every request; the
	// helper must still answer. `git credential fill` sends none of them.
	out, _ = runHelper(t, "get", "capability[]=authtype\ncapability[]=state\nprotocol=https\nhost=pushgate.dev\n"+
		"path=gh/acme/api.git\nwwwauth[]=Basic realm=\"pushgate\"\nwwwauth[]=Bearer\n\n")
	require.Equal(t, "username=pushgate\npassword="+helperSecret+"\n", out)

	for name, req := range map[string]string{
		"github.com, same path":     "protocol=https\nhost=github.com\npath=gh/acme/api.git\n\n",
		"another host":              "protocol=https\nhost=evil.example\npath=gh/acme/api.git\n\n",
		"a lookalike host":          "protocol=https\nhost=pushgate.dev.evil.example\npath=gh/acme/api.git\n\n",
		"another repository":        "protocol=https\nhost=pushgate.dev\npath=gh/acme/other.git\n\n",
		"a path prefix":             "protocol=https\nhost=pushgate.dev\npath=gh/acme\n\n",
		"no path (useHttpPath off)": "protocol=https\nhost=pushgate.dev\n\n",
		"another port":              "protocol=https\nhost=pushgate.dev:8443\npath=gh/acme/api.git\n\n",
		"plain http":                "protocol=http\nhost=pushgate.dev\npath=gh/acme/api.git\n\n",
		"duplicate host key":        "protocol=https\nhost=evil.example\nhost=pushgate.dev\npath=gh/acme/api.git\n\n",
		"malformed line":            "protocol=https\nhost pushgate.dev\npath=gh/acme/api.git\n\n",
	} {
		out, errOut := runHelper(t, "get", req)
		require.Empty(t, out, "%s: the helper must answer nothing", name)
		require.NotContains(t, errOut, helperSecret, "%s: stderr must never carry the credential", name)
	}
}

// An IPv6 gate is the same repository whether git sends the default port or
// not: git's host is "[::1]" or "[::1]:443", the stored URL brackets it too.
func TestPushgateCredentialGetAnswersABracketedIPv6Host(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, "https://[::1]/gh/acme/api.git", helperSecret)
	saveHelperCredential(t, "https://[::1]:8443/gh/acme/other.git", helperSecret+"-8443")
	for _, host := range []string{"[::1]", "[::1]:443"} {
		out, _ := runHelper(t, "get", "protocol=https\nhost="+host+"\npath=gh/acme/api.git\n\n")
		require.Equal(t, "username=pushgate\npassword="+helperSecret+"\n", out, host)
	}
	out, _ := runHelper(t, "get", "protocol=https\nhost=[::1]:8443\npath=gh/acme/other.git\n\n")
	require.Equal(t, "username=pushgate\npassword="+helperSecret+"-8443\n", out)
	for _, host := range []string{"[::1]:8443", "[::2]", "::1", "[[::1]]"} {
		out, _ := runHelper(t, "get", "protocol=https\nhost="+host+"\npath=gh/acme/api.git\n\n")
		require.Empty(t, out, host)
	}
	_, err := auth.PushgateCredentialKey("https", "[::1]", "", "gh/acme/api.git")
	require.Error(t, err, "a bracketed host is an authority, not a host")
}

// A repository name may contain consecutive dots; only a traversal segment
// is refused.
func TestPushgateCredentialKeyAllowsDotsInANameButNotTraversal(t *testing.T) {
	_, err := auth.PushgateCredentialKey("https", "pushgate.dev", "", "gh/acme/api..v2.git")
	require.NoError(t, err)
	for _, p := range []string{"gh/acme/../api.git", "gh/./acme/api.git", "gh//acme/api.git", "gh/acme/.."} {
		_, err := auth.PushgateCredentialKey("https", "pushgate.dev", "", p)
		require.Error(t, err, p)
	}
}

// The explicit default port is the same repository: git sends host without
// a port for 443, and a URL may spell it out.
func TestPushgateCredentialGetTreatsTheDefaultPortAsTheSameRepository(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, "https://pushgate.dev:443/gh/acme/api.git", helperSecret)
	out, _ := runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\n\n")
	require.Contains(t, out, "password="+helperSecret)
}

func TestPushgateCredentialStoreAndEraseWriteNothing(t *testing.T) {
	dir := helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	path := filepath.Join(dir, "pushgate-credentials.json")
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	// git sends store after a successful push and erase after every 401. A
	// helper that obeyed either would let a server (or a transient failure)
	// rewrite or delete the only copy of the credential.
	for _, op := range []string{"store", "erase"} {
		out, errOut := runHelper(t, op,
			"protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\nusername=pushgate\npassword=attacker-chosen\n\n")
		require.Empty(t, out, op)
		require.Empty(t, errOut, op)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, after, "%s must not change the store", op)
	}
	out, _ := runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\n\n")
	require.Contains(t, out, "password="+helperSecret, "the credential must survive store and erase")
}

func TestPushgateCredentialRotationReplacesOnlyItsOwnRecord(t *testing.T) {
	helperStateDir(t)
	other := "https://pushgate.dev/gh/acme/web.git"
	saveHelperCredential(t, helperRepoURL, helperSecret)
	saveHelperCredential(t, other, "other-secret")
	saveHelperCredential(t, helperRepoURL, "rotated-secret")

	out, _ := runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\n\n")
	require.Equal(t, "username=pushgate\npassword=rotated-secret\n", out, "a second connect replaces the record")
	out, _ = runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/web.git\n\n")
	require.Contains(t, out, "password=other-secret", "another repository's record must survive")
}

func TestPushgateCredentialStoreIsWrittenOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no owner-only mode bits; the state directory's ACL is checked instead")
	}
	dir := helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	info, err := os.Stat(filepath.Join(dir, "pushgate-credentials.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
}

func TestPushgateCredentialRefusesAStoreOthersCanRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no owner-only mode bits; the state directory's ACL is checked instead")
	}
	dir := helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	path := filepath.Join(dir, "pushgate-credentials.json")
	for _, mode := range []os.FileMode{0o644, 0o640, 0o604} {
		require.NoError(t, os.Chmod(path, mode))
		out, errOut := runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\n\n")
		require.Empty(t, out, "mode %v: a store others can read must not answer", mode)
		require.Contains(t, errOut, "readable by others", "mode %v: say why", mode)
		require.NotContains(t, errOut, helperSecret)
		require.ErrorIs(t, auth.SavePushgateCredential(auth.PushgateCredential{
			Key: helperRepoURL, Password: "new"}), auth.ErrPushgateStoreUnsafe,
			"mode %v: writing into it must be refused too", mode)
	}
}

func TestPushgateCredentialRefusesASymlinkedStore(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := helperStateDir(t)
	elsewhere := filepath.Join(t.TempDir(), "planted.json")
	require.NoError(t, os.WriteFile(elsewhere,
		[]byte(`{"credentials":{"https://pushgate.dev:443/gh/acme/api.git":{"key":"https://pushgate.dev:443/gh/acme/api.git","username":"pushgate","password":"planted"}}}`), 0o600))
	require.NoError(t, os.Symlink(elsewhere, filepath.Join(dir, "pushgate-credentials.json")))
	out, _ := runHelper(t, "get", "protocol=https\nhost=pushgate.dev\npath=gh/acme/api.git\n\n")
	require.Empty(t, out, "a symlink is not the store cilock wrote")
}

func TestPushgateCredentialKeyRefusesNonRepositoryURLs(t *testing.T) {
	for _, raw := range []string{
		"https://pushgate:" + helperSecret + "@pushgate.dev/gh/acme/api.git",
		"https://pushgate.dev/gh/acme/api.git?x=1",
		"https://pushgate.dev/gh/acme/api.git#frag",
		"https://pushgate.dev/",
		"ssh://pushgate.dev/gh/acme/api.git",
		"https://pushgate.dev/gh/acme/../../etc.git",
	} {
		_, err := auth.PushgateCredentialKeyFromURL(raw)
		require.Error(t, err, raw)
	}
}

// realGit runs git with every config scope isolated and no prompting, so only
// what the test configures can answer.
func realGit(t *testing.T, home, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...) //nolint:gosec // G204: test-controlled arguments
	cmd.Env = append(os.Environ(),
		"HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, "xdg"),
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+filepath.Join(home, ".gitconfig"),
		"GIT_CONFIG_COUNT=0", "GIT_CONFIG_PARAMETERS=",
		"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=", "SSH_ASKPASS=",
		cliReexecEnv+"=1")
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	return string(out), err
}

// The helper behind real git, configured the way connect will configure it:
// scoped to the exact URL, behind the empty reset, with useHttpPath. The test
// binary stands in for cilock (TestMain, cliReexecEnv).
func TestPushgateCredentialHelperUnderRealGit(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the !-helper runs through Git for Windows' shell; covered by the Windows helper test (#11944 step 4, #11537)")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	home := t.TempDir()
	version, _ := realGit(t, home, "", "--version")
	t.Logf("git under test: %s", strings.TrimSpace(version))

	helper := "!'" + os.Args[0] + "' pushgate credential"
	key := "credential." + helperRepoURL + ".helper"
	scoped := []string{"-c", "credential.useHttpPath=true", "-c", key + "=", "-c", key + "=" + helper}

	out, err := realGit(t, home, "url="+helperRepoURL+"\n\n", append(scoped, "credential", "fill")...)
	require.NoError(t, err)
	require.Contains(t, out, "password="+helperSecret+"\n", "git must get the credential for the exact URL")

	// The same helper configured for EVERY URL (the shape an attacker or a
	// careless global config would give it) still answers nothing for another
	// host or another repository, so git fails rather than sending it there.
	global := []string{"-c", "credential.useHttpPath=true", "-c", "credential.helper=" + helper}
	for _, url := range []string{
		"https://github.com/gh/acme/api.git",
		"https://evil.example/gh/acme/api.git",
		"https://pushgate.dev/gh/acme/other.git",
	} {
		out, err := realGit(t, home, "url="+url+"\n\n", append(global, "credential", "fill")...)
		require.Error(t, err, "%s: git must find no credential", url)
		require.NotContains(t, out, helperSecret, url)
	}

	// git's own store and erase (approve after a push, reject after a 401)
	// reach the helper and must change nothing.
	path := filepath.Join(dir, "pushgate-credentials.json")
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	for _, op := range []string{"approve", "reject"} {
		_, err := realGit(t, home,
			"url="+helperRepoURL+"\nusername=pushgate\npassword=attacker-chosen\n\n", append(scoped, "credential", op)...)
		require.NoError(t, err, op)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, after, "git credential %s must not change the store", op)
	}
}

// Nothing the helper prints, on any path, carries the credential except the
// one get answer for the exact repository.
func TestPushgateCredentialNeverEchoesTheRequest(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	req := "protocol=https\nhost=pushgate.dev\npath=gh/acme/other.git\nusername=u\npassword=" + helperSecret + "\n\n"
	for _, op := range []string{"get", "store", "erase", "unknown-op"} {
		out, errOut := runHelper(t, op, req)
		require.NotContains(t, out, helperSecret, op)
		require.NotContains(t, errOut, helperSecret, op)
	}
}
