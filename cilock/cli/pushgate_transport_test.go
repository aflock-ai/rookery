// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// git-remote-pushgate (docs/design/pushgate-connect-architecture.md, O2):
// refuse a URL with no stored credential, and otherwise hand git's own http
// transport an environment whose LAST command-scope config is the reset,
// cilock's helper and useHttpPath. The push-level proof (planted helpers in
// every config place) is the end-to-end test; these pin each step.

func withTransportExecutable(t *testing.T, path string) {
	t.Helper()
	prev := pushgateTransportExecutable
	pushgateTransportExecutable = func() (string, error) { return path, nil }
	t.Cleanup(func() { pushgateTransportExecutable = prev })
}

func gitConfigParametersOf(env []string) (string, int) {
	var value string
	n := 0
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, gitConfigParametersEnv+"="); ok {
			value, n = v, n+1
		}
	}
	return value, n
}

func TestPushgateTransportIsDispatchedOnlyByItsOwnName(t *testing.T) {
	for argv0, want := range map[string]bool{
		"git-remote-pushgate":                   true,
		"/usr/local/bin/git-remote-pushgate":    true,
		"GIT-REMOTE-PUSHGATE.EXE":               true,
		"cilock":                                false,
		"/usr/local/bin/cilock":                 false,
		"git-remote-pushgate-old":               false,
		"/tmp/git-remote-pushgate/cilock":       false,
		"git-remote-https":                      false,
		"/home/u/bin/not-git-remote-pushgate":   false,
		"/home/u/bin/git-remote-pushgate.exe.x": false,
	} {
		require.Equal(t, want, IsPushgateTransportInvocation(argv0), argv0)
	}
}

func TestPushgateTransportRefusesBeforeAnythingIsSent(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	withTransportExecutable(t, "/opt/cilock/bin/cilock")

	cases := map[string][]string{
		"run by hand, no arguments":       nil,
		"only the remote":                 {"origin"},
		"an extra argument":               {"origin", helperRepoURL, "x"},
		"no credential for this repo":     {"origin", "https://pushgate.dev/gh/acme/other.git"},
		"another host, same path":         {"origin", "https://evil.example/gh/acme/api.git"},
		"rewritten to the github url":     {"origin", "https://github.com/acme/api.git"},
		"credential in the url":           {"origin", "https://pushgate:x@pushgate.dev/gh/acme/api.git"},
		"a query":                         {"origin", helperRepoURL + "?x=1"},
		"ssh":                             {"origin", "ssh://pushgate.dev/gh/acme/api.git"},
		"another transport prefix nested": {"origin", "ext::sh -c touch% /tmp/pwned"},
		"file":                            {"origin", "file:///gh/acme/api.git"},
	}
	for name, args := range cases {
		argv, env, err := planPushgateTransport(args, os.Environ())
		require.Error(t, err, name)
		require.Nil(t, argv, name)
		require.Nil(t, env, name)
		require.NotContains(t, err.Error(), helperSecret, name)
	}
}

func TestPushgateTransportRunReportsTheRefusalAndNeverExecs(t *testing.T) {
	helperStateDir(t)
	prev := pushgateTransportExec
	pushgateTransportExec = func(_, _ []string) error { t.Fatal("refused push must not exec git"); return nil }
	t.Cleanup(func() { pushgateTransportExec = prev })

	var stderr bytes.Buffer
	code := RunPushgateTransport([]string{"origin", helperRepoURL}, &stderr)
	require.Equal(t, 128, code)
	require.Contains(t, stderr.String(), "git-remote-pushgate: no Pushgate credential is stored for https://pushgate.dev:443/gh/acme/api.git")
}

func TestPushgateTransportHandsOffWithThePinLast(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	withTransportExecutable(t, "/opt/my tools/cilock")

	ambient := "'credential.helper'='!evil' 'credential.useHttpPath'='false'"
	environ := []string{"PATH=/usr/bin", gitConfigParametersEnv + "=" + ambient, "HOME=/h", gitConfigParametersEnv + "='ignored'='x'"}
	argv, env, err := planPushgateTransport([]string{"origin", helperRepoURL}, environ)
	require.NoError(t, err)
	require.Equal(t, []string{"git", "remote-https", "origin", helperRepoURL}, argv)
	require.Contains(t, env, "PATH=/usr/bin")
	require.Contains(t, env, "HOME=/h")

	params, n := gitConfigParametersOf(env)
	require.Equal(t, 1, n, "exactly one GIT_CONFIG_PARAMETERS reaches git")
	want := ambient + ` 'credential.helper'='' 'credential.helper'='!'\''/opt/my tools/cilock'\'' pushgate credential' 'credential.useHttpPath'='true'`
	require.Equal(t, want, params, "the push's own -c stays, and the pin comes after it")
	require.NotContains(t, strings.Join(env, "\n"), helperSecret, "the credential never enters the environment")

	// No command-scope config at all: the pin is the whole value.
	_, env, err = planPushgateTransport([]string{"pushgate", helperRepoURL}, []string{"PATH=/usr/bin"})
	require.NoError(t, err)
	params, _ = gitConfigParametersOf(env)
	require.True(t, strings.HasPrefix(params, "'credential.helper'='' "), params)

	// http, for a loopback gate, hands off to git's http transport.
	saveHelperCredential(t, "http://127.0.0.1:8080/gh/acme/api.git", helperSecret)
	argv, _, err = planPushgateTransport([]string{"origin", "http://127.0.0.1:8080/gh/acme/api.git"}, nil)
	require.NoError(t, err)
	require.Equal(t, "remote-http", argv[1])
}

func TestPushgateTransportRefusesAHelperPathItCannotQuote(t *testing.T) {
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	for _, exe := range []string{"/opt/it's/cilock", "/opt/a\nb/cilock"} {
		withTransportExecutable(t, exe)
		_, _, err := planPushgateTransport([]string{"origin", helperRepoURL}, nil)
		require.ErrorContains(t, err, "cannot be named in a credential helper", exe)
	}
	// A copy of cilock under the transport's name resolves to itself: naming
	// it as the helper would start the transport again.
	withTransportExecutable(t, "/usr/local/bin/git-remote-pushgate")
	_, _, err := planPushgateTransport([]string{"origin", helperRepoURL}, nil)
	require.ErrorContains(t, err, "is not a symbolic link to cilock")
	prev := pushgateTransportExecutable
	pushgateTransportExecutable = func() (string, error) { return "", errors.New("no /proc") }
	t.Cleanup(func() { pushgateTransportExecutable = prev })
	_, _, err = planPushgateTransport([]string{"origin", helperRepoURL}, nil)
	require.ErrorContains(t, err, "nothing was sent")
}

// git itself reads the pin the transport writes: the helper list it ends with
// is the reset followed by cilock's helper, and useHttpPath is true, after the
// push's own -c and GIT_CONFIG_COUNT entries.
func TestPushgateTransportPinIsWhatGitReadsLast(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	withTransportExecutable(t, "/opt/my tools/cilock")
	home := t.TempDir()

	environ := []string{
		"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, "xdg"), "GIT_CONFIG_NOSYSTEM=1",
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_COUNT=2",
		"GIT_CONFIG_KEY_0=credential.helper", "GIT_CONFIG_VALUE_0=!count-helper",
		"GIT_CONFIG_KEY_1=credential." + helperRepoURL + ".useHttpPath", "GIT_CONFIG_VALUE_1=false",
		gitConfigParametersEnv + "='credential.helper'='!dash-c-helper'",
	}
	_, env, err := planPushgateTransport([]string{"origin", helperRepoURL}, environ)
	require.NoError(t, err)

	read := func(args ...string) []string {
		cmd := exec.Command("git", args...) //nolint:gosec // G204: test-controlled arguments
		cmd.Env = env
		cmd.Dir = home
		out, err := cmd.Output()
		require.NoError(t, err, args)
		return strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
	}
	helpers := read("config", "--null", "--get-all", "credential.helper")
	require.Equal(t, []string{"!count-helper", "!dash-c-helper", "", "!'/opt/my tools/cilock' pushgate credential"}, helpers)
	require.Equal(t, []string{"true"}, read("config", "--null", "--get", "credential.useHttpPath"))
}

// A remote connect configured, pushgate::https://…, is the gate URL to status.
func TestPushgateStatusAcceptsTheTransportURL(t *testing.T) {
	r, err := parsePushgateRemote("pushgate::"+helperRepoURL, "https://pushgate.dev")
	require.NoError(t, err)
	require.Equal(t, helperRepoURL, r.repoURL)
	require.Empty(t, r.password)

	// status reads the stored credential directly: no git config names a helper.
	helperStateDir(t)
	saveHelperCredential(t, helperRepoURL, helperSecret)
	user, pass, err := readPushgateCredential(t.Context(), helperRepoURL)
	require.NoError(t, err)
	require.Equal(t, "pushgate", user)
	require.Equal(t, helperSecret, pass)

	_, err = parsePushgateRemote("pushgate::https://evil.example/gh/acme/api.git", "https://pushgate.dev")
	require.Error(t, err)
}
