// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// `git-remote-pushgate` is git's remote helper for a `pushgate::<url>` push
// URL (docs/design/pushgate-connect-architecture.md, option O2). git starts it
// as `git-remote-pushgate <remote> <url>` for every push to that URL. It:
//
//  1. refuses unless cilock's store holds a Pushgate credential for exactly
//     <url>, so the credential is bound to the URL git resolved, after any
//     insteadOf rewrite;
//  2. appends to GIT_CONFIG_PARAMETERS, after whatever is there, an empty
//     credential.helper (git's reset), cilock's own helper, and
//     credential.useHttpPath=true. git reads GIT_CONFIG_PARAMETERS after every
//     config file, include and GIT_CONFIG_COUNT entry, and its last entries
//     after everything else (config.c, do_git_config_sequence and
//     git_config_from_parameters), so these three leave a helper list of
//     exactly cilock's helper, asked with the path, in this push's process,
//     whatever any file, onbranch: include, worktree config or -c said;
//  3. replaces itself with `git remote-<scheme> <remote> <url>`: every
//     capability is git's own http transport.
//
// It is the cilock binary, dispatched on its own name (a link named
// git-remote-pushgate on PATH), and it writes nothing to stdout: that is the
// remote-helper protocol stream, and git remote-https owns it after the exec.

const (
	pushgateTransportName = "git-remote-pushgate"
	// pushgateURLPrefix is the transport prefix git strips before starting
	// the helper; `git remote get-url` reports the URL with it.
	pushgateURLPrefix = "pushgate::"
	// gitConfigParametersEnv carries git's command-scope config (-c), which git
	// reads last.
	gitConfigParametersEnv = "GIT_CONFIG_PARAMETERS"
	// gitProgram is the git executable, found on PATH.
	gitProgram = "git"
)

var (
	// pushgateTransportExecutable names the binary the pinned helper runs: the
	// file the running executable resolves to. os.Executable alone can report
	// the path git started (macOS does), which is the git-remote-pushgate
	// link, and that name runs the transport, not the helper.
	pushgateTransportExecutable = func() (string, error) {
		p, err := os.Executable()
		if err != nil {
			return "", err
		}
		return filepath.EvalSymlinks(p)
	}
	// pushgateTransportExec replaces this process with git's own transport.
	// It returns only on failure.
	pushgateTransportExec = execGitRemoteHelper
)

// IsPushgateTransportInvocation reports whether cilock was started under the
// transport's name, which is how git starts a remote helper.
func IsPushgateTransportInvocation(argv0 string) bool {
	name := strings.ToLower(filepath.Base(argv0))
	return strings.TrimSuffix(name, ".exe") == pushgateTransportName
}

// RunPushgateTransport runs the transport for git's arguments (<remote> <url>)
// and returns an exit code only when it refuses or the exec fails.
func RunPushgateTransport(args []string, stderr io.Writer) int {
	argv, env, err := planPushgateTransport(args, os.Environ())
	if err == nil {
		err = pushgateTransportExec(argv, env)
	}
	_, _ = fmt.Fprintln(stderr, pushgateTransportName+": "+err.Error())
	return 128
}

// planPushgateTransport returns the argv and environment of the git transport
// this push hands off to, or why it refuses. Nothing reaches the network
// before it returns.
func planPushgateTransport(args, environ []string) (argv, env []string, err error) {
	if len(args) != 2 {
		return nil, nil, errors.New("git starts this as `git-remote-pushgate <remote> <url>`; push to a pushgate::https://… URL instead of running it")
	}
	raw := args[1]
	key, err := auth.PushgateCredentialKeyFromURL(raw)
	if err != nil {
		return nil, nil, errors.New("the push URL is not a Pushgate repository URL (pushgate::https://<gate>/gh/<owner>/<repo>.git); nothing was sent")
	}
	stored, err := auth.LookupPushgateCredential(key)
	if err != nil {
		return nil, nil, fmt.Errorf("could not read the Pushgate credential store: %w; nothing was sent", err)
	}
	if stored == nil {
		return nil, nil, fmt.Errorf("no Pushgate credential is stored for %s, so this push is not sent there; run `cilock pushgate connect` with a setup link for this repository, or fix the push URL", key)
	}
	pin, err := pushgateCredentialPin()
	if err != nil {
		return nil, nil, err
	}
	scheme, _, _ := strings.Cut(key, "://") // the key's scheme is lowercase http or https
	return []string{gitProgram, "remote-" + scheme, args[0], raw}, appendGitConfigParameters(environ, pin), nil
}

// pushgateCredentialPin is the command-scope config that leaves cilock's helper
// as the only one, asked with the path: the reset, the helper, useHttpPath.
func pushgateCredentialPin() ([]string, error) {
	exe, err := pushgateTransportExecutable()
	if err != nil {
		return nil, errors.New("could not resolve cilock's own path for the credential helper; nothing was sent")
	}
	if strings.ContainsAny(exe, "'\n\r\x00") {
		return nil, errors.New("cilock's path contains a quote or control character and cannot be named in a credential helper; nothing was sent")
	}
	if IsPushgateTransportInvocation(exe) {
		// A copy or hard link under the transport's name would start the
		// transport again instead of answering as the helper.
		return nil, fmt.Errorf("%s is not a symbolic link to cilock, so it cannot name cilock as the credential helper; reinstall cilock (the installer links it); nothing was sent", exe)
	}
	helper := "!'" + filepath.ToSlash(exe) + "' pushgate credential"
	return []string{
		gitConfigParameter("credential.helper", ""),
		gitConfigParameter("credential.helper", helper),
		gitConfigParameter("credential.useHttpPath", "true"),
	}, nil
}

// gitConfigParameter is one GIT_CONFIG_PARAMETERS entry in git's own
// 'key'='value' form (git 2.31+), each side shell-single-quoted as git's
// sq_quote writes it. The older 'key=value' form cannot carry an empty value:
// git reads it as a valueless key, which credential.helper rejects.
func gitConfigParameter(key, value string) string {
	return sqQuote(key) + "=" + sqQuote(value)
}

func sqQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// appendGitConfigParameters returns environ with entries appended to the END
// of GIT_CONFIG_PARAMETERS, keeping what the push already carries (its -c):
// git applies those in order, so ours are the last config it reads.
func appendGitConfigParameters(environ, entries []string) []string {
	prefix := gitConfigParametersEnv + "="
	var existing string
	seen := false
	env := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			if !seen { // getenv reads the first; a duplicate is dropped
				existing, seen = strings.TrimPrefix(kv, prefix), true
			}
			continue
		}
		env = append(env, kv)
	}
	value := strings.Join(entries, " ")
	if strings.TrimSpace(existing) != "" {
		value = existing + " " + value
	}
	return append(env, prefix+value)
}

// stripPushgateTransport returns a push URL without the pushgate:: prefix.
func stripPushgateTransport(raw string) string {
	rest, _ := strings.CutPrefix(strings.TrimSpace(raw), pushgateURLPrefix)
	return rest
}
