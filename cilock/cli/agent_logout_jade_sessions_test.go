// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build unix

// jade:ring local

package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
	"github.com/stretchr/testify/require"
)

// isolatedJadeSessions points the user cache directory into a fresh HOME and
// plants one cached jade AWS session there, the file `jade agent aws` writes
// for credential_process. It never resolves the machine's real cache: HOME and
// XDG_CACHE_HOME both move, and the resolved path is asserted to sit inside
// the temp HOME before anything is written or removed.
func isolatedJadeSessions(t *testing.T) (sessions, file string) {
	t.Helper()
	isolateAgentConfig(t)
	home := os.Getenv("HOME")
	t.Setenv("XDG_CACHE_HOME", filepath.Join(home, ".cache"))
	cache, err := os.UserCacheDir()
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(cache, home+string(filepath.Separator)), "user cache dir %s escaped the temp HOME %s", cache, home)
	sessions = filepath.Join(cache, "jade", "aws", "sessions")
	require.NoError(t, os.MkdirAll(sessions, 0o700))
	file = filepath.Join(sessions, "0123abcd.json")
	require.NoError(t, os.WriteFile(file, []byte(`{"format":1}`), 0o600))
	return sessions, file
}

// EVERY PATH THAT ENDS THE LOCAL AGENT CREDENTIAL FLUSHES JADE'S CACHED AWS
// SESSIONS (#15287, docs/design/planned/agent-credential-cache.md decision 5).
// Without it a session exchanged before the logout stays on disk, usable by
// any process running as this user, until it expires.
func TestAgentLogoutAndRemoveFlushJadeAWSSessions(t *testing.T) {
	for name, args := range map[string][]string{
		"logout": {"logout", "--platform-url", "https://p.example.com"},
		"remove": {"remove", "agent-a", "--platform-url", "https://p.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			sessions, file := isolatedJadeSessions(t)
			require.NoError(t, auth.SaveAgent(listCredential("agent-a")))
			cmd := AgentCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(args)
			require.NoError(t, cmd.Execute(), out.String())
			_, err := os.Lstat(file)
			require.True(t, errors.Is(err, os.ErrNotExist), "%s left the cached AWS session %s behind (lstat err=%v)", name, file, err)
			_, err = os.Lstat(sessions)
			require.True(t, errors.Is(err, os.ErrNotExist), "%s left the session cache directory behind (lstat err=%v)", name, err)
		})
	}
}

// A FLUSH THAT FAILS IS NEVER REPORTED AS A CLEAN LOGOUT. The credential is
// gone, but the operator must be told the sessions are not, and how to remove
// them.
func TestAgentLogoutReportsAFailedFlush(t *testing.T) {
	for name, args := range map[string][]string{
		"logout": {"logout", "--platform-url", "https://p.example.com"},
		"remove": {"remove", "agent-a", "--platform-url", "https://p.example.com"},
	} {
		t.Run(name, func(t *testing.T) {
			sessions, file := isolatedJadeSessions(t)
			// A directory where the generation lock belongs: the flush cannot
			// open it, so it cannot take the lock and must not remove anything.
			require.NoError(t, os.Mkdir(sessions+".lock", 0o700))
			require.NoError(t, auth.SaveAgent(listCredential("agent-a")))
			cmd := AgentCmd()
			var out bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(args)
			err := cmd.Execute()
			require.Error(t, err, "%s reported success with the session cache still on disk: %s", name, out.String())
			require.Contains(t, err.Error(), "jade agent aws --flush")
			require.Contains(t, err.Error(), sessions)
			require.NotContains(t, out.String(), "Removed the local")
			_, statErr := os.Stat(file)
			require.NoError(t, statErr, "a flush that could not lock removed the cache anyway")
		})
	}
}
