// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package platformauth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// CilockSession lets jctl use the session `cilock login` stored, as cilock
// already uses jctl's, so a person signs in once for both tools.

func writeCilockFile(t *testing.T, dir string, mode os.FileMode, creds map[string]Credential) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	b, err := json.Marshal(map[string]any{"credentials": creds})
	require.NoError(t, err)
	p := filepath.Join(dir, "credentials.json")
	require.NoError(t, os.WriteFile(p, b, mode))
	require.NoError(t, os.Chmod(p, mode))
}

func useCilockStateDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("CILOCK_STATE_DIR is read only where its owner-only rule can be checked")
	}
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.Mkdir(dir, 0o700))
	dir, err := filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	t.Setenv("CILOCK_STATE_DIR", dir)
	return dir
}

func TestCilockSessionReadsTheLiveSessionForThePlatform(t *testing.T) {
	dir := useCilockStateDir(t)
	writeCilockFile(t, dir, 0o600, map[string]Credential{
		"https://p.example.com":     {PlatformURL: "https://p.example.com", Token: "tok-p", ExpiresAt: time.Now().Add(time.Hour)},
		"https://other.example.com": {PlatformURL: "https://other.example.com", Token: "tok-o", ExpiresAt: time.Now().Add(time.Hour)},
	})

	c, err := CilockSession("https://p.example.com/")
	require.NoError(t, err)
	require.NotNil(t, c)
	assert.Equal(t, "tok-p", c.Token, "the session of the platform asked for, not another")
}

// Nothing that cilock itself would not present: no session, an expired one, a
// workflow-identity marker without a token, a missing file.
func TestCilockSessionReturnsNothingItWouldNotPresent(t *testing.T) {
	for name, c := range map[string]Credential{
		"expired":       {Token: "t", ExpiresAt: time.Now().Add(-time.Minute)},
		"no token":      {ExpiresAt: time.Now().Add(time.Hour)},
		"workflow oidc": {Token: "t", AuthMode: AuthModeWorkflowOIDC, ExpiresAt: time.Now().Add(time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := useCilockStateDir(t)
			c.PlatformURL = "https://p.example.com"
			writeCilockFile(t, dir, 0o600, map[string]Credential{c.PlatformURL: c})
			got, err := CilockSession("https://p.example.com")
			require.NoError(t, err)
			assert.Nil(t, got)
		})
	}
	useCilockStateDir(t)
	got, err := CilockSession("https://p.example.com")
	require.NoError(t, err)
	assert.Nil(t, got, "no file yet")
}

// A credential file other users can read is refused, never used: cilock writes
// it 0600, so anything looser is not cilock's file as written.
func TestCilockSessionRefusesALooseFile(t *testing.T) {
	dir := useCilockStateDir(t)
	writeCilockFile(t, dir, 0o644, map[string]Credential{
		"https://p.example.com": {PlatformURL: "https://p.example.com", Token: "t", ExpiresAt: time.Now().Add(time.Hour)},
	})
	got, err := CilockSession("https://p.example.com")
	require.Error(t, err)
	assert.Nil(t, got)
}

// CILOCK_STATE_DIR is honoured only as cilock honours it: an existing 0700
// absolute directory, no symlink.
func TestCilockSessionRefusesAnUnsafeStateDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not read on Windows")
	}
	loose := filepath.Join(t.TempDir(), "loose")
	require.NoError(t, os.Mkdir(loose, 0o755))
	for _, dir := range []string{"relative/dir", loose} {
		t.Setenv("CILOCK_STATE_DIR", dir)
		got, err := CilockSession("https://p.example.com")
		require.Error(t, err, dir)
		assert.Nil(t, got)
	}
}
