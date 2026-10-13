// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package cli

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/cilock/internal/auth"
)

// A real `git push` over HTTP, through the helper configured the way connect
// configures it, against a gate that demands Basic auth. `git credential fill`
// is not enough: only the HTTP transport sends the repeated capability[] and
// wwwauth[] keys, and a helper that refuses them answers no real push (#11944).
// Logging helpers in ~/.gitconfig and earlier in .git/config must never run.
func TestPushgateCredentialHelperAnswersARealHTTPPush(t *testing.T) {
	if runtime.GOOS == goosWindows {
		t.Skip("the !-helper runs through Git for Windows' shell; covered by the Windows helper test (#11944 step 4, #11537)")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	var (
		mu   sync.Mutex
		auth []string
	)
	gate := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="pushgate"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		mu.Unlock()
		w.WriteHeader(http.StatusForbidden) // authenticated; the push itself is not the point
	}))
	t.Cleanup(gate.Close)
	repoURL := gate.URL + "/gh/acme/api.git"

	stateDir := helperStateDir(t)
	saveHelperCredential(t, repoURL, helperSecret)
	home := t.TempDir()
	repo := filepath.Join(t.TempDir(), "api")
	logPath := filepath.Join(home, "ambient.log")
	logger := fmt.Sprintf("!f() { echo \"$1\" >> '%s'; cat >> '%s'; }; f", logPath, logPath)
	key := "credential." + repoURL + ".helper"
	for _, args := range [][]string{
		{"init", "-q", repo},
		{"config", "--global", "credential.helper", logger},
		{"-C", repo, "config", "credential.helper", logger},
		{"-C", repo, "config", "user.email", "t@example.com"},
		{"-C", repo, "config", "user.name", "t"},
		{"-C", repo, "commit", "-q", "--allow-empty", "-m", "init"},
		{"-C", repo, "remote", "add", "pushgate", repoURL},
		{"-C", repo, "config", "--add", key, ""},
		{"-C", repo, "config", "--add", key, "!'" + os.Args[0] + "' pushgate credential"},
		{"-C", repo, "config", "credential." + repoURL + ".useHttpPath", "true"},
	} {
		_, err := realGit(t, home, "", args...)
		require.NoError(t, err, "git %v", args)
	}
	before, err := os.ReadFile(filepath.Join(stateDir, "pushgate-credentials.json"))
	require.NoError(t, err)

	_, _ = realGit(t, home, "", "-C", repo, "push", "pushgate", "HEAD:refs/heads/main")

	mu.Lock()
	got := append([]string(nil), auth...)
	mu.Unlock()
	require.Contains(t, got, "Basic "+base64.StdEncoding.EncodeToString([]byte("pushgate:"+helperSecret)),
		"git must authenticate the push with the stored credential")
	logged, _ := os.ReadFile(logPath) //nolint:gosec // G304: test path
	require.Empty(t, string(logged), "no ambient helper may be consulted for the gate URL")
	after, err := os.ReadFile(filepath.Join(stateDir, "pushgate-credentials.json"))
	require.NoError(t, err)
	require.Equal(t, before, after, "the failed push's erase must not change the store")
}

// Concurrent saves for different repositories keep every record: the store's
// read-modify-write holds the store lock.
func TestPushgateCredentialSavesDoNotLoseRecords(t *testing.T) {
	helperStateDir(t)
	const n = 24
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- auth.SavePushgateCredential(auth.PushgateCredential{
				Key: fmt.Sprintf("https://pushgate.dev/gh/acme/repo%d.git", i), Password: helperSecret,
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	for i := range n {
		key, err := auth.PushgateCredentialKeyFromURL(fmt.Sprintf("https://pushgate.dev/gh/acme/repo%d.git", i))
		require.NoError(t, err)
		rec, err := auth.LookupPushgateCredential(key)
		require.NoError(t, err)
		require.NotNil(t, rec, "record %d was lost", i)
	}
}
