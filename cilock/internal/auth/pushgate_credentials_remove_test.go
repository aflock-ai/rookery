// Copyright 2026 The Aflock Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

// jade:ring local

package auth

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

const (
	removeKeyA = "https://pushgate.example:443/gh/acme/api.git"
	removeKeyB = "https://pushgate.example:443/gh/acme/web.git"
)

func removeStateDir(t *testing.T) string {
	t.Helper()
	isolateConfig(t)
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv(stateDirectoryEnv, dir)
	return dir
}

func saveForRemove(t *testing.T, key string) {
	t.Helper()
	if err := SavePushgateCredential(PushgateCredential{Key: key, Password: "pg-" + filepath.Base(key)}); err != nil {
		t.Fatal(err)
	}
}

// RemovePushgateCredential over every state the store can be in (#12816):
// nothing stored, the record stored beside another, the lock held by another
// writer, and a store it cannot read. The last two are errors that leave the
// store byte-for-byte as it was, never "nothing to remove".
func TestRemovePushgateCredentialOverEveryStoreState(t *testing.T) {
	t.Run("nothing stored", func(t *testing.T) {
		dir := removeStateDir(t)
		removed, err := RemovePushgateCredential(removeKeyA)
		if err != nil || removed {
			t.Fatalf("got removed=%v err=%v, want false, nil", removed, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "pushgate-credentials.json")); !os.IsNotExist(err) {
			t.Fatalf("removing from no store created one: %v", err)
		}
	})
	t.Run("one stored beside another", func(t *testing.T) {
		removeStateDir(t)
		saveForRemove(t, removeKeyA)
		saveForRemove(t, removeKeyB)
		removed, err := RemovePushgateCredential("https://pushgate.example/gh/acme/api.git")
		if err != nil || !removed {
			t.Fatalf("got removed=%v err=%v, want true, nil (the key is normalized like a save)", removed, err)
		}
		if c, err := LookupPushgateCredential(removeKeyA); err != nil || c != nil {
			t.Fatalf("the removed record is still answered: %+v, %v", c, err)
		}
		if c, err := LookupPushgateCredential(removeKeyB); err != nil || c == nil {
			t.Fatalf("the other repository's record went with it: %+v, %v", c, err)
		}
		path, _ := PushgateCredentialsPath()
		if info, err := os.Stat(path); err != nil || (runtime.GOOS != goosWindows && info.Mode().Perm() != 0o600) {
			t.Fatalf("the rewritten store is not owner-only: %v, %v", info, err)
		}
	})
	t.Run("lock held by another writer", func(t *testing.T) {
		removeStateDir(t)
		saveForRemove(t, removeKeyA)
		path, _ := PushgateCredentialsPath()
		before := readStoreBytes(t, path)
		held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			done <- withStoreLock(path, func() error { close(held); <-release; return nil })
		}()
		<-held
		start := time.Now()
		removed, err := RemovePushgateCredential(removeKeyA)
		close(release)
		if hErr := <-done; hErr != nil {
			t.Fatal(hErr)
		}
		if err == nil || removed {
			t.Fatalf("got removed=%v err=%v while the lock was held, want an error", removed, err)
		}
		if time.Since(start) < time.Second {
			t.Fatalf("refused after %s: it did not wait for the holder", time.Since(start))
		}
		if string(readStoreBytes(t, path)) != string(before) {
			t.Fatal("the store changed while another writer held the lock")
		}
	})
	unreadable := map[string]func(t *testing.T, path string){
		"readable by others": func(t *testing.T, path string) {
			if runtime.GOOS == goosWindows {
				t.Skip("no owner-only mode on Windows")
			}
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"not JSON": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"a symlink": func(t *testing.T, path string) {
			target := path + ".real"
			if err := os.Rename(path, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, path); err != nil {
				t.Skip("cannot create a symlink here")
			}
		},
	}
	for name, spoil := range unreadable {
		t.Run("unreadable store: "+name, func(t *testing.T) {
			removeStateDir(t)
			saveForRemove(t, removeKeyA)
			path, _ := PushgateCredentialsPath()
			spoil(t, path)
			before := readStoreBytes(t, path)
			removed, err := RemovePushgateCredential(removeKeyA)
			if err == nil || removed {
				t.Fatalf("got removed=%v err=%v from an unreadable store, want an error", removed, err)
			}
			if string(readStoreBytes(t, path)) != string(before) {
				t.Fatal("an unreadable store was rewritten")
			}
		})
	}
}

func readStoreBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: the test's own temp store
	if err != nil {
		t.Fatal(err)
	}
	return b
}
