// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build !windows

package cilockd

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// git status trusts the index: a file marked assume-unchanged can differ from
// the commit and still print nothing. The check compares the tree, not the index.
func TestVerifyCICheckoutIgnoresTheIndexFlags(t *testing.T) {
	dir, head := repo(t)
	gitIn(t, dir, "update-index", "--assume-unchanged", "a.txt")
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCICheckout(context.Background(), dir, head); err == nil {
		t.Fatal("a modified file hidden by assume-unchanged was accepted")
	}
	gitIn(t, dir, "update-index", "--no-assume-unchanged", "a.txt")
	gitIn(t, dir, "update-index", "--skip-worktree", "a.txt")
	if err := VerifyCICheckout(context.Background(), dir, head); err == nil {
		t.Fatal("a modified file hidden by skip-worktree was accepted")
	}
}

// A configured clean filter runs a program when git examines a changed
// tracked file. The check must neither run it nor be fooled by it.
func TestVerifyCICheckoutRunsNoFilter(t *testing.T) {
	dir, head := repo(t)
	marker := filepath.Join(t.TempDir(), "ran")
	script := filepath.Join(t.TempDir(), "f.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntouch "+marker+"\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitIn(t, dir, "config", "filter.x.clean", script)
	gitIn(t, dir, "config", "filter.x.process", script)
	if err := os.WriteFile(filepath.Join(dir, ".git", "info", "attributes"), []byte("* filter=x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("edited"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCICheckout(context.Background(), dir, head); err == nil {
		t.Fatal("a modified file was accepted")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a repository filter ran as the daemon")
	}
}

func TestVerifyCICheckoutKindsAndExtras(t *testing.T) {
	ctx := context.Background()
	t.Run("exec bit flipped", func(t *testing.T) {
		dir, head := repo(t)
		if err := os.Chmod(filepath.Join(dir, "a.txt"), 0o755); err != nil {
			t.Fatal(err)
		}
		if VerifyCICheckout(ctx, dir, head) == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("tracked file replaced by a symlink", func(t *testing.T) {
		dir, head := repo(t)
		p := filepath.Join(dir, "a.txt")
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("/etc/hostname", p); err != nil {
			t.Fatal(err)
		}
		if VerifyCICheckout(ctx, dir, head) == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("tracked file deleted", func(t *testing.T) {
		dir, head := repo(t)
		if err := os.Remove(filepath.Join(dir, "a.txt")); err != nil {
			t.Fatal(err)
		}
		if VerifyCICheckout(ctx, dir, head) == nil {
			t.Fatal("accepted")
		}
	})
	t.Run("planted file staged in the index", func(t *testing.T) {
		dir, head := repo(t)
		if err := os.WriteFile(filepath.Join(dir, "planted.go"), []byte("package x"), 0o644); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", "planted.go") // the index now lists it; the commit does not
		if VerifyCICheckout(ctx, dir, head) == nil {
			t.Fatal("a file only the index knows was accepted")
		}
	})
	t.Run("ignored files are tolerated, unlisted ones are not", func(t *testing.T) {
		dir, _ := repo(t)
		if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("*.log\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", ".gitignore")
		gitIn(t, dir, "commit", "-q", "-m", "ignore")
		head := gitIn(t, dir, "rev-parse", "HEAD")
		if err := os.WriteFile(filepath.Join(dir, "build.log"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := VerifyCICheckout(ctx, dir, head); err != nil {
			t.Fatalf("an ignored file was refused: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "other.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		if VerifyCICheckout(ctx, dir, head) == nil {
			t.Fatal("an untracked, unignored file was accepted")
		}
	})
}

// A FIFO named like a tool must not hang the resolver on open.
func TestResolveCIExecutableDoesNotBlockOnAFIFO(t *testing.T) {
	root := toolchain(t)
	if err := syscall.Mkfifo(filepath.Join(root, "bin", "fifo"), 0o755); err != nil {
		t.Skipf("no FIFOs here: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if exe, f, err := ResolveCIExecutable("fifo", root, []string{filepath.Join(root, "bin")}, ""); err == nil {
			_ = f.Close()
			t.Errorf("resolved a FIFO: %+v", exe)
		}
	}()
	<-done
}
