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

package workspacejob

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const realFlake = `{
  inputs.nixpkgs.url = "nixpkgs";
  outputs = { self, nixpkgs }: let pkgs = nixpkgs.legacyPackages.x86_64-linux; in {
    packages.x86_64-linux.toolchain = pkgs.buildEnv { name = "toolchain"; paths = [ pkgs.hello ]; };
    cilock.steps = { test = [ "hello" "--greeting=from-the-flake" ]; };
  };
}
`

// TestRealNix runs the whole path against the real nix and its registry's
// nixpkgs. It needs the network (or a warm store), so it is opt-in:
// CILOCK_REAL_NIX=1 go test -run TestRealNix. The egress guard blocks a fresh
// lock; point CILOCK_REAL_NIX_LOCK at a flake.lock whose input is in the store.
func TestRealNix(t *testing.T) {
	if os.Getenv("CILOCK_REAL_NIX") != "1" {
		t.Skip("set CILOCK_REAL_NIX=1 on a Linux x86_64 host with nix")
	}
	dir := t.TempDir()
	flakeDir := filepath.Join(dir, ".cilock")
	if err := os.MkdirAll(flakeDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flakeDir, "flake.nix"), []byte(realFlake), 0o600); err != nil {
		t.Fatal(err)
	}
	writeRealFlakeLock(t, flakeDir)
	j := &Job{Home: t.TempDir()}
	ctx := context.Background()
	argv, err := j.Step(ctx, dir, strings.Repeat("a", 40), "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := j.Run(ctx, dir, argv, &bytes.Buffer{}); err == nil {
		t.Fatal("ran without a toolchain.lock")
	}
	line, err := j.LockLine(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".cilock-toolchain.lock"), []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	exit, err := j.Run(ctx, dir, argv, &logs)
	if err != nil || exit != 0 || !strings.Contains(logs.String(), "from-the-flake") {
		t.Fatalf("exit %d, err %v, logs %q", exit, err, logs.String())
	}
}

// writeRealFlakeLock copies CILOCK_REAL_NIX_LOCK into flakeDir, or locks the
// flake with nix when it is unset.
func writeRealFlakeLock(t *testing.T, flakeDir string) {
	t.Helper()
	p := os.Getenv("CILOCK_REAL_NIX_LOCK")
	if p == "" {
		lock := exec.Command("nix", "--extra-experimental-features", "nix-command flakes", "flake", "lock") //nolint:gosec // test
		lock.Dir = flakeDir
		if out, err := lock.CombinedOutput(); err != nil {
			t.Fatalf("flake lock: %v: %s", err, out)
		}
		return
	}
	b, err := os.ReadFile(p) //nolint:gosec // test input
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(flakeDir, "flake.lock"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}
