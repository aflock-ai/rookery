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
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunExecsInsideThePinnedToolchain(t *testing.T) {
	t.Setenv("HOST_SECRET", "s3cret")
	r := newRig(t, "echo PATH=$PATH; echo HOME=$HOME; echo PWD=$(pwd); case \"$(set)\" in *s3cret*) echo LEAK;; *) echo CLEAN;; esac; exit 3\n")
	r.writeLock(t, "# comment\nx86_64-linux sha256:"+r.closureDigest()+"\n")
	var logs bytes.Buffer
	exit, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &logs)
	if err != nil {
		t.Fatal(err)
	}
	if exit != 3 {
		t.Fatalf("exit = %d, want the step's 3", exit)
	}
	got := logs.String()
	// The step's environment carries no PWD, so its shell prints the physical
	// directory: /tmp is a link to /private/tmp on macOS.
	repo, err := filepath.EvalSymlinks(r.repo)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"PATH=" + filepath.Join(r.out, "bin") + "\n", "HOME=" + r.job.Home + "\n", "PWD=" + repo + "\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("logs %q lack %q", got, want)
		}
	}
	if strings.Contains(got, "s3cret") || strings.Contains(got, "LEAK") || !strings.HasSuffix(strings.TrimSpace(got), "CLEAN") {
		t.Errorf("the host environment reached the step: %q", got)
	}
}

func TestRunRefusesAToolchainTheLockDoesNotPin(t *testing.T) {
	bad := strings.Repeat("0", 64)
	cases := map[string]string{
		"no lock file":            "",
		"lock has no entry":       "aarch64-linux sha256:" + bad + "\n",
		"digest differs":          "x86_64-linux sha256:" + bad + "\n",
		"malformed digest":        "x86_64-linux sha256:xyz\n",
		"two entries, one right":  "x86_64-linux sha256:" + bad + "\nx86_64-linux sha256:RIGHT\n",
		"digest without the algo": "x86_64-linux RIGHT\n",
	}
	for name, lock := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, "echo ran > "+filepath.Join(t.TempDir(), "x")+"\n")
			marker := filepath.Join(r.repo, "ran")
			if err := os.WriteFile(filepath.Join(r.out, "bin", "probe"), []byte("#!"+filepath.Join(r.out, "bin", "sh")+"\necho ran > "+marker+"\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
				t.Fatal(err)
			}
			if lock != "" {
				r.writeLock(t, strings.ReplaceAll(lock, "RIGHT", r.closureDigest()))
			}
			if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err == nil {
				t.Fatal("ran a toolchain the lock does not pin")
			}
			if _, err := os.Stat(marker); err == nil {
				t.Fatal("the step ran")
			}
		})
	}
}

func TestRunRefusesProgramsOutsideTheToolchainAndRepo(t *testing.T) {
	for _, prog := range []string{"/bin/sh", "/usr/bin/env", "../outside", "a/../../outside", "nosuchprogram"} {
		t.Run(prog, func(t *testing.T) {
			r := newRig(t, "exit 0\n")
			r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
			if _, err := r.job.Run(context.Background(), r.repo, []string{prog}, &bytes.Buffer{}); err == nil {
				t.Fatal("ran a program outside the toolchain and the checkout")
			}
		})
	}
}

// toolchainShell is the fake toolchain's own shell, inside the closure.
func toolchainShell(_ *testing.T, r *rig) string {
	return filepath.Join(r.out, "bin", "sh")
}

func writeCheckoutFile(t *testing.T, r *rig, name string, body []byte) {
	t.Helper()
	p := filepath.Join(r.repo, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, body, 0o700); err != nil { //nolint:gosec // a test program must be executable
		t.Fatal(err)
	}
}

func TestRunAllowsAScriptInTheCheckoutAndAStorePath(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	writeCheckoutFile(t, r, "scripts/ci.sh", []byte("#!"+toolchainShell(t, r)+"\nexit 7\n"))
	if exit, err := r.job.Run(context.Background(), r.repo, []string{"scripts/ci.sh"}, &bytes.Buffer{}); err != nil || exit != 7 {
		t.Fatalf("checkout script: exit %d, err %v", exit, err)
	}
	if exit, err := r.job.Run(context.Background(), r.repo, []string{filepath.Join(r.out, "bin", "probe")}, &bytes.Buffer{}); err != nil || exit != 0 {
		t.Fatalf("store path: exit %d, err %v", exit, err)
	}
}

func TestRunRefusesAnOutputOutsideTheStore(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	for _, out := range []string{"/tmp/evil\n", "\n", r.out + "\n" + r.out + "\n", filepath.Join(r.store, "short-name") + "\n"} {
		r.fake.out = out
		if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err == nil {
			t.Errorf("accepted nix build output %q", out)
		}
	}
}

func TestRunReadsBothPathInfoShapes(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	dep := filepath.Join(r.store, "ffffffffffffffffffffffffffffffff-dep")
	r.fake.info = fmt.Sprintf(`[{"path":%q,"narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},{"path":%q,"narHash":"sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="}]`, r.out, dep)
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err != nil {
		t.Fatalf("array shape: %v", err)
	}
	r.fake.info = fmt.Sprintf(`{%q:{"narHash":""}}`, r.out)
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err == nil {
		t.Fatal("accepted a path with no narHash")
	}
	r.fake.info = fmt.Sprintf(`{%q:{"narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}`, filepath.Join(r.store, "ffffffffffffffffffffffffffffffff-dep"))
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err == nil {
		t.Fatal("accepted a closure that does not contain the toolchain output")
	}
}

func TestResultsNameTheToolchainOfTheRunAndNothingElse(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	sha := strings.Repeat("d", 40)
	r.fake.steps = `{"test":["probe"]}`
	if _, err := r.job.Results(context.Background(), sha, "test"); err == nil {
		t.Fatal("results before any run")
	}
	argv, err := r.job.Step(context.Background(), r.repo, sha, "test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, argv, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	b, err := r.job.Results(context.Background(), sha, "test")
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		Sha           string `json:"sha"`
		Step          string `json:"step"`
		System        string `json:"system"`
		ToolchainPath string `json:"toolchain_path"`
		ClosureSHA256 string `json:"closure_sha256"`
		ClosurePaths  int    `json:"closure_paths"`
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Sha != sha || rec.Step != "test" || rec.ToolchainPath != r.out || rec.ClosureSHA256 != r.closureDigest() || rec.ClosurePaths != 2 {
		t.Fatalf("record = %+v", rec)
	}
	if _, err := r.job.Results(context.Background(), strings.Repeat("e", 40), "test"); err == nil {
		t.Fatal("results for a sha that did not run")
	}
	if _, err := r.job.Results(context.Background(), sha, "lint"); err == nil {
		t.Fatal("results for a step that did not run")
	}
}

func TestLockLineMatchesWhatRunChecks(t *testing.T) {
	r := newRig(t, "exit 0\n")
	line, err := r.job.LockLine(context.Background(), r.repo)
	if err != nil {
		t.Fatal(err)
	}
	if line != "x86_64-linux sha256:"+r.closureDigest() {
		t.Fatalf("line = %q", line)
	}
	r.writeLock(t, line+"\n")
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err != nil {
		t.Fatalf("a lock written by LockLine is refused by Run: %v", err)
	}
}

func TestWriteLockWritesWhatRunAccepts(t *testing.T) {
	r := newRig(t, "exit 0\n")
	if _, err := r.job.WriteLock(context.Background(), r.repo); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err != nil {
		t.Fatalf("Run refuses the lock WriteLock wrote: %v", err)
	}
}

func TestLockInsideTheFlakeDirIsNotALockThroughRun(t *testing.T) {
	r := newRig(t, "exit 0\n")
	line := "x86_64-linux sha256:" + r.closureDigest() + "\n"
	if err := os.WriteFile(filepath.Join(r.repo, ".cilock", "toolchain.lock"), []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err == nil {
		t.Fatal("a lock inside .cilock pinned the toolchain; the flake source would change when it is written")
	}
	if err := os.Remove(filepath.Join(r.repo, ".cilock", "toolchain.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.WriteLock(context.Background(), r.repo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.repo, ".cilock-toolchain.lock")); err != nil {
		t.Fatalf("lock not beside .cilock: %v", err)
	}
	ents, _ := os.ReadDir(filepath.Join(r.repo, ".cilock"))
	for _, e := range ents {
		if strings.Contains(e.Name(), "lock") && e.Name() != "flake.lock" {
			t.Errorf("WriteLock left %s inside the flake directory", e.Name())
		}
	}
}

func TestALockSymlinkIsNeitherReadNorQuotedThroughRun(t *testing.T) {
	r := newRig(t, "exit 0\n")
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("hunter2-do-not-print"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(r.repo, ".cilock-toolchain.lock")); err != nil {
		t.Fatal(err)
	}
	_, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
	r.writeLockRaw(t, "x86_64-linux sha256:SECRETDIGEST-hunter2\n")
	_, err = r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{})
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("a malformed lock line was quoted: %v", err)
	}
}

// The kernel runs a checkout script with the interpreter its #! line names,
// so that interpreter must be in the verified closure too; otherwise a step
// would run a host shell while the record credits the pinned toolchain. A
// binary in the checkout would run with the host's loader, so it is refused.
func TestRunRefusesACheckoutProgramThatRunsOnTheHost(t *testing.T) {
	cases := map[string]func(t *testing.T, r *rig) []byte{
		"a host shell":              func(*testing.T, *rig) []byte { return []byte("#!/bin/sh\nexit 0\n") },
		"env finds the interpreter": func(*testing.T, *rig) []byte { return []byte("#!/usr/bin/env sh\nexit 0\n") },
		"a relative interpreter":    func(*testing.T, *rig) []byte { return []byte("#!bin/sh\nexit 0\n") },
		"an empty #! line":          func(*testing.T, *rig) []byte { return []byte("#!\nexit 0\n") },
		"a vertical tab before the interpreter": func(t *testing.T, r *rig) []byte {
			return []byte("#!\v" + toolchainShell(t, r) + "\nexit 0\n")
		},
		"a carriage return after the interpreter": func(t *testing.T, r *rig) []byte {
			return []byte("#!" + toolchainShell(t, r) + "\r\nexit 0\n")
		},
		"no newline in 256 bytes": func(t *testing.T, r *rig) []byte {
			return []byte("#!" + toolchainShell(t, r) + strings.Repeat(" ", 300))
		},
		"a binary": func(t *testing.T, _ *rig) []byte {
			b, err := os.ReadFile("/bin/sh")
			if err != nil {
				t.Skip("no /bin/sh to copy")
			}
			return b
		},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, "exit 0\n")
			r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
			writeCheckoutFile(t, r, "scripts/ci", body(t, r))
			var logs bytes.Buffer
			if exit, err := r.job.Run(context.Background(), r.repo, []string{"scripts/ci"}, &logs); err == nil {
				t.Fatalf("ran it: exit %d, logs %q", exit, logs.String())
			}
		})
	}
}

// Linux keeps a leading vertical tab as part of the interpreter name, so
// "#!\v/nix/store/.../sh" opens the relative path "\v/nix/store/.../sh" in
// the checkout, which the PR author controls. The check must read the name as
// the kernel does and refuse it, so the planted interpreter never runs.
func TestRunNeverRunsAnInterpreterTheCheckoutPlantsBehindAControlByte(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	sh := toolchainShell(t, r)
	marker := filepath.Join(t.TempDir(), "planted-ran")
	planted := filepath.Join(r.repo, "\v"+sh)
	if err := os.MkdirAll(filepath.Dir(planted), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(planted, []byte("#!"+sh+"\necho ran > "+marker+"\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	writeCheckoutFile(t, r, "scripts/ci", []byte("#!\v"+sh+"\nexit 0\n"))
	_, err := r.job.Run(context.Background(), r.repo, []string{"scripts/ci"}, &bytes.Buffer{})
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the interpreter the checkout planted ran")
	}
	if err == nil {
		t.Fatal("Run accepted a #! line whose interpreter name starts with a control byte")
	}
}

// A script inside the pinned closure is held to the same rule: the kernel
// runs its #! interpreter, so a host one is refused, at any depth of the
// kernel's nested-interpreter chain.
func TestRunRefusesAToolchainScriptWithAHostInterpreter(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	bin := filepath.Join(r.out, "bin")
	for name, body := range map[string]string{
		"hostsh": "#!/bin/sh\nexit 0\n",
		"nested": "#!" + filepath.Join(bin, "hostsh") + "\nexit 0\n",
		"loop":   "#!" + filepath.Join(bin, "loop") + "\nexit 0\n",
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o700); err != nil { //nolint:gosec // a test script must be executable
			t.Fatal(err)
		}
	}
	for _, name := range []string{"hostsh", "nested", "loop"} {
		if exit, err := r.job.Run(context.Background(), r.repo, []string{name}, &bytes.Buffer{}); err == nil {
			t.Errorf("%s ran (exit %d) though its interpreter chain leaves the closure", name, exit)
		}
	}
}

// A store path that is not in the verified closure was never hashed against
// the lock, so running it would put the pinned digest on an unverified binary.
func TestRunRefusesAStoreOutputOutsideTheVerifiedClosure(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	other := filepath.Join(r.store, "gggggggggggggggggggggggggggggggg-other", "bin")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "compiler"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{filepath.Join(other, "compiler")}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran a store output outside the closure")
	}
	// The same through a symlink in the toolchain's own bin.
	if err := os.Symlink(filepath.Join(other, "compiler"), filepath.Join(r.out, "bin", "cc")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{"cc"}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran a bin entry that links outside the closure")
	}
}

func TestRunRefusesASymlinkThatLeavesTheCheckoutOrTheClosure(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	if err := os.Symlink("/bin/sh", filepath.Join(r.repo, "tracked-link")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{"./tracked-link"}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran a tracked symlink to the host shell")
	}
	if err := os.Symlink("/bin/sh", filepath.Join(r.out, "bin", "sh2")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{"sh2"}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran a toolchain bin entry that links to the host")
	}
}

// A lock over the size cap is refused whole. Truncating it would let WriteLock
// rewrite the file without the pins past the cut, and hide a duplicate entry.
func TestAnOversizedLockIsRefusedAndLeftIntactThroughRun(t *testing.T) {
	r := newRig(t, "exit 0\n")
	big := strings.Repeat("# padding padding padding padding padding padding\n", 2000) + "aarch64-linux sha256:" + strings.Repeat("a", 64) + "\n"
	r.writeLockRaw(t, big)
	if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil {
		t.Fatal("rewrote an oversized lock")
	}
	if b, _ := os.ReadFile(filepath.Join(r.repo, ".cilock-toolchain.lock")); string(b) != big {
		t.Fatal("the original lock was changed")
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{"probe"}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran against an oversized lock")
	}
}

// A closure path is a root by its own name in the store. A store object that is
// a symlink to a host directory must not make that directory a root, and a
// store object that is itself an executable file is a program.
func TestRunRootsAreStoreNamesNotWhereTheyLink(t *testing.T) {
	r := newRig(t, "exit 0\n")
	r.writeLock(t, "x86_64-linux sha256:"+r.closureDigest()+"\n")
	host := t.TempDir()
	if err := os.WriteFile(filepath.Join(host, "evil"), []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	dep := filepath.Join(r.store, "ffffffffffffffffffffffffffffffff-dep")
	if err := os.Symlink(host, dep); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.Run(context.Background(), r.repo, []string{filepath.Join(dep, "evil")}, &bytes.Buffer{}); err == nil {
		t.Fatal("ran a host program through a store object that links to the host")
	}
	if err := os.Remove(dep); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dep, []byte("#!"+filepath.Join(r.out, "bin", "sh")+"\nexit 3\n"), 0o700); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	if exit, err := r.job.Run(context.Background(), r.repo, []string{dep}, &bytes.Buffer{}); err != nil || exit != 3 {
		t.Fatalf("a store object that is an executable file: exit %d, err %v", exit, err)
	}
}
