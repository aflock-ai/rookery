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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const storeName = "0123456789abcdfghijklmnpqrsvwxyz-toolchain"

// rig is a fake store with a toolchain whose bin/probe prints what a step sees.
type rig struct {
	store string
	out   string
	repo  string
	fake  *fakeNix
	job   *Job
}

func newRig(t *testing.T, script string) *rig {
	t.Helper()
	// Linux only: the workspace runs there, and on macOS the rig's copy of
	// /bin/sh is SIGKILLed at exec, because launch constraints refuse an Apple
	// platform binary run from anywhere but its own path (the mint's darwin leg
	// failed every rig test with "signal: killed").
	if runtime.GOOS != "linux" {
		t.Skip("the workspace runs on Linux")
	}
	store := t.TempDir()
	out := filepath.Join(store, storeName)
	if err := os.MkdirAll(filepath.Join(out, "bin"), 0o750); err != nil {
		t.Fatal(err)
	}
	// The toolchain carries its own shell (a copy of the host's), so its
	// scripts name an interpreter inside the closure, as a Nix-built one does.
	sh, err := os.ReadFile("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh to copy into the fake toolchain")
	}
	if err := os.WriteFile(filepath.Join(out, "bin", "sh"), sh, 0o700); err != nil { //nolint:gosec // an interpreter must be executable
		t.Fatal(err)
	}
	adHocSign(t, filepath.Join(out, "bin", "sh"))
	if err := os.WriteFile(filepath.Join(out, "bin", "probe"), []byte("#!"+filepath.Join(out, "bin", "sh")+"\n"+script), 0o700); err != nil { //nolint:gosec // a test script must be executable
		t.Fatal(err)
	}
	info := fmt.Sprintf(`{%q:{"narHash":"sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="},%q:{"narHash":"sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="}}`, out, filepath.Join(store, "ffffffffffffffffffffffffffffffff-dep"))
	f := &fakeNix{out: out + "\n", info: info}
	j := newJob(f)
	j.StoreDir = store
	j.Home = t.TempDir()
	repo := repoWithFlake(t)
	gitRun(t, repo, "init", "-q")
	gitRun(t, repo, "add", ".")
	gitRun(t, repo, "commit", "-q", "-m", "init")
	// WriteLock asks real git whether .cilock matches the index; nix is faked.
	j.Exec = func(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
		if name == "git" {
			return runExec(ctx, dir, name, args...)
		}
		return f.exec(ctx, dir, name, args...)
	}
	return &rig{store: store, out: out, repo: repo, fake: f, job: j}
}

// adHocSign re-signs a copied host binary on macOS. A copy of a platform
// binary (/bin/sh) keeps Apple's signature, and the kernel kills it at exec
// outside its system path ("signal: killed"); an ad-hoc signature lets it run.
// Linux needs nothing.
func adHocSign(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS != "darwin" {
		return
	}
	if out, err := exec.Command("codesign", "--force", "--sign", "-", path).CombinedOutput(); err != nil { //nolint:gosec // path is a test temp file
		t.Fatalf("ad-hoc signing %s: %v: %s", path, err, out)
	}
}

// gitRun runs git in dir with a fixed identity and no signing, so the host's
// git config cannot change a test.
func gitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	c := exec.Command("git", append([]string{"-C", dir, "-c", "user.email=t@t", "-c", "user.name=t", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...) //nolint:gosec // test
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
}

// closureDigest is what the lock pins: sha256 over sorted "path\tnarHash\n".
func (r *rig) closureDigest() string {
	dep := filepath.Join(r.store, "ffffffffffffffffffffffffffffffff-dep")
	lines := []string{r.out + "\tsha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", dep + "\tsha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"}
	if lines[0] > lines[1] {
		lines[0], lines[1] = lines[1], lines[0]
	}
	sum := sha256.Sum256([]byte(lines[0] + lines[1]))
	return hex.EncodeToString(sum[:])
}

func (r *rig) writeLock(t *testing.T, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(r.repo, ".cilock-toolchain.lock"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMergeLockReplacesOneSystemAndKeepsTheRest(t *testing.T) {
	old := "# pinned by cilock workspace lock\naarch64-linux sha256:aa\nx86_64-linux sha256:old\n"
	got := string(MergeLock([]byte(old), "x86_64-linux sha256:new"))
	want := "# pinned by cilock workspace lock\naarch64-linux sha256:aa\nx86_64-linux sha256:new\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := string(MergeLock(nil, "x86_64-linux sha256:new")); got != "x86_64-linux sha256:new\n" {
		t.Fatalf("empty lock: %q", got)
	}
}

func TestWriteLockRefusesASymlinkedLock(t *testing.T) {
	r := newRig(t, "exit 0\n")
	if err := os.Symlink(filepath.Join(r.repo, "elsewhere"), filepath.Join(r.repo, ".cilock-toolchain.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil {
		t.Fatal("wrote through a symlink")
	}
}

func TestWriteLockNeverWritesThroughAPlantedTemporaryName(t *testing.T) {
	r := newRig(t, "exit 0\n")
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".cilock-toolchain.lock.tmp", ".cilock-toolchain.lock.0"} {
		if err := os.Symlink(victim, filepath.Join(r.repo, name)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.job.WriteLock(context.Background(), r.repo); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me" {
		t.Fatalf("WriteLock wrote through a planted symlink: %q", b)
	}
}

func (r *rig) writeLockRaw(t *testing.T, content string) {
	t.Helper()
	p := filepath.Join(r.repo, ".cilock-toolchain.lock")
	_ = os.Remove(p)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

const sys = "x86_64-linux"

func TestLockLineIsWhatPinnedReads(t *testing.T) {
	r := newRig(t, "exit 0\n")
	line, err := r.job.LockLine(context.Background(), r.repo)
	if err != nil {
		t.Fatal(err)
	}
	if line != sys+" sha256:"+r.closureDigest() {
		t.Fatalf("line = %q", line)
	}
	r.writeLock(t, line+"\n")
	if got, err := pinned(r.repo, sys); err != nil || got != r.closureDigest() {
		t.Fatalf("pinned = %q, %v", got, err)
	}
}

func TestWriteLockWritesWhatPinnedReads(t *testing.T) {
	r := newRig(t, "exit 0\n")
	if _, err := r.job.WriteLock(context.Background(), r.repo); err != nil {
		t.Fatal(err)
	}
	if got, err := pinned(r.repo, sys); err != nil || got != r.closureDigest() {
		t.Fatalf("pinned = %q, %v", got, err)
	}
}

func TestPinnedRefusals(t *testing.T) {
	bad := strings.Repeat("0", 64)
	cases := map[string]string{
		"no lock file":        "",
		"no entry for system": "aarch64-linux sha256:" + bad + "\n",
		"malformed digest":    sys + " sha256:xyz\n",
		"digest without algo": sys + " " + bad + "\n",
		"pinned twice":        sys + " sha256:" + bad + "\n" + sys + " sha256:" + bad + "\n",
		"malformed line":      "one two three\n",
	}
	for name, lock := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, "exit 0\n")
			if lock != "" {
				r.writeLockRaw(t, lock)
			}
			if got, err := pinned(r.repo, sys); err == nil {
				t.Fatalf("pinned = %q, want a refusal", got)
			}
		})
	}
}

func TestLockInsideTheFlakeDirIsNotALock(t *testing.T) {
	r := newRig(t, "exit 0\n")
	if err := os.WriteFile(filepath.Join(r.repo, ".cilock", "toolchain.lock"), []byte(sys+" sha256:"+r.closureDigest()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, r.repo, "add", ".cilock/toolchain.lock")
	if _, err := pinned(r.repo, sys); err == nil {
		t.Fatal("a lock inside .cilock pinned the toolchain; the flake source would change when it is written")
	}
	if _, err := r.job.WriteLock(context.Background(), r.repo); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.repo, ".cilock-toolchain.lock")); err != nil {
		t.Fatalf("lock not beside .cilock: %v", err)
	}
}

func TestALockSymlinkIsNeitherReadNorQuoted(t *testing.T) {
	r := newRig(t, "exit 0\n")
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("hunter2-do-not-print"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(r.repo, ".cilock-toolchain.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := pinned(r.repo, sys); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
	r.writeLockRaw(t, sys+" sha256:SECRETDIGEST-hunter2\n")
	if _, err := pinned(r.repo, sys); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("a malformed lock line was quoted: %v", err)
	}
}

// A lock over the size cap is refused whole. Truncating it would let WriteLock
// rewrite the file without the pins past the cut, and hide a duplicate entry.
func TestAnOversizedLockIsRefusedAndLeftIntact(t *testing.T) {
	r := newRig(t, "exit 0\n")
	big := strings.Repeat("# padding padding padding padding padding padding\n", 2000) + "aarch64-linux sha256:" + strings.Repeat("a", 64) + "\n"
	r.writeLockRaw(t, big)
	if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil {
		t.Fatal("rewrote an oversized lock")
	}
	if b, _ := os.ReadFile(filepath.Join(r.repo, ".cilock-toolchain.lock")); string(b) != big {
		t.Fatal("the original lock was changed")
	}
	if _, err := pinned(r.repo, sys); err == nil {
		t.Fatal("read an oversized lock")
	}
}

// A lock just under the cap that adding this system's line pushes over it is
// refused before the rename: a lock WriteLock wrote must be one pinned reads.
func TestWriteLockRefusesAMergeOverTheCap(t *testing.T) {
	r := newRig(t, "exit 0\n")
	pad := "# " + strings.Repeat("p", 60) + "\n"
	old := strings.Repeat(pad, (maxLockBytes-40)/len(pad))
	r.writeLockRaw(t, old)
	if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil {
		t.Fatal("wrote a lock larger than pinned reads")
	}
	if b, _ := os.ReadFile(filepath.Join(r.repo, ".cilock-toolchain.lock")); string(b) != old {
		t.Fatal("the original lock was changed")
	}
}

// pinned returns the named system's digest, never another system's.
func TestPinnedReadsOnlyTheNamedSystem(t *testing.T) {
	r := newRig(t, "exit 0\n")
	other := strings.Repeat("a", 64)
	r.writeLockRaw(t, "aarch64-darwin sha256:"+other+"\n"+sys+" sha256:"+r.closureDigest()+"\n")
	if got, err := pinned(r.repo, "aarch64-darwin"); err != nil || got != other {
		t.Fatalf("aarch64-darwin: %q, %v", got, err)
	}
	if got, err := pinned(r.repo, "riscv64-linux"); err == nil {
		t.Fatalf("riscv64-linux pinned %q; the lock has no line for it", got)
	}
}

// `nix build path:.cilock` hashes the directory as it is on disk, so WriteLock
// pins only a .cilock that equals git's index: anything else gives a pin a
// clean checkout of the commit cannot reproduce. Each case is refused before
// nix runs and leaves the lock alone.
func TestWriteLockRefusesATreeUnlikeGitsIndex(t *testing.T) {
	write := func(t *testing.T, r *rig, name, body string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(r.repo, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]func(t *testing.T, r *rig){
		"an ignored editor backup": func(t *testing.T, r *rig) {
			write(t, r, ".gitignore", "*~\n", 0o600)
			gitRun(t, r.repo, "add", ".gitignore")
			write(t, r, ".cilock/flake.nix~", "x", 0o600)
		},
		"an untracked file": func(t *testing.T, r *rig) {
			write(t, r, ".cilock/extra.nix", "x", 0o600)
		},
		"an unstaged edit": func(t *testing.T, r *rig) {
			write(t, r, ".cilock/flake.nix", "{ edited = 1; }", 0o600)
		},
		"CRLF on disk where git stores LF": func(t *testing.T, r *rig) {
			write(t, r, ".gitattributes", ".cilock/** text eol=lf\n", 0o600)
			write(t, r, ".cilock/helper.sh", "echo hi\r\n", 0o600)
			gitRun(t, r.repo, "add", ".gitattributes", ".cilock/helper.sh")
		},
		"a different executable bit": func(t *testing.T, r *rig) {
			write(t, r, ".cilock/helper.sh", "echo hi\n", 0o600)
			gitRun(t, r.repo, "add", ".cilock/helper.sh")
			if err := os.Chmod(filepath.Join(r.repo, ".cilock", "helper.sh"), 0o700); err != nil { //nolint:gosec // the case is an executable bit
				t.Fatal(err)
			}
		},
		"group and other execute but not owner": func(t *testing.T, r *rig) {
			write(t, r, ".cilock/helper.sh", "echo hi\n", 0o700)
			gitRun(t, r.repo, "add", ".cilock/helper.sh")
			if err := os.Chmod(filepath.Join(r.repo, ".cilock", "helper.sh"), 0o650); err != nil { //nolint:gosec // the case is an executable bit
				t.Fatal(err)
			}
		},
		"eol=crlf staged though the working tree says lf": func(t *testing.T, r *rig) {
			write(t, r, ".gitattributes", ".cilock/** eol=crlf\n", 0o600)
			gitRun(t, r.repo, "add", ".gitattributes")
			write(t, r, ".gitattributes", ".cilock/** eol=lf\n", 0o600)
		},
		"ident expands $Id$ on checkout": func(t *testing.T, r *rig) {
			write(t, r, ".gitattributes", ".cilock/** ident\n", 0o600)
			gitRun(t, r.repo, "add", ".gitattributes")
		},
		"a working-tree encoding": func(t *testing.T, r *rig) {
			write(t, r, ".gitattributes", ".cilock/** working-tree-encoding=UTF-16\n", 0o600)
			gitRun(t, r.repo, "add", ".gitattributes")
		},
		"a checkout filter": func(t *testing.T, r *rig) {
			write(t, r, ".gitattributes", ".cilock/** filter=lfs\n", 0o600)
			gitRun(t, r.repo, "add", ".gitattributes")
		},
		"eol=crlf on checkout": func(t *testing.T, r *rig) {
			write(t, r, ".gitattributes", ".cilock/** eol=crlf\n", 0o600)
			gitRun(t, r.repo, "add", ".gitattributes")
		},
		"a submodule": func(t *testing.T, r *rig) {
			write(t, r, ".cilock/sub/x.nix", "x", 0o600)
			gitRun(t, r.repo, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("1", 40)+",.cilock/sub")
		},
		"a tracked file deleted on disk": func(t *testing.T, r *rig) {
			write(t, r, ".cilock/steps.nix", "x", 0o600)
			gitRun(t, r.repo, "add", ".cilock/steps.nix")
			if err := os.Remove(filepath.Join(r.repo, ".cilock", "steps.nix")); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, "exit 0\n")
			setup(t, r)
			if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil {
				t.Fatal("pinned a .cilock that differs from git's index")
			}
			if len(r.fake.calls) != 0 {
				t.Fatalf("nix ran: %v", r.fake.calls)
			}
			if _, err := os.Stat(filepath.Join(r.repo, ".cilock-toolchain.lock")); err == nil {
				t.Fatal("a lock was written")
			}
		})
	}
}

// A staged edit is what the commit will carry, so it pins.
func TestWriteLockPinsAStagedEdit(t *testing.T) {
	r := newRig(t, "exit 0\n")
	if err := os.WriteFile(filepath.Join(r.repo, ".cilock", "flake.nix"), []byte("{ edited = 1; }"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, r.repo, "add", ".cilock/flake.nix")
	if _, err := r.job.WriteLock(context.Background(), r.repo); err != nil {
		t.Fatal(err)
	}
}

// git tracks no directories, so an empty one under .cilock (a staged delete
// of its last file) is in what `nix build path:.cilock` hashes but not in a
// clean checkout. It is refused before nix runs, on the node as on a laptop.
func TestAnEmptyDirectoryUnderTheFlakeIsRefused(t *testing.T) {
	r := newRig(t, "exit 0\n")
	if err := os.MkdirAll(filepath.Join(r.repo, ".cilock", "steps", "deep"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("err = %v, want an empty-directory refusal", err)
	}
	if len(r.fake.calls) != 0 {
		t.Fatalf("nix ran: %v", r.fake.calls)
	}
	if _, err := os.Stat(filepath.Join(r.repo, ".cilock-toolchain.lock")); err == nil {
		t.Fatal("a lock was written")
	}
	if _, err := r.job.Step(context.Background(), r.repo, strings.Repeat("a", 40), "test"); err == nil {
		t.Fatal("Step evaluated a flake with an empty directory")
	}
}

// WriteLock never writes a lock pinned would refuse: a line another tool left
// (a merge-conflict marker, a trailing comment) fails before the rename.
func TestWriteLockRefusesToKeepALinePinnedRejects(t *testing.T) {
	for _, old := range []string{
		"<<<<<<< HEAD\naarch64-linux sha256:" + strings.Repeat("a", 64) + "\n",
		"aarch64-linux sha256:" + strings.Repeat("a", 64) + " # old\n",
	} {
		r := newRig(t, "exit 0\n")
		r.writeLockRaw(t, old)
		if _, err := r.job.WriteLock(context.Background(), r.repo); err == nil {
			t.Fatalf("wrote a lock pinned refuses, from %q", old)
		}
		if b, _ := os.ReadFile(filepath.Join(r.repo, ".cilock-toolchain.lock")); string(b) != old {
			t.Fatal("the original lock was changed")
		}
	}
}

func TestRealizeRefusesAnOutputOutsideTheStore(t *testing.T) {
	r := newRig(t, "exit 0\n")
	for _, out := range []string{"/tmp/evil\n", "\n", r.out + "\n" + r.out + "\n", filepath.Join(r.store, "short-name") + "\n"} {
		r.fake.out = out
		if _, err := r.job.LockLine(context.Background(), r.repo); err == nil {
			t.Errorf("accepted nix build output %q", out)
		}
	}
}

func TestRealizeReadsBothPathInfoShapes(t *testing.T) {
	r := newRig(t, "exit 0\n")
	dep := filepath.Join(r.store, "ffffffffffffffffffffffffffffffff-dep")
	const a, b = "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "sha256-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
	r.fake.info = fmt.Sprintf(`[{"path":%q,"narHash":%q},{"path":%q,"narHash":%q}]`, r.out, a, dep, b)
	if line, err := r.job.LockLine(context.Background(), r.repo); err != nil || line != sys+" sha256:"+r.closureDigest() {
		t.Fatalf("array shape: %q, %v", line, err)
	}
	r.fake.info = fmt.Sprintf(`{%q:{"narHash":""}}`, r.out)
	if _, err := r.job.LockLine(context.Background(), r.repo); err == nil {
		t.Fatal("accepted a path with no narHash")
	}
	r.fake.info = fmt.Sprintf(`{%q:{"narHash":%q}}`, dep, a)
	if _, err := r.job.LockLine(context.Background(), r.repo); err == nil {
		t.Fatal("accepted a closure that does not contain the toolchain output")
	}
}
