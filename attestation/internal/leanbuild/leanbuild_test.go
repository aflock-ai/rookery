// jade:ring local

//go:build unix

package leanbuild

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeLake puts a `lake` on PATH whose build, like a real rebuild, removes
// the target's binary, waits, and writes it back. Two of those against one
// .lake directory are what ejected #12445 and #12305 (#12822): a caller that executes the shared
// path can find it missing although its own build exited 0.
func fakeLake(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	script := `#!/bin/sh
set -e
out=.lake/build/bin/"$2"
mkdir -p .lake/build/bin
rm -f "$out"
sleep 0.05
printf '#!/bin/sh\necho built\n' > "$out.tmp"
chmod +x "$out.tmp"
mv "$out.tmp" "$out"
`
	if err := os.WriteFile(filepath.Join(bin, "lake"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

// TestConcurrentBuildsEachRunTheirOwnCopy: many concurrent callers against
// one project each get a binary that exists and runs, outside the shared
// .lake directory.
func TestConcurrentBuildsEachRunTheirOwnCopy(t *testing.T) {
	fakeLake(t)
	dir := t.TempDir()
	const callers = 8
	t.Run("callers", func(t *testing.T) {
		for i := 0; i < callers; i++ {
			t.Run("", func(t *testing.T) {
				t.Parallel()
				got := Build(t, dir, "eval", "no lake")
				if strings.HasPrefix(got, filepath.Join(dir, ".lake")) {
					t.Fatalf("returned the shared path %s", got)
				}
				out, err := exec.Command(got).Output()
				if err != nil {
					t.Fatalf("the returned binary did not run: %v", err)
				}
				if strings.TrimSpace(string(out)) != "built" {
					t.Fatalf("the returned binary printed %q", out)
				}
			})
		}
	})
}

// TestBuildWaitsForAnotherModulesLock: a build holding the lock file the way
// cilock/internal/leanbuild does (flock on <dir>/.lake/go-test-build.lock)
// keeps Build here from starting until it lets go, so the two modules' tests
// never build one .lake at once.
func TestBuildWaitsForAnotherModulesLock(t *testing.T) {
	fakeLake(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".lake"), 0o750); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, ".lake", "go-test-build.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- Build(t, dir, "eval", "no lake") }()
	select {
	case got := <-done:
		t.Fatalf("Build finished (%s) while another holder had the lock", got)
	case <-time.After(300 * time.Millisecond):
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("Build did not finish after the lock was released")
	}
}

// TestLockNameMatchesCilock: the cilock module's helper takes the same file;
// if either name drifts, the modules build one .lake concurrently again.
func TestLockNameMatchesCilock(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "cilock", "internal", "leanbuild", "leanbuild.go"))
	if err != nil {
		t.Fatalf("read cilock's leanbuild: %v", err)
	}
	if !strings.Contains(string(src), `"`+LockName+`"`) {
		t.Fatalf("cilock/internal/leanbuild does not lock %q; the modules no longer exclude each other", LockName)
	}
}
