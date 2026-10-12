// jade:ring local

//go:build unix

package leanbuild

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakeLake puts a `lake` on PATH whose build, like a real rebuild, removes
// the target's binary, waits, and writes it back. Two of those against one
// .lake directory are what ejected #12445: a caller that executes the shared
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
				got := Build(t, dir, "eval")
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
