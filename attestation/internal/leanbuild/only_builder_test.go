// jade:ring local

package leanbuild

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// lakeExec matches a test executing lake itself: exec.Command or
// exec.CommandContext whose program is a variable named lake, or the literal
// "lake".
var lakeExec = regexp.MustCompile(`exec\.Command(Context)?\((ctx,\s*)?(lake\b|"lake")`)

// TestOnlyLeanbuildRunsLake: every test in the attestation module that builds a Lean
// evaluator goes through Build. A ring runs this module's and cilock's
// packages at the same time, and one unlocked `lake build` beside a locked one still races
// the shared .lake: a clang crash mid-compile, or an exec of a binary another
// build has just removed (#12822; #12408's mint failed 2/2 on it).
func TestOnlyLeanbuildRunsLake(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("%s is not the attestation module root: %v", root, err)
	}
	self, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	var offenders []string
	scanned := 0
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path == self || d.Name() == "testdata" || strings.HasPrefix(d.Name(), ".") && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		src, err := os.ReadFile(filepath.Clean(path))
		if err != nil {
			return err
		}
		scanned++
		for i, line := range strings.Split(string(src), "\n") {
			if lakeExec.MatchString(line) {
				rel, _ := filepath.Rel(root, path)
				offenders = append(offenders, rel+":"+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 50 {
		t.Fatalf("scanned only %d Go files under %s; the walk is not seeing the module", scanned, root)
	}
	for _, o := range offenders {
		t.Errorf("runs lake outside leanbuild.Build (unlocked, shared binary): %s", o)
	}
}

// TestLakeExecPatternMatchesTheShapesItGuards keeps the ratchet's regexp honest.
func TestLakeExecPatternMatchesTheShapesItGuards(t *testing.T) {
	for _, s := range []string{
		`build := exec.Command(lake, "build", "cilock-ci-eval")`,
		`exec.Command("lake", "build", "x")`,
		`exec.CommandContext(ctx, lake, "build", "x")`,
	} {
		if !lakeExec.MatchString(s) {
			t.Errorf("pattern misses %q", s)
		}
	}
	for _, s := range []string{
		`exec.Command(lakefile)`,
		`exec.Command(bin)`,
		`lake, err := exec.LookPath("lake")`,
	} {
		if lakeExec.MatchString(s) {
			t.Errorf("pattern wrongly matches %q", s)
		}
	}
}
