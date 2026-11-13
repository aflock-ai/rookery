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

package git

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/gitchanges"
)

// fixture is the design document's section 12 history, with a bare "server"
// that already holds main: B0 -> M -> T on main, and a branch pr from M that
// puts auth/x back. HEAD is pr, so the push is C.
type changesFixture struct {
	dir, server string
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@e", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@e",
		"GIT_AUTHOR_DATE=2026-11-11T12:00:00Z", "GIT_COMMITTER_DATE=2026-11-11T12:00:00Z")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func writeCommit(t *testing.T, dir, msg string, files map[string]string) {
	t.Helper()
	for p, c := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "-m", msg)
}

func newChangesFixture(t *testing.T) changesFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	f := changesFixture{dir: filepath.Join(root, "work"), server: filepath.Join(root, "server.git")}
	gitIn(t, root, "init", "-q", "--bare", "-b", "main", f.server)
	gitIn(t, root, "init", "-q", "-b", "main", f.dir)
	writeCommit(t, f.dir, "B0", map[string]string{"auth/x": "v0\n", "auth/y": "y\n", "docs/a.md": "a\n", "src/main.go": "m\n"})
	writeCommit(t, f.dir, "M", map[string]string{"auth/x": "v1\n"})
	gitIn(t, f.dir, "checkout", "-q", "-b", "pr")
	writeCommit(t, f.dir, "C", map[string]string{"auth/x": "v0\n", "docs/a.md": "a2\n"})
	gitIn(t, f.dir, "checkout", "-q", "main")
	writeCommit(t, f.dir, "T", map[string]string{"src/main.go": "main2\n"})
	gitIn(t, f.dir, "remote", "add", "origin", f.server)
	gitIn(t, f.dir, "push", "-q", "origin", "main")
	gitIn(t, f.dir, "fetch", "-q", "origin")
	gitIn(t, f.dir, "remote", "set-head", "origin", "main")
	gitIn(t, f.dir, "checkout", "-q", "pr")
	return f
}

func attestChanges(t *testing.T, dir string, opts ...func(*ChangesAttestor)) *ChangesAttestor {
	t.Helper()
	a := NewChanges()
	for _, o := range opts {
		o(a)
	}
	ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Attest(ctx); err != nil {
		t.Fatal(err)
	}
	// The platform sees the predicate as JSON.
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var back ChangesAttestor
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	return &back
}

func oidOf(t *testing.T, dir, rev string) gitchanges.OID {
	t.Helper()
	id, err := gitchanges.ParseOID(gitIn(t, dir, "rev-parse", rev))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// packTrees is what the server would receive: the tree objects of
// `git rev-list --objects C --not <what the server has>`.
func packTrees(t *testing.T, dir string, c string) [][]byte {
	t.Helper()
	var out [][]byte
	for _, line := range strings.Split(gitIn(t, dir, "rev-list", "--objects-edge", c, "--not", "--remotes"), "\n") {
		oid, _, _ := strings.Cut(line, " ")
		if len(oid) == 40 && gitIn(t, dir, "cat-file", "-t", oid) == "tree" {
			cmd := exec.Command("git", "cat-file", "tree", oid)
			cmd.Dir = dir
			raw, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, raw)
		}
	}
	return out
}

func factsFor(t *testing.T, dir, base string) gitchanges.Facts {
	return gitchanges.Facts{Commit: oidOf(t, dir, "HEAD"), CommitTree: oidOf(t, dir, "HEAD^{tree}"),
		Base: oidOf(t, dir, base), BaseTree: oidOf(t, dir, base+"^{tree}")}
}

func TestAttestorOutputVerifies(t *testing.T) {
	f := newChangesFixture(t)
	a := attestChanges(t, f.dir)
	if a.Status != gitchanges.StatusComplete {
		t.Fatalf("%+v", a.Attestation)
	}
	res := gitchanges.Verify(&a.Attestation, factsFor(t, f.dir, "main~1"), packTrees(t, f.dir, "HEAD"))
	if !res.Complete {
		t.Fatalf("%v", res)
	}
	got := make([]string, 0, len(res.Changes))
	for _, c := range res.Changes {
		got = append(got, c.Status+" "+c.Path)
	}
	if strings.Join(got, ",") != "M auth/x,M docs/a.md" {
		t.Fatalf("got %v", got)
	}
	if a.Target == nil || a.Target.Ref != "refs/heads/main" {
		t.Fatalf("target %+v", a.Target)
	}
}

func TestAttestorRevertIsAChange(t *testing.T) {
	// The revert hide of the design: against B0 the push looks unchanged at
	// auth/x. The attestor takes the merge-base with the target, which is M.
	f := newChangesFixture(t)
	a := attestChanges(t, f.dir)
	paths := make([]string, 0, len(a.Changes))
	for _, c := range a.Changes {
		paths = append(paths, c.Path)
	}
	if strings.Join(paths, ",") != "auth/x,docs/a.md" {
		t.Fatalf("changes %v", paths)
	}
	if a.Base != gitIn(t, f.dir, "rev-parse", "main~1") {
		t.Fatalf("base %s is not the merge-base %s", a.Base, gitIn(t, f.dir, "rev-parse", "main~1"))
	}
	if res := gitchanges.Verify(&a.Attestation, factsFor(t, f.dir, "main~1"), packTrees(t, f.dir, "HEAD")); !res.Complete {
		t.Fatalf("%v", res)
	}
}

func TestAttestorRefusesShallowClone(t *testing.T) {
	f := newChangesFixture(t)
	shallow := filepath.Join(t.TempDir(), "shallow")
	gitIn(t, filepath.Dir(shallow), "clone", "-q", "--depth", "1", "--branch", "main", "file://"+f.server, shallow)
	gitIn(t, shallow, "checkout", "-q", "-b", "x")
	writeCommit(t, shallow, "X", map[string]string{"new": "1\n"})
	a := attestChanges(t, shallow)
	if a.Status != gitchanges.StatusIncomplete || a.Reason != incompleteShallow || len(a.Changes) != 0 || a.Delta != "" {
		t.Fatalf("%+v", a.Attestation)
	}
}

func TestAttestorWithoutTargetSignsIncomplete(t *testing.T) {
	f := newChangesFixture(t)
	a := attestChanges(t, f.dir, func(a *ChangesAttestor) { a.targetRef = "no-such-branch" })
	if a.Status != gitchanges.StatusIncomplete || a.Reason != incompleteTarget {
		t.Fatalf("%+v", a.Attestation)
	}
}

func TestAttestorOverCapSignsIncomplete(t *testing.T) {
	f := newChangesFixture(t)
	files := map[string]string{}
	for i := 0; i < 1500; i++ {
		files[fmt.Sprintf("generated/directory/with/a/long/path/file-%05d.go", i)] = fmt.Sprintf("%d\n", i)
	}
	writeCommit(t, f.dir, "big", files)
	a := attestChanges(t, f.dir)
	if a.Status != gitchanges.StatusIncomplete || a.Reason != gitchanges.ReasonTooLarge {
		t.Fatalf("%s %s", a.Status, a.Reason)
	}
}

// A head tree equal to one under an edge commit the server holds is left out
// of a thin pack. Here C merges a side branch the server has, so C's docs tree
// is the side branch's, and the push will not carry it.
func TestAttestorPredictsMissingHeadTrees(t *testing.T) {
	f := newChangesFixture(t)
	gitIn(t, f.dir, "checkout", "-q", "-b", "side", "main~1")
	writeCommit(t, f.dir, "S", map[string]string{"docs/a.md": "shared\n"})
	gitIn(t, f.dir, "push", "-q", "origin", "side")
	gitIn(t, f.dir, "checkout", "-q", "pr")
	writeCommit(t, f.dir, "C2", map[string]string{"auth/x": "v9\n"})
	gitIn(t, f.dir, "merge", "-q", "--no-ff", "-X", "theirs", "-m", "merge side", "side")
	a := attestChanges(t, f.dir)
	if a.Status != gitchanges.StatusComplete || len(a.HeadTrees) == 0 {
		t.Fatalf("the reused docs tree must be carried: %+v", a.Attestation)
	}
	facts := factsFor(t, f.dir, "main~1")
	if res := gitchanges.Verify(&a.Attestation, facts, packTrees(t, f.dir, "HEAD")); !res.Complete {
		t.Fatalf("%v", res)
	}
	// Without the carried tree the same proof is incomplete, never short.
	a.HeadTrees = []string{}
	if res := gitchanges.Verify(&a.Attestation, facts, packTrees(t, f.dir, "HEAD")); res.Complete || res.Reason != gitchanges.ReasonHeadTreeMiss {
		t.Fatalf("%v", res)
	}
}

func TestAttestorEmbedHeadTreesVerifiesWithoutAPack(t *testing.T) {
	f := newChangesFixture(t)
	a := attestChanges(t, f.dir, func(a *ChangesAttestor) { a.embedTrees = true })
	if res := gitchanges.Verify(&a.Attestation, factsFor(t, f.dir, "main~1"), nil); !res.Complete {
		t.Fatalf("%v", res)
	}
}

func TestAttestorEmptyRepositoryIsIncomplete(t *testing.T) {
	dir := t.TempDir()
	gitIn(t, dir, "init", "-q", "-b", "main")
	a := attestChanges(t, dir)
	if a.Status != gitchanges.StatusIncomplete || a.Reason != incompleteUnbornRepo {
		t.Fatalf("%+v", a.Attestation)
	}
}

func TestAttestorRegistered(t *testing.T) {
	if _, ok := attestation.FactoryByName(ChangesName); !ok {
		t.Fatal("git-changes is not registered")
	}
	if _, ok := attestation.FactoryByType(ChangesType); !ok {
		t.Fatal("the git-changes predicate type is not registered")
	}
}

func TestAttestorGuessesMainWhenOriginHeadIsMissing(t *testing.T) {
	f := newChangesFixture(t)
	gitIn(t, f.dir, "remote", "set-head", "origin", "-d")
	a := attestChanges(t, f.dir)
	if a.Status != gitchanges.StatusComplete || a.Target == nil || a.Target.Ref != "refs/heads/main" {
		t.Fatalf("%+v", a.Attestation)
	}
}

// Detection never plans git-changes: the proof costs a tree walk and is
// requested by name (-a git-changes), so a run without -a must not get it.
func TestDetectionNeverFiresGitChanges(t *testing.T) {
	f := newChangesFixture(t) // a real git checkout: .git/HEAD exists, so git fires
	plan := detection.RunPrePlan(detection.PrePlan{Argv: []string{"true"}, Cwd: f.dir})
	fired := make([]string, 0, len(plan.Fire))
	for _, d := range plan.Fire {
		fired = append(fired, d.Attestor)
	}
	has := func(n string) bool {
		for _, x := range fired {
			if x == n {
				return true
			}
		}
		return false
	}
	if !has("git") {
		t.Fatalf("control: detection should plan the git attestor in a checkout, planned %v", fired)
	}
	if has(ChangesName) {
		t.Fatalf("detection planned %s: %v", ChangesName, fired)
	}
}
