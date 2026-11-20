// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package buildplan is the client half of the per-target trace policy: it
// reads the committed tree, reports what of it is dirty, and drafts a policy
// from the repository's build roots. The policy types and the input digest
// are rookery's attestation/buildinputs, the one implementation the platform
// also uses
// (docs/design/planned/per-target-trace-policy.md).
package buildplan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/build"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
)

// The policy types are buildinputs', named here so init's drafting code
// reads as it always has.
type (
	// Policy is a repository's build targets.
	Policy = buildinputs.Policy
	// Target is one thing the repository builds.
	Target = buildinputs.Target
	// TreeFile is one tracked file of a commit.
	TreeFile = buildinputs.TreeFile
)

// Tree lists HEAD's tracked files with their git modes and object ids. It is
// the COMMITTED tree: an uncommitted edit is not part of any digest, which
// Dirty reports. HEAD's commit and every tree under it are read raw and
// hashed against the ids that name them before any entry is trusted, since
// git does not verify an object's content on read: a loose object rewritten
// in place to name an edited blob would otherwise read as HEAD's tree
// (Codex, #19071). A mismatch is an error, never a tree.
func Tree(dir string) ([]TreeFile, error) {
	r, err := newObjectReader(dir)
	if err != nil {
		return nil, err
	}
	defer r.close()
	head, err := git(dir, "rev-parse", "--verify", "HEAD^{commit}").Output()
	if err != nil {
		return nil, fmt.Errorf("git rev-parse HEAD: %w", err)
	}
	commit, err := r.read(gitPath(head), "commit")
	if err != nil {
		return nil, err
	}
	line, _, _ := bytes.Cut(commit, []byte{'\n'})
	root, ok := bytes.CutPrefix(line, []byte("tree "))
	if !ok {
		return nil, fmt.Errorf("commit %s has no tree line", gitPath(head))
	}
	var tree []TreeFile
	err = r.walk(string(root), "", &tree)
	return tree, err
}

// Dirty lists the paths whose working copy differs from HEAD, as the raw
// repository-root paths Tree returns, whatever directory of the repository dir
// is. It does not ask git whether a file is clean: git status trusts the
// index's assume-unchanged and skip-worktree bits, core.filemode, a
// submodule's ignore setting and an fsmonitor, and each of those hid an edit
// from Dirty in turn (Codex, #18100, six rounds). Instead every tracked entry
// of Tree is compared with the bytes on disk: a blob by its hash and its
// executable bit, a symlink by its target, a gitlink by the commit the
// submodule has checked out and, recursively, by that submodule's own Dirty.
// No index or config state is consulted. The index is still diffed against
// HEAD (NUL-delimited, so a name is never git's quoted display form) only to
// add what the tree walk cannot see: a staged new path, such as the new name
// of a rename or copy. That diff reads object ids alone and never opens a
// working file, so no filter, textconv or fsmonitor runs during Dirty: git
// status refreshes the index and runs clean filters, and a filter can rewrite
// a file Dirty already verified (Codex, #19071).
func Dirty(dir string) ([]string, error) {
	top, err := git(dir, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return nil, fmt.Errorf("git rev-parse --show-toplevel: %w", err)
	}
	root := gitPath(top)
	// The worktree git resolves must be the checkout dir is in: the nearest
	// directory at or above dir holding a .git. A core.worktree pointing at
	// another clean checkout, elsewhere or enclosing dir, would otherwise be
	// verified in dir's place (Codex, #19071, twice). Containment alone is
	// not identity: an edited clone at /work/edited redirected to a clean
	// /work is inside it.
	own, err := checkoutRoot(dir)
	if err != nil || !sameDir(own, root) {
		return nil, fmt.Errorf("git resolves %s to the worktree %s, not its own checkout %s", dir, root, own)
	}
	tree, err := Tree(root)
	if err != nil {
		return nil, err
	}
	var dirty []string
	var blobs []TreeFile // regular files, hashed in one batch
	realDirs := map[string]bool{}
	for _, f := range tree {
		d, hash, eerr := entryDirty(root, f)
		if eerr != nil {
			return nil, eerr
		}
		switch {
		case !ancestorsReal(root, f.Path, realDirs):
			// A tracked file is read through its directories: one that is
			// now a symlink (to a clean copy elsewhere, say) would have the
			// file verified outside this checkout (Codex, #19071).
			dirty = append(dirty, f.Path)
		case d:
			dirty = append(dirty, f.Path)
		case hash:
			blobs = append(blobs, f)
		}
	}
	hashed, err := hashFiles(root, blobs)
	if err != nil {
		return nil, err
	}
	dirty = append(dirty, hashed...)
	// --no-renames: rename and copy detection reads blob contents, and in a
	// partial clone a missing blob is fetched through the remote's
	// configured transport (Codex, #19071). An add and a delete still name
	// both paths.
	out, err := git(root, "diff-index", "--cached", "--name-status", "-z", "--no-renames", "--ignore-submodules=none", "HEAD").Output()
	if err != nil {
		return nil, err
	}
	for _, p := range parseNameStatusZ(out) {
		if !slices.Contains(dirty, p) {
			dirty = append(dirty, p)
		}
	}
	return dirty, nil
}

// ancestorsReal reports whether every directory between root and p is a
// real directory, never a symlink: Lstat on p alone follows a symlinked
// parent. Verified directories are remembered in seen.
func ancestorsReal(root, p string, seen map[string]bool) bool {
	for d := path.Dir(p); d != "."; d = path.Dir(d) {
		if seen[d] {
			return true // d's own ancestors were verified with it
		}
		info, err := os.Lstat(path.Join(root, d))
		if err != nil || !info.IsDir() {
			return false
		}
	}
	for d := path.Dir(p); d != "." && !seen[d]; d = path.Dir(d) {
		seen[d] = true
	}
	return true
}

// entryDirty compares one tree entry with the disk without hashing a regular
// file: it reports a difference found outright, or that the file's bytes still
// need hashing (its type and executable bit match).
func entryDirty(root string, f TreeFile) (dirty, hash bool, err error) {
	full := path.Join(root, f.Path)
	switch f.Mode {
	case "160000":
		dirty, err = gitlinkDirty(full, f.Blob)
		return dirty, false, err
	case "120000":
		target, lerr := os.Readlink(full)
		if lerr != nil {
			return true, false, nil //nolint:nilerr // gone, or no longer a symlink: a difference, not a failure
		}
		sum, herr := hashObject(root, []string{"--stdin", "--no-filters"}, target)
		return strings.TrimSpace(sum) != f.Blob, false, herr
	}
	info, lerr := os.Lstat(full)
	if lerr != nil || !info.Mode().IsRegular() || (f.Mode == "100755") != (info.Mode().Perm()&0o100 != 0) {
		return true, false, nil //nolint:nilerr // missing, retyped or re-moded: a difference, not a failure
	}
	return false, true, nil
}

// gitlinkDirty reports whether the submodule at full is checked out at a
// commit other than want, or holds a change of its own at any depth. A
// submodule that is not checked out has nothing that can differ.
func gitlinkDirty(full, want string) (bool, error) {
	// The gitlink's path itself first, without following it: only a path
	// that does not exist at all is an absent checkout. A symlink (dangling
	// or not) or a file in its place is a type change, whatever the index
	// says of it (Codex, #19071: a dangling symlink read as absent).
	info, err := os.Lstat(full)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil || !info.IsDir() {
		return true, nil //nolint:nilerr // unreadable or no longer a directory: a difference
	}
	if _, err := os.Stat(path.Join(full, ".git")); err != nil {
		// No metadata does not mean no files: a populated directory whose
		// .git was removed holds sources nothing can verify against the
		// gitlink, so it is dirty. Only a VERIFIED missing or empty directory
		// is not checked out: a directory replaced by a file, or one that
		// cannot be read, is a difference, never a clean checkout.
		if !errors.Is(err, fs.ErrNotExist) {
			return true, nil
		}
		entries, rerr := os.ReadDir(full)
		if rerr != nil {
			return !errors.Is(rerr, fs.ErrNotExist), nil
		}
		return len(entries) > 0, nil
	}
	// The checkout git reads must be the files under full: a core.worktree
	// in the submodule's config can point at another clean checkout of the
	// same commit, and Dirty would then hash that one.
	if top, terr := git(full, "rev-parse", "--show-toplevel").Output(); terr != nil || !sameDir(gitPath(top), full) {
		return true, nil //nolint:nilerr // a root that cannot be shown to be this directory is a difference
	}
	head, err := git(full, "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(head)) != want {
		return true, nil //nolint:nilerr // unreadable HEAD is not HEAD's commit
	}
	inner, err := Dirty(full)
	return len(inner) > 0, err
}

// git is every git command this package runs, in dir. Nothing outside the
// repository's committed objects may change what it reads: replacement refs
// are off (a git replace of HEAD's commit would hand ls-tree another tree,
// Codex #19071), and no GIT_* variable of this process (GIT_DIR,
// GIT_WORK_TREE, GIT_INDEX_FILE, GIT_OBJECT_DIRECTORY, GIT_CONFIG_*, ...)
// reaches it to point it at another repository or checkout. A worktree
// redirected by the repository's own config (core.worktree) is caught by
// the callers' within and sameDir checks.
func git(dir string, args ...string) *exec.Cmd {
	cmd := exec.Command("git", append([]string{"--no-replace-objects", "-c", "core.fsmonitor=false", "-C", dir}, args...)...) //nolint:gosec // the argv is this package's own; dir is a repository path
	// GIT_NO_LAZY_FETCH: a partial clone never fetches a missing object
	// (and so never runs a remote helper or core.sshCommand) mid-check.
	env := []string{"GIT_NO_REPLACE_OBJECTS=1", "GIT_NO_LAZY_FETCH=1"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	cmd.Env = env
	return cmd
}

// checkoutRoot is the nearest directory at or above dir that holds a .git
// entry (a directory, or a file pointing at one): the checkout git discovers
// from dir before any core.worktree moves it.
func checkoutRoot(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	d, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Lstat(filepath.Join(d, ".git")); err == nil {
			return d, nil
		}
		parent := filepath.Dir(d)
		if parent == d {
			return "", fmt.Errorf("no .git at or above %s", dir)
		}
		d = parent
	}
}

// gitPath is a path git printed on one line: only the terminating newline
// is removed. A path may begin or end with spaces or tabs, and trimming them
// names another directory (Codex, #19071).
func gitPath(out []byte) string {
	return strings.TrimSuffix(string(out), "\n")
}

// sameDir reports whether a and b name the same directory once symlinks are resolved.
func sameDir(a, b string) bool {
	ra, aerr := filepath.EvalSymlinks(a)
	rb, berr := filepath.EvalSymlinks(b)
	return aerr == nil && berr == nil && ra == rb
}

// hashObject is git hash-object with args, the object read from stdin.
func hashObject(root string, args []string, stdin string) (string, error) {
	cmd := git(root, append([]string{"hash-object"}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	return string(out), err
}

// hashFiles returns the paths of files whose working bytes, read raw, do not
// hash to the recorded blob. --no-filters: a clean filter (or eol conversion)
// can map an edited file back to HEAD's blob, and the build consumes the raw
// bytes. A checkout whose smudge/eol conversion makes raw bytes differ from the
// blob therefore reports dirty, which fails closed (Codex, #18100). A path that
// --stdin-paths would not read back as written (a newline, or a leading '"',
// which it unquotes as a C string) is hashed one by one.
func hashFiles(root string, files []TreeFile) ([]string, error) {
	var paths []string
	var batch []TreeFile
	for _, f := range files {
		if !strings.ContainsAny(f.Path, "\n\r") && !strings.HasPrefix(f.Path, `"`) {
			batch = append(batch, f)
			continue
		}
		out, err := git(root, "hash-object", "--no-filters", "--", f.Path).Output()
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(out)) != f.Blob {
			paths = append(paths, f.Path)
		}
	}
	batched, err := hashBatch(root, batch)
	return append(paths, batched...), err
}

// hashBatch is hashFiles for paths that fit one line each.
func hashBatch(root string, batch []TreeFile) ([]string, error) {
	if len(batch) == 0 {
		return nil, nil
	}
	var in strings.Builder
	for _, f := range batch {
		in.WriteString(f.Path + "\n")
	}
	out, err := hashObject(root, []string{"--stdin-paths", "--no-filters"}, in.String())
	if err != nil {
		return nil, err
	}
	sums := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(sums) != len(batch) {
		return nil, fmt.Errorf("git hash-object hashed %d of %d files", len(sums), len(batch))
	}
	var paths []string
	for i, f := range batch {
		if sums[i] != f.Blob {
			paths = append(paths, f.Path)
		}
	}
	return paths, nil
}

// parseNameStatusZ reads `git diff-index --name-status -z`: a status
// field, then one path, or two (old, new) for a rename or copy (R or C).
func parseNameStatusZ(out []byte) []string {
	var paths []string
	recs := bytes.Split(bytes.TrimSuffix(out, []byte{0}), []byte{0})
	for i := 0; i < len(recs); i++ {
		if len(recs[i]) == 0 {
			continue
		}
		n := 1
		if c := recs[i][0]; c == 'R' || c == 'C' {
			n = 2
		}
		for j := 1; j <= n && i+j < len(recs); j++ {
			paths = append(paths, string(recs[i+j]))
		}
		i += n
	}
	return paths
}

// Question is something init could not decide and an agent must answer.
type Question struct {
	Target string `json:"target,omitempty"`
	Ask    string `json:"ask"`
}

// Draft is init's proposal.
type Draft struct {
	Policy    Policy     `json:"policy"`
	Questions []Question `json:"questions"`
}

var nameClean = regexp.MustCompile(`[^a-z0-9._-]+`)

func targetName(dir, fallback string) string {
	base := dir
	if dir == "." || dir == "" {
		base = fallback
	}
	n := strings.Trim(nameClean.ReplaceAllString(strings.ToLower(strings.ReplaceAll(base, "/", "-")), "-"), "-.")
	if n == "" {
		n = "root"
	}
	return n
}

func under(dir, p string) string {
	if dir == "." || dir == "" {
		return p
	}
	return dir + "/" + p
}

func dedupe(s []string) []string {
	var out []string
	for _, v := range s {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// relUp is the path from dir back to the repository root, with a trailing slash.
func relUp(dir string) string {
	if dir == "." || dir == "" {
		return ""
	}
	return strings.Repeat("../", strings.Count(dir, "/")+1)
}

var replaceLocal = regexp.MustCompile(`(?m)^\s*(?:replace\s+)?\S+(?:\s+v\S+)?\s+=>\s+(\.{1,2}/\S*)`)

// goLocalReplaces is every repository directory a go.mod's replace points at.
func goLocalReplaces(root, dir string) []string {
	b, err := os.ReadFile(path.Join(root, dir, "go.mod")) //nolint:gosec // a tracked path of the repository being drafted
	if err != nil {
		return nil
	}
	var out []string
	for _, m := range replaceLocal.FindAllStringSubmatch(string(b), -1) {
		target := path.Clean(path.Join(dir, m[1]))
		if !strings.HasPrefix(target, "..") {
			out = append(out, under(target, "**/*.go"), under(target, "go.mod"))
		}
	}
	return out
}

// goHasMain reports whether the module in dir has a main package that its
// drafted go build ./... builds. A main package ./... skips (testdata/,
// vendor/, a _ or . directory, a nested module) builds no product, so a
// module whose only main is a fixture is a library (Codex, #18100).
func goHasMain(root, dir string, tree []TreeFile, has map[string]bool) bool {
	for _, f := range tree {
		if !strings.HasSuffix(f.Path, ".go") || strings.HasSuffix(f.Path, "_test.go") || !inGoPackages(dir, f.Path, has) {
			continue
		}
		// go build ./... compiles a file only when its build constraints
		// and GOOS/GOARCH name suffix select it: a //go:build ignore
		// generator in package main builds nothing (Codex, #19081).
		if ok, err := build.Default.MatchFile(path.Join(root, path.Dir(f.Path)), path.Base(f.Path)); err != nil || !ok {
			continue
		}
		b, err := os.ReadFile(path.Join(root, f.Path)) //nolint:gosec // a tracked path of the repository being drafted
		if err == nil && regexp.MustCompile(`(?m)^package main\b`).Match(b) {
			return true
		}
	}
	return false
}

// inGoPackages reports whether file belongs to a package the pattern ./...
// matches when run in the module at modDir: go skips directories named
// testdata or vendor, those beginning with _ or ., and nested modules.
func inGoPackages(modDir, file string, has map[string]bool) bool {
	rel := file
	if modDir != "." {
		if !strings.HasPrefix(file, modDir+"/") {
			return false
		}
		rel = strings.TrimPrefix(file, modDir+"/")
	}
	d := path.Dir(rel)
	if d == "." {
		return true
	}
	segs := strings.Split(d, "/")
	for i, seg := range segs {
		if seg == "testdata" || seg == "vendor" || strings.HasPrefix(seg, "_") || strings.HasPrefix(seg, ".") {
			return false
		}
		if has[under(modDir, strings.Join(segs[:i+1], "/")+"/go.mod")] {
			return false
		}
	}
	return true
}

// nodeLockIn is the lockfile in dir and the package manager it names.
func nodeLockIn(has map[string]bool, dir string) (string, string) {
	switch {
	case has[under(dir, "pnpm-lock.yaml")]:
		return under(dir, "pnpm-lock.yaml"), "pnpm"
	case has[under(dir, "yarn.lock")]:
		return under(dir, "yarn.lock"), "yarn"
	case has[under(dir, "package-lock.json")]:
		return under(dir, "package-lock.json"), "npm"
	}
	return "", "npm"
}

// packageJSON is what drafting reads from a package.json, parsed as JSON: a
// pattern over the text stops at a brace or quote inside a script's value
// (Codex, #18100).
type packageJSON struct {
	Name           string            `json:"name"`
	Scripts        map[string]string `json:"scripts"`
	Workspaces     json.RawMessage   `json:"workspaces"`
	PackageManager string            `json:"packageManager"`
}

func readPackageJSON(root, dir string) (packageJSON, bool) {
	var p packageJSON
	b, err := os.ReadFile(path.Join(root, dir, "package.json")) //nolint:gosec // a tracked path of the repository being drafted
	if err != nil || json.Unmarshal(b, &p) != nil {
		return packageJSON{}, false
	}
	return p, true
}

// nodePackageName is a package.json's name, or "" when it has none. Only a
// name a shell can carry inside single quotes is returned.
func nodePackageName(root, dir string) string {
	p, _ := readPackageJSON(root, dir)
	if strings.ContainsAny(p.Name, "'\\") {
		return ""
	}
	return p.Name
}

// nodeScripts is a package.json's script names, sorted, and whether it is a
// workspace root.
func nodeScripts(root, dir string) ([]string, bool) {
	p, ok := readPackageJSON(root, dir)
	if !ok {
		return nil, false
	}
	names := make([]string, 0, len(p.Scripts))
	for n := range p.Scripts {
		names = append(names, n)
	}
	slices.Sort(names)
	ws := len(p.Workspaces) > 0 && string(p.Workspaces) != "null" || fileExists(path.Join(root, dir, "pnpm-workspace.yaml"))
	return names, ws
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
