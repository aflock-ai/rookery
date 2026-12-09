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

// Package workspacejob is what a workspace does with a step name
// (docs/design/planned/pushgate-compute.md 4.7): it reads the step's argv from
// the repository's own .cilock/flake.nix at the checked-out sha, realizes the
// flake's toolchain with Nix, refuses it unless every store path in its
// closure hashes to what .cilock-toolchain.lock pins, and runs the argv with
// that toolchain and nothing else on PATH.
//
// It supplies the three functions workspacelink.Node calls (Step, Run,
// Results). No argument it executes comes from the wire: the link carries a
// step name, and the argv comes out of a file at the grant's sha.
//
// `cilock run --local <step>` uses the same Job, so the laptop and the
// workspace realize the same closure and run the same argv.
package workspacejob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
)

// Limits on what a flake may ask for. They bound parsing, not the step.
const (
	maxSteps      = 256
	maxArgv       = 256
	maxArgBytes   = 4096
	maxNixOutput  = 4 << 20
	maxLockBytes  = 1 << 16
	maxFlakeFiles = 4096
	evalTimeout   = 2 * time.Minute
	lockFile      = ".cilock-toolchain.lock" // beside .cilock, never inside it: a derivation that reads ./. must not see the file that pins it
	flakeDirName  = ".cilock"
	nixFlakeFile  = "flake.nix"
	nixLockFile   = "flake.lock"
	defaultStore  = "/nix/store"
	storeNameExpr = `^[0-9a-df-np-sv-z]{32}-[A-Za-z0-9+._?=-]+$`
)

var storeNameRE = regexp.MustCompile(storeNameExpr)

// Exec runs one program and returns its stdout. dir is the working directory.
type Exec func(ctx context.Context, dir, name string, args ...string) ([]byte, error)

// Job realizes toolchains and runs steps for one checkout.
type Job struct {
	Nix      string // the nix binary; default "nix"
	System   string // the Nix system; default derived from GOOS and GOARCH
	StoreDir string // default /nix/store
	Home     string // HOME for steps: the persistent cache directory on the workspace volume
	Exec     Exec   // default runs the program

	mu   sync.Mutex
	next struct{ sha, step string } // what Step last answered for
	last *Record                    // the last run's toolchain record

}

func (j *Job) nix() string {
	if j.Nix != "" {
		return j.Nix
	}
	return "nix"
}

func (j *Job) store() string {
	if j.StoreDir != "" {
		return j.StoreDir
	}
	return defaultStore
}

func (j *Job) system() (string, error) {
	if j.System != "" {
		return j.System, nil
	}
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	if arch == "" || (runtime.GOOS != "linux" && runtime.GOOS != "darwin") {
		return "", fmt.Errorf("no Nix system for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	return arch + "-" + runtime.GOOS, nil
}

func (j *Job) exec(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	if j.Exec != nil {
		return j.Exec(ctx, dir, name, args...)
	}
	return runExec(ctx, dir, name, args...)
}

func runExec(ctx context.Context, dir, name string, args ...string) ([]byte, error) {
	c := exec.CommandContext(ctx, name, args...) //nolint:gosec // name is the configured nix binary; args are built in this package
	c.Dir = dir
	var out, errb bytes.Buffer
	c.Stdout = &limitWriter{w: &out, n: maxNixOutput}
	c.Stderr = &limitWriter{w: &errb, n: 4096}
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		return nil, fmt.Errorf("%s %s: %w: %s", filepath.Base(name), args[len(args)-1], err, msg)
	}
	return out.Bytes(), nil
}

// limitWriter keeps the first n bytes and drops the rest, so a program cannot
// make this process hold its whole output.
type limitWriter struct {
	w *bytes.Buffer
	n int
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if room := l.n - l.w.Len(); room > 0 {
		l.w.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// flakeRef checks the files a flake evaluation will read and returns the flake
// reference of the .cilock directory. Every one must be a plain file inside the
// checkout: a symlink could point a flake at a file the checkout does not hold.
func flakeRef(repoDir string) (string, error) {
	dir := filepath.Join(repoDir, flakeDirName)
	for _, p := range []string{dir, filepath.Join(dir, nixFlakeFile), filepath.Join(dir, nixLockFile)} {
		fi, err := os.Lstat(p)
		if err != nil {
			return "", fmt.Errorf("workspace file: %w", err)
		}
		if p == dir && !fi.IsDir() || p != dir && !fi.Mode().IsRegular() {
			return "", fmt.Errorf("workspace file %s is not a plain file or directory", p)
		}
	}
	// Everything the flake can import lives under .cilock: a symlink anywhere in
	// it could pull in a file the tree does not hold.
	n := 0
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if n++; n > maxFlakeFiles {
			return fmt.Errorf("%s holds more than %d entries", dir, maxFlakeFiles)
		}
		return checkFlakeEntry(p, d)
	}); err != nil {
		return "", fmt.Errorf("workspace file: %w", err)
	}
	if strings.ContainsAny(dir, "#?%\x00") {
		return "", fmt.Errorf("checkout path %q cannot be a flake reference", dir)
	}
	return "path:" + dir, nil
}

// checkFlakeEntry admits a plain file or a non-empty directory under .cilock.
// git tracks no directories: an empty one is hashed by path: and absent from a
// clean checkout of the commit, so the pin would differ.
func checkFlakeEntry(p string, d fs.DirEntry) error {
	if !d.IsDir() {
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s is not a plain file", p)
		}
		return nil
	}
	f, err := os.Open(p) //nolint:gosec // a directory under the checked .cilock
	if err != nil {
		return err
	}
	_, err = f.Readdirnames(1)
	_ = f.Close()
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("%s is an empty directory, which git does not track", p)
	}
	return err
}

var nixSafety = []string{
	"--extra-experimental-features", "nix-command flakes",
	"--option", "allow-import-from-derivation", "false",
	"--option", "accept-flake-config", "false",
}

// Step is a workspacelink.StepFunc: the argv the flake at repoDir maps step to.
func (j *Job) Step(ctx context.Context, repoDir, sha, step string) ([]string, error) {
	if !workspacelink.ValidStep(step) {
		return nil, fmt.Errorf("step %q is not a legal step name", step)
	}
	ref, err := flakeRef(repoDir)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, evalTimeout)
	defer cancel()
	args := append(append([]string{}, nixSafety...), "eval", "--json", "--no-update-lock-file", "--no-write-lock-file", ref+"#cilock.steps")
	out, err := j.exec(ctx, repoDir, j.nix(), args...)
	if err != nil {
		return nil, fmt.Errorf("evaluating cilock.steps: %w", err)
	}
	var steps map[string]json.RawMessage
	if err := strictJSON(out, &steps); err != nil {
		return nil, fmt.Errorf("cilock.steps is not an object of argv lists: %w", err)
	}
	if len(steps) > maxSteps {
		return nil, fmt.Errorf("cilock.steps has %d steps, more than %d", len(steps), maxSteps)
	}
	raw, ok := steps[step]
	if !ok {
		return nil, fmt.Errorf("the flake at %s defines no step %q", shortSha(sha), step)
	}
	// Pointers, because a JSON null decodes to "" in a []string and would hand
	// the step an argument the flake never wrote.
	var elems []*string
	if err := strictJSON(raw, &elems); err != nil {
		return nil, fmt.Errorf("step %q is not a list of strings: %w", step, err)
	}
	argv := make([]string, len(elems))
	for i, e := range elems {
		if e == nil {
			return nil, fmt.Errorf("step %q: argument %d is null", step, i)
		}
		argv[i] = *e
	}
	if err := checkArgv(argv); err != nil {
		return nil, fmt.Errorf("step %q: %w", step, err)
	}
	j.mu.Lock()
	j.next.sha, j.next.step = sha, step
	j.mu.Unlock()
	return argv, nil
}

func checkArgv(argv []string) error {
	if len(argv) == 0 || len(argv) > maxArgv {
		return fmt.Errorf("argv has %d elements, want 1 to %d", len(argv), maxArgv)
	}
	for i, a := range argv {
		if len(a) > maxArgBytes || strings.ContainsRune(a, 0) || (i == 0 && a == "") {
			return fmt.Errorf("argument %d is empty, has a NUL, or is over %d bytes", i, maxArgBytes)
		}
	}
	return nil
}

func strictJSON(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func shortSha(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// realize builds the toolchain and returns its store path and the digest of
// its closure, which is what the lock pins.
func (j *Job) realize(ctx context.Context, repoDir string) (system, out, digest string, closure []string, err error) {
	if system, err = j.system(); err != nil {
		return "", "", "", nil, err
	}
	ref, err := flakeRef(repoDir)
	if err != nil {
		return "", "", "", nil, err
	}
	attr := ref + "#packages." + system + ".toolchain"
	built, err := j.exec(ctx, repoDir, j.nix(), append(append([]string{}, nixSafety...),
		"build", "--no-link", "--print-out-paths", "--no-update-lock-file", "--no-write-lock-file", attr)...)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("realizing the toolchain: %w", err)
	}
	if out, err = j.storePath(string(built)); err != nil {
		return "", "", "", nil, err
	}
	info, err := j.exec(ctx, repoDir, j.nix(), append(append([]string{}, nixSafety...),
		"path-info", "--json", "--recursive", out)...)
	if err != nil {
		return "", "", "", nil, fmt.Errorf("reading the toolchain closure: %w", err)
	}
	digest, closure, err = j.closureDigest(info, out)
	return system, out, digest, closure, err
}

// storePath accepts exactly one output line naming a store path.
func (j *Job) storePath(s string) (string, error) {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) != 1 {
		return "", fmt.Errorf("nix build printed %d outputs, want 1", len(lines))
	}
	p := lines[0]
	if filepath.Dir(p) != filepath.Clean(j.store()) || !storeNameRE.MatchString(filepath.Base(p)) {
		return "", fmt.Errorf("nix build printed %q, which is not a path in %s", p, j.store())
	}
	return p, nil
}

type pathInfo struct {
	Path    string `json:"path"`
	NarHash string `json:"narHash"`
}

// closureDigest hashes the sorted "path<TAB>narHash" lines of every path in
// the closure. Pinning the digest, not the top path's hash, matters: a
// buildEnv is symlinks, so its own hash does not cover the compiler it points
// at.
func (j *Job) closureDigest(info []byte, out string) (string, []string, error) {
	infos, err := parsePathInfo(info)
	if err != nil {
		return "", nil, err
	}
	lines := make([]string, 0, len(infos))
	paths := make([]string, 0, len(infos))
	seen := false
	for _, pi := range infos {
		if filepath.Dir(pi.Path) != filepath.Clean(j.store()) || !storeNameRE.MatchString(filepath.Base(pi.Path)) {
			return "", nil, fmt.Errorf("closure names %q, which is not a store path", pi.Path)
		}
		if !strings.HasPrefix(pi.NarHash, "sha256-") || len(pi.NarHash) < len("sha256-")+8 || strings.ContainsAny(pi.NarHash, "\t\n ") {
			return "", nil, fmt.Errorf("closure path %s has no sha256 narHash", pi.Path)
		}
		seen = seen || pi.Path == out
		lines = append(lines, pi.Path+"\t"+pi.NarHash+"\n")
		paths = append(paths, pi.Path)
	}
	if !seen {
		return "", nil, fmt.Errorf("the closure does not contain the toolchain output %s", out)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "")))
	return hex.EncodeToString(sum[:]), paths, nil
}

// parsePathInfo reads `nix path-info --json` in both of its shapes: a list of
// objects with a path, and an object keyed by path.
func parsePathInfo(b []byte) ([]pathInfo, error) {
	var list []pathInfo
	if err := strictJSON(b, &list); err == nil {
		return list, nil
	}
	var byPath map[string]pathInfo
	if err := strictJSON(b, &byPath); err != nil {
		return nil, fmt.Errorf("nix path-info output is neither shape: %w", err)
	}
	for p, pi := range byPath {
		pi.Path = p
		byPath[p] = pi
	}
	list = make([]pathInfo, 0, len(byPath))
	for _, pi := range byPath {
		list = append(list, pi)
	}
	return list, nil
}

// readPlain reads a small regular file and refuses a symlink: the lock is a
// contributor's file, and a link would read, and with an error quote, another.
func readPlain(path string) ([]byte, error) {
	li, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a plain file", path)
	}
	f, err := os.Open(path) //nolint:gosec // checked against the Lstat above
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return nil, fmt.Errorf("%s changed while it was opened", path)
	}
	// One byte past the cap: a file over it is refused, never truncated, since a
	// truncated lock rewritten by WriteLock would drop the pins beyond the cut.
	b, err := io.ReadAll(io.LimitReader(f, maxLockBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxLockBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxLockBytes)
	}
	return b, nil
}

// pinned returns the digest the lock holds for system. A missing file, a
// missing entry and any line parseLock refuses are all refusals.
func pinned(repoDir, system string) (string, error) {
	b, err := readPlain(filepath.Join(repoDir, lockFile))
	if err != nil {
		return "", fmt.Errorf("no %s (run `cilock workspace lock`): %w", lockFile, err)
	}
	pins, err := parseLock(b)
	if err != nil {
		return "", err
	}
	got, ok := pins[system]
	if !ok {
		return "", fmt.Errorf("%s pins no toolchain for %s", lockFile, system)
	}
	return got, nil
}

var (
	lockSystemRE = regexp.MustCompile(`^[a-z0-9_]+-[a-z0-9_]+$`)
	lockDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// parseLock reads every pin in a lock. Each line is blank, a comment, or
// `<system> sha256:<64 hex>`, and a system is pinned at most once. Every line
// is checked, not only the reader's own system's, so a merge-conflict marker or
// a stray field is refused wherever it sits. An error never quotes the line: a
// lock is a contributor's file.
func parseLock(b []byte) (map[string]string, error) {
	pins := map[string]string{}
	for n, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || strings.HasPrefix(f[0], "#") {
			continue
		}
		if len(f) != 2 || !lockSystemRE.MatchString(f[0]) || !lockDigestRE.MatchString(f[1]) {
			return nil, fmt.Errorf("%s line %d is not `<system> sha256:<64 hex>`", lockFile, n+1)
		}
		if _, dup := pins[f[0]]; dup {
			return nil, fmt.Errorf("%s pins %s twice", lockFile, f[0])
		}
		pins[f[0]] = strings.TrimPrefix(f[1], "sha256:")
	}
	return pins, nil
}

// matchesIndex refuses unless .cilock on disk is exactly what git's index
// holds for it: the same set of files, each byte-identical to its staged blob
// with the same executable bit, no submodule, symlink or conflict, and no
// attribute that would rewrite the bytes on checkout. `nix build path:.cilock`
// hashes the directory as it is on disk, so any difference (an untracked or
// ignored file, CRLF under `eol=lf`, an unstaged edit, a mode change) would
// write a pin that a clean checkout of the commit cannot reproduce. A pending
// edit is fine once it is staged: the commit then carries those bytes.
func (j *Job) matchesIndex(ctx context.Context, repoDir string) error {
	index, err := j.indexEntries(ctx, repoDir)
	if err != nil {
		return err
	}
	disk, err := flakeFiles(repoDir)
	if err != nil {
		return err
	}
	var extra, missing []string
	for _, p := range disk {
		if _, ok := index[p]; !ok {
			extra = append(extra, p)
		}
	}
	for p := range index {
		if !slices.Contains(disk, p) {
			missing = append(missing, p)
		}
	}
	if len(extra) > 0 {
		return fmt.Errorf("%s holds files git's index does not (%s); the pin would not reproduce from the commit: git add them or remove them", flakeDirName, strings.Join(extra, ", "))
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return fmt.Errorf("git's index holds files missing from %s (%s): stage the deletion or restore them", flakeDirName, strings.Join(missing, ", "))
	}
	if err := j.sameBlobs(ctx, repoDir, disk, index); err != nil {
		return err
	}
	return j.noCheckoutRewrite(ctx, repoDir, disk)
}

type indexEntry struct{ mode, blob string }

// indexEntries reads git's stage-0 entries under .cilock, keyed by the path
// relative to repoDir, and refuses anything but a regular file.
func (j *Job) indexEntries(ctx context.Context, repoDir string) (map[string]indexEntry, error) {
	out, err := j.exec(ctx, repoDir, "git", "ls-files", "--stage", "-z", "--", flakeDirName)
	if err != nil {
		return nil, fmt.Errorf("reading git's index for %s: %w", flakeDirName, err)
	}
	index := map[string]indexEntry{}
	for _, rec := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		if rec == "" {
			continue
		}
		meta, path, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			return nil, errors.New("git ls-files printed a record it should not")
		}
		if f[2] != "0" {
			return nil, fmt.Errorf("%s has an unresolved merge conflict in git's index", path)
		}
		if f[0] != "100644" && f[0] != "100755" {
			return nil, fmt.Errorf("%s is not a regular file in git (mode %s): a submodule or symlink under %s cannot be pinned", path, f[0], flakeDirName)
		}
		index[path] = indexEntry{mode: f[0], blob: f[1]}
	}
	return index, nil
}

// flakeFiles lists the files under .cilock, relative to repoDir with forward
// slashes, sorted. flakeRef has already refused anything but plain files and
// non-empty directories.
func flakeFiles(repoDir string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(filepath.Join(repoDir, flakeDirName), func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(repoDir, p)
		if err != nil {
			return err
		}
		files = append(files, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(files)
	return files, err
}

// sameBlobs hashes each file's bytes as git would store them with no filter
// and compares the hash and the executable bit with the staged entry.
func (j *Job) sameBlobs(ctx context.Context, repoDir string, files []string, index map[string]indexEntry) error {
	out, err := j.exec(ctx, repoDir, "git", append([]string{"hash-object", "--no-filters", "--"}, files...)...)
	if err != nil {
		return fmt.Errorf("hashing %s: %w", flakeDirName, err)
	}
	sums := strings.Fields(string(out))
	if len(sums) != len(files) {
		return fmt.Errorf("git hash-object returned %d hashes for %d files", len(sums), len(files))
	}
	for i, p := range files {
		e := index[p]
		if sums[i] != e.blob {
			return fmt.Errorf("%s differs from the copy staged in git (an unstaged edit, or line endings git rewrote): git add it", p)
		}
		fi, err := os.Lstat(filepath.Join(repoDir, filepath.FromSlash(p)))
		if err != nil {
			return err
		}
		// git records 100755 from the owner execute bit alone.
		if exe := fi.Mode()&0o100 != 0; exe != (e.mode == "100755") {
			return fmt.Errorf("%s has a different executable bit from the copy staged in git: git add it", p)
		}
	}
	return nil
}

const attrEOL = "eol"

// noCheckoutRewrite refuses a checkout-time rewrite: a filter's smudge,
// eol=crlf, ident's $Id$ expansion or a working-tree-encoding would give a
// clean checkout bytes other than the blob. It reads the
// attributes from the index, which is what the commit carries, not from a
// working-tree .gitattributes that may not be staged.
func (j *Job) noCheckoutRewrite(ctx context.Context, repoDir string, files []string) error {
	out, err := j.exec(ctx, repoDir, "git", append([]string{"check-attr", "--cached", "-z", attrEOL, "filter", "ident", "working-tree-encoding", "--"}, files...)...)
	if err != nil {
		return fmt.Errorf("reading git attributes for %s: %w", flakeDirName, err)
	}
	f := strings.Split(strings.TrimRight(string(out), "\x00"), "\x00")
	if len(f)%3 != 0 {
		return errors.New("git check-attr printed a record it should not")
	}
	for i := 0; i < len(f); i += 3 {
		path, attr, val := f[i], f[i+1], f[i+2]
		set := val != "unspecified" && val != "unset"
		if (attr == attrEOL && val == "crlf") || (attr != attrEOL && set) {
			return fmt.Errorf("%s has git attribute %s=%s, which rewrites it on checkout, so the pin would not reproduce", path, attr, val)
		}
	}
	return nil
}

// LockLine realizes the toolchain and returns the line `.cilock-toolchain.lock`
// must hold for it. A person reviews the resulting change like any other.
func (j *Job) LockLine(ctx context.Context, repoDir string) (string, error) {
	system, _, digest, _, err := j.realize(ctx, repoDir)
	if err != nil {
		return "", err
	}
	return system + " sha256:" + digest, nil
}

// MergeLock returns existing with line's system pinned to line: that system's
// entry is replaced (or added) and every other line, comments included, is kept.
func MergeLock(existing []byte, line string) []byte {
	system, _, _ := strings.Cut(line, " ")
	var out []string
	for _, l := range strings.Split(strings.TrimRight(string(existing), "\n"), "\n") {
		if f := strings.Fields(l); len(f) > 0 && f[0] == system {
			continue
		}
		if l != "" || len(out) > 0 {
			out = append(out, l)
		}
	}
	return []byte(strings.Join(append(out, line), "\n") + "\n")
}

// WriteLock pins the toolchain realized from repoDir in its lock file.
func (j *Job) WriteLock(ctx context.Context, repoDir string) (string, error) {
	if _, err := flakeRef(repoDir); err != nil {
		return "", err
	}
	if err := j.matchesIndex(ctx, repoDir); err != nil {
		return "", err
	}
	line, err := j.LockLine(ctx, repoDir)
	if err != nil {
		return "", err
	}
	path := filepath.Join(repoDir, lockFile)
	old, err := readPlain(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	merged := MergeLock(old, line)
	if len(merged) > maxLockBytes {
		return "", fmt.Errorf("%s would be larger than %d bytes with this pin", lockFile, maxLockBytes)
	}
	if _, err := parseLock(merged); err != nil {
		return "", err
	}
	// A fresh temporary name: a fixed one could be a symlink the tree planted,
	// and writing to it would truncate its target.
	tmp, err := os.CreateTemp(repoDir, ".cilock-toolchain.lock.*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // gone after the rename; best effort otherwise
	if _, err := tmp.Write(merged); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o644); err != nil { //nolint:gosec // G302: a committed repository file
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	return line, os.Rename(tmp.Name(), path)
}
