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

// Package boxstep is what a Pushgate compute workspace's launched box runs
// for one step (docs/design/planned/pushgate-compute/c6h.md): it makes a fresh
// copy of the grant's commit from the node's checkout, read-only, and execs
// `cilock run` there with the step's environment, so the collection is signed
// through the launch's sign.sock. It runs as the agent, inside the unit, with
// no network.
package boxstep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// PlanName is the plan's file name in the agent's launch directory.
const PlanName = "plan.json"

// NonceEnv carries the run nonce into the step (cilockd-runner-backends.md §2).
const NonceEnv = "CILOCKD_RUN"

const maxPlanBytes = 64 << 10

// Plan is what the node fixed for one run. It is the node's word: the node
// wrote it into a directory the box sees read-only.
type Plan struct {
	Sha    string   `json:"sha"`
	Step   string   `json:"step"`
	Argv   []string `json:"argv"`    // argv[0] a Nix store path or a path inside the checkout
	BinDir string   `json:"bin_dir"` // the toolchain's bin, the step's whole PATH
	Nonce  string   `json:"nonce"`
	Repo   string   `json:"repo"` // the node's checkout, cloned read-only
}

var (
	shaRE   = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	stepRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	nonceRE = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
)

const storePrefix = "/nix/store/"

// ReadPlan reads the plan at path, which must be PlanName in launchDir:
// strict JSON, nothing trailing, every field checked.
func ReadPlan(path, launchDir string) (Plan, error) {
	if filepath.Clean(path) != filepath.Join(filepath.Clean(launchDir), PlanName) {
		return Plan{}, fmt.Errorf("boxstep: the plan must be %s in %s", PlanName, launchDir)
	}
	f, err := os.Open(filepath.Join(filepath.Clean(launchDir), PlanName)) // #nosec G304 -- the launch directory's one plan
	if err != nil {
		return Plan{}, err
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxPlanBytes+1))
	if err != nil || len(raw) > maxPlanBytes {
		return Plan{}, fmt.Errorf("boxstep: reading the plan: %v (at most %d bytes)", err, maxPlanBytes)
	}
	var p Plan
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Plan{}, fmt.Errorf("boxstep: the plan: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Plan{}, errors.New("boxstep: the plan has trailing data")
	}
	return p, p.check()
}

func (p Plan) check() error {
	switch {
	case !shaRE.MatchString(p.Sha):
		return fmt.Errorf("boxstep: sha %q is not a full lowercase object id", p.Sha)
	case !stepRE.MatchString(p.Step):
		return fmt.Errorf("boxstep: step %q is not a legal step name", p.Step)
	case len(p.Argv) == 0 || len(p.Argv) > 256:
		return errors.New("boxstep: argv must hold 1 to 256 arguments")
	case !inStore(p.Argv[0]) && !(strings.HasPrefix(p.Argv[0], "./") && filepath.IsLocal(p.Argv[0])):
		return fmt.Errorf("boxstep: argv[0] %q is neither in the Nix store nor ./ inside the checkout", p.Argv[0])
	case !inStore(p.BinDir):
		return fmt.Errorf("boxstep: bin dir %q is not in the Nix store", p.BinDir)
	case !nonceRE.MatchString(p.Nonce):
		return errors.New("boxstep: the nonce is not 32 to 128 lowercase hex digits")
	case !filepath.IsAbs(p.Repo) || filepath.Clean(p.Repo) != p.Repo:
		return fmt.Errorf("boxstep: repo %q is not a clean absolute path", p.Repo)
	}
	for _, a := range p.Argv {
		if strings.IndexByte(a, 0) >= 0 {
			return errors.New("boxstep: an argument holds a NUL")
		}
	}
	return nil
}

func inStore(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && strings.HasPrefix(p, storePrefix) && len(p) > len(storePrefix)
}

// passed are the variables the shim set that the step keeps; everything
// else in the box's environment is dropped.
var passed = []string{"CILOCK_EXPERIMENTAL_NODE", "CILOCK_LAUNCH_ID", "CILOCK_COLLECTION_DIR", "CILOCK_NODE_SIGN_SOCKET"}

// Box runs one plan in the agent's workspace.
type Box struct {
	Workspace string // the unit's WorkingDirectory
	// TrustedUID owns ComputeDir: root (0) on a node, where node setup makes it.
	TrustedUID int
	// Immutable reports a path's immutable attribute; nil reads it (chattr +i).
	Immutable func(path string) (bool, error)
	Cilock    string   // the root-owned cilock the unit runs
	Environ   []string // the box's environment, as the shim left it
	// Exec replaces the process with argv in dir (syscall.Exec after a chdir).
	Exec func(dir, argv0 string, argv, env []string) error
}

// Run makes <Workspace>/run a fresh copy of the plan's commit and execs
// cilock run there. It returns only on failure.
func (b Box) Run(ctx context.Context, p Plan) error {
	if err := p.check(); err != nil {
		return err
	}
	root := b.work()
	run := filepath.Join(root, "run")
	if err := b.clear(); err != nil {
		return err
	}
	// --shared reads the node's objects in place; --no-checkout then a
	// detached checkout of exactly the plan's sha.
	if err := git(ctx, "", "-c", "safe.directory="+p.Repo, "clone", "-q", "--shared", "--no-checkout", p.Repo, run); err != nil {
		return err
	}
	if err := git(ctx, run, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", p.Sha); err != nil {
		return err
	}
	head, err := gitOut(ctx, run, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	if head != p.Sha {
		return fmt.Errorf("boxstep: the copy is at %s, the plan's sha is %s", head, p.Sha)
	}
	cache := map[string]string{
		"GOCACHE":    filepath.Join(root, ".cache", "go-build"),
		"GOMODCACHE": filepath.Join(root, ".cache", "go-mod"),
		"HOME":       filepath.Join(root, ".home"),
	}
	env := []string{"PATH=" + p.BinDir, "LANG=C.UTF-8", "CI=true", NonceEnv + "=" + p.Nonce}
	for k, dir := range cache {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("boxstep: cache %s: %w", dir, err)
		}
		env = append(env, k+"="+dir)
	}
	for _, kv := range b.Environ {
		k, _, _ := strings.Cut(kv, "=")
		for _, keep := range passed {
			if k == keep {
				env = append(env, kv)
			}
		}
	}
	argv := append([]string{b.Cilock, "run", "--step", p.Step, "--env-capture-allowlist", NonceEnv,
		"-a", "environment", "-a", "alps-evidence", "-a", "git", "--"}, p.Argv...)
	return b.Exec(run, b.Cilock, argv, env)
}

// ComputeDir is the one directory under the agent's workspace that compute
// runs use, and WorkDir inside it is where the run's copy, HOME and the
// declared caches live, so an agent account that also does other work loses
// nothing outside it (review of c6h PR 2). Node setup makes ComputeDir
// root-owned, writable by no one else and immutable, and WorkDir owned by the
// agent.
// Ownership is the claim: the agent (or a checkout it makes, whatever files
// it carries) cannot make a root-owned directory, and a step cannot remove
// or replace WorkDir, whose parent it cannot write, nor rename ComputeDir,
// which is immutable (review of c6h PR 2, rounds 4 to 7, which found each
// in-workspace mark forgeable or removable; see c6h.md, Box ownership).
const (
	ComputeDir = "pushgate-compute"
	WorkDir    = "work"
)

func (b Box) work() string { return filepath.Join(b.Workspace, ComputeDir, WorkDir) }

// clear removes what earlier runs left in WorkDir, keeping only the declared
// caches (C6H-D3). HOME goes too, so a step cannot leave settings (go env -w)
// that steer the next. Nothing outside WorkDir is touched.
func (b Box) clear() error {
	if err := b.own(); err != nil {
		return err
	}
	work := b.work()
	if err := removeAllBut(work, map[string]bool{".cache": true}); err != nil {
		return err
	}
	// .cache, if it survived, is a real directory (removeAllBut keeps no
	// symlink), so clearing inside it stays inside WorkDir.
	return removeAllBut(filepath.Join(work, ".cache"), map[string]bool{"go-build": true, "go-mod": true})
}

// own refuses unless ComputeDir is a real directory owned by TrustedUID and
// writable by no one else, and WorkDir in it a real directory this process's
// user owns: anything else is not what node setup made, and nothing in it
// is cleared.
func (b Box) own() error {
	root := filepath.Join(b.Workspace, ComputeDir)
	fi, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("boxstep: %s does not exist: cilock node setup makes it", root)
	}
	if err != nil {
		return fmt.Errorf("boxstep: %s: %w", root, err)
	}
	if uid, ok := ownerUID(fi); !fi.IsDir() || !ok || uid != b.TrustedUID || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("boxstep: %s is not what node setup made (a real directory owned by uid %d and writable by no one else); refusing to clear anything in it",
			root, b.TrustedUID)
	}
	// Immutable, so the agent cannot rename it out of its own workspace and
	// leave the node unable to run a step until setup runs again.
	immutable := b.Immutable
	if immutable == nil {
		immutable = isImmutable
	}
	if pinned, err := immutable(root); err != nil || !pinned {
		return fmt.Errorf("boxstep: %s is not immutable (node setup sets chattr +i): %v; refusing to run", root, err)
	}
	work := b.work()
	fi, err = os.Lstat(work)
	if err != nil {
		return fmt.Errorf("boxstep: %s: %w (cilock node setup makes it)", work, err)
	}
	if uid, ok := ownerUID(fi); !fi.IsDir() || !ok || uid != os.Getuid() {
		return fmt.Errorf("boxstep: %s is not a real directory this agent owns; refusing to clear it", work)
	}
	return nil
}

func removeAllBut(dir string, keep map[string]bool) error {
	switch fi, err := os.Lstat(dir); {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("boxstep: clearing %s: %w", dir, err)
	case !fi.IsDir():
		return fmt.Errorf("boxstep: clearing %s: not a directory", dir)
	}
	// A step can leave dir itself read-only, and removing an entry needs
	// write permission on it. dir is WorkDir or a real directory under it,
	// so restoring that is safe.
	_ = os.Chmod(dir, 0o700) // #nosec G302 -- compute's own directory, checked above to be no link
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("boxstep: clearing %s: %w", dir, err)
	}
	for _, e := range entries {
		// A kept name survives only as a real directory: a step can leave a
		// symlink (or a file) there, and following it would clear, or cache
		// into, something outside WorkDir.
		if keep[e.Name()] && e.Type().IsDir() {
			continue
		}
		if err := forceRemove(filepath.Join(dir, e.Name())); err != nil {
			return fmt.Errorf("boxstep: clearing %s: %w", dir, err)
		}
	}
	return nil
}

// forceRemove is os.RemoveAll for a tree a step may have left read-only:
// every directory in it (never a symlink's target) gets its owner's write
// and search bits back first. The agent owns everything a step wrote.
func forceRemove(path string) error {
	_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700) // #nosec G302 G122 -- the agent's own directory, about to be removed; nothing else runs in the fresh box to swap it
		}
		return nil
	})
	return os.RemoveAll(path)
}

func git(ctx context.Context, dir string, args ...string) error {
	_, err := gitOut(ctx, dir, args...)
	return err
}

// gitOut runs git with no user or system config and no GIT_ variables.
func gitOut(ctx context.Context, dir string, args ...string) (string, error) {
	if dir != "" {
		args = append([]string{"-C", dir}, args...)
	}
	c := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=" + os.DevNull}, args...)...) // #nosec G204 -- fixed program; arguments come from a checked plan
	env := []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0"}
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "GIT_") {
			env = append(env, kv)
		}
	}
	c.Env = env
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	if err := c.Run(); err != nil {
		msg := strings.TrimSpace(errb.String())
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return "", fmt.Errorf("boxstep: git %s: %w: %s", strings.Join(args, " "), err, msg)
	}
	return strings.TrimSpace(out.String()), nil
}
