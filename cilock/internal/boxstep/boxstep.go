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
	"slices"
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
	// ModCache is the Go module cache the node filled for this launch (C6H-D18),
	// read-only in the box; empty means a cold one in the private /var/tmp.
	ModCache string `json:"mod_cache,omitempty"`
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
	case !cleanAbs(p.Repo) || p.ModCache != "" && !cleanAbs(p.ModCache):
		return fmt.Errorf("boxstep: repo %q and module cache %q must be clean absolute paths", p.Repo, p.ModCache)
	}
	for _, a := range p.Argv {
		if strings.IndexByte(a, 0) >= 0 {
			return errors.New("boxstep: an argument holds a NUL")
		}
	}
	return nil
}

func cleanAbs(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }

func inStore(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && strings.HasPrefix(p, storePrefix) && len(p) > len(storePrefix)
}

// passed are the variables the shim set that the step keeps; everything
// else in the box's environment is dropped.
var passed = []string{"CILOCK_EXPERIMENTAL_NODE", "CILOCK_LAUNCH_ID", "CILOCK_COLLECTION_DIR", "CILOCK_NODE_SIGN_SOCKET"}

// Box runs one plan in the agent's workspace.
type Box struct {
	Workspace string // the unit's WorkingDirectory; box-step reads and writes nothing there (C6H-D14)
	// Tmp is the unit's private /var/tmp (PrivateTmp=yes privatizes /tmp and
	// /var/tmp): new for every launch, removed by systemd when the unit
	// stops, and disk-backed where /tmp is a tmpfs. Empty means /var/tmp.
	Tmp     string
	Cilock  string   // the root-owned cilock the unit runs
	Environ []string // the box's environment, as the shim left it
	// Exec replaces the process with argv in dir (syscall.Exec after a chdir).
	Exec func(dir, argv0 string, argv, env []string) error
}

// Run clones the plan's commit into the unit's private /var/tmp and execs
// cilock run there with HOME and cold Go caches beside it (C6H-D12, D13,
// D14). It is new for every launch and systemd removes it when the unit
// stops, so a run inherits nothing from the last: no directory an earlier
// step could write is the copy's ancestor (a go.work, a .cargo, a config
// file) or a cache, box-step reads nothing from the workspace and deletes
// nothing, and no run's tree outlives its unit. It returns only on failure.
func (b Box) Run(ctx context.Context, p Plan) error {
	if err := p.check(); err != nil {
		return err
	}
	tmp := b.tmpDir()
	run, home := filepath.Join(tmp, "src"), filepath.Join(tmp, "home")
	if err := os.Mkdir(home, 0o700); err != nil { // the private /var/tmp is new, so this is too
		return fmt.Errorf("boxstep: %s: %w", home, err)
	}
	// --shared reads the node's objects in place; --no-checkout then a
	// detached checkout of exactly the plan's sha.
	// The checkout is cilockd's and the box runs as the agent, so git's
	// ownership check would refuse it: trust exactly that checkout, under
	// both names git compares (the work tree, and its .git, which a clone's
	// source check uses), from the command line, a protected scope.
	if err := git(ctx, "", "-c", "safe.directory="+p.Repo, "-c", "safe.directory="+filepath.Join(p.Repo, ".git"),
		"clone", "-q", "--shared", "--no-checkout", p.Repo, run); err != nil {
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
	env, err := b.env(p, home)
	if err != nil {
		return err
	}
	argv := append([]string{b.Cilock, "run", "--step", p.Step, "--env-capture-allowlist", NonceEnv,
		"-a", "environment", "-a", "alps-evidence", "-a", "git", "--"}, p.Argv...)
	return b.Exec(run, b.Cilock, argv, env)
}

// tmpDir is where the copy goes: Tmp, or the unit's private /var/tmp.
func (b Box) tmpDir() string {
	if b.Tmp == "" {
		return "/var/tmp"
	}
	return b.Tmp
}

// env is the step's whole environment: the plan's toolchain, the nonce, this
// launch's HOME, cold Go caches in the launch's private /var/tmp (C6H-D14:
// no warm cache until cilockd mounts one), and the shim's variables it keeps.
func (b Box) env(p Plan, home string) ([]string, error) {
	// GOTOOLCHAIN=local: the step runs the plan's toolchain and never one go
	// would switch to (from the cache or anywhere).
	env := []string{"PATH=" + p.BinDir, "LANG=C.UTF-8", "CI=true", NonceEnv + "=" + p.Nonce, "HOME=" + home, "GOTOOLCHAIN=local"}
	caches := map[string]string{"GOCACHE": "go-build", "GOMODCACHE": "go-mod"}
	if p.ModCache != "" {
		// The node's module cache, which the box cannot write: every module
		// comes from it, and nothing is fetched (C6H-D18).
		delete(caches, "GOMODCACHE")
		env = append(env, "GOMODCACHE="+p.ModCache, "GOPROXY=off")
	}
	for k, sub := range caches {
		cache := filepath.Join(b.tmpDir(), "cache", sub)
		if err := os.MkdirAll(cache, 0o700); err != nil {
			return nil, fmt.Errorf("boxstep: cache %s: %w", cache, err)
		}
		env = append(env, k+"="+cache)
	}
	for _, kv := range b.Environ {
		k, _, _ := strings.Cut(kv, "=")
		if slices.Contains(passed, k) {
			env = append(env, kv)
		}
	}
	return env, nil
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
