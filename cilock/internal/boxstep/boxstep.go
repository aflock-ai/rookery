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
	f, err := os.Open(path) // #nosec G304 -- the launch directory's one plan, checked above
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
	case !inStore(p.Argv[0]) && !filepath.IsLocal(p.Argv[0]):
		return fmt.Errorf("boxstep: argv[0] %q is neither in the Nix store nor inside the checkout", p.Argv[0])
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
	Workspace string   // the unit's WorkingDirectory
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
	run := filepath.Join(b.Workspace, "run")
	if err := os.RemoveAll(run); err != nil {
		return fmt.Errorf("boxstep: removing the last run: %w", err)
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
		"GOCACHE":    filepath.Join(b.Workspace, ".cache", "go-build"),
		"GOMODCACHE": filepath.Join(b.Workspace, ".cache", "go-mod"),
		"HOME":       filepath.Join(b.Workspace, ".home"),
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
