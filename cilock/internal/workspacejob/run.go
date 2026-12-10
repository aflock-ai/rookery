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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Record is what Results returns: which toolchain a run used.
type Record struct {
	Sha           string `json:"sha"`
	Step          string `json:"step"`
	System        string `json:"system"`
	ToolchainPath string `json:"toolchain_path"`
	ClosureSHA256 string `json:"closure_sha256"`
	ClosurePaths  int    `json:"closure_paths"`
}

// Run is a workspacelink.RunFunc: it realizes the toolchain, refuses it unless
// the lock pins its closure, and runs argv in dir with the toolchain's bin on
// PATH and a minimal environment. The step's exit status is the result; an
// error means it never started.
func (j *Job) Run(ctx context.Context, dir string, argv []string, logs io.Writer) (int, error) {
	pr, err := j.Prepare(ctx, dir, argv)
	if err != nil {
		return 0, err
	}
	prog, out := pr.Program, pr.Toolchain
	c := exec.CommandContext(ctx, prog, argv[1:]...) //nolint:gosec // prog is resolved inside the toolchain, the store or the checkout; argv came from the flake at the grant's sha
	c.Args[0] = argv[0]
	c.Dir = dir
	c.Env = []string{
		"PATH=" + filepath.Join(out, "bin"),
		"HOME=" + j.Home,
		"LANG=C.UTF-8",
		"CI=true",
	}
	c.Stdout, c.Stderr = logs, logs
	rec := pr.Record
	exit := 0
	if err := c.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() < 0 {
			return 0, fmt.Errorf("starting %s: %w", argv[0], err)
		}
		exit = ee.ExitCode() // the step ran; its status is the result
	}
	j.mu.Lock()
	j.last = &rec
	j.mu.Unlock()
	return exit, nil
}

// Prepared is a step ready to run: argv[0] resolved and the toolchain
// realized and checked against the lock. Nothing has run.
type Prepared struct {
	Program   string // argv[0] resolved: a Nix store path, or a path inside dir
	Toolchain string // the realized toolchain's store path; its bin is the step's PATH
	Record    Record
}

// Prepare realizes the toolchain, refuses it unless the lock pins its
// closure, and resolves argv[0] inside the closure or the checkout. Run is
// Prepare and an exec; a launched box runs Prepared's program itself.
func (j *Job) Prepare(ctx context.Context, dir string, argv []string) (Prepared, error) {
	if err := checkArgv(argv); err != nil {
		return Prepared{}, err
	}
	system, out, digest, closure, err := j.realize(ctx, dir)
	if err != nil {
		return Prepared{}, err
	}
	want, err := pinned(dir, system)
	if err != nil {
		return Prepared{}, err
	}
	if want != digest {
		return Prepared{}, fmt.Errorf("the realized toolchain's closure is sha256:%s, the lock pins sha256:%s", digest, want)
	}
	prog, err := j.program(dir, out, argv[0], closure)
	if err != nil {
		return Prepared{}, err
	}
	j.mu.Lock()
	rec := Record{Sha: j.next.sha, Step: j.next.step, System: system, ToolchainPath: out, ClosureSHA256: digest, ClosurePaths: len(closure)}
	j.mu.Unlock()
	return Prepared{Program: prog, Toolchain: out, Record: rec}, nil
}

// program resolves argv[0]. A bare name is looked up in the toolchain's bin
// and nowhere else, so a host binary can never stand in for a toolchain one.
// A path is allowed inside the checkout or the store. Whatever it resolves to
// through symlinks must be a path of the verified closure (or the checkout):
// another output that happens to be in the store was never hashed against the
// lock, and running it would record the pinned digest for a compiler it does
// not cover.
func (j *Job) program(dir, out, name string, closure []string) (string, error) {
	var p string
	switch {
	case !strings.Contains(name, "/"):
		p = filepath.Join(out, "bin", name)
	case filepath.IsAbs(name):
		p = filepath.Clean(name)
		if !strings.HasPrefix(p, filepath.Clean(j.store())+"/") {
			return "", fmt.Errorf("%q is outside the Nix store", name)
		}
	case filepath.IsLocal(name):
		p = filepath.Join(dir, name)
	default:
		return "", fmt.Errorf("%q leaves the checkout", name)
	}
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", fmt.Errorf("%q is not a program: %w", name, err)
	}
	if fi, err := os.Stat(real); err != nil || fi.IsDir() {
		return "", fmt.Errorf("%q is not a program", name)
	}
	ok, err := j.inClosure(real, closure)
	if err != nil {
		return "", err
	}
	if !ok && !inCheckout(real, dir) {
		return "", fmt.Errorf("%q resolves to %s, which is in neither the toolchain's closure nor the checkout", name, real)
	}
	head, err := readHead(real)
	if err != nil {
		return "", err
	}
	if !ok && !bytes.HasPrefix(head, []byte("#!")) {
		return "", fmt.Errorf("%q: a program in the checkout must be a script with a #! line naming a toolchain interpreter; a binary would run with the host's loader", name)
	}
	if err := j.interpreters(head, closure, 0); err != nil {
		return "", fmt.Errorf("%q: %w", name, err)
	}
	return p, nil
}

// maxShebang is what Linux reads of a #! line (BINPRM_BUF_SIZE), and
// maxInterpreters the depth of nested #! interpreters it follows.
const (
	maxShebang      = 256
	maxInterpreters = 4
)

// readHead returns the first maxShebang bytes of the file at path.
func readHead(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // resolved inside the closure or the checkout by the caller
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, maxShebang)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// interpreters follows the chain of #! interpreters the kernel would run,
// starting from a program's first bytes, and requires each one to resolve
// inside the verified closure. A host interpreter (/bin/sh, /usr/bin/env)
// would otherwise run the step while the record credits the pinned toolchain.
// What a binary's loader or a child process executes is not checked here: the
// node's IMA log records every executed binary (pushgate-compute.md 4.8 layer 2).
func (j *Job) interpreters(head []byte, closure []string, depth int) error {
	if !bytes.HasPrefix(head, []byte("#!")) {
		return nil
	}
	if depth == maxInterpreters {
		return fmt.Errorf("its #! interpreters nest deeper than %d", maxInterpreters)
	}
	nl := bytes.IndexByte(head, '\n')
	if nl < 0 {
		return fmt.Errorf("a #! line is longer than %d bytes", maxShebang)
	}
	name, err := shebangInterpreter(head[2:nl])
	if err != nil {
		return err
	}
	interp, err := filepath.EvalSymlinks(name)
	if err != nil {
		return fmt.Errorf("the interpreter %s does not resolve: %w", name, err)
	}
	ok, err := j.inClosure(interp, closure)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("the interpreter %s is outside the toolchain's closure: name a toolchain program as the step's first argument instead", name)
	}
	next, err := readHead(interp)
	if err != nil {
		return err
	}
	return j.interpreters(next, closure, depth+1)
}

// shebangInterpreter reads the interpreter from a #! line (without the #!
// and the newline) as Linux's binfmt_script does: leading spaces and tabs are
// skipped and the name ends at a space, tab or NUL. Any other control byte in
// the name is refused, since Go and the kernel would disagree on where it
// starts or ends (a vertical tab, a carriage return).
func shebangInterpreter(line []byte) (string, error) {
	line = bytes.TrimLeft(line, " \t")
	if i := bytes.IndexAny(line, " \t\x00"); i >= 0 {
		line = line[:i]
	}
	for _, c := range line {
		if c < 0x20 || c == 0x7f {
			return "", errors.New("a #! line holds a control byte in its interpreter")
		}
	}
	if len(line) == 0 || line[0] != '/' {
		return "", errors.New("a #! line names no absolute interpreter")
	}
	return string(line), nil
}

// inCheckout reports whether the resolved path real is inside the checkout.
func inCheckout(real, dir string) bool {
	rd, err := filepath.EvalSymlinks(dir)
	return err == nil && strings.HasPrefix(real, rd+"/")
}

// inClosure reports whether the resolved path real is a path of the closure.
// A closure path is a root by its name in the store, never by where it links:
// a store object that is a symlink to a host directory would otherwise make
// that directory a root. A store object that is itself an executable file
// matches exactly.
func (j *Job) inClosure(real string, closure []string) (bool, error) {
	store := filepath.Clean(j.store())
	storeReal, err := filepath.EvalSymlinks(store)
	if err != nil {
		return false, fmt.Errorf("resolving the store: %w", err)
	}
	for _, c := range closure {
		name, ok := strings.CutPrefix(c, store+"/")
		if !ok || name == "" || strings.Contains(name, "/") {
			continue
		}
		root := filepath.Join(storeReal, name)
		if real == root || strings.HasPrefix(real, root+"/") {
			return true, nil
		}
	}
	return false, nil
}

// Results is a workspacelink.ResultsFunc: the toolchain record of the run for
// this sha and step, so the agent can put the exact compiler in its evidence.
func (j *Job) Results(_ context.Context, sha, step string) ([]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.last == nil || j.last.Sha != sha || j.last.Step != step {
		return nil, errors.New("no run of this step at this sha")
	}
	return json.Marshal(j.last)
}
