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

package cilockd

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// WorkspaceHeader carries the directory `cilock mcp` was started in. It is a
// hint about which checkout the agent works on, not an authority: a run's
// directory is the top of whatever checkout that directory is in, the tree is
// verified against its commit before anything runs, and the header is read
// only on the owner-only socket (a per-user daemon, whose one
// admitted uid chooses where it runs `cilock` anyway; design doc D21).
const WorkspaceHeader = "Cilockd-Workspace"

const maxWorkspacePath = 4096

type workspaceKey struct{}

// WithWorkspace returns ctx carrying the workspace directory dir.
func WithWorkspace(ctx context.Context, dir string) context.Context {
	return context.WithValue(ctx, workspaceKey{}, dir)
}

// WorkspaceFrom is the workspace directory the request named, when it named a
// usable one: absolute, clean, no control characters, bounded.
func WorkspaceFrom(ctx context.Context) (string, bool) {
	dir, ok := ctx.Value(workspaceKey{}).(string)
	return dir, ok && validWorkspacePath(dir)
}

func validWorkspacePath(p string) bool {
	if p == "" || len(p) > maxWorkspacePath || !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return false
	}
	return strings.IndexFunc(p, func(r rune) bool { return unicode.IsControl(r) || r == unicode.ReplacementChar }) < 0
}

// workspaceFromRequest is what a request's header names. Only the owner-only
// socket's requests carry weight: a TCP listener serves several uids and takes
// no workspace from a caller.
func (cfg Config) workspaceFromRequest(r *http.Request) context.Context {
	if !strings.HasPrefix(cfg.Listener, "unix:") {
		return r.Context()
	}
	vals := r.Header.Values(WorkspaceHeader)
	if len(vals) != 1 || !validWorkspacePath(vals[0]) {
		return r.Context()
	}
	return WithWorkspace(r.Context(), vals[0])
}

// CIWorkspace is what git says about a checkout, read without trusting its
// configuration to run anything. It holds no repository: cilockd asks nobody
// about one, so what the origin remote says is not read.
type CIWorkspace struct {
	Top    string // the checkout's top directory, symlinks resolved
	Commit string // HEAD
	Ref    string // refs/heads/<branch>, empty on a detached HEAD
}

// ReadCIWorkspace reads dir's checkout: its top, HEAD and branch. It runs
// only the git reads VerifyCICheckout runs, in the same daemon-built
// environment.
func ReadCIWorkspace(ctx context.Context, dir string) (CIWorkspace, error) {
	if !validWorkspacePath(dir) {
		return CIWorkspace{}, errors.New("the workspace is not a clean absolute path")
	}
	top, err := ciGit(ctx, dir, "", "rev-parse", "--show-toplevel")
	if err != nil {
		return CIWorkspace{}, errors.New("the workspace is not a git checkout")
	}
	resolved, err := filepath.EvalSymlinks(strings.TrimSpace(top))
	if err != nil {
		return CIWorkspace{}, errors.New("the checkout's top cannot be resolved")
	}
	head, err := ciGit(ctx, dir, "", "rev-parse", "HEAD")
	if err != nil || !ciCommit.MatchString(strings.TrimSpace(head)) {
		return CIWorkspace{}, errors.New("the checkout has no commit")
	}
	w := CIWorkspace{Top: resolved, Commit: strings.TrimSpace(head)}
	if ref, err := ciGit(ctx, dir, "", "symbolic-ref", "-q", "HEAD"); err == nil && strings.HasPrefix(strings.TrimSpace(ref), "refs/heads/") {
		w.Ref = strings.TrimSpace(ref)
	}
	return w, nil
}

// RegisteredWorkspace is the daemon's WorkspaceSource: the checkout the
// owner-socket connection named, read with ReadCIWorkspace and verified
// against its commit. It asks nobody about the repository's gate.
type RegisteredWorkspace struct{}

// Checkout implements WorkspaceSource.
func (RegisteredWorkspace) Checkout(ctx context.Context, _ mcptools.Caller) (CICheckout, error) {
	dir, ok := WorkspaceFrom(ctx)
	if !ok {
		return CICheckout{}, &CIError{Code: CodeCIWorkspace, Why: "this connection names no workspace; start the MCP server with `cilock mcp` from the repository"}
	}
	w, err := ReadCIWorkspace(ctx, dir)
	if err != nil {
		return CICheckout{}, &CIError{Code: CodeCIWorkspace, Why: "the workspace is not a checkout cilockd can read: " + err.Error()}
	}
	if w.Ref == "" {
		return CICheckout{}, &CIError{Code: CodeCIWorkspace, Why: "the checkout is on a detached HEAD; check out a branch"}
	}
	return CICheckout{Commit: w.Commit, Workdir: w.Top, Clean: VerifyCICheckout(ctx, w.Top, w.Commit) == nil}, nil
}
