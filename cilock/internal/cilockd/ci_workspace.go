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
	"net/url"
	"path/filepath"
	"regexp"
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
// configuration to run anything.
type CIWorkspace struct {
	Top    string // the checkout's top directory, symlinks resolved
	Commit string // HEAD
	Ref    string // refs/heads/<branch>, empty on a detached HEAD
	Repo   string // owner/name on github.com, from remote.origin.url
}

var githubOwnerName = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})$`)

var errNotGitHub = errors.New("the origin remote is not a github.com repository")

// GitHubRepo is owner/name for a GitHub remote URL in the spellings git
// writes, or an error for any other host or shape. A URL is parsed once and
// its hostname must be exactly github.com: matching the text with a pattern
// would admit a host hidden after a "?" or "#", or a userinfo that says
// github.com in front of another host.
func GitHubRepo(remote string) (string, error) {
	r := strings.TrimSpace(remote)
	if r == "" || strings.ContainsAny(r, "\x00\n\r\t ") {
		return "", errNotGitHub
	}
	var path string
	switch {
	case strings.HasPrefix(r, "https://"), strings.HasPrefix(r, "ssh://"):
		var err error
		if path, err = githubURLPath(r); err != nil {
			return "", err
		}
	case strings.HasPrefix(r, "git@github.com:"):
		path = strings.TrimPrefix(r, "git@github.com:")
	default:
		return "", errNotGitHub
	}
	path = strings.TrimSuffix(strings.TrimSuffix(strings.TrimPrefix(path, "/"), "/"), ".git")
	m := githubOwnerName.FindStringSubmatch(path)
	if m == nil || m[2] == "." || m[2] == ".." {
		return "", errNotGitHub
	}
	return m[1] + "/" + m[2], nil
}

// githubURLPath is the path of an https or ssh remote URL whose host is exactly
// github.com, with no port, query or fragment, and no password in its userinfo.
func githubURLPath(r string) (string, error) {
	u, err := url.Parse(r)
	if err != nil || u.Hostname() != "github.com" || u.Port() != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return "", errNotGitHub
	}
	if u.Scheme == "ssh" && (u.User == nil || u.User.Username() != "git") {
		return "", errNotGitHub
	}
	if u.User != nil {
		if _, hasPassword := u.User.Password(); hasPassword {
			return "", errors.New("the origin remote carries a credential")
		}
	}
	return u.Path, nil
}

// ReadCIWorkspace reads dir's checkout: its top, HEAD, branch and GitHub
// repository. It runs only the git reads VerifyCICheckout runs, in the same
// daemon-built environment.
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
	// `config --get remote.origin.url` returns the LAST url of a remote that has
	// several, while git fetches from the first: a primary with a mirror would be
	// judged by its mirror. get-url --all lists them all, and more than one is
	// refused as ambiguous.
	remotes, err := ciGit(ctx, dir, "", "remote", "get-url", "--all", "origin")
	if err != nil {
		return CIWorkspace{}, errors.New("the checkout has no origin remote")
	}
	urls := strings.Fields(remotes)
	if len(urls) != 1 {
		return CIWorkspace{}, errors.New("the origin remote has more than one URL, so which repository this checkout is cannot be told")
	}
	if w.Repo, err = GitHubRepo(urls[0]); err != nil {
		return CIWorkspace{}, err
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
		return CICheckout{}, &CIError{Code: CodeCIWorkspace, Why: "the workspace is not a GitHub checkout cilockd can read: " + err.Error()}
	}
	if w.Ref == "" {
		return CICheckout{}, &CIError{Code: CodeCIWorkspace, Why: "the checkout is on a detached HEAD; check out a branch"}
	}
	return CICheckout{Repo: w.Repo, Commit: w.Commit, Workdir: w.Top, Clean: VerifyCICheckout(ctx, w.Top, w.Commit) == nil}, nil
}
