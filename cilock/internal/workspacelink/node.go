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

package workspacelink

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Refusal codes: which stage refused.
const (
	CodeFrame   = "frame"   // a frame did not parse, or was out of order or the wrong direction
	CodeGrant   = "grant"   // the grant failed verification or does not fit this node
	CodeObjects = "objects" // the bundle was refused
	CodeRun     = "run"     // the step was refused or could not start
	CodeFetch   = "fetch"   // results could not be read
	CodeBusy    = "busy"    // another job holds this workspace
)

// Refusal is the payload of a TypeRefusal frame.
type Refusal struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Ack is the payload of a TypeAck frame. Which fields are set depends on what
// is being acknowledged: an Offer sets WorkspaceSha, a push sets Sha and
// TreeSHA256, a Run sets ExitCode and TreeSHA256.
type Ack struct {
	WorkspaceSha string `json:"workspace_sha,omitempty"` // the node's checked-out commit ("" when it has none)
	Sha          string `json:"sha,omitempty"`
	TreeSHA256   string `json:"tree_sha256,omitempty"` // see repo.treeDigest
	ExitCode     *int   `json:"exit_code,omitempty"`
}

// StepFunc maps a step name to its argv, from the workspace file at sha. It is
// the only place a command line comes from; nothing on the wire supplies one.
type StepFunc func(ctx context.Context, repoDir, sha, step string) ([]string, error)

// RunFunc runs argv in dir, writing its combined output to logs, and returns
// the exit code. A non-nil error means it could not run at all.
type RunFunc func(ctx context.Context, dir string, argv []string, logs io.Writer) (exit int, err error)

// ResultsFunc returns the bytes a Fetch answers with. At most Limits.MaxResults.
type ResultsFunc func(ctx context.Context, sha, step string) ([]byte, error)

// Node is the workspace end of the link. One Node serves one repository, one
// job at a time. The zero value of a function field refuses that verb.
type Node struct {
	WorkspaceID   string // this workspace's id, which a grant must name
	NodeKeyDigest string // lowercase hex SHA-256 of this node's link key, which a grant must name
	RepoDir       string // the checkout; must already be a git repository
	TmpDir        string // where a bundle is spooled; default os.TempDir()
	Limits        Limits // zero means StandardLimits
	Verifier      Verifier
	Step          StepFunc
	Run           RunFunc
	Results       ResultsFunc
	Now           func() time.Time // test clock; default time.Now

	// IdleTimeout bounds every read and write on a link that has deadlines;
	// zero means StandardIdleTimeout. GrantLog is the file that remembers used
	// grant IDs across a restart; empty keeps them in memory only, which the
	// network transport refuses.
	IdleTimeout time.Duration
	GrantLog    string

	mu   sync.Mutex // held for a whole session
	used usedGrants
}

func (n *Node) now() time.Time {
	if n.Now != nil {
		return n.Now()
	}
	return time.Now()
}

func (n *Node) limits() Limits {
	if n.Limits == (Limits{}) {
		return StandardLimits
	}
	return n.Limits
}

// session is the per-connection state machine:
// Offer, then any number of PushObjects, then Run, then Fetch. A refusal ends it.
type session struct {
	n     *Node
	rw    io.ReadWriter // the guard
	g     *guard
	lim   Limits
	peer  string
	grant Grant
	ran   bool
}

// Serve runs one session on rw until the agent closes it or a refusal. Every
// refusal is sent to the agent as a TypeRefusal frame and returned. A clean
// close between frames returns nil.
func (n *Node) Serve(ctx context.Context, rw io.ReadWriter) error {
	return n.ServePeer(ctx, rw, "")
}

// ServePeer is Serve for a link whose peer proved a key at the handshake:
// peer is the lowercase hex SHA-256 of that key, and the grant must name it.
func (n *Node) ServePeer(ctx context.Context, rw io.ReadWriter, peer string) error {
	g := &guard{rw: rw, idle: n.IdleTimeout}
	if g.idle <= 0 {
		g.idle = StandardIdleTimeout
	}
	if d, ok := rw.(deadliner); ok {
		g.d = d
		g.until = time.Now().Add(g.idle) // a peer gets one idle period to present its grant
		defer context.AfterFunc(ctx, g.abort)()
	}
	if g.d != nil && n.GrantLog == "" {
		return n.refuse(g, CodeGrant, grantErr("a network link needs a GrantLog, or a restart forgets used grants"))
	}
	if !n.mu.TryLock() {
		return n.refuse(g, CodeBusy, errors.New("another job holds this workspace"))
	}
	defer n.mu.Unlock()
	s := &session{n: n, rw: g, g: g, lim: n.limits(), peer: peer}
	return s.loop(ctx)
}

func (n *Node) refuse(rw io.Writer, code string, err error) error {
	msg := err.Error()
	if len(msg) > 512 {
		msg = strings.ToValidUTF8(msg[:512], "") // JSON escaping at most sextuples a byte (\u0000): 3 KiB, under the cap
	}
	b, _ := json.Marshal(Refusal{Code: code, Message: msg})
	_ = WriteFrame(rw, n.limits(), TypeRefusal, b)
	return fmt.Errorf("workspacelink: refused (%s): %w", code, err)
}

func (s *session) refuse(code string, err error) error { return s.n.refuse(s.rw, code, err) }

func (s *session) ack(a Ack) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return WriteFrame(s.rw, s.lim, TypeAck, b)
}

func (s *session) loop(ctx context.Context) error {
	for {
		h, err := ReadHeader(s.rw, s.lim)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return s.refuse(CodeFrame, err)
		}
		if ctx.Err() != nil {
			return s.refuse(CodeFrame, ctx.Err())
		}
		var verr error
		switch h.Type {
		case TypeOffer:
			verr = s.offer(ctx, h)
		case TypePushObjects:
			verr = s.push(ctx, h)
		case TypeRun:
			verr = s.run(ctx, h)
		case TypeFetch:
			verr = s.fetch(ctx, h)
		default:
			return s.refuse(CodeFrame, frameErr("%s is not a frame an agent may send", h.Type))
		}
		if verr != nil {
			return verr
		}
	}
}

func (s *session) offer(ctx context.Context, h Header) error {
	tok, err := ReadPayload(s.rw, h)
	if err != nil {
		return s.refuse(CodeFrame, err)
	}
	if s.grant.ID != "" {
		return s.refuse(CodeFrame, frameErr("a grant was already offered on this link"))
	}
	if s.n.Verifier == nil {
		return s.refuse(CodeGrant, grantErr("this node has no grant verifier"))
	}
	g, err := s.n.Verifier.Verify(ctx, string(tok))
	if err != nil {
		return s.refuse(CodeGrant, grantErr("token not verified: %v", err))
	}
	if err := s.n.checkGrant(g, s.peer); err != nil {
		return s.refuse(CodeGrant, err)
	}
	fresh, err := s.n.used.claim(s.n.GrantLog, g.ID, g.ExpiresAt, s.n.now())
	if err != nil {
		return s.refuse(CodeGrant, grantErr("could not remember grant %s, so not accepting it: %v", g.ID, err))
	}
	if !fresh {
		return s.refuse(CodeGrant, grantErr("grant %s was already used", g.ID))
	}
	head, err := repo{s.n.RepoDir}.head(ctx)
	if err != nil {
		return s.refuse(CodeObjects, objErr("reading the checked-out commit: %v", err))
	}
	s.grant = g
	s.g.until = time.Time{}
	return s.ack(Ack{WorkspaceSha: head})
}

func (s *session) offered() error {
	if s.grant.ID == "" {
		return s.refuse(CodeFrame, frameErr("no grant has been offered on this link"))
	}
	return nil
}

// live refuses once the grant has expired. It runs when a frame arrives and
// again just before a push is applied or a step starts, since a bundle can
// take longer to arrive than the grant has left. Fetch does not call it: a
// step that outlives the 5 minute grant must still return its results.
func (s *session) live() error {
	if now := s.n.now(); !now.Before(s.grant.ExpiresAt) {
		return s.refuse(CodeGrant, grantErr("grant expired at %s (now %s)", s.grant.ExpiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339)))
	}
	return nil
}

func (s *session) push(ctx context.Context, h Header) error {
	if err := s.offered(); err != nil {
		return err
	}
	if err := s.live(); err != nil {
		return err
	}
	if s.ran {
		return s.refuse(CodeFrame, frameErr("objects after run"))
	}
	if h.Len == 0 {
		return s.refuse(CodeFrame, frameErr("empty %s", h.Type))
	}
	dir, err := os.MkdirTemp(s.n.TmpDir, "workspacelink-")
	if err != nil {
		return s.refuse(CodeObjects, objErr("spooling the bundle: %v", err))
	}
	defer func() { _ = os.RemoveAll(dir) }()
	path := filepath.Join(dir, "in.bundle")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is under a directory this process just created
	if err != nil {
		return s.refuse(CodeObjects, objErr("spooling the bundle: %v", err))
	}
	// The bundle may take only as long as the grant has left.
	s.g.until = time.Now().Add(s.grant.ExpiresAt.Sub(s.n.now()))
	_, err = io.CopyN(f, s.rw, int64(h.Len))
	s.g.until = time.Time{}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return s.refuse(CodeFrame, frameErr("reading %d byte bundle: %v", h.Len, err))
	}
	if err := s.live(); err != nil {
		return err
	}
	r := repo{s.n.RepoDir}
	if err := r.receive(ctx, path, s.grant.Sha); err != nil {
		return s.refuse(CodeObjects, err)
	}
	digest, err := r.treeDigest(ctx, s.grant.Sha)
	if err != nil {
		return s.refuse(CodeObjects, objErr("digesting the tree: %v", err))
	}
	return s.ack(Ack{Sha: s.grant.Sha, TreeSHA256: digest})
}

func (s *session) run(ctx context.Context, h Header) error {
	if err := s.offered(); err != nil {
		return err
	}
	if err := s.live(); err != nil {
		return err
	}
	b, err := ReadPayload(s.rw, h)
	if err != nil {
		return s.refuse(CodeFrame, err)
	}
	if s.ran {
		return s.refuse(CodeFrame, frameErr("one run per grant"))
	}
	argv, digest, err := s.prepareRun(ctx, string(b))
	if err != nil {
		return s.refuse(CodeRun, err)
	}
	if err := s.live(); err != nil {
		return err
	}
	s.ran = true
	exit, err := s.n.Run(ctx, s.n.RepoDir, argv, streamWriter{s.rw, s.lim})
	if err != nil {
		return s.refuse(CodeRun, fmt.Errorf("step %q did not run: %w", s.grant.Step, err))
	}
	return s.ack(Ack{Sha: s.grant.Sha, TreeSHA256: digest, ExitCode: &exit})
}

// prepareRun is every check between a Run frame and starting the step: the
// step is the grant's, the checkout is exactly the grant's sha and unmodified,
// and the node's own function maps the step to argv.
func (s *session) prepareRun(ctx context.Context, step string) (argv []string, digest string, err error) {
	if !ValidStep(step) {
		return nil, "", fmt.Errorf("step %q is not a legal step name", step)
	}
	if step != s.grant.Step {
		return nil, "", grantErr("grant is for step %q, not %q", s.grant.Step, step)
	}
	if s.n.Step == nil || s.n.Run == nil {
		return nil, "", errors.New("this node runs no steps")
	}
	r := repo{s.n.RepoDir}
	head, err := r.head(ctx)
	if err != nil {
		return nil, "", err
	}
	if head != s.grant.Sha {
		return nil, "", objErr("checked-out commit %q is not the grant's sha %s", head, s.grant.Sha)
	}
	if err := r.clean(ctx); err != nil {
		return nil, "", err
	}
	if argv, err = s.n.Step(ctx, s.n.RepoDir, s.grant.Sha, step); err != nil {
		return nil, "", fmt.Errorf("step %q has no argv at %s: %w", step, s.grant.Sha, err)
	}
	if len(argv) == 0 {
		return nil, "", fmt.Errorf("step %q maps to an empty argv", step)
	}
	if digest, err = r.treeDigest(ctx, s.grant.Sha); err != nil {
		return nil, "", objErr("digesting the tree: %v", err)
	}
	return argv, digest, nil
}

func (s *session) fetch(ctx context.Context, h Header) error {
	if err := s.offered(); err != nil {
		return err
	}
	if h.Len != 0 {
		return s.refuse(CodeFrame, frameErr("fetch from an agent carries no payload"))
	}
	if !s.ran {
		return s.refuse(CodeFetch, errors.New("nothing to fetch before a run"))
	}
	if s.n.Results == nil {
		return s.refuse(CodeFetch, errors.New("this node returns no results"))
	}
	res, err := s.n.Results(ctx, s.grant.Sha, s.grant.Step)
	if err != nil {
		return s.refuse(CodeFetch, fmt.Errorf("reading results: %w", err))
	}
	if err := WriteFrame(s.rw, s.lim, TypeFetch, res); err != nil {
		return s.refuse(CodeFetch, err)
	}
	return nil
}

// streamWriter turns the step's output into Stream frames of at most
// maxStreamBytes each.
type streamWriter struct {
	w   io.Writer
	lim Limits
}

func (s streamWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxStreamBytes {
			chunk = chunk[:maxStreamBytes]
		}
		if err := WriteFrame(s.w, s.lim, TypeStream, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}
