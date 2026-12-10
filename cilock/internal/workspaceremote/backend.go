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

package workspaceremote

import (
	"context"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/workspacelink"
)

// The runner-backend seam, staged here until package cirun is on main
// (C6E-D3). These types copy revision 2 of cilockd-runner-backends.md §2
// (6204cbcf5c3) field for field, with *NodeTarget standing in for the
// cilockd.CIJob that will carry it; when cirun lands, Compute moves behind
// cirun.Backend and these copies are deleted. `cilock run --remote` drives
// the same Compute, so there is one client.

// Backend runs one build somewhere and hands back what it left. It never
// judges its own evidence.
type Backend interface {
	Name() string
	Available(ctx context.Context, t *NodeTarget) error
	Launch(ctx context.Context, t *NodeTarget, spec LaunchSpec) (Handle, error)
}

// LaunchSpec is what the Runner fixed when the run started.
type LaunchSpec struct {
	RunID    string
	Nonce    string
	Signer   string
	Args     func(outFile string) []string
	Deadline time.Time
}

// NodeTarget is the node half of a CIJob. Only Step, Workspace and Selector
// come from the agent; Sha and RepoDir are the local checkout's.
type NodeTarget struct {
	Step           string
	Sha            string
	RepoDir        string
	BaseRef        string
	Tenant         string
	AgentPrincipal string
	Workspace      string
	Selector       map[string]string
}

// Handle is one launched build.
type Handle interface {
	Log() io.ReadCloser
	Wait(ctx context.Context) (Exit, error)
	Collect(ctx context.Context) (Collected, error)
	Kill(ctx context.Context) error
}

type ExitStatus string

const (
	Exited   ExitStatus = "exited"
	Killed   ExitStatus = "killed"
	TimedOut ExitStatus = "timed-out"
)

type Exit struct {
	Status ExitStatus
	Code   *int
}

// Collected is what the run left; every gitoid in it is a hint.
type Collected struct {
	Collection       []byte
	CollectionGitoid string
	Receipt          []byte
	ReceiptGitoid    string
}

type Unavailable struct{ Reason string }

func (u *Unavailable) Error() string { return "cirun: backend unavailable: " + u.Reason }

// ErrUnsigned is Collect's answer until the workspace's cilockd node role
// runs the step in a launched box and signs its collection (C6E-D2): the
// link returns the node's toolchain record, which is not a collection.
var ErrUnsigned = errors.New("workspaceremote: the workspace node does not sign a collection yet (C6E-D2)")

// Compute is the Backend for a Pushgate compute workspace. Config carries the
// platform, the person's login and the reflector.
type Compute struct {
	Config Config

	mu   sync.Mutex
	live map[string]bool // workspaces with a job from this process: one job per workspace (v1)
}

func (c *Compute) Name() string { return "compute" }

// ReasonNotReady is what Available answers the Runner until the node signs:
// Collect has no collection. (Kill now sends Cancel and a confirmed "killed"
// means the node ended the step, c6g.md; a node that does not confirm still
// leaves it unconfirmed.)
// Only `cilock run --remote`, which calls Start, runs compute until then.
const ReasonNotReady = "workspace-backend-not-ready"

// Available is the Runner's question; see ReasonNotReady.
func (c *Compute) Available(_ context.Context, t *NodeTarget) error {
	if err := c.check(t, false); err != nil {
		return err
	}
	return &Unavailable{Reason: ReasonNotReady}
}

// check answers with the constant reasons the seam names, and with reserve
// marks the workspace busy in the same critical section. Entitlement, budget
// and a starting workspace are the platform's answer to the grant request,
// which Start reports.
func (c *Compute) check(t *NodeTarget, reserve bool) error {
	// TODO(node-labels.md): resolve Selector to a workspace once the
	// node-labels lane defines label keys; until then a selector matches none.
	if t == nil || t.Workspace == "" || len(t.Selector) > 0 {
		return &Unavailable{Reason: "no-matching-workspace"}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.live[t.Workspace] {
		return &Unavailable{Reason: "busy"}
	}
	if reserve {
		if c.live == nil {
			c.live = map[string]bool{}
		}
		c.live[t.Workspace] = true
	}
	return nil
}

// Launch implements Backend. Of spec it honours Deadline only: until the
// node's cilockd runs the Runner's command line in a launched box (C6E-D2),
// the link carries a step name and no argv, nonce or signer.
// Until then Available always refuses, so Launch answers its reason and
// starts nothing; it becomes Available-then-Start when ReasonNotReady goes.
func (c *Compute) Launch(ctx context.Context, t *NodeTarget, _ LaunchSpec) (Handle, error) {
	return nil, c.Available(ctx, t)
}

// Start launches without the Runner's readiness gate and returns the
// concrete job, whose Result the run command records. Kill on it means the
// link closed; the node's process is not confirmed dead.
func (c *Compute) Start(ctx context.Context, t *NodeTarget, spec LaunchSpec) (*Run, error) {
	if err := c.check(t, true); err != nil {
		return nil, err
	}
	cfg := c.Config
	cfg.WorkspaceID, cfg.Step, cfg.RepoDir = t.Workspace, t.Step, t.RepoDir
	if cfg.TenantID == "" {
		cfg.TenantID = t.Tenant
	}
	lctx := ctx
	if !spec.Deadline.IsZero() {
		// The deadline holds from the grant request on: a grant that arrives
		// after it must not start the step (start checks before Run).
		var cancel context.CancelFunc
		lctx, cancel = context.WithDeadline(ctx, spec.Deadline)
		defer cancel()
	}
	r, err := cfg.launch(lctx, t.Sha)
	if err != nil {
		c.release(t.Workspace)
		return nil, err
	}
	go func() { <-r.done; c.release(t.Workspace) }()
	if !spec.Deadline.IsZero() {
		stop := time.AfterFunc(time.Until(spec.Deadline), func() { _ = r.end(&r.timedOut) })
		go func() { <-r.done; stop.Stop() }()
	}
	return r, nil
}

func (c *Compute) release(ws string) {
	c.mu.Lock()
	delete(c.live, ws)
	c.mu.Unlock()
}

// Run is a Compute Handle: the link, the step's stream, and the outcome.
type Run struct {
	rw    io.ReadWriter
	res   *Result
	pr    *io.PipeReader
	pw    *io.PipeWriter // the step's output, unbuffered: the reader paces the link
	done  chan struct{}
	exit  Exit
	err   error // set by read before done closes
	close func() error
	once  sync.Once

	killed, timedOut atomic.Bool
}

func newRun(rw io.ReadWriter, res *Result, closeLink func() error) *Run {
	pr, pw := io.Pipe()
	return &Run{rw: rw, res: res, pr: pr, pw: pw, done: make(chan struct{}), close: closeLink}
}

// Result is what the run observed so far; complete after Collect.
func (r *Run) Result() *Result { return r.res }

func (r *Run) Log() io.ReadCloser { return r.pr }

func (r *Run) Wait(ctx context.Context) (Exit, error) {
	select {
	case <-r.done:
		return r.exit, r.err
	case <-ctx.Done():
		return Exit{}, ctx.Err()
	}
}

// Collect fetches the node's toolchain record, which must be for this sha
// and step, then answers ErrUnsigned (see its comment).
func (r *Run) Collect(ctx context.Context) (Collected, error) {
	if ex, err := r.Wait(ctx); err != nil || ex.Status != Exited {
		return Collected{}, errors.Join(err, errors.New("workspaceremote: the step did not run to its end"))
	}
	defer func() { _ = r.Kill(ctx) }()
	if err := r.collect(); err != nil {
		return Collected{}, err
	}
	return Collected{}, ErrUnsigned
}

// Kill sends Cancel and waits, up to cancelWait, for the node to confirm it
// ended the step (its ack says killed), then closes the link. A node that
// does not confirm in time learns of the end when the link drops; the exit is
// still Killed, unconfirmed.
func (r *Run) Kill(context.Context) error { return r.end(&r.killed) }

// cancelWait covers the node's grace period (the launched box's
// TimeoutStopSec, 10 s) and the answer's way back.
var cancelWait = 20 * time.Second

func (r *Run) end(why *atomic.Bool) error {
	var err error
	r.once.Do(func() {
		why.Store(true)
		// A reader that stopped reading must not hold read() in a pipe
		// write while it drains the step's last output and the node's answer.
		_ = r.pr.CloseWithError(errors.New("workspaceremote: the job ended before its log was read"))
		select {
		case <-r.done: // the step already ended; there is nothing to cancel
		default:
			go func() {
				_ = workspacelink.WriteFrame(r.rw, workspacelink.StandardLimits, workspacelink.TypeCancel, nil)
			}()
			t := time.NewTimer(cancelWait)
			select {
			case <-r.done:
			case <-t.C:
			}
			t.Stop()
		}
		err = r.close()
	})
	return err
}
