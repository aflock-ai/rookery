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

package workspacenode

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/boxstep"
	"github.com/aflock-ai/rookery/cilock/internal/workspacejob"
)

// Launcher starts the agent's launched box and returns how to wait for its
// end and how to stop it (nodelaunch.Server.Launch).
type Launcher func(ctx context.Context, req nodeevidence.LaunchRequest) (nodeevidence.LaunchResult,
	func(context.Context) (*nodeevidence.LaunchEnded, error), func(context.Context) error)

// Preparer is workspacejob.Job.Prepare: the toolchain realized and checked
// against the lock, argv[0] resolved. Nothing runs on the node.
type Preparer interface {
	Prepare(ctx context.Context, dir string, argv []string) (workspacejob.Prepared, error)
}

// Record is what Fetch answers after a box run: the toolchain record, and the
// launch, its receipt and the collections the launch's sign.sock signed.
// The gitoids are hints the agent reads back and verifies (C6E-D5).
type Record struct {
	workspacejob.Record
	LaunchID      string   `json:"launch_id"`
	ReceiptGitoid string   `json:"receipt_gitoid"`
	Collections   []string `json:"collections"`
	Nonce         string   `json:"nonce"` // the run's CILOCKD_RUN (C6H-D5)
	// BoxExit is how the box ended, never the step's own exit code, which is
	// only in the command-run attestation of the outer collection (C6H-D9).
	BoxExit int `json:"box_exit"`
}

// stopWait bounds the wait for a stopped box: the unit's TimeoutStopSec
// (10 s) and the tracker's recheck.
const stopWait = 30 * time.Second

// BoxRun runs each step as a fresh launched box (pushgate-compute/c6h.md):
// it is the link's RunFunc and ResultsFunc on a compute workspace.
type BoxRun struct {
	Job       Preparer
	Launch    Launcher
	Agent     string // the agent account the box runs as
	LaunchDir string // that agent's launch directory, which the box sees read-only
	Repo      string // the node's checkout, which the box clones
	Cilock    string // the root-owned cilock the unit runs
	// ModCache, when set, fills a module cache of this launch's own for the
	// grant's sha before the box launches, and removes it once the box has
	// ended (C6H-D18).
	ModCache *ModCache

	run sync.Mutex // one Run at a time: the plan file and the agent's unit are single
	// cleaned is set once a clean removed every launch's cache and cleared
	// when a fill may have made one: a box launches only after a clean this
	// process saw succeed, so no box reaches a cache an earlier launch was
	// given (C6H-D18). False at start: what a node left before a restart is
	// unknown.
	cleaned bool
	mu      sync.Mutex
	last    *Record
}

// Run prepares the step, writes the plan, launches the box, and waits for
// its end. When ctx ends first (a Cancel, a lost link) it stops the unit and
// returns once the unit has ended.
func (b *BoxRun) Run(ctx context.Context, dir string, argv []string, logs io.Writer) (int, error) {
	// The plan is written before the launch reserves the agent's unit, so an
	// overlapping Run could replace the plan a box is about to read; runs are
	// serialized here rather than trusting every caller to.
	b.run.Lock()
	held := true
	defer func() {
		if held {
			b.run.Unlock()
		}
	}()
	b.mu.Lock()
	b.last = nil // a record names only the run that made it, never an earlier one
	b.mu.Unlock()
	pr, err := b.Job.Prepare(ctx, dir, argv)
	if err != nil {
		return 0, err
	}
	argv0 := pr.Program
	if rel, err := filepath.Rel(dir, pr.Program); err == nil && filepath.IsLocal(rel) {
		// Inside the checkout: the box resolves it in its own copy. The ./ keeps
		// a bare name (check) from being looked up on PATH instead.
		argv0 = "./" + rel
	}
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return 0, err
	}
	plan := boxstep.Plan{Sha: pr.Record.Sha, Step: pr.Record.Step, Argv: append([]string{argv0}, argv[1:]...),
		BinDir: filepath.Join(pr.Toolchain, "bin"), Nonce: hex.EncodeToString(nonce), Repo: b.Repo}
	release, err := b.cacheFor(ctx, pr, &plan, logs)
	if err != nil {
		return 0, err
	}
	// However the run ends (the box's end, a cancel, a launch refused): no
	// cache outlives its launch.
	defer release()
	path, err := b.writePlan(plan)
	if err != nil {
		return 0, err
	}
	res, ended, stop := b.Launch(ctx, nodeevidence.LaunchRequest{Type: nodeevidence.MsgLaunchRequest, User: b.Agent,
		Argv: []string{b.Cilock, "node", "box-step", "--plan", path}})
	if res.Refusal != nil || ended == nil {
		return 0, fmt.Errorf("the box was not launched: %s", refusalText(res))
	}
	_, _ = fmt.Fprintf(logs, "cilockd: launch %s, receipt %s\n", res.LaunchID, res.ReceiptGitoid)
	end, err := ended(ctx)
	if err != nil {
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), stopWait)
		defer cancel()
		serr := stop(sctx)
		if _, werr := ended(sctx); werr != nil {
			serr = errors.Join(serr, fmt.Errorf("the stopped box was not seen to end: %w", werr))
			// The box may still read its plan: no next run writes one until
			// this box is seen to end, however long that takes.
			held = false
			go func() {
				_, _ = ended(context.WithoutCancel(ctx))
				b.run.Unlock()
			}()
		}
		return 0, errors.Join(err, serr)
	}
	if end == nil {
		return 0, errors.New("the box ended, but how it ended was not seen")
	}
	// cilock run signs a collection whenever it ran the step, whatever the
	// step's exit; none means the box failed before the step (a copy, a plan)
	// or its signing failed after it. Either way the run cannot be verified:
	// the node's failure, never a step result. It may have had side effects.
	if len(end.Collections) == 0 {
		return 0, fmt.Errorf("the box exited %d and signed no collection: the run cannot be verified (it may or may not have executed)", end.ExitStatus)
	}
	b.mu.Lock()
	// Zero means the outer cilock run signed: it exits 0 only after its
	// collection is signed and uploaded, and it is the box's main process, so
	// the step cannot exit 0 on its behalf. Nonzero is the step failing or its
	// signing failing, and the collections may be only the step's own nested
	// runs; it is never a pass, and its number is the box's, not the step's
	// (C6H-D9).
	b.last = &Record{Record: pr.Record, LaunchID: res.LaunchID, ReceiptGitoid: res.ReceiptGitoid,
		Collections: end.Collections, Nonce: plan.Nonce, BoxExit: end.ExitStatus}
	b.mu.Unlock()
	_, _ = fmt.Fprintf(logs, "cilockd: box exited %d, %d collection(s) signed\n", end.ExitStatus, len(end.Collections))
	return end.ExitStatus, nil
}

// writePlan replaces the plan in the launch directory atomically. The
// directory is the agent's group's (0750); the file is world-readable inside it.
func (b *BoxRun) writePlan(p boxstep.Plan) (string, error) {
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	path := filepath.Join(b.LaunchDir, boxstep.PlanName)
	tmp, err := os.CreateTemp(b.LaunchDir, ".plan-*")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, werr := tmp.Write(raw)
	if err := errors.Join(werr, tmp.Chmod(0o644), tmp.Close()); err != nil {
		return "", err
	}
	return path, os.Rename(tmp.Name(), path)
}

// Results answers Fetch with the last box run's record, for its sha and step.
func (b *BoxRun) Results(_ context.Context, sha, step string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.last == nil || b.last.Sha != sha || b.last.Step != step {
		return nil, fmt.Errorf("no box run of %q at %s", step, sha)
	}
	return json.Marshal(b.last)
}

func refusalText(res nodeevidence.LaunchResult) string {
	if res.Refusal == nil {
		return "no launch"
	}
	return strings.ToValidUTF8(res.Refusal.Code+": "+res.Refusal.Message, "")
}

// fillCache fills this launch's module cache and names it in the plan
// (C6H-D18). Best-effort: what it could not fill is named on the run's
// output, and the step's offline build shows what is missing.
func (b *BoxRun) fillCache(ctx context.Context, pr workspacejob.Prepared, plan *boxstep.Plan, logs io.Writer) error {
	if b.ModCache == nil {
		return nil
	}
	cache, failed, err := b.ModCache.Fill(ctx, pr.Record.Sha)
	if ctx.Err() != nil {
		return ctx.Err() // the run was cancelled: launch nothing
	}
	if err != nil {
		_, _ = fmt.Fprintf(logs, "cilockd: the module cache could not be filled (%v); the step builds without it\n", err)
		return nil
	}
	// Only a cache this fill verified for this grant: on every other outcome
	// the fill removed it, and the box builds with its own cold cache.
	plan.ModCache = cache
	for _, f := range failed {
		_, _ = fmt.Fprintf(logs, "cilockd: the module cache could not be filled for %s\n", f)
	}
	return nil
}

// claimCache cleans unless a clean this process saw succeed came last, and
// refuses the launch when it cannot; release cleans after the run.
func (b *BoxRun) claimCache(ctx context.Context, logs io.Writer) (release func(), err error) {
	if b.ModCache == nil {
		return func() {}, nil
	}
	if !b.cleaned {
		b.cleanCache(ctx, logs)
	}
	if !b.cleaned {
		return nil, errors.New("the module caches of earlier launches could not be removed: no box launches until they are")
	}
	b.cleaned = false
	return func() { b.cleanCache(ctx, logs) }, nil
}

// cacheFor claims the module cache and fills it for this launch (C6H-D18);
// release cleans after the run, and runs at once when the run stops here.
func (b *BoxRun) cacheFor(ctx context.Context, pr workspacejob.Prepared, plan *boxstep.Plan, logs io.Writer) (release func(), err error) {
	release, err = b.claimCache(ctx, logs)
	if err != nil {
		return nil, err
	}
	if err := b.fillCache(ctx, pr, plan, logs); err != nil {
		release()
		return nil, err
	}
	return release, nil
}

// cleanWait bounds the fill unit's removal of a launch's cache.
const cleanWait = 2 * time.Minute

// cleanCache removes every launch's cache once the box has ended (or was
// never launched). A failure is named on the run's output; the next fill
// removes what is left before it fills anything.
func (b *BoxRun) cleanCache(ctx context.Context, logs io.Writer) {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanWait)
	defer cancel()
	if err := b.ModCache.Clean(cctx); err != nil {
		_, _ = fmt.Fprintf(logs, "cilockd: the launches' module caches could not be removed (%v); no box launches until they are\n", err)
		return
	}
	b.cleaned = true
}
