// jade:ring local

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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/aflock-ai/rookery/cilock/internal/boxstep"
	"github.com/aflock-ai/rookery/cilock/internal/workspacejob"
)

type fakeJob struct {
	pr  workspacejob.Prepared
	err error
}

func (f fakeJob) Prepare(context.Context, string, []string) (workspacejob.Prepared, error) {
	return f.pr, f.err
}

// fakeLauncher records the request and the plan the box would read, and ends
// the box when told (or when stopped).
type fakeLauncher struct {
	req     nodeevidence.LaunchRequest
	plan    boxstep.Plan
	refuse  bool
	end     chan *nodeevidence.LaunchEnded
	stopped bool
}

func (f *fakeLauncher) launch(t *testing.T, launchDir string) Launcher {
	return func(_ context.Context, req nodeevidence.LaunchRequest) (nodeevidence.LaunchResult,
		func(context.Context) (*nodeevidence.LaunchEnded, error), func(context.Context) error) {
		f.req = req
		p, err := boxstep.ReadPlan(filepath.Join(launchDir, boxstep.PlanName), launchDir)
		if err != nil {
			t.Errorf("the box could not read the plan: %v", err)
		}
		f.plan = p
		if f.refuse {
			return nodeevidence.LaunchResult{Refusal: &nodeevidence.Refusal{Code: "unit", Message: "no agent"}}, nil, nil
		}
		ended := func(ctx context.Context) (*nodeevidence.LaunchEnded, error) {
			select {
			case e := <-f.end:
				return e, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		stop := func(context.Context) error {
			f.stopped = true
			f.end <- &nodeevidence.LaunchEnded{ExitStatus: 143}
			return nil
		}
		return nodeevidence.LaunchResult{LaunchID: "launch-1", ReceiptGitoid: "gitoid:receipt"}, ended, stop
	}
}

func boxRun(t *testing.T, job fakeJob, l *fakeLauncher) (*BoxRun, string) {
	t.Helper()
	dir := t.TempDir()
	launch := t.TempDir()
	return &BoxRun{Job: job, Launch: l.launch(t, launch), Agent: "agent1", LaunchDir: launch,
		Repo: "/var/lib/pushgate/compute/repo", Cilock: "/usr/libexec/cilockd/cilock"}, dir
}

func prepared(dir string) workspacejob.Prepared {
	return workspacejob.Prepared{Program: "/nix/store/abc-go/bin/go", Toolchain: "/nix/store/abc-toolchain",
		Record: workspacejob.Record{Sha: strings.Repeat("a", 40), Step: "test", ClosureSHA256: strings.Repeat("c", 64)}}
}

// A step becomes one box: the plan names the commit, the resolved program,
// the toolchain's bin, a fresh nonce and the node's checkout; the box runs
// box-step on it as the agent; the record names the launch and what it signed.
func TestBoxRunLaunchesOneBoxPerStep(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir := boxRun(t, fakeJob{pr: prepared("")}, l)
	l.end <- &nodeevidence.LaunchEnded{ExitStatus: 3, Collections: []string{"gitoid:c1"}}
	var logs bytes.Buffer
	exit, err := b.Run(context.Background(), dir, []string{"go", "test", "./..."}, &logs)
	if err != nil || exit != 3 {
		t.Fatalf("run: %d %v", exit, err)
	}
	wantArgv := []string{"/usr/libexec/cilockd/cilock", "node", "box-step", "--plan", filepath.Join(b.LaunchDir, boxstep.PlanName)}
	if l.req.User != "agent1" || !slices.Equal(l.req.Argv, wantArgv) || l.req.Type != nodeevidence.MsgLaunchRequest {
		t.Fatalf("launch request %+v", l.req)
	}
	p := l.plan
	if p.Sha != strings.Repeat("a", 40) || p.Step != "test" || !slices.Equal(p.Argv, []string{"/nix/store/abc-go/bin/go", "test", "./..."}) ||
		p.BinDir != "/nix/store/abc-toolchain/bin" || p.Repo != "/var/lib/pushgate/compute/repo" || len(p.Nonce) != 32 {
		t.Fatalf("plan %+v", p)
	}
	raw, err := b.Results(context.Background(), p.Sha, "test")
	if err != nil {
		t.Fatal(err)
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil || rec.LaunchID != "launch-1" || rec.ReceiptGitoid != "gitoid:receipt" ||
		!slices.Equal(rec.Collections, []string{"gitoid:c1"}) || rec.Nonce != p.Nonce || rec.ClosureSHA256 != strings.Repeat("c", 64) {
		t.Fatalf("record %s (%v)", raw, err)
	}
	if !strings.Contains(logs.String(), "launch launch-1") || !strings.Contains(logs.String(), "box exited 3") {
		t.Fatalf("logs %q", logs.String())
	}
	if fi, err := os.Stat(filepath.Join(b.LaunchDir, boxstep.PlanName)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("plan file %v %v", fi, err)
	}
}

// A program inside the checkout reaches the box as the same relative path,
// resolved in the box's own copy.
func TestBoxRunPassesACheckoutProgramRelative(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir := boxRun(t, fakeJob{}, l)
	pr := prepared(dir)
	pr.Program = filepath.Join(dir, "scripts", "test.sh")
	b.Job = fakeJob{pr: pr}
	l.end <- &nodeevidence.LaunchEnded{Collections: []string{"gitoid:c1"}}
	if _, err := b.Run(context.Background(), dir, []string{"scripts/test.sh"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if l.plan.Argv[0] != "./"+filepath.Join("scripts", "test.sh") {
		t.Fatalf("argv[0] %q", l.plan.Argv[0])
	}
}

// A toolchain the lock does not pin launches nothing; a refused launch is an
// error, never an exit status.
func TestBoxRunLaunchesNothingUnprepared(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir := boxRun(t, fakeJob{err: errors.New("the lock pins another closure")}, l)
	if _, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{}); err == nil || l.req.User != "" {
		t.Fatalf("launched with an unpinned toolchain: %v %+v", err, l.req)
	}
	l = &fakeLauncher{refuse: true, end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir = boxRun(t, fakeJob{pr: prepared("")}, l)
	if _, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "no agent") {
		t.Fatalf("a refused launch: %v", err)
	}
	if _, err := b.Results(context.Background(), strings.Repeat("a", 40), "test"); err == nil {
		t.Fatal("a refused launch left a record")
	}
}

// A cancelled step stops the box and returns once it has ended (C6G-D2).
func TestBoxRunStopsTheBoxOnCancel(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir := boxRun(t, fakeJob{pr: prepared("")}, l)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	if _, err := b.Run(ctx, dir, []string{"go"}, &bytes.Buffer{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if !l.stopped {
		t.Fatal("the box was not stopped")
	}
}

// A box that signed nothing never ran the step (it failed on its copy or its
// plan): that is the node's failure, never an exit status, and leaves no record.
func TestBoxRunWithNoCollectionIsAnError(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir := boxRun(t, fakeJob{pr: prepared("")}, l)
	l.end <- &nodeevidence.LaunchEnded{ExitStatus: 0, Collections: []string{"gitoid:c1"}}
	if _, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{}); err != nil {
		t.Fatal(err) // a good run first: its record must not outlive the next attempt
	}
	l.end <- &nodeevidence.LaunchEnded{ExitStatus: 0}
	if _, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "cannot be verified") {
		t.Fatalf("got %v", err)
	}
	if _, err := b.Results(context.Background(), strings.Repeat("a", 40), "test"); err == nil {
		t.Fatal("a box that ran nothing left a record")
	}
}

// Overlapping Runs are serialized: never two boxes, or two plans, at once.
func TestBoxRunSerializesRuns(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded)}
	b, dir := boxRun(t, fakeJob{pr: prepared("")}, l)
	inner := b.Launch
	var live, most atomic.Int32
	b.Launch = func(ctx context.Context, req nodeevidence.LaunchRequest) (nodeevidence.LaunchResult,
		func(context.Context) (*nodeevidence.LaunchEnded, error), func(context.Context) error) {
		n := live.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		res, ended, stop := inner(ctx, req)
		return res, func(ctx context.Context) (*nodeevidence.LaunchEnded, error) {
			e, err := ended(ctx)
			live.Add(-1)
			return e, err
		}, stop
	}
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{})
			errs <- err
		}()
	}
	for range 2 {
		l.end <- &nodeevidence.LaunchEnded{Collections: []string{"gitoid:c"}}
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if n := most.Load(); n != 1 {
		t.Fatalf("%d boxes ran at once", n)
	}
}

// A step that signs its own nested collection and then makes the outer
// signing fail leaves a nonzero box exit: never a pass, and the record says
// it is the box's exit, not the step's (C6H-D9).
func TestBoxRunNestedCollectionWithAFailedOuterSigningIsNoPass(t *testing.T) {
	l := &fakeLauncher{end: make(chan *nodeevidence.LaunchEnded, 1)}
	b, dir := boxRun(t, fakeJob{pr: prepared("")}, l)
	l.end <- &nodeevidence.LaunchEnded{ExitStatus: 1, Collections: []string{"gitoid:nested"}}
	code, err := b.Run(context.Background(), dir, []string{"go"}, &bytes.Buffer{})
	if err != nil || code == 0 {
		t.Fatalf("got %d %v, want a nonzero result", code, err)
	}
	raw, err := b.Results(context.Background(), prepared("").Record.Sha, prepared("").Record.Step)
	if err != nil {
		t.Fatal(err)
	}
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil || rec.BoxExit != 1 {
		t.Fatalf("record %s: %v", raw, err)
	}
}
