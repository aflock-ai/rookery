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

//go:build darwin

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/launchdbox"
	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
)

// jobRunning is the one launchd job state that has a pid.
const jobRunning = "running"

// launchctlPath is the system launchctl, on the SIP-protected volume.
const launchctlPath = "/bin/launchctl"

// Launchd is the unit manager for a Mac box: one root-owned LaunchDaemon per
// agent (nodeunit.BoxPlistTemplate), started by a connect to its start
// socket and read back with `launchctl print` (macos-es-observer.md section
// 13.2, 5d-3b). A job's invocation is its label and launchd's start count,
// as InvocationID names a unit's; it has no cgroup and no exit status.
type Launchd struct {
	// Run runs launchctl with args and returns its stdout; nil runs launchctlPath.
	Run func(ctx context.Context, args ...string) ([]byte, error)
	// Dial connects the start socket at path; nil is launchdbox.Start
	// bounded by Poll and Within. Start closes what it returns.
	Dial func(ctx context.Context, path string) (io.Closer, error)
	// Poll and Within bound the connect and the wait for the new run.
	Poll, Within time.Duration
	// WatchEvery is how often Watch pokes; launchd sends no change signal
	// a non-root caller can subscribe to, so Watch polls.
	WatchEvery time.Duration
}

func (l *Launchd) run(ctx context.Context, args ...string) ([]byte, error) {
	if l.Run != nil {
		return l.Run(ctx, args...)
	}
	out, err := exec.CommandContext(ctx, launchctlPath, args...).Output() // #nosec G204 -- fixed binary, args built from a validated label
	if err != nil {
		return nil, fmt.Errorf("launchctl %s: %w", strings.Join(args, " "), err)
	}
	return out, nil
}

func (l *Launchd) job(ctx context.Context, user string) (launchdbox.Job, string, error) {
	label, err := nodeunit.BoxLabel(user)
	if err != nil {
		return launchdbox.Job{}, "", err
	}
	out, err := l.run(ctx, "print", "system/"+label)
	if err != nil {
		return launchdbox.Job{}, "", err
	}
	j, err := launchdbox.ParsePrint(out, label)
	if err != nil {
		return launchdbox.Job{}, "", err
	}
	// The plist names the agent as UserName; a job running as anyone else
	// is not this box.
	if j.Username != user {
		return launchdbox.Job{}, "", fmt.Errorf("job %s runs as %q, not %s", label, j.Username, user)
	}
	return j, label, nil
}

// State reads the box's job. Only ActiveState, MainPID and InvocationID are
// filled: the rest of UnitState is systemd's.
func (l *Launchd) State(ctx context.Context, user string) (UnitState, error) {
	j, label, err := l.job(ctx, user)
	if err != nil {
		return UnitState{}, err
	}
	st := UnitState{ActiveState: stateInactive, InvocationID: label + "#" + strconv.Itoa(j.Runs)}
	if j.State == jobRunning {
		st.ActiveState, st.MainPID = stateActive, uint32(j.PID) // #nosec G115 -- ParsePrint refuses a pid below 1
	}
	return st, nil
}

// Start connects the start socket, which makes launchd start the job (M1),
// then waits for a run newer than the one read before the connect. A box
// already running, or a connect that never succeeded, started nothing, so
// both are ErrNotQueued; any later failure may leave a job running, which
// the caller kills.
func (l *Launchd) Start(ctx context.Context, user string) error {
	before, label, err := l.job(ctx, user)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotQueued, err)
	}
	if before.State == jobRunning {
		return fmt.Errorf("%w: job %s is already running (pid %d)", ErrNotQueued, label, before.PID)
	}
	path, err := nodeunit.BoxStartSocket(user)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotQueued, err)
	}
	c, err := l.dial(ctx, path)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrNotQueued, err)
	}
	// Connected: launchd may have started the job, so nothing after this
	// point is ErrNotQueued, and the caller kills on any error.
	if err := c.Close(); err != nil {
		return fmt.Errorf("closing the start socket of %s: %w", label, err)
	}
	ctx, cancel := context.WithTimeout(ctx, l.Within)
	defer cancel()
	for {
		j, _, err := l.job(ctx, user)
		if err == nil && j.Runs > before.Runs {
			if j.State != jobRunning {
				return fmt.Errorf("job %s run %d is %s, with no pid to read back", label, j.Runs, j.State)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("job %s did not start a new run within %s (last: %v)", label, l.Within, err)
		case <-time.After(l.Poll):
		}
	}
}

func (l *Launchd) dial(ctx context.Context, path string) (io.Closer, error) {
	if l.Dial != nil {
		return l.Dial(ctx, path)
	}
	return launchdbox.Start(ctx, path, l.Poll, l.Within)
}

// Kill sends SIGKILL to the job through launchd. The node account is not
// root and cannot signal the agent's uid directly; whether launchd lets a
// non-root caller kill a system job is not yet measured (macos-es-observer.md
// section 13.2, 5d-3b), and a refusal is returned, never ignored.
func (l *Launchd) Kill(ctx context.Context, user string) error {
	label, err := nodeunit.BoxLabel(user)
	if err != nil {
		return err
	}
	_, err = l.run(ctx, "kill", "SIGKILL", "system/"+label)
	return err
}

// Watch pokes every WatchEvery until stop; the tracker re-reads State on each.
func (l *Launchd) Watch(ctx context.Context, _ string) (<-chan struct{}, func(), error) {
	every := l.WatchEvery
	if every <= 0 {
		every = time.Second
	}
	poke, done := make(chan struct{}, 1), make(chan struct{})
	ctx, cancel := context.WithCancel(ctx)
	go func() {
		defer close(done)
		defer close(poke)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				select {
				case poke <- struct{}{}:
				default:
				}
			}
		}
	}()
	return poke, func() { cancel(); <-done }, nil
}

// Running lists the agents whose box job has a pid in the system domain.
func (l *Launchd) Running(ctx context.Context) ([]string, error) {
	out, err := l.run(ctx, "print", "system")
	if err != nil {
		return nil, err
	}
	services, err := launchdbox.ParseServices(out)
	if err != nil {
		return nil, err
	}
	var users []string
	for _, s := range services {
		user, ok := strings.CutPrefix(s.Label, nodeunit.BoxLabelPrefix)
		if !ok || s.PID == 0 {
			continue
		}
		if label, err := nodeunit.BoxLabel(user); err != nil || label != s.Label {
			return nil, errors.Join(fmt.Errorf("box label %q names no valid agent", s.Label), err)
		}
		users = append(users, user)
	}
	return users, nil
}
