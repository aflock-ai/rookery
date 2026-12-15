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

//go:build unix

package cirun

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// The test binary doubles as the build the fake cilock starts: with
// helperMode set it leaves the run's process group the way the named build
// does, records the pid the run must not leave behind, and waits to be
// killed. It runs before TestMain, so it makes no isolated HOME to leak.
const (
	helperMode    = "CIRUN_GROUP_HELPER"
	helperPidFile = "CIRUN_GROUP_PIDFILE"
)

func init() {
	mode := os.Getenv(helperMode)
	if mode == "" {
		return
	}
	switch mode {
	case "group": // cilock run's own commandrun: setpgid(0, 0) before exec
		if syscall.Setpgid(0, 0) != nil {
			os.Exit(2)
		}
	case "session": // a build that detaches into a session of its own
		if _, err := syscall.Setsid(); err != nil {
			os.Exit(2)
		}
	case "nested": // a group that starts a group of its own: a nested cilock run, a test launcher
		if syscall.Setpgid(0, 0) != nil {
			os.Exit(2)
		}
		self, err := os.Executable()
		if err != nil {
			os.Exit(2)
		}
		child := exec.Command(self) // #nosec G204 -- the test binary itself
		child.Env = append(os.Environ(), helperMode+"=group")
		if child.Run() != nil {
			os.Exit(3)
		}
		os.Exit(0)
	default:
		os.Exit(2)
	}
	if os.WriteFile(os.Getenv(helperPidFile), []byte(strconv.Itoa(os.Getpid())), 0o600) != nil {
		os.Exit(2)
	}
	time.Sleep(10 * time.Minute)
	os.Exit(0)
}

// cilock run starts the build as the leader of its own process group
// (commandrun's configureProcessReaping), so killing the group cilock run
// leads leaves the build running and writing to the checkout after the run
// was published as timed out and its slot freed. Every way a descendant
// leaves the run's group is killed on the deadline.
func TestATimedOutRunKillsTheGroupsItsDescendantsStarted(t *testing.T) {
	self, err := os.Executable()
	require.NoError(t, err)
	for _, mode := range []string{"group", "nested", "session"} {
		t.Run(mode, func(t *testing.T) {
			old := runDeadline
			runDeadline = 1500 * time.Millisecond
			t.Cleanup(func() { runDeadline = old })
			pidFile := filepath.Join(t.TempDir(), "build.pid")
			r := runner(t)
			id := "kt-" + mode
			start(t, r, id, map[string]string{"FAKE_MODE": "helper", "CIRUN_HELPER_BIN": self,
				helperMode: mode, helperPidFile: pidFile})
			o := wait(t, r, id)
			require.Equal(t, "timed-out", o.CommandStatus)
			b, err := os.ReadFile(pidFile) // #nosec G304 -- the test's own temp file
			require.NoError(t, err, "the build never started: %v", o.Log)
			pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
			require.NoError(t, err)
			require.Greater(t, pid, 1)
			t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
			eventually(t, func() bool { return !alive(pid) },
				"the build (pid "+strconv.Itoa(pid)+") outlived its run's deadline")
		})
	}
}

// A setsid() build whose parent already exited is reparented away from the
// run; the cleanup is best effort there and the design says so. What it
// must never do is reach a group outside the run: not the daemon's own, not
// init's, not a session another login started.
func TestRunGroupsReachOnlyTheRunsDescendants(t *testing.T) {
	const leader = 200
	table := map[int]proc{
		1:   {ppid: 0, pgid: 1, sid: 1},
		50:  {ppid: 1, pgid: 50, sid: 50},     // the daemon
		200: {ppid: 50, pgid: 200, sid: 200},  // cilock run
		201: {ppid: 200, pgid: 201, sid: 200}, // the build, in its own group
		202: {ppid: 201, pgid: 202, sid: 202}, // a setsid child of the build
		203: {ppid: 202, pgid: 203, sid: 202}, // its own group under that session
		204: {ppid: 1, pgid: 210, sid: 200},   // an orphan still in the run's session
		300: {ppid: 50, pgid: 300, sid: 300},  // another run of the same daemon
		301: {ppid: 1, pgid: 50, sid: 50},     // something in the daemon's group
		302: {ppid: 203, pgid: 1, sid: 1},     // a descendant reported in init's group
		303: {ppid: 203, pgid: 50, sid: 50},   // a descendant reported in the daemon's group
	}
	got := runGroups(leader, 50, table)
	require.ElementsMatch(t, []int{200, 201, 202, 203, 210}, got)
	require.ElementsMatch(t, []int{200}, runGroups(leader, 50, nil), "with no process table the run's own group is still killed")
}

// requireSelfInProcTable holds procTable, the one input each OS reads its own
// way, to what the kernel says of this process.
func requireSelfInProcTable(t *testing.T) {
	t.Helper()
	p, ok := procTable()[os.Getpid()]
	require.True(t, ok, "the process table does not list this process")
	sid, err := unix.Getsid(0)
	require.NoError(t, err)
	require.Equal(t, proc{ppid: os.Getppid(), pgid: syscall.Getpgrp(), sid: sid}, p)
}
