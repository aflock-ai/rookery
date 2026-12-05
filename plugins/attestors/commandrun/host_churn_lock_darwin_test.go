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

// jade:ring local

package commandrun

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The darwin report stream is machine-wide, and the tracer rightly refuses
// to attest while reports it cannot place keep arriving after the command
// exits. A few tests here manufacture exactly that on purpose: foreign
// sandboxed processes spawning and vanishing as fast as they can. Run beside
// a second commandrun test binary on the same Mac (two mints on one worker),
// that churn is a stranger to every trace in the other binary, which then
// refuses, correctly, and fails. Measured on a macOS worker: the foreign
// egress test failed 4 of 4 times beside a second copy of itself, and
// two concurrent whole-package runs lost unrelated read-capture tests to it.
//
// Ordinary traces are churn too. An earlier version of this lock let every
// binary hold it SHARED and took it EXCLUSIVE only for the churn tests, so
// two binaries' ordinary traces still ran side by side. On a home mint Mac
// running two commandrun rings at once (#14995, 2026-10-22) that cost six
// live-trace tests: each refused on undecided strangers on all four
// attempts, and the churn lock test then waited out its five minutes for
// the other binary to let go.
//
// So every commandrun test binary on the Mac holds hostChurnLockPath
// EXCLUSIVE for its whole life: one binary traces on the host at a time, and
// a second waits for the first to exit. The tracer's refusal is untouched:
// this changes only when a test's traces and noise run.
//
// /tmp, not os.TempDir: mint workers may run each ring as a different user,
// and $TMPDIR is per user. flock works on a read-only descriptor, so a file
// another user created still locks.
const hostChurnLockPath = "/tmp/rookery-commandrun-darwin-churn.lock"

// hostChurnLockWait bounds the wait for the lock. A second binary waits out
// the first one's whole package run (4 to 10 minutes on a mint Mac), so this
// outlasts an honest holder and still ends a stuck one. It has to fit inside
// go test's own watchdog with the suite after it: the ring passes
// -timeout=30m (jade/cmd/test_rings.go nativeGoTestTimeoutFlag), and cmd/go
// kills a test binary at that timeout plus a minute counted from its start,
// init included. 12 minutes of waiting leaves the suite 19. It covers one
// holder ahead of this binary; a third concurrent run can time out and
// stop, which fails its ring loudly instead of tracing beside the others.
const hostChurnLockWait = 12 * time.Minute

// hostLockHeldEnv marks a process whose ancestor test binary holds the
// host. Several tests run a copy of this binary as a child (the nested
// sandbox, the execute-only program record, the memory profile); a child
// that waited for the lock its parent holds would wait out
// hostChurnLockWait and fail.
const hostLockHeldEnv = "ROOKERY_COMMANDRUN_HOST_LOCK_HELD"

// hostLock is this binary's descriptor on hostChurnLockPath, held
// exclusive. It is nil only in a child of a binary that holds the host.
var hostLock *os.File

func init() {
	// First, before the lock wait: a binary whose parent died while it
	// waited must not go on to take the host.
	go exitWithParent(os.Getppid())
	if os.Getenv(hostLockHeldEnv) != "" || os.Getenv("CILOCK_TEST_NESTED_CHILD") != "" {
		return
	}
	f, err := openHostLock()
	if err != nil {
		// Without the lock this binary cannot tell whether another run is
		// tracing on the Mac, so it does not trace at all.
		fmt.Fprintf(os.Stderr, "commandrun tests: host churn lock unavailable, refusing to trace unserialized: %v\n", err)
		os.Exit(1)
	}
	start := time.Now()
	if err := flockWithin(f, unix.LOCK_EX, hostChurnLockWait); err != nil {
		// Another run still holds the host. Tracing beside it would fail
		// this binary's live traces and could fail the holder's too, so
		// stop here, loudly, before any test runs.
		fmt.Fprintf(os.Stderr, "commandrun tests: %v; another commandrun run still holds this Mac, refusing to trace beside it\n", err)
		os.Exit(1)
	}
	if waited := time.Since(start); waited > time.Second {
		fmt.Fprintf(os.Stderr, "commandrun tests: waited %s for the host to be free of other commandrun runs\n", waited.Round(time.Millisecond))
	}
	hostLock = f
	// Children inherit the environment, so this binary's own copies skip
	// the lock it holds for them.
	if err := os.Setenv(hostLockHeldEnv, strconv.Itoa(os.Getpid())); err != nil {
		fmt.Fprintf(os.Stderr, "commandrun tests: mark the host lock held: %v\n", err)
		os.Exit(1)
	}
}

// parentWatchInterval is how often exitWithParent checks the parent.
const parentWatchInterval = 250 * time.Millisecond

// exitWithParent ends this binary once the process that started it is gone.
//
// A commandrun test binary that outlives its parent is an orphan nobody
// reads: go test's watchdog, a killed ring or a killed mint ended the run, and
// the binary keeps tracing, and keeps the host lock if it holds it, so every
// later run on the Mac waits it out and fails (#25153, mint-4). macOS has no
// parent-death signal, so this polls getppid: on darwin an orphan is
// reparented to launchd, and the ppid changes. A ppid of 1 at start means the
// parent was already gone. Exiting closes the lock descriptor, which releases
// the lock. A binary that leads its own process group (the nested child's
// harness starts it that way) kills the group, so a process it forked goes
// with it; one in its parent's group (go test's binary, in cmd/go's group)
// exits alone, and its own children see their parent go the same way.
func exitWithParent(ppid int) {
	for {
		if p := os.Getppid(); p != ppid || p == 1 {
			fmt.Fprintf(os.Stderr, "commandrun tests: parent %d is gone (ppid now %d), exiting rather than run as an orphan\n", ppid, p)
			if pid := os.Getpid(); unix.Getpgrp() == pid {
				_ = unix.Kill(-pid, unix.SIGKILL)
			}
			os.Exit(1)
		}
		time.Sleep(parentWatchInterval)
	}
}

// openHostLock opens hostChurnLockPath read-only, creating it if absent.
// The creator sets 0644, since a umask of 0077 would leave it 0600 and lock
// every other account's ring out for good; only the descriptor this call
// created is chmodded. An existing file is opened without following a
// symlink, so nobody can point the shared /tmp path at a private file.
func openHostLock() (*os.File, error) {
	f, err := os.OpenFile(hostChurnLockPath, os.O_RDONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o644) //nolint:gosec // fixed path, lock only
	if err == nil {
		if err := f.Chmod(0o644); err != nil {
			_ = f.Close()
			return nil, err
		}
		return f, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	return os.OpenFile(hostChurnLockPath, os.O_RDONLY|unix.O_NOFOLLOW, 0) //nolint:gosec // fixed path, lock only
}

// holdHostForChurn refuses to let a test make churn unless this binary
// holds the host. The binary holds it for its whole life (init), so there is
// nothing to take here.
func holdHostForChurn(t *testing.T) {
	t.Helper()
	if hostLock == nil {
		t.Fatalf("the host churn lock %s is not held, so this test's churn would land on other runs' traces", hostChurnLockPath)
	}
}

// flockWithin takes how on f, polling so the wait is bounded.
func flockWithin(f *os.File, how int, wait time.Duration) error {
	deadline := time.Now().Add(wait)
	for {
		err := unix.Flock(int(f.Fd()), how|unix.LOCK_NB)
		if err == nil {
			return nil
		}
		if err != unix.EWOULDBLOCK || time.Now().After(deadline) {
			return fmt.Errorf("flock %s: %w (waited %s)", f.Name(), err, wait)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// The lock is what keeps one binary's traces and churn off another's, so
// prove it excludes: while this binary holds the host, a second open of the
// file (what another test binary does) can take neither a shared nor an
// exclusive lock.
func TestHostChurnLockExcludesOtherRuns(t *testing.T) {
	// No holdHostForChurn first: the binary must already hold the host
	// exclusive from init, not only once a churn test asks for it.
	if hostLock == nil {
		t.Fatalf("the host churn lock %s is not held", hostChurnLockPath)
	}
	other, err := os.Open(hostChurnLockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	if err := unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		t.Fatalf("another run took a shared lock while this one held the host: %v", err)
	}
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		t.Fatalf("another run took the host while this one held it: %v", err)
	}
}
