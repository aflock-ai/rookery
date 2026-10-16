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
	"fmt"
	"os"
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
// So the host is shared under a lock. Every commandrun test binary on the
// Mac holds hostChurnLockPath SHARED for its whole life, and a test that
// makes churn takes it EXCLUSIVE for its duration (holdHostForChurn). Ordinary
// traces in different binaries still run side by side; churn waits until no
// other binary is running, and nothing else starts while it runs. The
// tracer's refusal is untouched: this changes only when the test's own noise
// is made.
//
// /tmp, not os.TempDir: mint workers may run each ring as a different user,
// and $TMPDIR is per user. flock works on a read-only descriptor, so a file
// another user created still locks.
const hostChurnLockPath = "/tmp/rookery-commandrun-darwin-churn.lock"

// hostChurnLockWait bounds every wait for the lock. A ring package run is
// minutes, so this outlasts an honest holder and still ends a stuck one.
const hostChurnLockWait = 5 * time.Minute

// hostLock is this binary's descriptor on hostChurnLockPath, or nil when it
// could not be opened.
var hostLock *os.File

func init() {
	// The nested-sandbox test re-runs this binary as a child; the parent
	// already speaks for the process tree.
	if os.Getenv("CILOCK_TEST_NESTED_CHILD") != "" {
		return
	}
	f, err := os.OpenFile(hostChurnLockPath, os.O_RDONLY|os.O_CREATE, 0o644) //nolint:gosec // fixed path, lock only
	if err != nil {
		fmt.Fprintf(os.Stderr, "commandrun tests: host churn lock unavailable, running unserialized: %v\n", err)
		return
	}
	if err := flockWithin(f, unix.LOCK_SH, hostChurnLockWait); err != nil {
		fmt.Fprintf(os.Stderr, "commandrun tests: %v; running unserialized\n", err)
		_ = f.Close()
		return
	}
	hostLock = f
}

// holdHostForChurn makes the calling test the only commandrun binary on the
// Mac until it ends, then hands the host back. A test that cannot get the
// host fails rather than churning beside another run's traces.
func holdHostForChurn(t *testing.T) {
	t.Helper()
	if hostLock == nil {
		t.Fatalf("the host churn lock %s is not held, so this test's churn would land on other runs' traces", hostChurnLockPath)
	}
	start := time.Now()
	// Drop the shared lock before asking for the exclusive one. A failed
	// non-blocking upgrade keeps the shared lock, so two binaries upgrading
	// at once each held what the other waited for until both timed out
	// (measured: 5m0s, both).
	if err := unix.Flock(int(hostLock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatalf("release the shared host lock: %v", err)
	}
	if err := flockWithin(hostLock, unix.LOCK_EX, hostChurnLockWait); err != nil {
		_ = flockWithin(hostLock, unix.LOCK_SH, hostChurnLockWait)
		t.Fatal(err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Logf("waited %s for the host to be free of other commandrun runs", waited.Round(time.Millisecond))
	}
	t.Cleanup(func() {
		if err := flockWithin(hostLock, unix.LOCK_SH, hostChurnLockWait); err != nil {
			t.Errorf("handing the host back: %v", err)
		}
	})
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

// The lock is what keeps churn off other runs' traces, so prove it excludes:
// while this binary holds the host exclusive, a second open of the file (what
// another test binary does) can take neither a shared nor an exclusive lock,
// and once it is handed back, a shared one succeeds beside ours.
func TestHostChurnLockExcludesOtherRuns(t *testing.T) {
	other, err := os.Open(hostChurnLockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Close() }()
	t.Run("held", func(t *testing.T) {
		holdHostForChurn(t)
		if err := unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != unix.EWOULDBLOCK {
			t.Fatalf("another run took a shared lock while churn held the host: %v", err)
		}
		if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
			t.Fatalf("another run took the host while churn held it: %v", err)
		}
	})
	if err := unix.Flock(int(other.Fd()), unix.LOCK_SH|unix.LOCK_NB); err != nil {
		t.Fatalf("after churn ended, another run could not share the host: %v", err)
	}
	if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
		t.Fatalf("a run took the host exclusive while this one held it shared: %v", err)
	}
}
