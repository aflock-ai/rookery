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

//go:build linux

package fanotify

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// promptStop is how soon Run must return once it is told to stop. Run's
// poll timeout is 200 ms, and before the wake fd Run noticed a cancel only
// when that timeout ran out, which every traced step paid after its build had
// exited (tracebench java-small, 2026-10-25: 0.2 s, or 0.4 s when the eBPF
// detach before it ran past 200 ms). 50 ms is far below that timeout and
// leaves room for a loaded CI runner.
const promptStop = 50 * time.Millisecond

// newTmpfsHandler marks a private tmpfs, so the test hooks no process outside
// it. Skips without CAP_SYS_ADMIN. seed runs before the mark: once it is
// armed, an open by this process waits for a Run to answer it.
func newTmpfsHandler(t *testing.T, seed func(mnt string)) (*Handler, string) {
	t.Helper()
	mnt := t.TempDir()
	if err := syscall.Mount("tmpfs", mnt, "tmpfs", 0, ""); err != nil {
		t.Skipf("need CAP_SYS_ADMIN to mount tmpfs: %v", err)
	}
	t.Cleanup(func() { _ = syscall.Unmount(mnt, 0) })
	if err := Probe(mnt); err != nil {
		t.Skipf("fanotify FAN_OPEN_PERM unavailable: %v", err)
	}
	if seed != nil {
		seed(mnt)
	}
	h, err := New(mnt)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return h, mnt
}

// waitInPoll gives Run time to enter poll, well short of its 200 ms timeout,
// so a Run that only notices a stop on that timeout is still waiting when the
// stop comes.
func waitInPoll() { time.Sleep(30 * time.Millisecond) }

func TestHandler_RunReturnsPromptlyOnCancel(t *testing.T) {
	h, _ := newTmpfsHandler(t, nil)
	defer func() { _ = h.Close() }()
	for i := 0; i < 5; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { _ = h.Run(ctx); close(done) }()
		waitInPoll()
		start := time.Now()
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Run did not return after cancel")
		}
		if d := time.Since(start); d > promptStop {
			t.Fatalf("run %d: Run returned %v after cancel, want under %v", i, d, promptStop)
		}
	}
}

// TestHandler_RunAfterCancelIdles: a cancel wakes the Run it cancels and no
// later one. A wake left readable makes every poll of the next Run return at
// once, so the handler spins a core while the build is quiet (Codex, #15528).
func TestHandler_RunAfterCancelIdles(t *testing.T) {
	h, _ := newTmpfsHandler(t, nil)
	defer func() { _ = h.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Run(ctx); close(done) }()
	waitInPoll()
	cancel()
	<-done

	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	go func() { _ = h.Run(ctx2) }()
	waitInPoll()
	const idle = 300 * time.Millisecond
	before := processCPU(t)
	time.Sleep(idle)
	if used := processCPU(t) - before; used > idle/3 {
		t.Fatalf("idle Run after a cancelled one used %v of CPU in %v: it is spinning on a stale wake", used, idle)
	}
}

func processCPU(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

func TestHandler_CloseStopsRunPromptly(t *testing.T) {
	h, _ := newTmpfsHandler(t, nil)
	done := make(chan struct{})
	go func() { _ = h.Run(context.Background()); close(done) }()
	waitInPoll()
	start := time.Now()
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after Close")
	}
	if d := time.Since(start); d > promptStop {
		t.Fatalf("Close and Run took %v, want under %v", d, promptStop)
	}
	// Run after Close returns at once instead of polling closed fds.
	if err := h.Run(context.Background()); err != nil {
		t.Fatalf("Run after Close: %v", err)
	}
}

// TestHandler_CancelKeepsQueuedEvents: a prompt stop must not cost evidence.
// A child writes files and exits, the cancel follows at once (as cilock's
// does once the build has exited), and every close-write the kernel queued
// before the cancel must still be hashed, or held when its closer had exited.
func TestHandler_CancelKeepsQueuedEvents(t *testing.T) {
	cancelKeepsQueuedEvents(t, 200, 0)
}

// TestHandler_CancelKeepsQueuedEvents_CloserGone is the loaded host's order,
// staged: every close-write waits before its closer is placed, so the shell
// has exited when most are read. Each must still be held, not lost. Before
// the test took held closes into account this failed every run; unstaged it
// failed on the kernel matrix about once a day, always on out200.
func TestHandler_CancelKeepsQueuedEvents_CloserGone(t *testing.T) {
	held := cancelKeepsQueuedEvents(t, 20, 5*time.Millisecond)
	if held == 0 {
		t.Fatal("no close-write was read after its closer exited: the stage did not stage it")
	}
}

// cancelKeepsQueuedEvents writes files from one shell, cancels the handler
// once it exits, and requires every close-write queued before the cancel to
// be hashed or held. It returns how many were held.
func cancelKeepsQueuedEvents(t *testing.T, files int, delay time.Duration) int {
	t.Helper()
	h, mnt := newTmpfsHandler(t, nil)
	h.closeWriteDelay = delay
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Run(ctx); close(done) }()
	waitInPoll()
	script := fmt.Sprintf(`for i in $(seq 1 %d); do echo "content $i" > "$1/out$i"; done`, files)
	writer := exec.Command("sh", "-c", script, "sh", mnt)
	var out bytes.Buffer
	writer.Stdout, writer.Stderr = &out, &out
	if err := runArmed(asBuild(writer)); err != nil {
		t.Fatalf("writer: %v: %s", err, out.String())
	}
	cancel()
	<-done
	// The order cilock's stop uses: Run has returned, then Close, then the
	// harvest, which re-reads each file to confirm its digest.
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// The shell's last close-write is queued just before it exits. Read
	// after the exit (a loaded host), its closer cannot be placed by pgid
	// and the handler holds it as an exited close, which stop hands to
	// AttributeExitedClosers with the eBPF close record. The writer is the
	// only process here, so its pid is that record. A held close is a path
	// left to hash at attestation (unresolved), not a lost event: the one
	// thing this test refuses is a queued close-write that reached neither.
	pid := writer.Process.Pid
	h.AttributeExitedClosers(func(c ExitedClose) bool { return c.Pid == pid })
	got, unresolved := h.FinalCloseWriteDigests()
	for i := 1; i <= files; i++ {
		p := filepath.Join(mnt, fmt.Sprintf("out%d", i))
		if _, ok := got[p]; !ok && !unresolved[p] {
			t.Fatalf("%s: close-write queued before the cancel was neither hashed nor held (%d of %d hashed, %d held; stats %+v)", p, len(got), files, len(unresolved), h.GetStats())
		}
	}
	if len(unresolved) > 0 {
		t.Logf("%d of %d close-writes were read after their closer exited and held for attestation", len(unresolved), files)
	}
	return len(unresolved)
}

// TestHandler_StopNeverStrandsAnOpener: an open that arrives while Run is
// stopping is a permission event someone must answer, or the opener blocks in
// open() for good. A child opens the marked file in a loop across cancel and
// Close; told to stop after them, it must finish.
//
// The loop runs until a file outside the mark appears, not for a fixed count:
// 3000 cats outlasted the 15 s bound on a loaded 7.0 guest with the shell
// still running (state "R", #17211), which is slow, not stranded. A stranded
// opener never reaches the check, so the bound now covers one iteration.
func TestHandler_StopNeverStrandsAnOpener(t *testing.T) {
	h, mnt := newTmpfsHandler(t, func(mnt string) {
		if err := os.WriteFile(filepath.Join(mnt, "input"), []byte("material"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	file := filepath.Join(mnt, "input")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = h.Run(ctx); close(done) }()
	waitInPoll()
	stop := filepath.Join(t.TempDir(), "stop")
	child := exec.Command("sh", "-c", `while [ ! -e "$2" ]; do cat "$1" >/dev/null; done`, "sh", file, stop)
	if err := startArmed(asBuild(child)); err != nil {
		t.Fatal(err)
	}
	childDone := make(chan error, 1)
	go func() { childDone <- child.Wait() }()
	time.Sleep(20 * time.Millisecond) // the child is opening when the stop comes
	cancel()
	<-done
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.WriteFile(stop, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-childDone:
		if err != nil {
			t.Fatalf("opener failed: %v", err)
		}
	case <-time.After(15 * time.Second):
		_ = child.Process.Kill()
		t.Fatalf("opener (pid %d) stranded after stop, state %q", child.Process.Pid, childProcState(child.Process.Pid))
	}
}
