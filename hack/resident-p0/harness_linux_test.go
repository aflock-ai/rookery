// jade:ring local

// Copyright 2026 The Rookery Contributors
// SPDX-License-Identifier: Apache-2.0

package main

// Regressions for the two harness defects Codex found on #17441. The BPF one
// needs root and a kernel with fentry, so these run in a forge VM:
//
//	GOWORK=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o <payload>/run .
//	~/.claude/skills/tracer-forge/scripts/fc/run --box mint-hz-02 6.1 <payload>
//
// (forge-init runs ./run <outdir>; TestMain turns on -test.v.)

import (
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
)

// skipWithoutBPF attempts the operation the test needs, loading a program,
// and skips when the kernel refuses it for want of privilege. The uid says
// nothing here: the merge-queue ring is uid 0 with no capability (#18113).
func skipWithoutBPF(t *testing.T) {
	t.Helper()
	if err := rlimit.RemoveMemlock(); err != nil && errors.Is(err, os.ErrPermission) {
		t.Skipf("needs BPF privilege (forge VM): %v", err)
	}
	p, err := ebpf.NewProgram(&ebpf.ProgramSpec{Type: ebpf.SocketFilter, License: "GPL", Instructions: noopProg()})
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			t.Skipf("needs BPF privilege (forge VM): %v", err)
		}
		t.Fatalf("load a no-op program: %v", err)
	}
	p.Close()
}

func TestMain(m *testing.M) {
	flag.Parse()
	_ = flag.Set("test.v", "true")
	os.Exit(m.Run())
}

// A helper that exits before it is ready must not leave the orchestrator
// blocked: waitFile observes the exit, and the later wait must still return.
func TestProcExitBeforeReadyDoesNotBlock(t *testing.T) {
	p, err := startProc(exec.Command("/bin/false"))
	if err != nil {
		t.Fatal(err)
	}
	if waitFile(filepath.Join(t.TempDir(), "never"), 10*time.Second, p.done) {
		t.Fatal("waitFile reported ready for a file that never appears")
	}
	for i := 0; i < 2; i++ { // the orchestrator's later wait, twice
		select {
		case <-p.done:
		case <-time.After(5 * time.Second):
			t.Fatalf("wait %d blocked after waitFile observed the exit", i)
		}
	}
	if p.exited() == "running" || p.err == nil {
		t.Fatalf("exit not recorded: %q %v", p.exited(), p.err)
	}
}

// The (d) loader must hold every link for as long as it runs, under forced
// collection. Before the fix the links were reachable only until the ready
// file was written, and the finalizers closed them.
func TestDHelperKeepsLinksAttachedUnderGC(t *testing.T) {
	skipWithoutBPF(t)
	ready := filepath.Join(t.TempDir(), "ready.json")
	stop := make(chan struct{})
	res := make(chan error, 1)
	go func() { res <- dHelperRun("", ready, false, stop) }()
	if !waitFile(ready, 120*time.Second, nil) {
		select {
		case err := <-res:
			t.Fatalf("helper failed before ready: %v", err)
		default:
			t.Fatal("helper never became ready")
		}
	}
	var hr helperReady
	if err := readJSON(ready, &hr); err != nil {
		t.Fatal(err)
	}
	if len(hr.LinkIDs) == 0 {
		t.Fatal("helper attached no links")
	}
	for i := 0; i < 50; i++ {
		runtime.GC()
		time.Sleep(10 * time.Millisecond) // finalizers run on their own goroutine
	}
	live := countLiveLinks(hr)
	t.Logf("links attached %d, still live after 50 forced GCs: %d", len(hr.LinkIDs), live)
	if live != len(hr.LinkIDs) {
		t.Fatalf("%d of %d links were released while the helper still ran", len(hr.LinkIDs)-live, len(hr.LinkIDs))
	}
	close(stop)
	if err := <-res; err != nil {
		t.Fatal(err)
	}
}
