// jade:ring local
// Copyright 2026 The Rookery Contributors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

//go:build linux

package commandrun

import (
	"fmt"
	"os"
	"os/exec"
	"testing"
)

// reapedPID returns the pid of a process this test started and reaped:
// /proc has nothing for it, so anything an exec test records under it came
// from the event. A fixed number cannot promise that. 4194303, used before,
// is pid_max-1 on a default kernel, a pid a live process can hold: a
// containerd-shim held it on hz-01, and TestEBPFExec_UnreadOrTruncatedArgv
// IsACountedGap then read that shim's command line.
func reapedPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("/bin/true")
	if err := cmd.Run(); err != nil {
		t.Fatalf("start and reap a process: %v", err)
	}
	pid := cmd.Process.Pid
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err == nil {
		t.Skipf("pid %d was taken again at once; no dead pid to stand in", pid)
	}
	return pid
}

// The exec tests' stand-in pid is one no live process holds.
func TestReapedPIDHasNoProcess(t *testing.T) {
	pid := reapedPID(t)
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); !os.IsNotExist(err) {
		t.Fatalf("/proc/%d: %v; want no such process", pid, err)
	}
}
