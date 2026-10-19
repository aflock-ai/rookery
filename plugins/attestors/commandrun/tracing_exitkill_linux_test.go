// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// exitKillHelperEnv, when set, makes TestPtraceTracerDeathKillsEveryTracee
// act as the tracer: it traces a command that never ends on its own, and the
// parent test SIGKILLs it mid-run. The value is the directory the traced
// command writes its pids to.
const exitKillHelperEnv = "COMMANDRUN_EXITKILL_HELPER_DIR"

// When cilock itself dies mid-trace (SIGKILL, OOM kill, a crash outside the
// trace loop), nothing in-process gets to kill the tracees: killTracees and
// killSurvivors never run. Without PTRACE_O_EXITKILL the kernel detaches them
// and the build runs on, untraced and unrecorded, with nobody left to wait
// for it (#13208, docs/design/commandrun-ptrace-hang.md fix 3). With it, the
// kernel SIGKILLs every tracee. Covered for every kind of tracee the trace
// holds: the root command, a forked background child, and one that left the
// process group with setsid (all inherit the root's options through
// TRACEFORK/TRACECLONE).
func TestPtraceTracerDeathKillsEveryTracee(t *testing.T) {
	if dir := os.Getenv(exitKillHelperEnv); dir != "" {
		forceEBPFUnavailable(t)
		t.Setenv(EnvVarTraceMode, "")
		t.Setenv(EnvVarFanotify, "off")
		// The parent kills this process long before the deadline; reaching
		// it means nobody did, and the parent reports that.
		script := "sleep 300 & bg=$!; setsid sleep 300 & ss=$!; " +
			"echo \"$$ $bg $ss\" > " + filepath.Join(dir, "pids.tmp") + "; " +
			"mv " + filepath.Join(dir, "pids.tmp") + " " + filepath.Join(dir, "pids") + "; sleep 300"
		_, _, _ = runAutoTracedWithin(t, dir, []string{"sh", "-c", script}, 2*time.Minute)
		return
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	helper := exec.Command(self, "-test.run", "^TestPtraceTracerDeathKillsEveryTracee$", "-test.count=1") //nolint:gosec // re-exec of this test binary
	helper.Env = append(os.Environ(), exitKillHelperEnv+"="+dir)
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	helperDone := make(chan struct{})
	go func() { _ = helper.Wait(); close(helperDone) }()

	pidFile := filepath.Join(dir, "pids")
	var pids []int
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		b, err := os.ReadFile(pidFile) //nolint:gosec // test temp file
		if err != nil {
			continue
		}
		for _, f := range strings.Fields(string(b)) {
			pid, err := strconv.Atoi(f)
			if err != nil {
				t.Fatalf("pid file %q: %v", b, err)
			}
			pids = append(pids, pid)
		}
		break
	}
	if len(pids) != 3 {
		_ = helper.Process.Kill()
		t.Fatalf("the traced command never reported its 3 pids (got %v): the test did not stage the case", pids)
	}
	t.Cleanup(func() {
		for _, pid := range pids {
			_ = unix.Kill(pid, unix.SIGKILL)
		}
	})

	// Kill the tracer while every tracee is alive and traced.
	if err := helper.Process.Signal(unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	<-helperDone

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !alive(pids[0]) && !alive(pids[1]) && !alive(pids[2]) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i, name := range []string{"root", "background child", "setsid child"} {
		if alive(pids[i]) {
			t.Errorf("%s %d outlived its killed tracer: it runs on untraced", name, pids[i])
		}
	}
}
