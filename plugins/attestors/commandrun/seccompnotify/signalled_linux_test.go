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

package seccompnotify

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// signalledHelperEnv makes this test binary act as the signalled tracee.
const signalledHelperEnv = "SECCOMPNOTIFY_SIGNALLED_HELPER"

// TestSignalledHelper is the tracee for TestSignalledTraceeKeepsACompleteReadSet,
// a Go program like the ones the ring traces: it handles SIGUSR1 (installed with
// SA_RESTART, as the Go runtime does for every signal) and stats a file until
// told to stop by the existence of a second one.
func TestSignalledHelper(t *testing.T) {
	probe := os.Getenv(signalledHelperEnv)
	if probe == "" {
		t.Skip("helper process only")
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	go func() {
		for range sig {
		}
	}()
	for {
		if _, err := os.Stat(probe); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(probe + ".stop"); err == nil {
			return
		}
	}
}

// End to end: a Go program is signalled while it runs, the way the Go runtime
// signals its own threads. The test signals it until the recorder has seen a
// notification whose tracee left the wait (skipping when none happens in 30 s,
// so a pass always means a real interruption was absorbed), then checks the read
// set is still complete.
func TestSignalledTraceeKeepsACompleteReadSet(t *testing.T) {
	probe := tempDir(t) + "/probe"
	if err := os.WriteFile(probe, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSignalledHelper$")
	cmd.Env = append(os.Environ(), signalledHelperEnv+"="+probe)
	s := start(t, cmd)
	time.Sleep(100 * time.Millisecond) // let the helper install its handler first
	tick := time.NewTicker(100 * time.Microsecond)
	defer tick.Stop()
	for end := time.Now().Add(30 * time.Second); s.lostSeen.Load() == 0 && time.Now().Before(end); <-tick.C {
		_ = syscall.Kill(cmd.Process.Pid, syscall.SIGUSR1)
	}
	lost := s.lostSeen.Load()
	if err := os.WriteFile(probe+".stop", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if lost == 0 {
		t.Skip("no notification was interrupted in 30s; nothing to absorb")
	}
	if g := s.Gaps(); len(g) != 0 {
		t.Fatalf("%d notifications lost to signals, gaps = %v, want none", lost, g)
	}
	if !has(s.Events(), "stat", probe, false) {
		t.Fatalf("stat of %s missing from %d events", probe, len(s.Events()))
	}
}
