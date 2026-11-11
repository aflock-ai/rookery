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
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// start runs cmd under the recorder, skipping where seccomp notify is unavailable.
func start(t *testing.T, cmd *exec.Cmd) *Session {
	t.Helper()
	s, err := Start(cmd)
	if errors.Is(err, ErrUnsupported) {
		t.Skipf("seccomp user notification unavailable: %v", err)
	}
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	return s
}

func record(t *testing.T, cmd *exec.Cmd) (*Session, error) {
	s := start(t, cmd)
	return s, s.Wait()
}

func tempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Setting the variable on an ordinary invocation must not make a shim.
func TestShimEnvAloneDoesNotMakeAShim(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), shimEnv+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("binary with %s=1 and a normal argv[0] did not run normally: %v\n%s", shimEnv, err, out)
	}
}

// With nil Env and a Dir, exec.Cmd fixes PWD; Start must keep that.
func TestDirKeepsPWDInSync(t *testing.T) {
	dir := tempDir(t)
	var out bytes.Buffer
	cmd := exec.Command("env")
	cmd.Dir, cmd.Stdout = dir, &out
	s, err := record(t, cmd)
	if err != nil || s.Gaps()[GapSurvivors] != 0 || !strings.Contains("\n"+out.String(), "\nPWD="+dir+"\n") {
		t.Fatalf("PWD not %s (err=%v gaps=%v):\n%s", dir, err, s.Gaps(), &out)
	}
}

// A process left behind keeps the filter: it must work on and be reported.
func TestBackgroundProcessKeepsWorkingAndIsReported(t *testing.T) {
	dir := tempDir(t)
	in, out := filepath.Join(dir, "in"), filepath.Join(dir, "out")
	_ = os.WriteFile(in, []byte("late"), 0o644)
	s, err := record(t, exec.Command("sh", "-c", "(sleep 1; cat "+in+" > "+out+") >/dev/null 2>&1 &"))
	if err != nil || s.Gaps()[GapSurvivors] == 0 {
		t.Fatalf("want the survivor reported, err=%v gaps=%v", err, s.Gaps())
	}
	for i := 0; i < 100 && !fileIs(out, "late"); i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if !fileIs(out, "late") {
		t.Fatal("background process lost its file access after Wait")
	}
}

func fileIs(p, want string) bool { b, _ := os.ReadFile(p); return string(b) == want }

// A busy survivor holding stdout must not hold Wait (pipe copy, queue drain).
func TestBusySurvivorHoldingStdoutDoesNotHoldWait(t *testing.T) {
	stop := filepath.Join(t.TempDir(), "stop")
	t.Cleanup(func() { _ = os.WriteFile(stop, nil, 0o644) })
	cmd := exec.Command("sh", "-c", "(while [ ! -e "+stop+" ]; do cat /dev/null; done) &")
	cmd.Stdout = &bytes.Buffer{}
	t0 := time.Now()
	if s, err := record(t, cmd); err != nil || time.Since(t0) > 6*time.Second || s.Gaps()[GapSurvivors] == 0 {
		t.Fatalf("err=%v after %v, gaps=%v", err, time.Since(t0), s.Gaps())
	}
}

func TestReaderFailureIsAGap(t *testing.T) {
	s := start(t, exec.Command("sleep", "1"))
	_ = unix.Close(s.fd) // the reader now polls a bad descriptor
	if _ = s.Wait(); s.Gaps()[GapCollectorFailed] == 0 {
		t.Fatalf("a dead reader left no gap: %v", s.Gaps())
	}
}
