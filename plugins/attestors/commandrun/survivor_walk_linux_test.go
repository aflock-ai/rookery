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

package commandrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// The walk for files that look changed during the trace but have no write
// event always runs. CILOCK_DEV_DISABLE_SURVIVOR_WALK, which once skipped it,
// is read by nothing: with it set, a file a process outside the trace writes
// into the workspace while the command runs (a build server, here the test
// itself) is still found by the walk.
func TestSurvivorWalkRunsWhateverTheEnvironmentSays(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	dir := t.TempDir()
	if real, rerr := filepath.EvalSymlinks(dir); rerr == nil {
		dir = real
	}
	outside := filepath.Join(dir, "outside.txt")
	t.Setenv("CILOCK_DEV_DISABLE_SURVIVOR_WALK", "1")
	// The traced command says when it is running (ready) and exits only once
	// the outside write is there, so the write always falls inside the trace.
	ready := filepath.Join(dir, "ready")
	wrote := make(chan error, 1)
	go func() {
		for deadline := time.Now().Add(autoTracedDeadline); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if _, serr := os.Stat(ready); serr == nil {
				break
			}
		}
		wrote <- os.WriteFile(outside, []byte("written by a process the trace does not follow"), 0o644) //nolint:gosec // test fixture
	}()
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", ": > ready; while [ ! -e outside.txt ]; do sleep 0.05; done"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if werr := <-wrote; werr != nil {
		t.Fatal(werr)
	}
	got, ok := rc.TraceOutputs()[outside]
	if !ok || got.Source != "trace-mtime-survivor" {
		t.Fatalf("trace outputs hold %+v (present=%v) for %s, want a trace-mtime-survivor entry: the survivor walk did not run", got, ok, outside)
	}
}
