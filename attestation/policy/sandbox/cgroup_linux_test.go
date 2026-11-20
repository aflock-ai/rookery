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

package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// TestCgroupCap runs the allocation attack under a real sub-cgroup memory.max.
// A container does not delegate its cgroup (judge-api pods poll; the polling
// tests cover that), so when this process cannot create one the test re-runs
// itself in a delegated systemd scope, and skips with the reason if even that
// is unavailable.
func TestCgroupCap(t *testing.T) {
	base, ok := cgroupTestBase(t)
	if !ok {
		return // re-ran inside a scope, or skipped
	}
	cgroupBaseOverride = base
	defer func() { cgroupBaseOverride = "" }()

	const capBytes = 192 << 20
	sb, err := New(Config{Exe: os.Args[0], Env: []string{"SBX_ROLE=worker"}, Cap: capBytes, Timeout: 30 * time.Second, Logf: t.Logf})
	if err != nil {
		t.Fatal(err)
	}
	_, st, err := sb.RunWithStats(context.Background(), Request{Spec: json.RawMessage(`{"mode":"alloc"}`)})
	wantRefusal(t, err, CodeMemory)
	if st.Mode != "cgroup" {
		t.Fatalf("mode %s, want cgroup", st.Mode)
	}
	t.Logf("cgroup mode: peak %d MiB for cap %d MiB, wall %s (not a result)", st.ChildPeakRSS>>20, capBytes>>20, st.Wall)
	if st.ChildPeakRSS > capBytes {
		t.Fatalf("kernel let the child pass its cap: %d", st.ChildPeakRSS)
	}
	res, _, err := sb.RunWithStats(context.Background(), Request{Spec: json.RawMessage(`{"mode":"ok"}`)})
	if err != nil || len(res.Deny) != 2 {
		t.Fatalf("ok run in cgroup mode: %+v %v", res, err)
	}
}

// cgroupTestBase returns the cgroup to create the cap under ("" means this
// process's own) and whether the test should go on: false means it re-ran in
// a scope or skipped.
func cgroupTestBase(t *testing.T) (string, bool) {
	t.Helper()
	if os.Getenv("SBX_SCOPE") == "1" {
		// The scope's cgroup holds this process, so move into a leaf first;
		// only then can the controller be enabled above.
		own, err := ownCgroupDir()
		if err != nil {
			t.Fatal(err)
		}
		leaf := filepath.Join(own, "test-leaf")
		if err := os.Mkdir(leaf, 0o755); err != nil {
			t.Skipf("scope not writable: %v", err)
		}
		if err := os.WriteFile(filepath.Join(leaf, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
			t.Skipf("cannot move into leaf: %v", err)
		}
		return own, true
	}
	probe, err := newCgroup("", 1<<30)
	if err == nil {
		probe.cleanup()
		return "", true
	}
	sr, lerr := exec.LookPath("systemd-run")
	if lerr != nil {
		t.Skipf("no delegated cgroup (%v) and no systemd-run", err)
	}
	cmd := exec.Command(sr, "--user", "--scope", "--quiet", "-p", "Delegate=yes", "--", os.Args[0], "-test.run=^TestCgroupCap$", "-test.v")
	cmd.Env = append(os.Environ(), "SBX_SCOPE=1")
	out, rerr := cmd.CombinedOutput()
	t.Logf("systemd-run scope (%v): %s", rerr, out)
	if rerr != nil {
		t.Skipf("no delegated cgroup (%v); scope attempt failed: %v", err, rerr)
	}
	return "", false
}
