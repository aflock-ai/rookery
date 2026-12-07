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
	"context"
	"encoding/json"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
)

// burnHelperEnv makes TestResourcesCountAGrandchildsCPU act as the burner: it
// spins until its own user time reaches the value (microseconds), then exits.
const burnHelperEnv = "COMMANDRUN_BURN_CPU_US"

// burnUs is the CPU the grandchild spends. The assertion is a floor, so a
// slow or contended host makes the run longer, never the test wrong.
const burnUs = 400_000

// A grandchild that spends a known CPU time is counted in child, untraced
// (c.Wait reaps, source wait4) and under ptrace (the tracer reaps the root,
// source children-delta). This is the test the design doc names as deciding
// whether ptrace-reaped descendants roll up into the root's total.
func TestResourcesCountAGrandchildsCPU(t *testing.T) {
	if v := os.Getenv(burnHelperEnv); v != "" {
		want, _ := strconv.ParseInt(v, 10, 64)
		var ru syscall.Rusage
		for x := uint64(1); ; x = x*6364136223846793005 + 1 {
			if x%4096 == 0 {
				_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
				if ru.Utime.Nano()/1000 >= want {
					return
				}
			}
		}
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// "; true" keeps sh from exec'ing the helper in place, so it is a
	// grandchild of cilock, reaped by sh.
	argv := []string{"/bin/sh", "-c", "'" + self + "' -test.run '^TestResourcesCountAGrandchildsCPU$' -test.count=1 >/dev/null; true"}
	t.Setenv(burnHelperEnv, strconv.Itoa(burnUs))
	t.Setenv(EnvVarFanotify, "off")

	check := func(t *testing.T, rc *CommandRun, source string) {
		t.Helper()
		r := rc.resources
		if r == nil {
			t.Fatal("no _meta.resources")
		}
		b, _ := json.Marshal(r)
		t.Logf("%s", b)
		if r.Source != source {
			t.Errorf("source = %q, want %q", r.Source, source)
		}
		if r.Child == nil || r.Child.UserUs+r.Child.SysUs < burnUs {
			t.Fatalf("child CPU short of the %dus the grandchild spent: %s", burnUs, b)
		}
		if source == resourceSourceWait4 && r.Child.MaxRSSBytes == 0 {
			t.Errorf("wait4 run has no peak: %s", b)
		}
		if r.LauncherRSSBytes == 0 || r.WallMs == 0 {
			t.Errorf("launcher RSS or wall not read: %s", b)
		}
		if m := r.Machine; m == nil || m.OS != "linux" || m.CPUs < 1 || m.MemTotalBytes == 0 {
			t.Errorf("machine = %+v", r.Machine)
		}
	}

	t.Run("never started", func(t *testing.T) {
		actx, err := attestation.NewContext("resources", []attestation.Attestor{},
			attestation.WithContext(context.Background()), attestation.WithWorkingDir(t.TempDir()),
			attestation.WithHashes(defaultHashes()))
		if err != nil {
			t.Fatal(err)
		}
		rc := New(WithCommand([]string{"/nonexistent/cilock-resources-test"}), WithSilent(true))
		if err := rc.Attest(actx); err == nil {
			t.Fatal("a missing executable attested")
		}
		if rc.resources != nil {
			t.Errorf("a command that never started carries resources: %+v", rc.resources)
		}
	})

	t.Run("untraced", func(t *testing.T) {
		actx, err := attestation.NewContext("resources", []attestation.Attestor{},
			attestation.WithContext(context.Background()), attestation.WithWorkingDir(t.TempDir()),
			attestation.WithHashes(defaultHashes()))
		if err != nil {
			t.Fatal(err)
		}
		rc := New(WithCommand(argv), WithSilent(true))
		if err := rc.Attest(actx); err != nil {
			t.Fatalf("attest: %v", err)
		}
		check(t, rc, resourceSourceWait4)
	})

	t.Run("ptrace", func(t *testing.T) {
		forceEBPFUnavailable(t)
		t.Setenv(EnvVarTraceMode, "")
		start := time.Now()
		rc, err := runAutoTraced(t, t.TempDir(), argv)
		if err != nil {
			t.Fatalf("traced attest: %v", err)
		}
		t.Logf("traced run took %v", time.Since(start))
		check(t, rc, resourceSourceChildrenDelta)
	})
}
