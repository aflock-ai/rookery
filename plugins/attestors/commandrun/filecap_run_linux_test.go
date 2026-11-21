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
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

var fileCapGrant = filecap.Mask(filecap.CapBPF, filecap.CapPerfmon, filecap.CapSysAdmin, filecap.CapSysChroot,
	filecap.CapSetpcap, 2 /* CAP_DAC_READ_SEARCH */)

// withoutRefusedFileCapEnv unsets, for the test, every variable a traced run
// under file capabilities refuses outright, and restores it after (modes such
// as CILOCK_TRACE_MODE stay: their allowed values pick the backend). The kernel-matrix
// guests set COMMANDRUN_TEST_TRACING_HOST for the root tests; a file-capability
// run correctly refuses it, so a test of that run must model the user it is
// for, whose environment cannot carry it. os.Unsetenv, not t.Setenv(""):
// FileCapEnvError refuses a variable that is present, even when empty.
func withoutRefusedFileCapEnv(t *testing.T) {
	t.Helper()
	names := append([]string(nil), fileCapEnvAliases...)
	for n, rule := range FileCapEnv {
		if rule.Refused {
			names = append(names, n)
		}
	}
	for _, n := range names {
		v, ok := os.LookupEnv(n)
		if !ok {
			continue
		}
		if err := os.Unsetenv(n); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Setenv(n, v) })
	}
}

// Under file capabilities the build keeps the invoking uid and the drop is
// the hardened one, refused unless the forking thread reads back clean.
func TestFileCapTraceeDropIsHardened(t *testing.T) {
	f := &fakeTraceeHost{privs: cleanThread}
	h := f.host(1000)
	h.fileCaps = true
	rec, err := dropTracedPrivilegesWith(exec.Command("true"), h)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Drop != TraceeDropFileCap || f.hardened != 1 || *rec.UID != 1000 {
		t.Fatalf("record %+v, hardened %d", rec, f.hardened)
	}
	f = &fakeTraceeHost{privs: threadPrivs{read: true, noNewPrivs: true, bounding: 1 << 39}}
	h = f.host(1000)
	h.fileCaps = true
	if _, err := dropTracedPrivilegesWith(exec.Command("true"), h); err == nil || !strings.Contains(err.Error(), "bounding") {
		t.Fatalf("a bounding set left on the forking thread: %v, want a refusal", err)
	}
}

// A traced run under simulated file capabilities: by the time cilock reads
// a path the caller chose before the fork (the exec-target guard is the last
// of them) the thread it forks from has dropped all but the namespace pair
// and no thread holds anything effective; once the build has started, that
// thread holds nothing; and the predicate says so, other threads' retained
// permitted set included.
func TestFileCapTracedRunDropsBeforeTheBuild(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	s, restore := filecap.Simulate(fileCapGrant, false, 3)
	defer restore()
	if err := filecap.Park(); err != nil {
		t.Fatal(err)
	}
	prevHarden := traceeHarden
	traceeHarden = func() (threadPrivs, error) {
		c := s.Threads()[0]
		return threadPrivs{read: true, bounding: c.Bounding, inheritable: c.Inheritable, ambient: c.Ambient, noNewPrivs: c.NoNewPrivs}, nil
	}
	var beforeExec, afterStart []filecap.Sets
	testBeforeExecGuard = func(*exec.Cmd) { beforeExec = s.Threads() }
	prevAfter := afterTraceeStart
	afterTraceeStart = func() { afterStart = s.Threads() }
	// The invoking user a file-capability install serves, whatever uid the
	// test host runs as (the kernel-matrix guests run it as root).
	prevIDs := traceeIDs
	traceeIDs = func() (int, int, int) { return 1000, 1000, 1000 }
	t.Cleanup(func() {
		traceeHarden, testBeforeExecGuard, afterTraceeStart, traceeIDs = prevHarden, nil, prevAfter, prevIDs
	})

	rc, err := attestTraced(t, []string{"sleep", "0.2"})
	if err != nil {
		t.Fatalf("attest: %v\nstderr:\n%s", err, rc.Stderr)
	}
	if beforeExec == nil || afterStart == nil {
		t.Fatal("the hooks did not run")
	}
	// Thread 1 is the one runCmd runs and forks on (the simulation's current
	// thread). It holds only the namespace pair before the fork and nothing
	// once the build started; every other thread holds nothing effective,
	// inheritable or ambient at either point, and keeps its permitted set.
	for i, c := range beforeExec {
		if i == 0 {
			if c.Effective != 0 || c.Bounding != 0 || c.Inheritable != 0 || c.Ambient != 0 || !c.NoNewPrivs ||
				c.Permitted&^fileCapNamespaceKeep != 0 {
				t.Errorf("the forking thread before the fork: %+v", c)
			}
			continue
		}
		if c.Effective != 0 || c.Inheritable != 0 || c.Ambient != 0 {
			t.Errorf("thread %d before the fork: %+v", i+1, c)
		}
	}
	for i, c := range afterStart {
		if i == 0 {
			if c != (filecap.Sets{NoNewPrivs: true}) {
				t.Errorf("the forking thread once the build started: %+v", c)
			}
			continue
		}
		if c.Effective != 0 || c.Inheritable != 0 || c.Ambient != 0 {
			t.Errorf("thread %d once the build started: %+v", i+1, c)
		}
	}
	if rc.host == nil || rc.host.Tracer == nil || rc.host.Tracer.Privilege == nil {
		t.Fatalf("no _meta.host.tracer.privilege: %+v", rc.host)
	}
	p := rc.host.Tracer.Privilege
	if p.Source != filecap.SourceFileCap || !p.ForkThreadDropped || p.Dropped || p.Threads != 3 || len(*p.Permitted) != 6 ||
		p.Retained == nil || len(*p.Retained) != 6 {
		t.Errorf("privilege %+v", p)
	}
	if rc.tracee == nil || rc.tracee.Drop != TraceeDropFileCap {
		t.Fatalf("tracee record %+v", rc.tracee)
	}
	if rc.tracee.Exec == nil && rc.host.Unreadable["tracee.exec"] == "" {
		t.Error("neither tracee.exec nor a reason it was unreadable")
	}
}

// Under file capabilities a refused knob set after the start (--diagnose
// sets CILOCK_DIAGNOSE) stops the run before the tracer loads.
func TestFileCapTracedRunRefusesAKnobSetLater(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	_, restore := filecap.Simulate(fileCapGrant, false, 2)
	defer restore()
	if err := filecap.Park(); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CILOCK_DIAGNOSE", "1")
	_, err := attestTraced(t, []string{"true"})
	if err == nil || !strings.Contains(err.Error(), "CILOCK_DIAGNOSE") {
		t.Fatalf("attest with CILOCK_DIAGNOSE under file capabilities: %v, want a refusal naming it", err)
	}
}

// A binary that links the tracer without clearing its capabilities at start
// does not trace with them.
func TestFileCapRunRefusesWithoutTheStartDrop(t *testing.T) {
	withoutRefusedFileCapEnv(t)
	_, restore := filecap.Simulate(fileCapGrant, false, 2)
	defer restore()
	_, err := attestTraced(t, []string{"true"})
	if err == nil || !strings.Contains(err.Error(), "did not clear them at process start") {
		t.Fatalf("attest without the start drop: %v", err)
	}
}

func TestFileCapTurnsTheRebuildOff(t *testing.T) {
	if !ebpf.RebuildAllowed() {
		t.Fatal("the rebuild is off on an ordinary process")
	}
	_, restore := filecap.Simulate(fileCapGrant, false, 1)
	defer restore()
	if ebpf.RebuildAllowed() {
		t.Fatal("the rebuild is allowed under file capabilities")
	}
}
