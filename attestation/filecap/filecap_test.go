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

// jade:ring local

package filecap

import (
	"strings"
	"testing"
)

var grant = Mask(CapBPF, CapPerfmon, CapSysAdmin, CapSysChroot, CapSetpcap, 2 /* CAP_DAC_READ_SEARCH */)

func TestNotActiveWithoutATSecure(t *testing.T) {
	// The real kernel: a test binary is never AT_SECURE.
	if Active() {
		t.Fatal("a test binary reads as running from file capabilities")
	}
	if err := DropAllBut(0); err != nil {
		t.Fatalf("DropAllBut on an ordinary process: %v", err)
	}
	ran := false
	if err := Privileged(func() error { ran = true; return nil }); err != nil || !ran {
		t.Fatalf("Privileged on an ordinary process: ran %v, %v", ran, err)
	}
}

func TestSetuidStartIsRefused(t *testing.T) {
	s, restore := Simulate(grant, true, 2)
	defer restore()
	s.Setuid = true
	err := Init()
	if err == nil || !strings.Contains(err.Error(), "setuid") {
		t.Fatalf("Init under setuid = %v, want a setuid refusal", err)
	}
	if err := DropAllBut(0); err == nil {
		t.Fatal("DropAllBut after a refused start reported success")
	}
}

// The full drop empties every set on every thread, sets no_new_privs, and
// the record says so.
func TestDropAllButZeroEmptiesEveryThread(t *testing.T) {
	s, restore := Simulate(grant, true, 4)
	defer restore()
	if !Active() {
		t.Fatal("not Active under a simulated file-capability start")
	}
	if err := DropAllBut(0); err != nil {
		t.Fatal(err)
	}
	for i, c := range s.Threads() {
		if c != (Sets{NoNewPrivs: true}) {
			t.Errorf("thread %d after the drop: %+v", i+1, c)
		}
	}
	r := Snapshot()
	if r == nil || !r.Dropped || r.Threads != 4 || r.Permitted != grant || r.Source != SourceFileCap {
		t.Errorf("report %+v", r)
	}
}

func TestDropAllButKeepsOnlyKeep(t *testing.T) {
	s, restore := Simulate(grant, false, 3)
	defer restore()
	keep := Mask(CapSysAdmin, CapSysChroot)
	if err := DropAllBut(keep); err != nil {
		t.Fatal(err)
	}
	for i, c := range s.Threads() {
		if c != (Sets{Permitted: keep, NoNewPrivs: true}) {
			t.Errorf("thread %d: %+v", i+1, c)
		}
	}
	if r := Snapshot(); r.KeptPastSetup != keep || r.Dropped {
		t.Errorf("report %+v", r)
	}
	// Stage 2 runs without CAP_SETPCAP: the bounding set is already empty.
	if err := DropAllBut(0); err != nil {
		t.Fatalf("second drop: %v", err)
	}
	if r := Snapshot(); !r.Dropped {
		t.Errorf("report after the full drop %+v", r)
	}
}

func TestDropRefusesWithoutSetpcap(t *testing.T) {
	_, restore := Simulate(grant&^Mask(CapSetpcap), false, 2)
	defer restore()
	err := DropAllBut(0)
	if err == nil || !strings.Contains(err.Error(), "CAP_SETPCAP") {
		t.Fatalf("DropAllBut without CAP_SETPCAP = %v, want a refusal naming it", err)
	}
}

func TestDropFailsClosedWhenAllThreadsIsUnavailable(t *testing.T) {
	s, restore := Simulate(grant, false, 2)
	defer restore()
	s.FailAllThreads = true
	if err := DropAllBut(0); err == nil {
		t.Fatal("DropAllBut reported success when no all-thread call could run")
	}
	if err := Park(); err == nil {
		t.Fatal("Park reported success when no all-thread call could run")
	}
}

func TestDropRefusesToKeepWhatIsNotPermitted(t *testing.T) {
	_, restore := Simulate(Mask(CapBPF, CapSetpcap), false, 1)
	defer restore()
	if err := DropAllBut(Mask(CapSysAdmin)); err == nil {
		t.Fatal("kept a capability that was never permitted")
	}
}

// Park empties every effective set and keeps the permitted one.
func TestParkClearsEffectiveOnEveryThread(t *testing.T) {
	s, restore := Simulate(grant, true, 3)
	defer restore()
	if err := Park(); err != nil {
		t.Fatal(err)
	}
	for i, c := range s.Threads() {
		if c.Effective != 0 || c.Permitted != grant || c.Inheritable != 0 || c.Ambient != 0 {
			t.Errorf("thread %d after Park: %+v", i+1, c)
		}
	}
}

// Privileged raises the calling thread only, and lowers it after.
func TestPrivilegedRaisesOnlyTheCallingThread(t *testing.T) {
	s, restore := Simulate(grant, false, 3)
	defer restore()
	s.OnThread(2)
	var during []Sets
	var eff uint64
	if err := Privileged(func() error {
		eff = s.Effective()
		during = s.Threads()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if eff != grant {
		t.Errorf("effective inside Privileged = %#x, want %#x", eff, grant)
	}
	for i, c := range during {
		if i == 1 {
			continue
		}
		if c.Effective != 0 {
			t.Errorf("thread %d gained %#x while thread 2 was privileged", i+1, c.Effective)
		}
	}
	for i, c := range s.Threads() {
		if c.Effective != 0 {
			t.Errorf("thread %d still effective %#x after Privileged", i+1, c.Effective)
		}
	}
}

// After the full drop Privileged raises nothing: there is nothing permitted.
func TestPrivilegedAfterTheDropRaisesNothing(t *testing.T) {
	s, restore := Simulate(grant, false, 2)
	defer restore()
	if err := DropAllBut(0); err != nil {
		t.Fatal(err)
	}
	var eff uint64
	_ = Privileged(func() error { eff = s.Effective(); return nil })
	if eff != 0 {
		t.Fatalf("Privileged after the full drop raised %#x", eff)
	}
}

func TestParseStatusRequiresEveryLine(t *testing.T) {
	full := "CapInh:\t0000000000000000\nCapPrm:\t000000c000240100\nCapEff:\t0000000000000000\n" +
		"CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\n"
	c, err := parseStatus(full)
	if err != nil || c.prm != 0xc000240100 || c.bnd != 0x1ffffffffff || c.nnp {
		t.Fatalf("parseStatus = %+v, %v", c, err)
	}
	for _, drop := range []string{"CapPrm", "CapEff", "CapInh", "CapAmb", "CapBnd", "NoNewPrivs"} {
		var kept []string
		for _, l := range strings.Split(full, "\n") {
			if !strings.HasPrefix(l, drop+":") {
				kept = append(kept, l)
			}
		}
		if _, err := parseStatus(strings.Join(kept, "\n")); err == nil {
			t.Errorf("parseStatus without %s succeeded", drop)
		}
	}
}

func TestNames(t *testing.T) {
	got := strings.Join(Names(Mask(CapBPF, CapSysAdmin)), ",")
	if got != "CAP_SYS_ADMIN,CAP_BPF" {
		t.Fatalf("Names = %s", got)
	}
}

// A refused start (setuid) never runs the privileged callback.
func TestPrivilegedRefusesAfterARefusedStart(t *testing.T) {
	s, restore := Simulate(grant, false, 1)
	defer restore()
	s.Setuid = true
	ran := false
	err := Privileged(func() error { ran = true; return nil })
	if err == nil || ran {
		t.Fatalf("Privileged after a setuid start: ran %v, err %v", ran, err)
	}
}

// A thread whose effective set cannot be lowered ends the process; it is
// never unlocked and handed back to the scheduler.
func TestPrivilegedExitsWhenTheThreadCannotBeLowered(t *testing.T) {
	s, restore := Simulate(grant, false, 1)
	defer restore()
	s.FailLower = true
	code := -1
	prev := exitProcess
	exitProcess = func(c int) { code = c }
	defer func() { exitProcess = prev }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = Privileged(func() error { return nil })
	}()
	<-done
	if code != 70 {
		t.Fatalf("exit code %d, want 70", code)
	}
}
