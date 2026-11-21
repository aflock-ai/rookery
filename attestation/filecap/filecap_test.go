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

// The full drop of a process that keeps nothing: the calling thread empties
// every set and sets no_new_privs, then cilock runs again from it. The exec
// leaves only that thread, so every thread of the new process holds nothing,
// and the new process is not one running from file capabilities.
func TestDropAndReexecEmptiesEveryThread(t *testing.T) {
	s, restore := Simulate(grant, false, 4)
	defer restore()
	argv := []string{"cilock", "version"}
	if err := DropAndReexec(argv, nil); err != nil {
		t.Fatal(err)
	}
	if len(s.Execs) != 1 || strings.Join(s.Execs[0], " ") != "cilock version" {
		t.Fatalf("execs %v", s.Execs)
	}
	for i, c := range s.Threads() {
		if c != (Sets{NoNewPrivs: true}) {
			t.Errorf("thread %d after the exec: %+v", i+1, c)
		}
	}
	ev := strings.Join(s.Events, ",")
	if !strings.HasSuffix(ev, "nnp,set-thread,exec") {
		t.Errorf("events %s: the exec must follow no_new_privs and the emptied permitted set", ev)
	}
}

// Under the kernel's rules, an exec without no_new_privs would hand the
// binary's file capabilities back; the simulation must say so, or the test
// above proves nothing about the order.
func TestSimulatedExecWithoutNoNewPrivsRegains(t *testing.T) {
	s, restore := Simulate(grant, false, 1)
	defer restore()
	if err := s.exec([]string{"cilock"}, nil); err != nil {
		t.Fatal(err)
	}
	if c := s.Threads()[0]; c.Permitted != grant {
		t.Fatalf("an exec without no_new_privs regained %#x, want %#x", c.Permitted, grant)
	}
}

func TestDropAndReexecDoesNotExecWhenTheDropFails(t *testing.T) {
	s, restore := Simulate(grant&^Mask(CapSetpcap), false, 2)
	defer restore()
	if err := DropAndReexec([]string{"cilock", "version"}, nil); err == nil || !strings.Contains(err.Error(), "CAP_SETPCAP") {
		t.Fatalf("DropAndReexec without CAP_SETPCAP = %v, want a refusal naming it", err)
	}
	if len(s.Execs) != 0 {
		t.Fatalf("exec'd after a failed drop: %v", s.Execs)
	}
	if c := s.Threads()[0]; c.Permitted != 0 || c.Effective != 0 {
		t.Fatalf("the failed thread kept %+v", c)
	}
}

// The full drop inside a running process empties the calling thread, which
// the build forks from; the other threads keep their permitted set with
// nothing effective, and the record says both.
func TestDropAllButZeroEmptiesTheCallingThread(t *testing.T) {
	s, restore := Simulate(grant, false, 4)
	defer restore()
	if !Active() {
		t.Fatal("not Active under a simulated file-capability start")
	}
	if err := DropAllBut(0); err != nil {
		t.Fatal(err)
	}
	for i, c := range s.Threads() {
		want := Sets{Permitted: grant, Bounding: 1<<41 - 1}
		if i == 0 {
			want = Sets{NoNewPrivs: true}
		}
		if c != want {
			t.Errorf("thread %d after the drop: %+v, want %+v", i+1, c, want)
		}
	}
	r := Snapshot()
	if r == nil || !r.ForkThreadDropped || r.Dropped || r.Threads != 4 || r.Permitted != grant || r.Retained != grant || r.Source != SourceFileCap {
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
	if c := s.Threads()[0]; c != (Sets{Permitted: keep, NoNewPrivs: true}) {
		t.Errorf("the calling thread: %+v", c)
	}
	if r := Snapshot(); r.KeptPastSetup != keep || r.Dropped {
		t.Errorf("report %+v", r)
	}
	// Stage 2 runs without CAP_SETPCAP: the bounding set is already empty.
	if err := DropAllBut(0); err != nil {
		t.Fatalf("second drop: %v", err)
	}
	if r := Snapshot(); !r.ForkThreadDropped || r.Dropped {
		t.Errorf("report after the full drop %+v: other threads still hold the grant", r)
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

// A drop it cannot read back as clean on every other thread fails: no call
// reaches another thread, so one left effective is a refusal.
func TestDropRefusesWhenAnotherThreadIsEffective(t *testing.T) {
	s, restore := Simulate(grant, false, 2)
	defer restore()
	s.OnThread(2)
	if err := s.setThread(grant, grant, 0); err != nil {
		t.Fatal(err)
	}
	s.OnThread(1)
	if err := DropAllBut(0); err == nil || !strings.Contains(err.Error(), "thread 2 of 2") {
		t.Fatalf("DropAllBut with thread 2 effective = %v, want a refusal naming it", err)
	}
}

func TestDropRefusesToKeepWhatIsNotPermitted(t *testing.T) {
	_, restore := Simulate(Mask(CapBPF, CapSetpcap), false, 1)
	defer restore()
	if err := DropAllBut(Mask(CapSysAdmin)); err == nil {
		t.Fatal("kept a capability that was never permitted")
	}
}

// Park admits a =p start, nothing effective anywhere, and keeps the
// permitted set; it changes nothing.
func TestParkAdmitsAPermittedOnlyStart(t *testing.T) {
	s, restore := Simulate(grant, false, 3)
	defer restore()
	if err := Park(); err != nil {
		t.Fatal(err)
	}
	if !Parked() {
		t.Fatal("not Parked after Park held")
	}
	for i, c := range s.Threads() {
		if c.Effective != 0 || c.Permitted != grant || c.Inheritable != 0 || c.Ambient != 0 {
			t.Errorf("thread %d after Park: %+v", i+1, c)
		}
	}
}

// With =ep every thread started with the grant effective. Nothing can clear
// another thread, and the kernel refuses (EPERM) a re-exec of a file with
// the effective bit that would not grant its whole permitted set, so the
// start is refused, for every command, naming the install that works.
func TestAnEffectiveStartIsRefused(t *testing.T) {
	s, restore := Simulate(grant, true, 3)
	defer restore()
	if err := Init(); err == nil || !strings.Contains(err.Error(), "=p") {
		t.Fatalf("Init under =ep = %v, want a refusal naming =p", err)
	}
	if err := Park(); err == nil {
		t.Fatal("Park under =ep succeeded")
	}
	if err := DropAndReexec([]string{"cilock", "version"}, nil); err == nil {
		t.Fatal("DropAndReexec under =ep succeeded")
	}
	if len(s.Execs) != 0 || Parked() || Active() {
		t.Fatalf("after a refused =ep start: execs %v, parked %v, active %v", s.Execs, Parked(), Active())
	}
}

// The simulated kernel refuses what the real one does: an exec of a file
// with the effective bit under no_new_privs and an empty permitted set.
func TestSimulatedExecRefusesAnEffectiveFileItCannotGrant(t *testing.T) {
	s, restore := Simulate(grant, true, 1)
	defer restore()
	if err := s.noNewPrivs(); err != nil {
		t.Fatal(err)
	}
	if err := s.setThread(0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := s.exec([]string{"cilock"}, nil); err == nil {
		t.Fatal("the simulated exec of an =ep file granted nothing and still succeeded")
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

// After a drop, a thread the drop did not run on still holds the grant in its
// permitted set; Privileged there runs f without raising it.
func TestPrivilegedAfterADropRaisesNothingElsewhere(t *testing.T) {
	s, restore := Simulate(grant, false, 2)
	defer restore()
	if err := DropAllBut(Mask(CapSysAdmin, CapSysChroot)); err != nil {
		t.Fatal(err)
	}
	s.OnThread(2)
	var eff uint64
	ran := false
	if err := Privileged(func() error { ran = true; eff = s.Effective(); return nil }); err != nil || !ran {
		t.Fatalf("Privileged on thread 2: ran %v, %v", ran, err)
	}
	if eff != 0 {
		t.Fatalf("Privileged on an undropped thread after a drop raised %#x", eff)
	}
	s.OnThread(1)
	_ = Privileged(func() error { eff = s.Effective(); return nil })
	if eff != Mask(CapSysAdmin, CapSysChroot) {
		t.Fatalf("Privileged on the dropped thread raised %#x, want the kept pair", eff)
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

// Dropped keeps its every-thread meaning: it is true only when no thread
// holds anything permitted after the drop, here a process of one thread.
func TestDroppedMeansEveryThread(t *testing.T) {
	_, restore := Simulate(grant, false, 1)
	defer restore()
	if err := DropAllBut(0); err != nil {
		t.Fatal(err)
	}
	if r := Snapshot(); !r.Dropped || !r.ForkThreadDropped || r.Retained != 0 {
		t.Fatalf("report %+v", r)
	}
}
