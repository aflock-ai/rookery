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

//go:build darwin

package commandrun

import (
	"errors"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Tonight's flakes (sd1-11944-3c, vr3-12318d, vr3's runs) were refusals whose
// cause was other builds' processes on a shared worker, not the command under
// test. They carried no cause a test could tell apart from a refusal about the
// command itself. A detach refusal that names only undecided processes, and a
// drain that timed out with no report from a proven member after its barrier,
// now carry ErrUndecidedStrangers. They are still refusals.
func TestDetachRefusalNamesUndecidedStrangersOnlyWhenNoProvenMemberLeft(t *testing.T) {
	t.Parallel()
	proven := map[int]bool{100: true, 101: true}
	for _, tc := range []struct {
		name     string
		detached []int
		want     bool
	}{
		{"only undecided processes", []int{14148, 14149}, true},
		{"a proven member among them", []int{101, 14148}, false},
		{"only proven members", []int{101}, false},
	} {
		err := detachedRefusal(tc.detached, proven)
		if !errors.Is(err, ErrNotAttestable) {
			t.Fatalf("%s: %v is not a refusal", tc.name, err)
		}
		if errors.Is(err, ErrUndecidedStrangers) != tc.want {
			t.Fatalf("%s: undecided-strangers cause = %v, want %v (%v)", tc.name, !tc.want, tc.want, err)
		}
	}
}

func TestDrainRefusalNamesUndecidedStrangersOnlyWhenNoProvenReportFollowedTheBarrier(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name          string
		provenAfter   bool
		wantUndecided bool
	}{
		{"held open by undecided reports alone", false, true},
		{"a proven member reported after the barrier", true, false},
	} {
		s := drainSession()
		s.rootPid = 4242
		s.noteDrainBarrier()
		s.mu.Lock()
		if tc.provenAfter {
			s.lastProvenInTree = time.Now()
		}
		s.lastInTree = time.Now().Add(time.Hour) // the window never goes quiet
		s.mu.Unlock()
		err := s.awaitQuiet(time.Now().Add(100 * time.Millisecond))
		if !errors.Is(err, ErrNotAttestable) {
			t.Fatalf("%s: the drain must still refuse, got %v", tc.name, err)
		}
		if errors.Is(err, ErrUndecidedStrangers) != tc.wantUndecided {
			t.Fatalf("%s: undecided-strangers cause = %v, want %v", tc.name, !tc.wantUndecided, tc.wantUndecided)
		}
	}
}

// Only a report from a kernel-proven member moves the proven clock: an
// unreadable pid still holds the drain open, but it is not proof of ours.
func TestOnlyProvenReportsMoveTheProvenClock(t *testing.T) {
	t.Parallel()
	s := drainSession()
	s.rootPid = 4242
	past := time.Now().Add(-time.Hour)
	s.lastProvenInTree = past
	s.facts[99999999] = procFacts{}
	s.noteActivity(99999999)
	if !s.lastProvenInTree.Equal(past) {
		t.Fatal("an unreadable pid moved the proven clock")
	}
	if s.lastInTree.Before(time.Now().Add(-time.Minute)) {
		t.Fatal("an unreadable pid must still hold the drain open")
	}
	s.noteActivity(4242)
	if s.lastProvenInTree.Equal(past) {
		t.Fatal("a report from the root did not move the proven clock")
	}
}

// The test harness retries only the undecided-strangers refusal, a bounded
// number of times, and returns everything else at once, including a
// refusal about the command itself.
func TestTraceRetriesOnlyUndecidedStrangersAndIsBounded(t *testing.T) {
	t.Parallel()
	undecided := notAttestableFor(ErrUndecidedStrangers, "strangers")
	ours := notAttestable("a proven descendant survived")
	for _, tc := range []struct {
		name      string
		results   []error
		wantCalls int
		wantErr   error
	}{
		{"attested at once", []error{nil}, 1, nil},
		{"undecided, then attested", []error{undecided, nil}, 2, nil},
		{"a refusal about the command is not retried", []error{ours}, 1, ours},
		{"undecided every time fails", []error{undecided, undecided, undecided}, 3, undecided},
	} {
		calls := 0
		_, err := retryUndecidedStrangers(t, 3, func() (*CommandRun, error) {
			e := tc.results[calls]
			calls++
			return &CommandRun{}, e
		})
		if calls != tc.wantCalls || !errors.Is(err, tc.wantErr) || (tc.wantErr == nil) != (err == nil) {
			t.Fatalf("%s: calls=%d err=%v, want calls=%d err=%v", tc.name, calls, err, tc.wantCalls, tc.wantErr)
		}
	}
}

// The repro: foreign churn beside a real trace. Short-lived sandboxed
// processes, as another build's tracer starts on a shared worker, spawn and
// vanish while the command runs. Every refusal the churn provokes must carry
// ErrUndecidedStrangers. Before the fix none did, so a churn-provoked refusal
// failed this test as an unexplained refusal. The traced command itself is
// hermetic and quiet, so any refusal that is NOT about strangers is a real
// failure. With the harness's bounded retry, the trace attests.
func TestTraceUnderForeignChurnRefusesOnlyOnUndecidedStrangers(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns foreign process churn for several seconds")
	}
	// The churn below is a stranger to every other commandrun run on this
	// Mac; take the host first (host_churn_lock_darwin_test.go).
	holdHostForChurn(t)
	port := listenLoopback(t)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var churned atomic.Int64
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				foreignCanaryPair(port) // jade:spawn-loop the repro IS foreign process churn: strangers spawning and vanishing beside the trace
				// A stranger that detaches: a sandboxed shell starts a child
				// in a new session and exits, leaving it to launchd.
				sh := exec.Command(sandboxExecPath, "-p", `(version 1)(allow default)`+networkReportRule, //nolint:gosec // fixed test binary and profile; jade:spawn-loop the repro IS foreign process churn
					"/bin/sh", "-c", "/bin/sleep 0.05 & exit 0")
				_ = sh.Run()
				churned.Add(1)
			}
		}()
	}
	var once sync.Once
	stopChurn := func() { once.Do(func() { close(stop); wg.Wait() }) }
	defer stopChurn()

	script := writeScript(t, "#!/bin/sh\n/bin/sleep 2\n")
	refusals := 0
	for i := 0; i < 3; i++ {
		_, err := traceScriptAttempt(t, []string{"/bin/sh", script}) // jade:spawn-loop each run is a real traced command under churn; one trace per run is the repro
		if err == nil {
			continue
		}
		refusals++
		if !errors.Is(err, ErrUndecidedStrangers) {
			t.Fatalf("run %d under foreign churn refused for a reason that is not undecided strangers: %v", i, err)
		}
	}
	stopChurn()
	t.Logf("churn processes=%d, undecided refusals=%d of 3", churned.Load(), refusals)
	if churned.Load() < 5 {
		t.Fatalf("the churn ran only %d times; the repro proved nothing", churned.Load())
	}
	// Churn passes, as other builds on a worker finish: the same command
	// attests through the harness. Under a storm this test makes on purpose
	// (a detaching stranger every few milliseconds, for as long as it lasts)
	// no retry can succeed, and none should: the tracer cannot rule them out.
	if _, err := traceScript(t, []string{"/bin/sh", script}); err != nil {
		t.Fatalf("once the churn has passed, the quiet hermetic command must attest: %v", err)
	}
}
