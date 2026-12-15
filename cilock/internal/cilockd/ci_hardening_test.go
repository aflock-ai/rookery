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

package cilockd

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gatedStart holds Start until released, then answers err.
type gatedStart struct {
	recRunner
	entered  chan struct{}
	release  chan struct{}
	failure  error
	once     sync.Once
	attempts atomic.Int32
}

func (g *gatedStart) Start(ctx context.Context, j CIJob) error {
	g.attempts.Add(1)
	g.once.Do(func() { close(g.entered) })
	<-g.release
	if g.failure != nil {
		return g.failure
	}
	return g.recRunner.Start(ctx, j)
}

// waitForDuplicate returns once a second request is parked on a start, or fails
// the test promptly: a regression must not hang the package.
func waitForDuplicate(t *testing.T, ci *CITools) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for ci.dupWaiters.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the duplicate request never reached the reservation")
		}
		time.Sleep(time.Millisecond)
	}
}

func runIDOf(res map[string]any) string {
	id, _ := res["structuredContent"].(map[string]any)["run_id"].(string)
	return id
}

// A duplicate request waits for the first one's start and shares its answer:
// when the backend refuses, neither gets an id that would later answer
// ci-run-unknown.
func TestCIDuplicateRequestSharesAFailedStart(t *testing.T) {
	g := &gatedStart{entered: make(chan struct{}), release: make(chan struct{}), failure: errors.New("backend refused")}
	ci := NewCITools(newFakeWorkspace(), g)
	addr := serveCI(t, ci, callerA)
	results := make(chan map[string]any, 2)
	go func() { results <- callCI(t, addr, toolCIRun, unitReq()) }()
	<-g.entered
	go func() { results <- callCI(t, addr, toolCIRun, unitReq()) }()
	waitForDuplicate(t, ci) // the second request is parked on the first one's start
	close(g.release)
	for i := 0; i < 2; i++ {
		if code := codeOf(t, <-results); code != CodeCIStartFailed {
			t.Fatalf("request %d: code %q, want %q", i, code, CodeCIStartFailed)
		}
	}
	if got := g.attempts.Load(); got != 1 {
		t.Fatalf("the backend saw %d start attempts, want exactly one shared by both requests", got)
	}
	ci.mu.Lock()
	defer ci.mu.Unlock()
	if len(ci.runs) != 0 || len(ci.live) != 0 || ci.liveN[callerA.Key()] != 0 {
		t.Fatalf("a refused start left %d runs, %d live keys, %d slots", len(ci.runs), len(ci.live), ci.liveN[callerA.Key()])
	}
}

func TestCIDuplicateRequestSharesASuccessfulStart(t *testing.T) {
	g := &gatedStart{entered: make(chan struct{}), release: make(chan struct{})}
	ci := NewCITools(newFakeWorkspace(), g)
	addr := serveCI(t, ci, callerA)
	results := make(chan map[string]any, 2)
	go func() { results <- callCI(t, addr, toolCIRun, unitReq()) }()
	<-g.entered
	go func() { results <- callCI(t, addr, toolCIRun, unitReq()) }()
	waitForDuplicate(t, ci)
	close(g.release)
	a, b := runIDOf(<-results), runIDOf(<-results)
	if a == "" || a != b || g.count() != 1 {
		t.Fatalf("ids %q and %q, %d starts: want one run shared", a, b, g.count())
	}
}

// lostRunner answers Poll with err.
type lostRunner struct {
	recRunner
	err error
}

func (l *lostRunner) Poll(context.Context, string) (CIOutcome, bool, error) {
	return CIOutcome{}, false, l.err
}

func TestCILostJobEndsTheRunAndFreesTheSlot(t *testing.T) {
	l := &lostRunner{err: ErrCIRunLost}
	ci := NewCITools(newFakeWorkspace(), l)
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	res := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})
	sc := res["structuredContent"].(map[string]any)
	if sc["state"] != stateErrored || sc["error"] == nil {
		t.Fatalf("a lost job reads %v, want state errored with an error", sc)
	}
	if res := callCI(t, addr, toolCIRun, lintReq()); res["isError"] == true {
		t.Fatalf("the lost job still holds the only slot: %v", res)
	}
}

// Failed looks never free the slot or end the run, however many there are:
// only the backend saying the job is lost does. The result says when the
// backend has been unobservable for the window.
func TestCIRepeatedPollFailuresNeverFreeTheSlot(t *testing.T) {
	old := ciObservationWindow
	ciObservationWindow = time.Hour
	defer func() { ciObservationWindow = old }()
	l := &lostRunner{err: errors.New("read failed: secret-path")}
	ci := NewCITools(newFakeWorkspace(), l)
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	for i := 0; i < 5*ciMaxPollFailures; i++ {
		res := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})
		sc := res["structuredContent"].(map[string]any)
		if sc["state"] != stateRunning || sc["observation_unavailable"] != nil {
			t.Fatalf("look %d: %v; failures inside the window must change nothing", i, sc)
		}
	}
	if got := codeOf(t, callCI(t, addr, toolCIRun, lintReq())); got != CodeCIBusy {
		t.Fatalf("a read outage freed the slot: %q", got)
	}
	if got := runIDOf(callCI(t, addr, toolCIRun, unitReq())); got != id {
		t.Fatalf("a retry started a second run %q beside the live one %q", got, id)
	}
	ciObservationWindow = 0
	res := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})
	sc := res["structuredContent"].(map[string]any)
	if sc["state"] != stateRunning || sc["observation_unavailable"] != true {
		t.Fatalf("after the window: %v, want running and observation_unavailable", sc)
	}
	if strings.Contains(strings.ToLower(res["content"].([]any)[0].(map[string]any)["text"].(string)), "secret-path") {
		t.Fatal("the backend's error text reached the agent")
	}
}

func TestCIAGoodLookClearsTheUnobservableFlag(t *testing.T) {
	old := ciObservationWindow
	ciObservationWindow = 0
	defer func() { ciObservationWindow = old }()
	l := &lostRunner{err: errors.New("transient")}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), l), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	for i := 0; i < ciMaxPollFailures; i++ {
		callCI(t, addr, toolCIResult, map[string]any{"run_id": id})
	}
	l.err = nil // one good look, not done
	sc := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})["structuredContent"].(map[string]any)
	if sc["observation_unavailable"] != nil {
		t.Fatalf("a good look left the flag set: %v", sc)
	}
}

func TestCIClippedLineIsReportedTruncated(t *testing.T) {
	r := &recRunner{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	r.finish(id, CIOutcome{CommandStatus: "exited-nonzero", Log: []string{"short", strings.Repeat("x", 4000)}, TotalLines: 2,
		FailingTests: []CIFailingTest{{Name: "TestA", Message: strings.Repeat("m", 3000)}, {Name: "TestB", Message: "short"}}})
	sc := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})["structuredContent"].(map[string]any)
	if lg := sc["log"].(map[string]any); lg["truncated"] != true {
		t.Fatalf("log %v: a 4000-byte line was cut to %d bytes and reported whole", lg, maxCILogLine)
	}
	ft := sc["failing_tests"].([]any)
	if ft[0].(map[string]any)["clipped"] != true || ft[1].(map[string]any)["clipped"] != nil {
		t.Fatalf("failing tests %v: only the clipped one is marked", ft)
	}
	// Untouched lines stay untruncated.
	r2 := &recRunner{}
	addr2 := serveCI(t, NewCITools(newFakeWorkspace(), r2), callerA)
	id2 := runIDOf(callCI(t, addr2, toolCIRun, unitReq()))
	r2.finish(id2, CIOutcome{CommandStatus: "exited-0", Log: []string{"a", "b"}})
	if lg := callCI(t, addr2, toolCIResult, map[string]any{"run_id": id2})["structuredContent"].(map[string]any)["log"].(map[string]any); lg["truncated"] != false {
		t.Fatalf("log %v: nothing was cut", lg)
	}
}

// TestCIResultSaysWhetherTheEvidenceWasRecorded: evidence_status is recorded
// only when the result lists evidence, whatever the backend claims, and a run
// with none names why, "not-reported" when the backend gave no reason (#25625).
func TestCIResultSaysWhetherTheEvidenceWasRecorded(t *testing.T) {
	ev := []CIEvidence{{Gitoid: "abc", SignerID: "spiffe://a"}}
	for name, tc := range map[string]struct {
		o              CIOutcome
		status, reason any
	}{
		"recorded":                          {CIOutcome{CommandStatus: "exited-0", Evidence: ev}, "recorded", nil},
		"upload failed":                     {CIOutcome{CommandStatus: "unknown", EvidenceNotRecorded: "collection-not-found-for-nonce"}, "not-recorded", "collection-not-found-for-nonce"},
		"no reason given":                   {CIOutcome{CommandStatus: "exited-0"}, "not-recorded", "not-reported"},
		"a reason beside evidence is shown": {CIOutcome{CommandStatus: "exited-0", Evidence: ev, EvidenceNotRecorded: "x"}, "not-recorded", "x"},
	} {
		r := &recRunner{}
		addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
		id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
		r.finish(id, tc.o)
		sc := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})["structuredContent"].(map[string]any)
		if sc["evidence_status"] != tc.status || sc["evidence_reason"] != tc.reason || sc["command_status"] != tc.o.CommandStatus {
			t.Fatalf("%s: got %v", name, sc)
		}
		if tc.status != "recorded" && sc["evidence"] != nil {
			t.Fatalf("%s: evidence %v offered beside not-recorded", name, sc["evidence"])
		}
	}
}

// hangPoll blocks until its context ends and records the bound it was given.
type hangPoll struct {
	recRunner
	mu2      sync.Mutex
	deadline time.Duration
}

func (h *hangPoll) Poll(ctx context.Context, _ string) (CIOutcome, bool, error) {
	if d, ok := ctx.Deadline(); ok {
		h.mu2.Lock()
		h.deadline = time.Until(d)
		h.mu2.Unlock()
	}
	<-ctx.Done()
	return CIOutcome{}, false, ctx.Err()
}

func TestCIPollIsBoundedByTheWait(t *testing.T) {
	h := &hangPoll{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), h), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	start := time.Now()
	res := callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": 0})
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a wait_ms of 0 took %v: the backend poll was not bounded", took)
	}
	if st := stateOf(t, res); st != stateRunning {
		t.Fatalf("state %q after one timed-out look, want running", st)
	}
	h.mu2.Lock()
	defer h.mu2.Unlock()
	if h.deadline <= 0 || h.deadline > ciPollFloor {
		t.Fatalf("poll deadline %v, want within (0, %v]", h.deadline, ciPollFloor)
	}
}

func TestCIPollBound(t *testing.T) {
	for left, want := range map[time.Duration]time.Duration{
		-time.Second: time.Millisecond, 0: time.Millisecond, time.Millisecond: time.Millisecond,
		time.Second: time.Second, time.Hour: ciPollCeiling,
	} {
		if got := pollBound(10, left); got != want {
			t.Errorf("pollBound(10, %v) = %v, want %v", left, got, want)
		}
	}
	for _, left := range []time.Duration{-time.Second, 0, time.Hour} {
		if got := pollBound(0, left); got != ciPollFloor {
			t.Errorf("pollBound(0, %v) = %v, want the zero-wait floor %v", left, got, ciPollFloor)
		}
	}
}

// A healthy but slow backend: every look runs into cilockd's own bound. That
// is not a lost job, so no number of them frees the slot or ends the run.
func TestCISlowBackendIsNeverLost(t *testing.T) {
	h := &hangPoll{}
	ci := NewCITools(newFakeWorkspace(), h)
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	for i := 0; i < 2*ciMaxPollFailures; i++ {
		if st := stateOf(t, callCI(t, addr, toolCIResult, map[string]any{"run_id": id})); st != stateRunning {
			t.Fatalf("look %d: state %q, want running", i, st)
		}
	}
	if got := codeOf(t, callCI(t, addr, toolCIRun, lintReq())); got != CodeCIBusy {
		t.Fatalf("the slot was freed under a live job: %q", got)
	}
}

// A test field clipped alone, with a short log, still marks the log truncated:
// the contract is that anything cut says so.
func TestCIClippedTestFieldAloneMarksTruncated(t *testing.T) {
	r := &recRunner{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	r.finish(id, CIOutcome{CommandStatus: "exited-nonzero", Log: []string{"short"}, TotalLines: 1,
		FailingTests: []CIFailingTest{{Name: "TestA", Message: strings.Repeat("m", maxCILogLine+1)}}})
	sc := callCI(t, addr, toolCIResult, map[string]any{"run_id": id})["structuredContent"].(map[string]any)
	if sc["log"].(map[string]any)["truncated"] != true || sc["failing_tests"].([]any)[0].(map[string]any)["clipped"] != true {
		t.Fatalf("result %v", sc)
	}
}

// wait_ms: 1 against a backend whose look is slower than the wait must not run a
// second look after the wait has elapsed.
func TestCIWaitThatRanOutPollsNoFurther(t *testing.T) {
	h := &countPoll{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), h), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	before := h.n()
	callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": 1})
	if got := h.n() - before; got != 1 {
		t.Fatalf("a wait of 1 ms made %d looks, want exactly 1", got)
	}
}

type countPoll struct {
	recRunner
	mu3 sync.Mutex
	c   int
}

func (p *countPoll) Poll(ctx context.Context, _ string) (CIOutcome, bool, error) {
	p.mu3.Lock()
	p.c++
	p.mu3.Unlock()
	time.Sleep(60 * time.Millisecond) // slower than the 1 ms wait and than one ciPoll pause
	return CIOutcome{}, false, nil
}

func (p *countPoll) n() int {
	p.mu3.Lock()
	defer p.mu3.Unlock()
	return p.c
}

// A step that prints nothing has an empty excerpt, which JSON clients read as [],
// not null.
func TestCISilentStepHasAnEmptyArrayLog(t *testing.T) {
	r := &recRunner{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), r), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	r.finish(id, CIOutcome{CommandStatus: "exited-0", TestsStatus: "not-reported"})
	body, _ := json.Marshal(callCI(t, addr, toolCIResult, map[string]any{"run_id": id})["structuredContent"])
	if !strings.Contains(string(body), `"lines":[]`) {
		t.Fatalf("a silent step's log is not an empty array: %s", body)
	}
}

// A positive wait bounds the backend look by what is left of it: the deadline
// Runner.Poll receives is about the wait, not the zero-wait floor.
func TestCIPositiveWaitBoundsTheLook(t *testing.T) {
	h := &hangPoll{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), h), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, with(unitReq(), "wait_ms", 0)))
	h.mu2.Lock()
	h.deadline = 0
	h.mu2.Unlock()
	callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": 5})
	h.mu2.Lock()
	defer h.mu2.Unlock()
	if h.deadline <= 0 || h.deadline > 20*time.Millisecond {
		t.Fatalf("a wait of 5 ms gave the backend %v, want about 5 ms", h.deadline)
	}
}

// Looks that run into cilockd's own bound, when the bound was a fair one, count
// toward observation_unavailable; the slot stays held and the run stays live.
func TestCIDaemonTimeoutsCountTowardObservation(t *testing.T) {
	old := ciObservationWindow
	ciObservationWindow = 0
	defer func() { ciObservationWindow = old }()
	ci := NewCITools(newFakeWorkspace(), &hangPoll{})
	ci.MaxLive = 1
	addr := serveCI(t, ci, callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	var sc map[string]any
	for i := 0; i <= ciMaxPollFailures; i++ {
		sc = callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": 0})["structuredContent"].(map[string]any)
	}
	if sc["state"] != stateRunning || sc["observation_unavailable"] != true {
		t.Fatalf("after %d full-bound timeouts: %v, want running and observation_unavailable", ciMaxPollFailures+1, sc)
	}
	if got := codeOf(t, callCI(t, addr, toolCIRun, lintReq())); got != CodeCIBusy {
		t.Fatalf("the slot was freed: %q", got)
	}
}

// A timeout against a bound too short to be a fair look says nothing about the
// backend: many 5 ms waits never mark it unobservable.
func TestCIShortWaitTimeoutsDoNotCount(t *testing.T) {
	old := ciObservationWindow
	ciObservationWindow = 0
	defer func() { ciObservationWindow = old }()
	addr := serveCI(t, NewCITools(newFakeWorkspace(), &hangPoll{}), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	var sc map[string]any
	for i := 0; i < 4*ciMaxPollFailures; i++ {
		sc = callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": 5})["structuredContent"].(map[string]any)
	}
	if sc["observation_unavailable"] != nil {
		t.Fatalf("short-bound timeouts marked the backend unobservable: %v", sc)
	}
}

// deadlinePoll answers running at once and records the longest deadline any
// look was given.
type deadlinePoll struct {
	recRunner
	mu4 sync.Mutex
	max time.Duration
	n   int
}

func (d *deadlinePoll) Poll(ctx context.Context, _ string) (CIOutcome, bool, error) {
	d.mu4.Lock()
	defer d.mu4.Unlock()
	d.n++
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left > d.max {
			d.max = left
		}
	}
	return CIOutcome{}, false, nil
}

// A positive wait that expires while the request sleeps between looks never
// gives a later look the zero-wait floor: no look may be given more than the
// wait, and the request ends when the wait does.
func TestCIExpiringWaitNeverGetsTheFloor(t *testing.T) {
	d := &deadlinePoll{}
	addr := serveCI(t, NewCITools(newFakeWorkspace(), d), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	d.mu4.Lock()
	d.max, d.n = 0, 0
	d.mu4.Unlock()
	start := time.Now()
	callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": 120})
	if took := time.Since(start); took > time.Second {
		t.Fatalf("a wait of 120 ms took %v", took)
	}
	d.mu4.Lock()
	defer d.mu4.Unlock()
	if d.n < 2 {
		t.Fatalf("%d looks in a 120 ms wait: the request must look again after sleeping", d.n)
	}
	if d.max > 130*time.Millisecond {
		t.Fatalf("a look was given %v in a 120 ms wait: the floor leaked into a positive wait", d.max)
	}
}

// A caller that always asks for exactly the floor still gets its timeouts
// counted: the look is fair by what was asked, whatever the setup time took.
func TestCIWaitOfExactlyTheFloorCountsItsTimeouts(t *testing.T) {
	old := ciObservationWindow
	ciObservationWindow = 0
	defer func() { ciObservationWindow = old }()
	addr := serveCI(t, NewCITools(newFakeWorkspace(), &hangPoll{}), callerA)
	id := runIDOf(callCI(t, addr, toolCIRun, unitReq()))
	var sc map[string]any
	for i := 0; i <= ciMaxPollFailures; i++ {
		sc = callCI(t, addr, toolCIResult, map[string]any{"run_id": id, "wait_ms": int(ciPollFloor / time.Millisecond)})["structuredContent"].(map[string]any)
	}
	if sc["observation_unavailable"] != true {
		t.Fatalf("%d waits of exactly %v never marked the backend unobservable: %v", ciMaxPollFailures+1, ciPollFloor, sc)
	}
}
