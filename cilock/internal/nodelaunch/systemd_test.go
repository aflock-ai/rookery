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

// jade:ring local

package nodelaunch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

const (
	unit1 = "cilock-agent@agent1.service"
	unit2 = "cilock-agent@agent2.service"
	// eventWait bounds a wait for an event the test is sure will come; it
	// exists so a regression fails rather than wedges the suite. It is never
	// the assertion: a stalled call's return proves it did not wait for the
	// stall, however long a loaded worker took to schedule it (#14734 was
	// ejected from the queue by a 2s bound on a host at load 68).
	eventWait = 30 * time.Second
)

type call struct {
	path   dbus.ObjectPath
	method string
	args   []any
}

// step scripts one bus call.
type step struct {
	reached chan struct{} // closed when the call arrives
	stall   chan struct{} // the call blocks until this closes, whatever ctx says (a wedged write)
	latency time.Duration // the reply is delayed; the delay is the stimulus, not synchronisation
	job     uint32        // StartUnit replies this job's path; 0 hands out the next id
	body    []any         // reply body, overriding job
	err     error         // reply error: a dbus.Error or a transport error
	before  []*dbus.Signal
	after   []*dbus.Signal
	done    string // if set, JobRemoved(job, unit, done) follows the reply
}

// fakeBus is a scripted bus. A script is keyed by "method" or "method unit";
// a step is consumed per call and the last one repeats.
type fakeBus struct {
	mu     sync.Mutex
	calls  []call
	script map[string][]step
	props  map[string]any
	onProp func(name string, props map[string]any) // under mu, before each Property read
	n      uint32
	sig    chan *dbus.Signal
	wg     sync.WaitGroup
	ended  bool // under mu: the subscription is closed and emits are dropped
}

// end closes the signal subscription once, which ends dispatch. A call
// still in flight (a released stall) then emits nothing.
func (b *fakeBus) end() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ended {
		b.ended = true
		close(b.sig)
	}
}

func (b *fakeBus) next(path dbus.ObjectPath, method string, args []any) step {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls = append(b.calls, call{path, method, args})
	key := method
	if len(args) > 0 {
		if u, ok := args[0].(string); ok && len(b.script[method+" "+u]) > 0 {
			key = method + " " + u
		}
	}
	steps := b.script[key]
	if len(steps) == 0 {
		return step{}
	}
	st := steps[0]
	if len(steps) > 1 {
		b.script[key] = steps[1:]
	}
	if method == sdManager+".StartUnit" && st.job == 0 && st.body == nil {
		b.n++
		st.job = b.n
	}
	return st
}

func (st step) wait() {
	if st.reached != nil {
		select {
		case <-st.reached:
		default:
			close(st.reached)
		}
	}
	if st.stall != nil {
		<-st.stall
	}
	time.Sleep(st.latency)
}

func (b *fakeBus) emit(sigs []*dbus.Signal) {
	b.mu.Lock() // the buffer holds 1<<15, so a send never blocks here
	defer b.mu.Unlock()
	for _, s := range sigs {
		if b.ended {
			return
		}
		b.sig <- s
	}
}

func (b *fakeBus) Call(_ context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	b.wg.Add(1) // before reached closes, so a test can wait for every emit
	st := b.next(path, method, args)
	b.emit(st.before)
	st.wait()
	body := st.body
	if body == nil && method == sdManager+".StartUnit" {
		body = []any{jobPath(st.job)}
	}
	after := st.after
	if st.done != "" {
		after = append(after, jobRemoved(st.job, args[0].(string), st.done))
	}
	go func() { defer b.wg.Done(); b.emit(after) }()
	return &dbus.Call{Body: body, Err: st.err}
}

func (b *fakeBus) Property(_ context.Context, path dbus.ObjectPath, name string) (dbus.Variant, error) {
	b.next(path, "Property", []any{name}).wait()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.onProp != nil {
		b.onProp(name, b.props)
	}
	v, ok := b.props[name]
	if !ok {
		return dbus.Variant{}, errors.New("no such property")
	}
	return dbus.MakeVariant(v), nil
}

func (b *fakeBus) ncalls() int { b.mu.Lock(); defer b.mu.Unlock(); return len(b.calls) }

func jobPath(id uint32) dbus.ObjectPath {
	return dbus.ObjectPath(fmt.Sprintf("/org/freedesktop/systemd1/job/%d", id))
}

func jobRemoved(id uint32, unit, result string) *dbus.Signal {
	return &dbus.Signal{Sender: ":1.1", Path: sdPath, Name: sdManager + ".JobRemoved", Body: []any{id, jobPath(id), unit, result}}
}

// newFake's cleanup closes the subscription and fails the test unless
// dispatch then returns (s.gone closes) within eventWait, so a dispatch that would
// outlive the test, holding the fake and its buffer, is caught, not hidden.
func newFake(t *testing.T) (*Systemd, *fakeBus) {
	b := &fakeBus{script: map[string][]step{
		sdManager + ".StartUnit": {{job: 42}},
		sdManager + ".LoadUnit":  {{body: []any{dbus.ObjectPath("/org/freedesktop/systemd1/unit/cilock_2dagent_40agent1_2eservice")}}},
	}, sig: make(chan *dbus.Signal, 1<<15)}
	s := sd(b, b.sig)
	t.Cleanup(func() {
		b.end()
		select {
		case <-s.gone:
		case <-time.After(eventWait):
			t.Error("dispatch did not return after the subscription closed")
		}
	})
	return s, b
}

func sd(b *fakeBus, jobs <-chan *dbus.Signal) *Systemd { return newSystemd(b, jobs, ":1.1") }

func (s *Systemd) liveCount() int { s.mu.Lock(); defer s.mu.Unlock(); return len(s.live) }

func timeout(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

// within fails the test, rather than wedging the suite, when fn has not
// returned after d.
func within[T any](t *testing.T, d time.Duration, fn func() T) T {
	t.Helper()
	ch := make(chan T, 1)
	go func() { ch <- fn() }()
	select {
	case v := <-ch:
		return v
	case <-time.After(d):
		t.Fatalf("still running after %v", d)
		panic("unreachable")
	}
}

func gate(t *testing.T) chan struct{} {
	g := make(chan struct{})
	t.Cleanup(func() { close(g) })
	return g
}

func startIn(s *Systemd, ctx context.Context, user string) <-chan error {
	ch := make(chan error, 1)
	go func() { ch <- s.Start(ctx, user) }()
	return ch
}

func await(t *testing.T, c chan struct{}) {
	within(t, eventWait, func() struct{} { <-c; return struct{}{} })
}

// C1: a StartUnit that never returns and ignores ctx still lets Start return
// by its deadline, and so does a ctx with no deadline, at callTimeout.
func TestStartReturnsByItsDeadlineWhenTheCallStalls(t *testing.T) {
	s, b := newFake(t)
	b.script[sdManager+".StartUnit"] = []step{{stall: gate(t)}}
	err := within(t, eventWait, func() error { return s.Start(timeout(t, 100*time.Millisecond), "agent1") })
	require.ErrorIs(t, err, ErrOutcomeUnknown)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	defer func(d time.Duration) { callTimeout = d }(callTimeout)
	callTimeout = 100 * time.Millisecond
	err = within(t, eventWait, func() error { return s.Start(context.Background(), "agent1") })
	require.ErrorIs(t, err, ErrOutcomeUnknown)
	require.Equal(t, 0, s.liveCount())
}

// C2, C3, C4: while agent1's Start is stuck in StartUnit, agent2's Starts
// still finish, still give up at once when cancelled, and dispatch still
// delivers to them.
func TestAStalledStartBlocksNoOtherStart(t *testing.T) {
	s, b := newFake(t)
	r1, r3, r4 := make(chan struct{}), make(chan struct{}), make(chan struct{})
	b.script[sdManager+".StartUnit "+unit1] = []step{{stall: gate(t), reached: r1}}
	b.script[sdManager+".StartUnit "+unit2] = []step{{job: 7, done: "done"}, {job: 8, reached: r3}, {job: 9, reached: r4}}
	startIn(s, timeout(t, 10*time.Second), "agent1")
	await(t, r1)

	require.NoError(t, within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent2") }))

	ctx, cancel := context.WithCancel(context.Background())
	errB := startIn(s, ctx, "agent2")
	await(t, r3)
	cancel()
	err := within(t, eventWait, func() error { return <-errB })
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, ErrOutcomeUnknown)

	errB = startIn(s, timeout(t, 5*time.Second), "agent2")
	await(t, r4)
	b.sig <- jobRemoved(9, unit2, "done")
	require.NoError(t, within(t, eventWait, func() error { return <-errB }))
}

// C5, C6: a JobRemoved that beats the StartUnit reply, duplicated or not,
// is still this Start's result.
func TestAJobRemovedBeforeTheReplyIsKept(t *testing.T) {
	for i := 0; i < 50; i++ {
		s, b := newFake(t)
		b.script[sdManager+".StartUnit"] = []step{{job: 42, before: []*dbus.Signal{jobRemoved(42, unit1, "done")}}}
		require.NoError(t, within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent1") }))
	}
	for i := 0; i < 5; i++ {
		s, b := newFake(t)
		r := jobRemoved(42, unit1, "done")
		b.script[sdManager+".StartUnit"] = []step{{job: 42, latency: 50 * time.Millisecond, before: []*dbus.Signal{r, r, r}}}
		require.NoError(t, within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent1") }))
		require.Equal(t, 0, s.liveCount())
	}
}

// C7: a Start cancelled mid-call returns at once with outcome unknown, and a
// late reply and JobRemoved touch nothing.
func TestACancelledCallIsOutcomeUnknownAndLeavesNothing(t *testing.T) {
	s, b := newFake(t)
	g, reached := make(chan struct{}), make(chan struct{})
	b.script[sdManager+".StartUnit "+unit1] = []step{{job: 42, stall: g, reached: reached, done: "done"}}
	ctx, cancel := context.WithCancel(context.Background())
	errA := startIn(s, ctx, "agent1")
	await(t, reached)
	cancel()
	err := within(t, eventWait, func() error { return <-errA })
	require.ErrorIs(t, err, ErrOutcomeUnknown)
	require.ErrorIs(t, err, context.Canceled)
	close(g)
	require.Equal(t, 0, s.liveCount())
	b.script[sdManager+".StartUnit "+unit2] = []step{{job: 43, done: "done"}}
	require.NoError(t, within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent2") }))
}

// C8: a D-Bus error reply from systemd itself means no job was queued.
func TestStartClassifiesWhatItCannotKnow(t *testing.T) {
	for _, name := range []string{"org.freedesktop.DBus.Error.AccessDenied", "org.freedesktop.DBus.Error.InteractiveAuthorizationRequired"} {
		s, b := newFake(t)
		b.script[sdManager+".StartUnit"] = []step{{err: dbus.Error{Name: name, Body: []any{"Interactive authentication required."}}}}
		err := s.Start(timeout(t, 5*time.Second), "agent1")
		require.ErrorIs(t, err, ErrNotQueued, name)
		require.NotErrorIs(t, err, ErrOutcomeUnknown, name)
		require.ErrorContains(t, err, "Interactive authentication required")
	}

	// C9: anything else after the request left may have queued a job.
	unknown := map[string]step{
		"EOF":          {err: io.EOF},
		"closed":       {err: dbus.ErrClosed},
		"NoReply":      {err: dbus.Error{Name: "org.freedesktop.DBus.Error.NoReply"}},
		"Disconnected": {err: dbus.Error{Name: "org.freedesktop.DBus.Error.Disconnected"}},
		"Timeout":      {err: dbus.Error{Name: "org.freedesktop.DBus.Error.Timeout"}},
		"TimedOut":     {err: dbus.NewError("org.freedesktop.DBus.Error.TimedOut", nil)},
		"empty path":   {body: []any{dbus.ObjectPath("")}},
		"not a job":    {body: []any{dbus.ObjectPath("/org/freedesktop/systemd1/unit/x")}},
		"wrong type":   {body: []any{uint32(42)}},
	}
	for name, st := range unknown {
		s, b := newFake(t)
		st.before = []*dbus.Signal{jobRemoved(42, unit1, "done")} // the job was queued after all
		b.script[sdManager+".StartUnit"] = []step{st}
		err := within(t, eventWait, func() error { return s.Start(timeout(t, time.Second), "agent1") })
		require.ErrorIs(t, err, ErrOutcomeUnknown, name)
		require.NotErrorIs(t, err, ErrNotQueued, name)
		require.Equal(t, 0, s.liveCount(), name)
	}
}

// C10, C11: a JobRemoved counts only when its unit, id, path and types match
// the job this Start was given, under the job prefix, from the manager.
func TestAJobRemovedMustMatchUnitIDAndPath(t *testing.T) {
	wrongID := jobRemoved(42, unit1, "done")
	wrongID.Body[0] = uint32(41)
	idType := jobRemoved(42, unit1, "done")
	idType.Body[0] = int32(42)
	pathType := jobRemoved(42, unit1, "done")
	pathType.Body[1] = "/org/freedesktop/systemd1/job/42"
	outside := jobRemoved(42, unit1, "done")
	outside.Body[1] = dbus.ObjectPath("/org/freedesktop/systemd1/unit/x")
	malformed := jobRemoved(42, unit1, "done")
	malformed.Body = malformed.Body[:2]
	forged := jobRemoved(42, unit1, "done")
	forged.Sender = ":1.99" // any bus client can emit a JobRemoved
	cases := map[string]struct {
		reply []any
		sig   *dbus.Signal
	}{
		"wrong unit":       {nil, jobRemoved(42, unit2, "done")},
		"id mismatch":      {nil, wrongID},
		"id wrong type":    {nil, idType},
		"path wrong type":  {[]any{dbus.ObjectPath("")}, pathType},
		"outside job tree": {[]any{dbus.ObjectPath("/org/freedesktop/systemd1/unit/x")}, outside},
		"malformed":        {nil, malformed},
		"forged sender":    {nil, forged},
	}
	for name, c := range cases {
		s, b := newFake(t)
		b.script[sdManager+".StartUnit"] = []step{{job: 42, body: c.reply, after: []*dbus.Signal{c.sig}}}
		if err := within(t, eventWait, func() error { return s.Start(timeout(t, 100*time.Millisecond), "agent1") }); err == nil {
			t.Errorf("%s: accepted as our result", name)
		}
	}
}

// C12: a duplicate JobRemoved neither changes the result nor stalls
// delivery to the next Start.
func TestADuplicateJobRemovedDoesNotStallDispatch(t *testing.T) {
	for i := 0; i < 20; i++ {
		s, b := newFake(t)
		reached := make(chan struct{})
		b.script[sdManager+".StartUnit "+unit2] = []step{{job: 43, reached: reached}}
		errB := startIn(s, timeout(t, 5*time.Second), "agent2")
		await(t, reached)
		b.script[sdManager+".StartUnit "+unit1] = []step{{job: 42, after: []*dbus.Signal{
			jobRemoved(42, unit1, "done"), jobRemoved(42, unit1, "failed"), jobRemoved(42, unit1, "done"), jobRemoved(43, unit2, "done"),
		}}}
		require.NoError(t, within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent1") }))
		require.NoError(t, within(t, eventWait, func() error { return <-errB }))
	}
}

// C13: noise around the job, then only "done" succeeds.
func TestStartWaitsForItsOwnJobAndAcceptsOnlyDone(t *testing.T) {
	forged := jobRemoved(42, unit1, "done")
	forged.Sender = ":1.99"
	noise := []*dbus.Signal{
		{Name: sdManager + ".UnitNew", Body: []any{"x", dbus.ObjectPath("/u")}},
		jobRemoved(41, unit2, "failed"), // another unit's job
		jobRemoved(40, unit1, "failed"), // another job of this unit
		forged,
	}
	for _, result := range []string{"done", "failed", "dependency", "timeout", "canceled", "skipped", "invalid", ""} {
		for _, early := range []bool{true, false} {
			s, b := newFake(t)
			st := step{job: 42}
			sigs := append(append([]*dbus.Signal{}, noise...), jobRemoved(42, unit1, result))
			if early {
				st.before = sigs
			} else {
				st.after = sigs
			}
			b.script[sdManager+".StartUnit"] = []step{st}
			err := within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent1") })
			if result == "done" {
				require.NoError(t, err)
				require.Equal(t, call{sdPath, sdManager + ".StartUnit", []any{unit1, "fail"}}, b.calls[0])
			} else {
				require.ErrorContains(t, err, fmt.Sprintf("job result %q", result))
			}
		}
	}
}

// C14: merged Starts all see the result; one giving up leaves the others registered.
func TestStartsMergedIntoOneJobAllSeeItsResult(t *testing.T) {
	for i := 0; i < 50; i++ {
		s, b := newFake(t)
		quit, cancel := context.WithCancel(context.Background())
		errA := startIn(s, quit, "agent1")
		errB := startIn(s, timeout(t, 5*time.Second), "agent1")
		require.Eventually(t, func() bool { return b.ncalls() == 2 && s.liveCount() == 2 }, 2*time.Second, time.Millisecond)
		cancel()
		require.ErrorIs(t, <-errA, context.Canceled)
		require.Equal(t, 1, s.liveCount(), "the cancelled Start removed only itself")
		b.sig <- jobRemoved(42, unit1, "done")
		require.NoError(t, <-errB)
		require.Equal(t, 0, s.liveCount())
	}
}

func sameUnit(n int, ours int, result string) []*dbus.Signal {
	var sigs []*dbus.Signal
	for i := 0; i < n; i++ {
		if i == ours {
			sigs = append(sigs, jobRemoved(42, unit1, result))
		}
		sigs = append(sigs, jobRemoved(uint32(100+i), unit1, "canceled"))
	}
	if ours >= n {
		sigs = append(sigs, jobRemoved(42, unit1, result))
	}
	return sigs
}

// C15, C16: this unit's other jobs fill the early buffer; ours among the
// first maxEarly is kept, and a Start whose job was pushed out fails closed
// at once instead of waiting out its deadline.
func TestTheEarlyBufferKeepsOrFailsClosed(t *testing.T) {
	s, b := newFake(t)
	b.script[sdManager+".StartUnit"] = []step{{job: 42, latency: 50 * time.Millisecond, before: sameUnit(100, 5, "done")}}
	require.NoError(t, within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent1") }))

	s, b = newFake(t)
	b.script[sdManager+".StartUnit"] = []step{{job: 42, latency: 50 * time.Millisecond, before: sameUnit(maxEarly, maxEarly, "done")}}
	err := within(t, eventWait, func() error { return s.Start(timeout(t, 5*time.Second), "agent1") })
	require.ErrorIs(t, err, ErrOutcomeUnknown)
	require.NotErrorIs(t, err, context.DeadlineExceeded)
}

// C17: a flood of other units' JobRemoved neither buffers nor misleads.
func TestAFloodOfOtherUnitsJobsIsIgnored(t *testing.T) {
	var flood []*dbus.Signal
	for i := 0; i < 10000; i++ {
		flood = append(flood, jobRemoved(uint32(1000+i), "cilock-agent@agent9.service", "done"))
	}
	s, b := newFake(t)
	b.script[sdManager+".StartUnit "+unit1] = []step{{job: 42, before: flood, done: "done"}}
	b.script[sdManager+".StartUnit "+unit2] = []step{{job: 43, after: flood, done: "done"}}
	ctx := timeout(t, 10*time.Second)
	errA, errB := startIn(s, ctx, "agent1"), startIn(s, ctx, "agent2")
	require.NoError(t, within(t, eventWait, func() error { return <-errA }))
	require.NoError(t, within(t, eventWait, func() error { return <-errB }))
	require.Equal(t, 0, s.liveCount())
}

// C18: the subscription closing ends a Start stuck in its call.
func TestAClosedSubscriptionEndsAStalledCall(t *testing.T) {
	s, b := newFake(t)
	reached := make(chan struct{})
	b.script[sdManager+".StartUnit"] = []step{{stall: gate(t), reached: reached}}
	errA := startIn(s, timeout(t, 10*time.Second), "agent1")
	await(t, reached)
	b.end()
	err := within(t, eventWait, func() error { return <-errA })
	require.ErrorIs(t, err, ErrOutcomeUnknown)
	require.ErrorContains(t, err, "bus closed")
}

// C19: a closed subscription fails a waiting Start and refuses a later one.
func TestStartFailsOnceTheSubscriptionCloses(t *testing.T) {
	for i := 0; i < 50; i++ {
		_, b := newFake(t)
		ch := make(chan *dbus.Signal, 1)
		ch <- &dbus.Signal{Name: sdManager + ".UnitNew"}
		close(ch)
		s := sd(b, ch)
		for j := 0; j < 2; j++ {
			require.ErrorContains(t, s.Start(timeout(t, 5*time.Second), "agent1"), "bus closed")
		}
		require.LessOrEqual(t, b.ncalls(), 1, "a closed subscription queues no further job")
		require.Equal(t, 0, s.liveCount())
	}
}

// C20: State and Kill return by their deadline whichever call stalls.
func TestStateAndKillReturnByTheirDeadline(t *testing.T) {
	for _, method := range []string{sdManager + ".LoadUnit", "Property", sdManager + ".KillUnit"} {
		s, b := newFake(t)
		b.props = statusProps()
		b.script[method] = []step{{stall: gate(t)}}
		ctx := timeout(t, 100*time.Millisecond)
		err := within(t, eventWait, func() error {
			if method == sdManager+".KillUnit" {
				return s.Kill(ctx, "agent1")
			}
			_, err := s.State(ctx, "agent1")
			return err
		})
		require.ErrorIs(t, err, context.DeadlineExceeded, method)
	}
}

// C21: a Start giving up races dispatch delivering to it; nothing panics,
// nothing is left behind, and only "done" is success.
func TestForgetRacesDispatch(t *testing.T) {
	for i := 0; i < 2000; i++ {
		s, b := newFake(t)
		reached := make(chan struct{})
		b.script[sdManager+".StartUnit"] = []step{{job: 42, done: "done", reached: reached}}
		ctx, cancel := context.WithCancel(context.Background())
		go func(n int) {
			for j := 0; j < n; j++ {
				runtime.Gosched()
			}
			cancel()
		}(rand.Intn(64))
		err := s.Start(ctx, "agent1")
		if err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
		cancel()
		require.Equal(t, 0, s.liveCount())
		await(t, reached)
		b.wg.Wait()
		b.end()
	}
}

// Every method names a unit built from a valid agent name; an attacker-shaped
// name never reaches the bus.
func TestNoCallReachesTheBusForAnInvalidAgentName(t *testing.T) {
	for _, user := range []string{"root", "", "a/b", "x.service", "cilockd", "a@b"} {
		s, b := newFake(t)
		ctx := timeout(t, 5*time.Second)
		require.Error(t, s.Start(ctx, user))
		require.Error(t, s.Kill(ctx, user))
		_, err := s.State(ctx, user)
		require.Error(t, err)
		require.Empty(t, b.calls, user)
	}
}

func TestKillSurfacesBusErrors(t *testing.T) {
	s, b := newFake(t)
	ctx := timeout(t, 5*time.Second)
	b.script[sdManager+".KillUnit"] = []step{{err: errors.New("access denied")}, {}}
	require.ErrorContains(t, s.Kill(ctx, "agent1"), "access denied")
	require.NoError(t, s.Kill(ctx, "agent1"))
	require.Equal(t, []any{unit1, "all", int32(9)}, b.calls[len(b.calls)-1].args)
}

// Hold takes a reference on the instance's own object so systemd keeps it,
// and how its main process ended, loaded after it exits 0 (#15243). Release
// drops it once, however often it is called. A refused Ref is an error and
// leaves nothing to drop.
func TestHoldRefsTheUnitAndReleaseUnrefsItOnce(t *testing.T) {
	s, b := newFake(t)
	ctx := timeout(t, 5*time.Second)
	unitPath := dbus.ObjectPath("/org/freedesktop/systemd1/unit/cilock_2dagent_40agent1_2eservice")
	release, err := s.Hold(ctx, "agent1")
	require.NoError(t, err)
	last := b.calls[len(b.calls)-1]
	require.Equal(t, call{unitPath, sdUnit + ".Ref", nil}, last)
	release()
	release()
	var unrefs int
	for _, c := range b.calls {
		if c.method == sdUnit+".Unref" {
			require.Equal(t, unitPath, c.path)
			unrefs++
		}
	}
	require.Equal(t, 1, unrefs)

	s, b = newFake(t)
	b.script[sdUnit+".Ref"] = []step{{err: dbus.Error{Name: "org.freedesktop.DBus.Error.AccessDenied"}}}
	release, err = s.Hold(ctx, "agent1")
	require.Error(t, err)
	require.Nil(t, release)
	_, err = s.Hold(ctx, "../x")
	require.Error(t, err)
}

func statusProps() map[string]any {
	return map[string]any{
		sdUnit + ".FragmentPath":      "/etc/systemd/system/cilock-agent@.service",
		sdUnit + ".DropInPaths":       []string{"/etc/systemd/system/cilock-agent@agent1.service.d/10-agent.conf"},
		sdUnit + ".ActiveState":       "active",
		sdUnit + ".NeedDaemonReload":  false,
		sdService + ".MainPID":        uint32(4242),
		sdService + ".ControlGroup":   "/system.slice/system-cilock\\x2dagent.slice/cilock-agent@agent1.service",
		sdUnit + ".InvocationID":      []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef},
		sdService + ".ExecMainCode":   int32(2),
		sdService + ".ExecMainStatus": int32(9),
	}
}

func TestStateReadsEveryPropertyAndRefusesAMissingOne(t *testing.T) {
	ctx := timeout(t, 5*time.Second)
	props := statusProps()
	s, b := newFake(t)
	b.props = props
	st, err := s.State(ctx, "agent1")
	require.NoError(t, err)
	require.Equal(t, UnitState{
		Fragment: props[sdUnit+".FragmentPath"].(string), DropIns: props[sdUnit+".DropInPaths"].([]string),
		ActiveState: "active", MainPID: 4242, ControlGroup: props[sdService+".ControlGroup"].(string),
		InvocationID: invocation1, ExecMainCode: 2, ExecMainStatus: 9,
	}, st)
	for n, want := range map[int]string{0: "", 15: "error", 17: "error"} { // an inactive unit has none
		s, b := newFake(t)
		b.props = statusProps()
		b.props[sdUnit+".InvocationID"] = make([]byte, n)
		st, err := s.State(ctx, "agent1")
		if want == "error" {
			require.ErrorContains(t, err, "InvocationID", "%d bytes", n)
		} else {
			require.NoError(t, err)
			require.Empty(t, st.InvocationID)
		}
	}

	for name := range props {
		s, b := newFake(t)
		b.props = statusProps()
		delete(b.props, name)
		_, err := s.State(ctx, "agent1")
		require.ErrorContains(t, err, name)
	}
	s, b = newFake(t)
	b.props = statusProps()
	b.props[sdService+".MainPID"] = "4242" // wrong type
	_, err = s.State(ctx, "agent1")
	require.Error(t, err, "a mistyped property is refused")
}

// The unit restarts while State reads it: launch A has ended and B starts,
// failing, between A's first reads and the exit fields. State must not
// return A's id beside B's exit; it refuses the read. A read with no
// restart in it is returned whole.
func TestStateRefusesAReadThatSpansTwoInvocations(t *testing.T) {
	ctx := timeout(t, 5*time.Second)
	a := []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}
	b2 := []byte{0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10}
	for _, at := range []string{sdUnit + ".ActiveState", sdService + ".MainPID", sdService + ".ExecMainCode", sdService + ".ExecMainStatus"} {
		s, b := newFake(t)
		b.props = statusProps()
		b.props[sdUnit+".ActiveState"] = "inactive"
		b.props[sdService+".ExecMainCode"], b.props[sdService+".ExecMainStatus"] = int32(1), int32(0) // A exited 0
		b.props[sdUnit+".InvocationID"] = a
		b.onProp = func(name string, p map[string]any) {
			if name == at { // B starts here and exits 3
				p[sdUnit+".InvocationID"] = b2
				p[sdService+".ExecMainCode"], p[sdService+".ExecMainStatus"] = int32(1), int32(3)
			}
		}
		_, err := s.State(ctx, "agent1")
		require.ErrorContains(t, err, "changed while", "restart at %s", at)
	}
	s, b := newFake(t)
	b.props = statusProps()
	st, err := s.State(ctx, "agent1")
	require.NoError(t, err)
	require.Equal(t, invocation1, st.InvocationID)
}

const (
	unitPath1 = dbus.ObjectPath("/org/freedesktop/systemd1/unit/cilock_2dagent_40agent1_2eservice")
	unitPath2 = dbus.ObjectPath("/org/freedesktop/systemd1/unit/cilock_2dagent_40agent2_2eservice")
)

func changed(sender string, path dbus.ObjectPath) *dbus.Signal {
	return &dbus.Signal{Sender: sender, Path: path, Name: sdProps + ".PropertiesChanged",
		Body: []any{sdUnit, map[string]dbus.Variant{"ActiveState": dbus.MakeVariant("inactive")}, []string{}}}
}

// next receives one poke, failing the test rather than wedging it.
func next(t *testing.T, c <-chan struct{}) bool {
	t.Helper()
	return within(t, eventWait, func() bool { _, ok := <-c; return ok })
}

// The watcher is poked only by the manager's own PropertiesChanged on the
// watched unit's object; a stopped watch gets nothing more, and the end of
// the subscription closes every watch and refuses new ones.
func TestWatchPokesOnlyForTheManagersChangeToTheUnit(t *testing.T) {
	ctx := timeout(t, 5*time.Second)
	s, b := newFake(t)
	b.script[sdManager+".LoadUnit "+unit2] = []step{{body: []any{unitPath2}}}
	poke1, stop1, err := s.Watch(ctx, "agent1")
	require.NoError(t, err)
	poke2, stop2, err := s.Watch(ctx, "agent2")
	require.NoError(t, err)
	defer stop2()

	// dispatch handles signals in order, so once the marker on unit 2 is
	// delivered, the one before it has been judged.
	b.emit([]*dbus.Signal{changed(":1.99", unitPath1), changed(":1.1", unitPath2)})
	require.True(t, next(t, poke2))
	require.Empty(t, poke1, "a change from another sender is not the manager's")

	b.emit([]*dbus.Signal{changed(":1.1", unitPath1), changed(":1.1", unitPath1)})
	require.True(t, next(t, poke1))
	stop1()
	b.emit([]*dbus.Signal{changed(":1.1", unitPath1), changed(":1.1", unitPath2)})
	require.True(t, next(t, poke2))
	require.LessOrEqual(t, len(poke1), 1, "pokes coalesce")
	select { // drain a poke the second duplicate may have left before stop
	case <-poke1:
	default:
	}
	b.emit([]*dbus.Signal{changed(":1.1", unitPath1), changed(":1.1", unitPath2)})
	require.True(t, next(t, poke2))
	require.Empty(t, poke1, "a stopped watch is not poked")

	b.end()
	require.False(t, next(t, poke2), "the end of the subscription closes the watch")
	_, _, err = s.Watch(ctx, "agent1")
	require.ErrorContains(t, err, "closed")
}

func listed(names ...string) []any {
	rows := make([][]any, 0, len(names))
	for _, n := range names {
		rows = append(rows, []any{n, "", "loaded", "active", "running", "", dbus.ObjectPath("/u"), uint32(0), "", dbus.ObjectPath("/")})
	}
	return []any{rows}
}

// Running asks for every non-idle cilock-agent@ instance and names each
// agent; a name the node could not have built is refused, not skipped.
func TestRunningNamesTheAgentOfEveryLiveInstance(t *testing.T) {
	ctx := timeout(t, 5*time.Second)
	s, b := newFake(t)
	b.script[sdManager+".ListUnitsByPatterns"] = []step{{body: listed(unit1, unit2)}}
	users, err := s.Running(ctx)
	require.NoError(t, err)
	require.Equal(t, []string{"agent1", "agent2"}, users)
	require.Equal(t, []any{[]string{"active", "activating", "deactivating", "reloading", "refreshing"},
		[]string{"cilock-agent@*.service"}}, b.calls[len(b.calls)-1].args)

	for _, bad := range []string{"cilock-agent@.service", "cilock-agent@a/b.service", "cilock-agent@agent1.service.d", "other@agent1.service"} {
		b.script[sdManager+".ListUnitsByPatterns"] = []step{{body: listed(unit1, bad)}}
		_, err := s.Running(ctx)
		require.Error(t, err, bad)
	}
	b.script[sdManager+".ListUnitsByPatterns"] = []step{{err: errors.New("access denied")}}
	_, err = s.Running(ctx)
	require.ErrorContains(t, err, "access denied")
}

// A node that has not launched yet still reads its subscription. Connect
// subscribes to every unit's PropertiesChanged and hands godbus a 64-slot
// channel; godbus v5.2 parks one goroutine per signal it cannot deliver,
// with no bound, so a channel nobody reads grows the node until the OOM
// killer ends it (mint-hz-02, 2026-11-28: 65 GB anon, no launch in 4.7
// days). Here every signal must be taken from a 64-slot channel without
// any Start or Watch.
func TestTheSubscriptionIsReadBeforeAnyLaunch(t *testing.T) {
	b := &fakeBus{sig: make(chan *dbus.Signal, 64)}
	s := sd(b, b.sig)
	t.Cleanup(func() {
		b.end()
		await(t, s.gone)
	})
	deadline := time.After(eventWait)
	for i := 0; i < 10000; i++ {
		select {
		case b.sig <- changed(":1.1", unitPath1):
		case <-deadline:
			t.Fatalf("signal %d of 10000 not taken within %v: nothing reads the subscription", i, eventWait)
		}
	}
}
