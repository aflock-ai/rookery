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

// Package nodelaunch is the cilock node: the unprivileged service that starts
// cilock-agent@<user>.service through PID 1 and observes it. Design:
// docs/design/planned/alps2-linux-v5.md §5.2 and §5.3.
package nodelaunch

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	sdDest    = "org.freedesktop.systemd1"
	sdPath    = dbus.ObjectPath("/org/freedesktop/systemd1")
	sdManager = "org.freedesktop.systemd1.Manager"
	sdUnit    = "org.freedesktop.systemd1.Unit"
	sdService = "org.freedesktop.systemd1.Service"
	sdProps   = "org.freedesktop.DBus.Properties"
	jobPrefix = "/org/freedesktop/systemd1/job/"
	unitNS    = dbus.ObjectPath("/org/freedesktop/systemd1/unit")

	maxEarly    = 16              // JobRemoved kept per Start while its job path is unknown
	waitCeiling = 5 * time.Minute // a job wait with no ctx deadline still ends
)

// callTimeout caps one bus call; dbus-daemon's own reply timeout is 25s.
var callTimeout = 10 * time.Second

var (
	// ErrOutcomeUnknown: the StartUnit request may have reached systemd, so
	// a job may be queued or running that this Start cannot observe.
	ErrOutcomeUnknown = errors.New("start outcome unknown")
)

// bus is the slice of a system-bus connection the node uses. Tests fake it.
type bus interface {
	Call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call
	Property(ctx context.Context, path dbus.ObjectPath, name string) (dbus.Variant, error)
}

// Systemd drives cilock-agent@ instances. It only ever names a unit built
// by nodeunit.UnitName, and it never calls StartTransientUnit: the node's
// polkit rule admits start, stop, kill, reset-failed and ref on those
// instances and nothing else (plan §5.2).
type Systemd struct {
	bus   bus
	jobs  <-chan *dbus.Signal
	owner string // the manager's unique bus name; no other sender's signal counts

	gone chan struct{} // closed once the subscription ends; nothing more will be delivered
	mu   sync.Mutex    // guards live, watch and every start's fields; never held across a call
	live map[*start]struct{}
	// watch is each watched unit's poke channels; nil once the subscription ends.
	watch map[dbus.ObjectPath]map[chan struct{}]struct{}
}

type jobResult struct {
	job    dbus.ObjectPath
	result string
}

// start is one Start in flight. It is registered before StartUnit is sent,
// because the JobRemoved and the reply reach us on independent goroutines.
type start struct {
	unit  string
	done  chan string     // cap 1, never closed; the first result wins
	job   dbus.ObjectPath // "" until StartUnit returns
	early []jobResult     // this unit's JobRemoved seen while job == ""
	lost  bool            // early overflowed
}

// newSystemd starts dispatch at once, not at the first launch: godbus parks
// a goroutine for every signal it cannot hand to jobs, with no bound, and
// the subscription carries every unit's property changes from the moment
// Connect subscribes. A node that waited for its first launch to read them
// grew by every unit change on the host (mint-hz-02 reached 65 GB anon
// after 4.7 days with no launch and was OOM-killed).
func newSystemd(b bus, jobs <-chan *dbus.Signal, owner string) *Systemd {
	s := &Systemd{bus: b, jobs: jobs, owner: owner, gone: make(chan struct{}), live: map[*start]struct{}{},
		watch: map[dbus.ObjectPath]map[chan struct{}]struct{}{}}
	go s.dispatch()
	return s
}

// bounded runs fn under min(ctx, callTimeout) and returns when fn does, when
// that deadline passes, or when stop closes. It does not trust fn to honour
// ctx: a wedged socket write does not.
func bounded[T any](ctx context.Context, stop <-chan struct{}, fn func(context.Context) T) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	ch := make(chan T, 1) // fn's goroutine always exits
	go func() { ch <- fn(ctx) }()
	var zero T
	select {
	case v := <-ch:
		return v, nil
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-stop:
		return zero, errors.New("system bus closed")
	}
}

func (s *Systemd) call(ctx context.Context, stop <-chan struct{}, method string, args ...any) (*dbus.Call, error) {
	return bounded(ctx, stop, func(ctx context.Context) *dbus.Call { return s.bus.Call(ctx, sdPath, sdManager+"."+method, args...) })
}

func (s *Systemd) load(ctx context.Context, user string) (dbus.ObjectPath, error) {
	unit, err := unitName(user)
	if err != nil {
		return "", err
	}
	var path dbus.ObjectPath
	c, err := s.call(ctx, nil, "LoadUnit", unit)
	if err == nil {
		err = c.Store(&path)
	}
	if err != nil {
		return "", fmt.Errorf("LoadUnit %s: %w", unit, err)
	}
	return path, nil
}

// State reads the instance's fragment, drop-ins, active state, main pid,
// cgroup, invocation and how its main process last ended. A property the
// manager does not return, or returns with another type, is an error, never
// a zero value.
//
// Each property is its own bus call, so the reads are not one snapshot. They
// are bracketed by InvocationID, read first and last: every start acquires a
// new invocation, so when both reads agree no other invocation began between
// them and every value belongs to that one. When they differ the read is an
// error, never a mix of two invocations.
func (s *Systemd) State(ctx context.Context, user string) (UnitState, error) {
	path, err := s.load(ctx, user)
	if err != nil {
		return UnitState{}, err
	}
	type prop struct {
		v   dbus.Variant
		err error
	}
	var st UnitState
	var first, invocation []byte
	for _, p := range []struct {
		name string
		into any
	}{
		{sdUnit + ".InvocationID", &first},
		{sdUnit + ".FragmentPath", &st.Fragment},
		{sdUnit + ".DropInPaths", &st.DropIns},
		{sdUnit + ".ActiveState", &st.ActiveState},
		{sdUnit + ".NeedDaemonReload", &st.NeedReload},
		{sdService + ".MainPID", &st.MainPID},
		{sdService + ".ControlGroup", &st.ControlGroup},
		{sdService + ".ExecMainCode", &st.ExecMainCode},
		{sdService + ".ExecMainStatus", &st.ExecMainStatus},
		{sdUnit + ".InvocationID", &invocation},
	} {
		r, err := bounded(ctx, nil, func(ctx context.Context) prop {
			v, err := s.bus.Property(ctx, path, p.name)
			return prop{v, err}
		})
		if err == nil {
			err = r.err
		}
		if err == nil {
			err = r.v.Store(p.into)
		}
		if err != nil {
			return UnitState{}, fmt.Errorf("%s: %w", p.name, err)
		}
	}
	// systemd sends an empty array for a unit with no invocation and 16
	// bytes otherwise; anything else is not an id.
	if len(invocation) != 0 && len(invocation) != 16 {
		return UnitState{}, fmt.Errorf("%s.InvocationID: %d bytes, want 0 or 16", sdUnit, len(invocation))
	}
	if !bytes.Equal(first, invocation) {
		return UnitState{}, fmt.Errorf("%s.InvocationID changed while the unit was read; read it again", sdUnit)
	}
	st.InvocationID = hex.EncodeToString(invocation)
	return st, nil
}

// Hold references user's instance for this bus connection (Unit.Ref), so
// systemd keeps it loaded after it ends. Unreferenced, an instance whose main
// process exited 0 is unloaded at once, and the reload a later State does
// reads no invocation and no exit, so the end is unknown (#15243); an
// instance that failed is kept anyway. release drops the reference
// (Unit.Unref) at most once; the reference also ends with the connection.
// Ref needs the polkit verb "ref" (systemd v255 src/core/dbus-unit.c);
// a rule without it refuses, and the caller runs without the hold.
func (s *Systemd) Hold(ctx context.Context, user string) (func(), error) {
	path, err := s.load(ctx, user)
	if err != nil {
		return nil, err
	}
	unitCall := func(ctx context.Context, method string) error {
		c, err := bounded(ctx, s.gone, func(ctx context.Context) *dbus.Call { return s.bus.Call(ctx, path, sdUnit+"."+method) })
		if err == nil {
			err = c.Err
		}
		return err
	}
	if err := unitCall(ctx, "Ref"); err != nil {
		return nil, fmt.Errorf("%s.Ref %s: %w", sdUnit, path, err)
	}
	return sync.OnceFunc(func() { _ = unitCall(context.Background(), "Unref") }), nil
}

// Watch pokes the returned channel (capacity 1, so pokes coalesce) whenever
// the manager reports a property change on user's unit. A poke says only
// "read State again": signals can arrive out of order, so the watcher
// re-reads rather than trusting a signal's values. The channel is closed
// when the subscription ends; stop releases it.
func (s *Systemd) Watch(ctx context.Context, user string) (<-chan struct{}, func(), error) {
	path, err := s.load(ctx, user)
	if err != nil {
		return nil, nil, err
	}
	ch := make(chan struct{}, 1)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.watch == nil {
		return nil, nil, errors.New("system bus closed; the unit cannot be watched")
	}
	if s.watch[path] == nil {
		s.watch[path] = map[chan struct{}]struct{}{}
	}
	s.watch[path][ch] = struct{}{}
	return ch, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.watch != nil {
			delete(s.watch[path], ch)
			if len(s.watch[path]) == 0 {
				delete(s.watch, path)
			}
		}
	}, nil
}

// poke tells every watch on path to re-read, without blocking: a pending
// poke already says so.
func (s *Systemd) poke(path dbus.ObjectPath) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for ch := range s.watch[path] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// unitChanged accepts PropertiesChanged on a unit object from the manager's
// own name and returns that object's path.
func unitChanged(sig *dbus.Signal, owner string) (dbus.ObjectPath, bool) {
	if sig.Sender != owner || sig.Name != sdProps+".PropertiesChanged" || !strings.HasPrefix(string(sig.Path), string(unitNS)+"/") {
		return "", false
	}
	return sig.Path, true
}

// Start queues a start job in "fail" mode, so a conflicting job is refused
// rather than replaced, and waits for that job's JobRemoved signal. Only the
// result "done" is success; "failed", "dependency", "timeout", "canceled"
// and "skipped" are errors.
//
// An error wrapping ErrNotQueued means systemd refused the request. An error
// wrapping ErrOutcomeUnknown (ctx ended, the bus failed or closed, or the
// job's signal was lost) means a job may exist that nobody is watching: the
// caller must Kill the unit, with a fresh ctx, before reusing or reporting it.
func (s *Systemd) Start(ctx context.Context, user string) error {
	unit, err := unitName(user)
	if err != nil {
		return err
	}
	st := &start{unit: unit, done: make(chan string, 1)}
	s.mu.Lock()
	select {
	case <-s.gone:
		s.mu.Unlock()
		return errors.New("system bus closed; no start job can be observed")
	default:
	}
	s.live[st] = struct{}{}
	s.mu.Unlock()
	defer s.forget(st)
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, waitCeiling)
		defer cancel()
	}
	unknown := func(err error) error { return fmt.Errorf("start %s: %w: %w", unit, ErrOutcomeUnknown, err) }

	job, err := s.queue(ctx, unit)
	if err != nil {
		return err
	}
	if s.bind(st, job) {
		return unknown(errors.New("more job signals arrived than were kept"))
	}

	select {
	case r := <-st.done:
		return jobErr(unit, r)
	case <-ctx.Done():
		err = ctx.Err()
	case <-s.gone:
		err = errors.New("system bus closed while waiting for the start job")
	}
	select { // a result delivered before the end still counts
	case r := <-st.done:
		return jobErr(unit, r)
	default:
		return unknown(err)
	}
}

// queue sends StartUnit and returns the job path, or an error wrapping
// ErrNotQueued (systemd refused) or ErrOutcomeUnknown (anything else).
func (s *Systemd) queue(ctx context.Context, unit string) (dbus.ObjectPath, error) {
	unknown := func(err error) error { return fmt.Errorf("start %s: %w: %w", unit, ErrOutcomeUnknown, err) }
	c, err := s.call(ctx, s.gone, "StartUnit", unit, "fail")
	if err != nil {
		return "", unknown(err)
	}
	if c.Err != nil {
		if refused(c.Err) {
			return "", fmt.Errorf("StartUnit %s: %w: %w", unit, ErrNotQueued, c.Err)
		}
		return "", unknown(c.Err)
	}
	var job dbus.ObjectPath
	if err := c.Store(&job); err != nil {
		return "", unknown(err)
	}
	if _, ok := jobID(job); !ok {
		return "", unknown(fmt.Errorf("StartUnit returned %q, not a job", job))
	}
	return job, nil
}

// bind gives st its job path and delivers a result that arrived before the
// reply. It reports true when that result may have been dropped because
// the early buffer was full.
func (s *Systemd) bind(st *start, job dbus.ObjectPath) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	st.job = job
	for _, r := range st.early {
		if r.job == job {
			st.done <- r.result // nothing else sends while job was ""
			break
		}
	}
	st.early = nil
	return st.lost && len(st.done) == 0
}

func jobErr(unit, result string) error {
	if result != "done" {
		return fmt.Errorf("start %s: job result %q", unit, result)
	}
	return nil
}

// refused reports a D-Bus error reply from systemd itself. NoReply,
// Disconnected and the timeouts are the bus giving up, which says nothing
// about whether the job was queued.
// godbus delivers a reply error as a dbus.Error value; anything else,
// including a *dbus.Error, is treated as unknown.
func refused(err error) bool {
	var e dbus.Error
	if !errors.As(err, &e) {
		return false
	}
	switch e.Name {
	case "org.freedesktop.DBus.Error.NoReply", "org.freedesktop.DBus.Error.Disconnected",
		"org.freedesktop.DBus.Error.Timeout", "org.freedesktop.DBus.Error.TimedOut":
		return false
	}
	return true
}

// jobID parses a job object path, /org/freedesktop/systemd1/job/<id>.
func jobID(p dbus.ObjectPath) (uint32, bool) {
	s, ok := strings.CutPrefix(string(p), jobPrefix)
	if !ok {
		return 0, false
	}
	id, err := strconv.ParseUint(s, 10, 32)
	if err != nil || strconv.FormatUint(id, 10) != s {
		return 0, false
	}
	return uint32(id), true
}

// parseJobRemoved accepts only JobRemoved(u id, o job, s unit, s result)
// from the manager's own name and object, whose path is the job with that id.
func parseJobRemoved(sig *dbus.Signal, owner string) (jobResult, string, bool) {
	if sig.Sender != owner || sig.Path != sdPath || sig.Name != sdManager+".JobRemoved" || len(sig.Body) != 4 {
		return jobResult{}, "", false
	}
	id, ok1 := sig.Body[0].(uint32)
	job, ok2 := sig.Body[1].(dbus.ObjectPath)
	unit, ok3 := sig.Body[2].(string)
	result, ok4 := sig.Body[3].(string)
	if n, ok := jobID(job); !ok1 || !ok2 || !ok3 || !ok4 || !ok || n != id {
		return jobResult{}, "", false
	}
	return jobResult{job, result}, unit, true
}

// dispatch is the one reader of the signal subscription. A result goes to
// every Start holding that job path for that unit; a Start still waiting
// for its reply buffers its unit's results until it knows its path.
func (s *Systemd) dispatch() {
	for sig := range s.jobs {
		if path, ok := unitChanged(sig, s.owner); ok {
			s.poke(path)
			continue
		}
		r, unit, ok := parseJobRemoved(sig, s.owner)
		if !ok {
			continue
		}
		s.mu.Lock()
		for st := range s.live {
			switch {
			case st.unit != unit:
			case st.job == r.job:
				select { // non-blocking: a duplicate must not wedge dispatch
				case st.done <- r.result:
				default:
				}
			case st.job != "":
			case len(st.early) == maxEarly:
				st.lost = true
			default:
				st.early = append(st.early, r)
			}
		}
		s.mu.Unlock()
	}
	s.closeAll()
}

// closeAll marks the subscription ended and closes every watch.
func (s *Systemd) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	close(s.gone)
	for _, chans := range s.watch {
		for ch := range chans {
			close(ch)
		}
	}
	s.watch = nil
}

func (s *Systemd) forget(st *start) {
	s.mu.Lock()
	delete(s.live, st)
	s.mu.Unlock()
}

// Kill sends SIGKILL to every process in the instance's cgroup.
func (s *Systemd) Kill(ctx context.Context, user string) error {
	unit, err := unitName(user)
	if err != nil {
		return err
	}
	c, err := s.call(ctx, nil, "KillUnit", unit, "all", int32(syscall.SIGKILL))
	if err == nil {
		err = c.Err
	}
	if err != nil {
		return fmt.Errorf("KillUnit %s: %w", unit, err)
	}
	return nil
}

// Stop asks the manager to stop user's unit: SIGTERM to its control group,
// then SIGKILL to what remains after the unit's TimeoutStopSec. It returns
// once the stop job is queued; the tracker sees the end.
func (s *Systemd) Stop(ctx context.Context, user string) error {
	unit, err := unitName(user)
	if err != nil {
		return err
	}
	c, err := s.call(ctx, nil, "StopUnit", unit, "replace")
	if err == nil {
		err = c.Err
	}
	if err != nil {
		return fmt.Errorf("StopUnit %s: %w", unit, err)
	}
	return nil
}

// Running names the agent user of every cilock-agent@ instance the manager
// reports in a state other than inactive or failed. A unit name that is not
// exactly UnitName(user) for a valid user is refused, not skipped: the sweep
// would otherwise leave it running.
func (s *Systemd) Running(ctx context.Context) ([]string, error) {
	c, err := s.call(ctx, nil, "ListUnitsByPatterns",
		[]string{"active", "activating", "deactivating", "reloading", "refreshing"}, []string{"cilock-agent@*.service"})
	if err == nil {
		err = c.Err
	}
	var units []struct {
		Name, Description, Load, Active, Sub, Following string
		Path                                            dbus.ObjectPath
		JobID                                           uint32
		JobType                                         string
		JobPath                                         dbus.ObjectPath
	}
	if err == nil {
		err = c.Store(&units)
	}
	if err != nil {
		return nil, fmt.Errorf("ListUnitsByPatterns: %w", err)
	}
	users := make([]string, 0, len(units))
	for _, u := range units {
		user, _ := strings.CutSuffix(strings.TrimPrefix(u.Name, "cilock-agent@"), ".service")
		if name, err := unitName(user); err != nil || name != u.Name {
			return nil, fmt.Errorf("unit %q is not a cilock-agent@ instance the node can name", u.Name)
		}
		users = append(users, user)
	}
	return users, nil
}

type conn struct{ c *dbus.Conn }

func (b conn) Call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	return b.c.Object(sdDest, path).CallWithContext(ctx, method, 0, args...)
}

func (b conn) Property(ctx context.Context, path dbus.ObjectPath, name string) (dbus.Variant, error) {
	i := strings.LastIndex(name, ".")
	if i <= 0 || i == len(name)-1 {
		return dbus.Variant{}, errors.New("dbus: invalid property " + name)
	}
	var v dbus.Variant
	err := b.c.Object(sdDest, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, name[:i], name[i+1:]).Store(&v)
	return v, err
}

// Connect opens the system bus, subscribes to the manager's job signals
// before any job is queued (so none is missed) and to its units' property
// changes (the launch watcher), and returns the client.
func Connect() (*Systemd, func() error, error) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, nil, err
	}
	if err := c.AddMatchSignal(dbus.WithMatchObjectPath(sdPath), dbus.WithMatchInterface(sdManager), dbus.WithMatchMember("JobRemoved")); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	if err := c.AddMatchSignal(dbus.WithMatchPathNamespace(unitNS), dbus.WithMatchInterface(sdProps),
		dbus.WithMatchMember("PropertiesChanged"), dbus.WithMatchArg(0, sdUnit)); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	if err := c.Object(sdDest, sdPath).Call(sdManager+".Subscribe", 0).Err; err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	var owner string
	if err := c.BusObject().Call("org.freedesktop.DBus.GetNameOwner", 0, sdDest).Store(&owner); err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	jobs := make(chan *dbus.Signal, 64)
	c.Signal(jobs)
	return newSystemd(conn{c}, jobs, owner), c.Close, nil
}
