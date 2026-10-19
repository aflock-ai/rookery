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
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/nodeunit"
	"github.com/godbus/dbus/v5"
)

const (
	sdDest    = "org.freedesktop.systemd1"
	sdPath    = dbus.ObjectPath("/org/freedesktop/systemd1")
	sdManager = "org.freedesktop.systemd1.Manager"
	sdUnit    = "org.freedesktop.systemd1.Unit"
	sdService = "org.freedesktop.systemd1.Service"
	jobPrefix = "/org/freedesktop/systemd1/job/"

	maxEarly    = 16              // JobRemoved kept per Start while its job path is unknown
	waitCeiling = 5 * time.Minute // a job wait with no ctx deadline still ends
)

// callTimeout caps one bus call; dbus-daemon's own reply timeout is 25s.
var callTimeout = 10 * time.Second

var (
	// ErrOutcomeUnknown: the StartUnit request may have reached systemd, so
	// a job may be queued or running that this Start cannot observe.
	ErrOutcomeUnknown = errors.New("start outcome unknown")
	// ErrNotQueued: systemd answered StartUnit with an error; no job exists.
	ErrNotQueued = errors.New("start job not queued")
)

// bus is the slice of a system-bus connection the node uses. Tests fake it.
type bus interface {
	Call(ctx context.Context, path dbus.ObjectPath, method string, args ...any) *dbus.Call
	Property(ctx context.Context, path dbus.ObjectPath, name string) (dbus.Variant, error)
}

// Systemd drives cilock-agent@ instances. It only ever names a unit built
// by nodeunit.UnitName, and it never calls StartTransientUnit: the node's
// polkit rule admits start, stop, kill and reset-failed on those instances
// and nothing else (plan §5.2).
type Systemd struct {
	bus   bus
	jobs  <-chan *dbus.Signal
	owner string // the manager's unique bus name; no other sender's signal counts

	once sync.Once
	gone chan struct{} // closed once the subscription ends; nothing more will be delivered
	mu   sync.Mutex    // guards live and every start's fields; never held across a call
	live map[*start]struct{}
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

func newSystemd(b bus, jobs <-chan *dbus.Signal, owner string) *Systemd {
	return &Systemd{bus: b, jobs: jobs, owner: owner, gone: make(chan struct{}), live: map[*start]struct{}{}}
}

// UnitState is what the manager reports about an instance.
type UnitState struct {
	Fragment     string
	DropIns      []string
	ActiveState  string
	NeedReload   bool // NeedDaemonReload: the files on disk are not the ones systemd loaded
	MainPID      uint32
	ControlGroup string
}

func unitName(user string) (string, error) { return nodeunit.UnitName(user) }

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

// State reads the instance's fragment, drop-ins, active state, main pid and
// cgroup. A property the manager does not return, or returns with another
// type, is an error, never a zero value.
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
	for _, p := range []struct {
		name string
		into any
	}{
		{sdUnit + ".FragmentPath", &st.Fragment},
		{sdUnit + ".DropInPaths", &st.DropIns},
		{sdUnit + ".ActiveState", &st.ActiveState},
		{sdUnit + ".NeedDaemonReload", &st.NeedReload},
		{sdService + ".MainPID", &st.MainPID},
		{sdService + ".ControlGroup", &st.ControlGroup},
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
	return st, nil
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
	s.once.Do(func() { go s.dispatch() })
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
	s.mu.Lock()
	close(s.gone)
	s.mu.Unlock()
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
// before any job is queued (so none is missed), and returns the client.
func Connect() (*Systemd, func() error, error) {
	c, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, nil, err
	}
	if err := c.AddMatchSignal(dbus.WithMatchObjectPath(sdPath), dbus.WithMatchInterface(sdManager), dbus.WithMatchMember("JobRemoved")); err != nil {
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
