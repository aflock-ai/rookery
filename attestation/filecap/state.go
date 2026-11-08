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

package filecap

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
)

// kernel is every call this package makes, so a test can model the threads
// of a process that holds capabilities without holding any.
type kernel interface {
	// secure is getauxval(AT_SECURE) != 0.
	secure() (bool, error)
	ids() (ruid, euid, rgid, egid int)
	tid() int
	// thread reads the calling thread's sets.
	thread() (caps, error)
	// setThread is capset(2) on the calling thread.
	setThread(prm, eff, inh uint64) error
	// The all* calls run on every thread of the process.
	allSet(prm, eff, inh uint64) error
	allDropBounding(capability int) error
	allClearAmbient() error
	allNoNewPrivs() error
	// tasks reads every thread's sets.
	tasks() ([]caps, error)
	lastCap() int
}

var (
	k        kernel = osKernel()
	mu       sync.Mutex
	detected bool
	active   bool
	initErr  error
	report   Report
	parked   bool
	depth    = map[int]int{}
)

func detect() {
	if detected {
		return
	}
	detected = true
	sec, err := k.secure()
	if err != nil {
		initErr = fmt.Errorf("file capabilities: read AT_SECURE: %w", err)
		return
	}
	if !sec {
		return
	}
	ruid, euid, rgid, egid := k.ids()
	if ruid != euid || rgid != egid {
		initErr = fmt.Errorf("file capabilities: cilock is running setuid or setgid (uid %d, euid %d, gid %d, egid %d); "+
			"the only supported elevation is file capabilities on a binary that is not setuid", ruid, euid, rgid, egid)
		return
	}
	c, err := k.thread()
	if err != nil {
		initErr = fmt.Errorf("file capabilities: read this thread's capability sets: %w", err)
		return
	}
	if c.prm == 0 {
		return
	}
	active = true
	report = Report{Source: SourceFileCap, Permitted: c.prm}
}

// Init detects whether cilock was exec'd from file capabilities and refuses a
// setuid or setgid start. Every other call detects on first use too; Init is
// where a refusal surfaces.
func Init() error {
	mu.Lock()
	defer mu.Unlock()
	detect()
	return initErr
}

// Active reports that cilock was exec'd from file capabilities: AT_SECURE,
// not setuid, and a non-empty permitted set at start.
func Active() bool {
	mu.Lock()
	defer mu.Unlock()
	detect()
	return active
}

// Snapshot is the record so far, nil when not Active.
func Snapshot() *Report {
	mu.Lock()
	defer mu.Unlock()
	detect()
	if !active {
		return nil
	}
	r := report
	return &r
}

// Park clears the effective, inheritable and ambient sets on every thread and
// keeps the permitted set, for a traced run before its tracer setup. Nothing
// in the process can use a capability until Privileged raises one on its own
// thread.
func Park() error {
	mu.Lock()
	defer mu.Unlock()
	detect()
	if initErr != nil || !active {
		return initErr
	}
	ts, err := k.tasks()
	if err != nil {
		return fmt.Errorf("file capabilities: read back the threads: %w", err)
	}
	prm := report.Permitted
	for _, t := range ts {
		prm &= t.prm
	}
	if err := k.allClearAmbient(); err != nil {
		return fmt.Errorf("file capabilities: clear the ambient set: %w", err)
	}
	if err := k.allSet(prm, 0, 0); err != nil {
		return fmt.Errorf("file capabilities: clear the effective set: %w", err)
	}
	n, err := verify(func(c caps) error {
		if c.eff != 0 || c.inh != 0 || c.amb != 0 {
			return fmt.Errorf("effective %#x, inheritable %#x, ambient %#x", c.eff, c.inh, c.amb)
		}
		return nil
	})
	report.Threads = n
	parked = err == nil
	return err
}

// Parked reports that Park or a drop held: the process cleared its effective
// sets at start, as cilock's main does. A binary that links the tracer without doing
// so has not, and commandrun refuses to trace from file capabilities there.
func Parked() bool {
	mu.Lock()
	defer mu.Unlock()
	return parked
}

// DropAllBut empties every capability set on every thread except a permitted
// keep, empties the bounding set, sets no_new_privs, and reads every thread
// back. It fails unless each thread shows exactly keep permitted and nothing
// else. DropAllBut(0) is the full drop; once it holds, the report says so.
func DropAllBut(keep uint64) error {
	mu.Lock()
	defer mu.Unlock()
	detect()
	if initErr != nil || !active {
		return initErr
	}
	err := dropLocked(keep)
	if err == nil {
		parked = true
	}
	if err == nil && keep == 0 {
		report.Dropped = true
	}
	if err == nil && keep != 0 {
		report.KeptPastSetup = keep
	}
	return err
}

func dropLocked(keep uint64) error {
	ts, err := k.tasks()
	if err != nil {
		return fmt.Errorf("file capabilities: read back the threads: %w", err)
	}
	var bnd uint64
	prm := ^uint64(0)
	for _, t := range ts {
		bnd |= t.bnd
		prm &= t.prm
	}
	if keep&^prm != 0 {
		return fmt.Errorf("file capabilities: cannot keep %v, which is not permitted on every thread", Names(keep&^prm))
	}
	if err := dropBoundingLocked(prm, bnd); err != nil {
		return err
	}
	if err := k.allClearAmbient(); err != nil {
		return fmt.Errorf("file capabilities: clear the ambient set: %w", err)
	}
	if err := k.allNoNewPrivs(); err != nil {
		return fmt.Errorf("file capabilities: set no_new_privs: %w", err)
	}
	if err := k.allSet(keep, 0, 0); err != nil {
		return fmt.Errorf("file capabilities: drop the permitted set to %v: %w", Names(keep), err)
	}
	n, err := verify(func(c caps) error {
		if c.prm != keep || c.eff != 0 || c.inh != 0 || c.amb != 0 || c.bnd != 0 || !c.nnp {
			return fmt.Errorf("permitted %#x (want %#x), effective %#x, inheritable %#x, ambient %#x, bounding %#x, no_new_privs %v",
				c.prm, keep, c.eff, c.inh, c.amb, c.bnd, c.nnp)
		}
		return nil
	})
	report.Threads = n
	return err
}

// dropBoundingLocked empties the bounding set on every thread, raising
// CAP_SETPCAP to do it; nothing to do when it is already empty.
func dropBoundingLocked(prm, bnd uint64) error {
	if bnd == 0 {
		return nil
	}
	if prm&Mask(CapSetpcap) == 0 {
		return fmt.Errorf("file capabilities: the bounding set (%v) cannot be emptied without CAP_SETPCAP; "+
			"grant cilock cap_setpcap with the others", Names(bnd))
	}
	if err := k.allSet(prm, Mask(CapSetpcap), 0); err != nil {
		return fmt.Errorf("file capabilities: raise CAP_SETPCAP: %w", err)
	}
	for c := 0; c <= k.lastCap(); c++ {
		if bnd&Mask(c) == 0 {
			continue
		}
		if err := k.allDropBounding(c); err != nil {
			return fmt.Errorf("file capabilities: drop %v from the bounding set: %w", Names(Mask(c)), err)
		}
	}
	return nil
}

// verify reads every thread back and returns how many it read.
func verify(check func(caps) error) (int, error) {
	ts, err := k.tasks()
	if err != nil {
		return 0, fmt.Errorf("file capabilities: read back the threads: %w", err)
	}
	if len(ts) == 0 {
		return 0, errors.New("file capabilities: read back no threads")
	}
	for i, t := range ts {
		if err := check(t); err != nil {
			return 0, fmt.Errorf("file capabilities: thread %d of %d after the drop: %w", i+1, len(ts), err)
		}
	}
	return len(ts), nil
}

// Privileged runs f on a thread whose effective set is raised to its
// permitted set, and on no other thread. It locks the goroutine to its thread
// for f's duration, so nothing else runs there, and lowers the effective set
// before unlocking. A thread that cannot be shown lowered is never handed
// back to the scheduler: the process exits (70) instead. A call nested on the
// same thread runs f as is. When cilock is not running from file
// capabilities it only calls f; when the start was refused (setuid) it
// returns that refusal and never calls f.
func Privileged(f func() error) error {
	mu.Lock()
	detect()
	on, err := active, initErr
	mu.Unlock()
	if err != nil {
		return err
	}
	if !on {
		return f()
	}
	runtime.LockOSThread()
	tid := k.tid()
	mu.Lock()
	nested := depth[tid] > 0
	depth[tid]++
	mu.Unlock()
	raised := false
	defer func() {
		mu.Lock()
		depth[tid]--
		if depth[tid] == 0 {
			delete(depth, tid)
		}
		mu.Unlock()
		if raised {
			if err := lower(); err != nil {
				fmt.Fprintf(os.Stderr, "cilock: file capabilities: %v; exiting rather than reuse the thread\n", err)
				exitProcess(70)
				return // reached only under a test's exitProcess; the thread stays locked
			}
		}
		runtime.UnlockOSThread()
	}()
	if nested {
		return f()
	}
	c, err := k.thread()
	if err != nil {
		return fmt.Errorf("file capabilities: read this thread's sets: %w", err)
	}
	raised = true // a failed raise may have half-applied: lower either way
	if err := k.setThread(c.prm, c.prm, 0); err != nil {
		return fmt.Errorf("file capabilities: raise %v on this thread: %w", Names(c.prm), err)
	}
	return f()
}

// exitProcess is os.Exit; a test replaces it.
var exitProcess = os.Exit

// lower empties the calling thread's effective set, keeping its permitted
// set (re-read: a drop may have run meanwhile), and fails unless the thread
// reads back with nothing effective. When the permitted set cannot be read
// it empties the thread entirely, which capset never refuses.
func lower() error {
	c, err := k.thread()
	if err != nil {
		if zerr := k.setThread(0, 0, 0); zerr != nil {
			return fmt.Errorf("could not lower this thread's effective set: %w", errors.Join(err, zerr))
		}
	} else if err := k.setThread(c.prm, 0, 0); err != nil {
		return fmt.Errorf("could not lower this thread's effective set: %w", err)
	}
	c, err = k.thread()
	if err != nil {
		return fmt.Errorf("could not read this thread back after lowering it: %w", err)
	}
	if c.eff != 0 {
		return fmt.Errorf("this thread's effective set is still %v", Names(c.eff))
	}
	return nil
}
