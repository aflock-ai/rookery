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
//
// Every call that changes a set acts on the calling thread only. There is no
// all-thread call: syscall.AllThreadsSyscall panics in a binary that links
// purego, whose fakecgo sets runtime.iscgo in a CGO_ENABLED=0 build (#21644).
// The one way to change every thread at once is execve, which ends the
// others.
type kernel interface {
	// secure is getauxval(AT_SECURE) != 0.
	secure() (bool, error)
	ids() (ruid, euid, rgid, egid int)
	tid() int
	// thread reads the calling thread's sets.
	thread() (caps, error)
	// setThread is capset(2) on the calling thread.
	setThread(prm, eff, inh uint64) error
	// dropBounding, clearAmbient and noNewPrivs are prctl(2) on the calling
	// thread.
	dropBounding(capability int) error
	clearAmbient() error
	noNewPrivs() error
	// exec replaces the process with this binary run again with argv and
	// env, from the calling thread's credentials. It returns only on failure.
	exec(argv, env []string) error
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
	// dropped is every thread a drop ran on. After the first drop,
	// Privileged raises only on one of them.
	dropped = map[int]bool{}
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
	// The kernel makes a file-capability exec effective only from the
	// file's effective bit (=ep), on every thread the runtime started. No
	// call reaches those threads, and an exec of the same file cannot drop
	// them either: with the bit set the kernel refuses (EPERM) an exec that
	// would not grant the whole file permitted set.
	if c.eff != 0 {
		initErr = fmt.Errorf("file capabilities: cilock started with %v effective, so its capabilities were installed "+
			"with the effective bit (=ep); install them permitted-only (setcap <set>=p)", Names(c.eff))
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

// Park is a traced run's check at start, before its tracer setup: every
// thread must hold nothing effective, inheritable or ambient, with the
// permitted set kept for Privileged. The kernel gives exactly that to a
// binary installed permitted-only (setcap <set>=p) and exec'd by a caller
// with an empty inheritable set; an exec clears the ambient set. Park cannot
// clear another thread's sets, so any other start is refused: with =ep the
// whole runtime started with the capabilities effective.
func Park() error {
	mu.Lock()
	defer mu.Unlock()
	detect()
	if initErr != nil || !active {
		return initErr
	}
	n, _, _, err := readBack(nothingUsable)
	if err != nil {
		return fmt.Errorf("%w; a traced run needs the capabilities installed permitted-only (setcap <set>=p) "+
			"and a caller with an empty inheritable set", err)
	}
	report.Threads = n
	parked = true
	return nil
}

// Parked reports that Park or a drop held: the process holds nothing effective
// outside Privileged, as cilock's main ensures at start. A binary that links
// the tracer without doing so has not, and commandrun refuses to trace from
// file capabilities there.
func Parked() bool {
	mu.Lock()
	defer mu.Unlock()
	return parked
}

// DropAndReexec is the full drop for a process that needs nothing from its
// capabilities: every cilock command but a traced run. It empties the
// calling thread's sets (bounding and permitted included), sets no_new_privs
// there, and execs this same binary again with argv and env from that
// thread. execve ends every other thread, so the new process starts from the
// emptied thread alone: under no_new_privs the file capabilities give it at
// most the permitted set it had, which is empty (pP' = fP & bnd, intersected
// with pP_old = 0). The new process is not Active and so never comes back
// here. It returns only on failure; a test's simulated exec returns nil.
func DropAndReexec(argv, env []string) error {
	mu.Lock()
	defer mu.Unlock()
	detect()
	if initErr != nil || !active {
		return initErr
	}
	// Never unlocked: the thread holds no_new_privs and an empty bounding
	// set from here, and the exec below must run from it.
	runtime.LockOSThread()
	if err := dropThread(0); err != nil {
		return err
	}
	if err := k.exec(argv, env); err != nil {
		return fmt.Errorf("file capabilities: run cilock again without them: %w", err)
	}
	report.Dropped = true
	parked = true
	return nil
}

// DropAllBut is a drop inside a process that keeps running: the traced run's
// stages, before and after the build's fork. It locks the calling goroutine
// to its thread for good and leaves that thread with exactly keep permitted
// and nothing else: empty effective, inheritable, ambient and bounding sets
// and no_new_privs. The build forks from this thread and inherits that.
// Every other thread is read back and must hold nothing effective,
// inheritable or ambient; their permitted set stays (no call reaches another
// thread's credentials without AllThreadsSyscall, see kernel) and is reported
// as Retained. After a drop, Privileged raises nothing on any thread but a
// dropped one, so what they retain is never used. DropAllBut(0) is the full
// drop of the calling thread; once it holds, the report says so.
func DropAllBut(keep uint64) error {
	mu.Lock()
	defer mu.Unlock()
	detect()
	if initErr != nil || !active {
		return initErr
	}
	// Never unlocked: none of this can be undone, so the thread must end with
	// the goroutine instead of returning to the scheduler (runtime.LockOSThread).
	runtime.LockOSThread()
	dropped[k.tid()] = true
	if err := dropThread(keep); err != nil {
		return err
	}
	n, retained, empty, err := readBack(nothingUsable)
	if err != nil {
		return err
	}
	report.Threads = n
	report.Retained = retained
	parked = true
	if keep == 0 {
		report.ForkThreadDropped = true
		report.Dropped = empty
	} else {
		report.KeptPastSetup = keep
	}
	return nil
}

// dropThread leaves the calling thread with keep permitted and nothing else,
// and no_new_privs set, and reads it back. On any failure it empties the
// thread, which capset never refuses, so a half-applied drop never leaves
// CAP_SETPCAP effective.
func dropThread(keep uint64) (err error) {
	defer func() {
		if err != nil {
			_ = k.setThread(0, 0, 0)
			err = fmt.Errorf("file capabilities: %w", err)
		}
	}()
	c, err := k.thread()
	if err != nil {
		return fmt.Errorf("read this thread's sets: %w", err)
	}
	if keep&^c.prm != 0 {
		return fmt.Errorf("cannot keep %v, which this thread does not hold", Names(keep&^c.prm))
	}
	if err := dropBoundingSet(c); err != nil {
		return err
	}
	if err := k.clearAmbient(); err != nil {
		return fmt.Errorf("clear the ambient set: %w", err)
	}
	if err := k.noNewPrivs(); err != nil {
		return fmt.Errorf("set no_new_privs: %w", err)
	}
	if err := k.setThread(keep, 0, 0); err != nil {
		return fmt.Errorf("drop the permitted set to %v: %w", Names(keep), err)
	}
	got, err := k.thread()
	if err != nil {
		return fmt.Errorf("read this thread back after the drop: %w", err)
	}
	if got.prm != keep || got.eff != 0 || got.inh != 0 || got.amb != 0 || got.bnd != 0 || !got.nnp {
		return fmt.Errorf("this thread after the drop: permitted %#x (want %#x), effective %#x, inheritable %#x, "+
			"ambient %#x, bounding %#x, no_new_privs %v", got.prm, keep, got.eff, got.inh, got.amb, got.bnd, got.nnp)
	}
	return nil
}

// dropBoundingSet empties the calling thread's bounding set, raising
// CAP_SETPCAP on it to do so; nothing to do when it is already empty.
func dropBoundingSet(c caps) error {
	if c.bnd == 0 {
		return nil
	}
	if c.prm&Mask(CapSetpcap) == 0 {
		return fmt.Errorf("the bounding set (%v) cannot be emptied without CAP_SETPCAP; "+
			"grant cilock cap_setpcap with the others", Names(c.bnd))
	}
	if err := k.setThread(c.prm, Mask(CapSetpcap), 0); err != nil {
		return fmt.Errorf("raise CAP_SETPCAP: %w", err)
	}
	for n := 0; n <= k.lastCap(); n++ {
		if c.bnd&Mask(n) == 0 {
			continue
		}
		if err := k.dropBounding(n); err != nil {
			return fmt.Errorf("drop %v from the bounding set: %w", Names(Mask(n)), err)
		}
	}
	return nil
}

// nothingUsable is the check every thread must pass outside Privileged:
// nothing effective, and nothing an exec could pass on.
func nothingUsable(c caps) error {
	if c.eff != 0 || c.inh != 0 || c.amb != 0 {
		return fmt.Errorf("effective %v, inheritable %v, ambient %v", Names(c.eff), Names(c.inh), Names(c.amb))
	}
	return nil
}

// readBack reads every thread, checks each, and returns how many it read,
// the union of their permitted sets, and whether every one shows the full
// drop: every set empty, bounding included, and no_new_privs.
func readBack(check func(caps) error) (int, uint64, bool, error) {
	ts, err := k.tasks()
	if err != nil {
		return 0, 0, false, fmt.Errorf("file capabilities: read back the threads: %w", err)
	}
	if len(ts) == 0 {
		return 0, 0, false, errors.New("file capabilities: read back no threads")
	}
	var prm uint64
	empty := true
	for i, t := range ts {
		if err := check(t); err != nil {
			return 0, 0, false, fmt.Errorf("file capabilities: thread %d of %d: %w", i+1, len(ts), err)
		}
		prm |= t.prm
		empty = empty && t == (caps{nnp: true})
	}
	return len(ts), prm, empty, nil
}

// Privileged runs f on a thread whose effective set is raised to its
// permitted set, and on no other thread. It locks the goroutine to its thread
// for f's duration, so nothing else runs there, and lowers the effective set
// before unlocking. A thread that cannot be shown lowered is never handed
// back to the scheduler: the process exits (70) instead. A call nested on the
// same thread runs f as is. Once a drop has run, f runs unraised on every
// thread but a dropped one, whose permitted set is what the drop kept. When
// cilock is not running from file capabilities it only calls f; when the
// start was refused (setuid) it returns that refusal and never calls f.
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
	// The decision and the raise hold mu together, so a drop (which holds it
	// throughout) either ran first and is seen here, or runs after and reads
	// this thread back raised, which it refuses.
	mu.Lock()
	nested := depth[tid] > 0
	depth[tid]++
	// Another thread still holds the whole grant in its permitted set
	// (DropAllBut), so after a drop only a dropped thread may raise.
	if nested || (len(dropped) > 0 && !dropped[tid]) {
		mu.Unlock()
		return f()
	}
	c, err := k.thread()
	if err != nil {
		mu.Unlock()
		return fmt.Errorf("file capabilities: read this thread's sets: %w", err)
	}
	raised = true // a failed raise may have half-applied: lower either way
	err = k.setThread(c.prm, c.prm, 0)
	mu.Unlock()
	if err != nil {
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
