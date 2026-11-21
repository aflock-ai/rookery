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
	"sync"
)

// Sim models a process exec'd from file capabilities, for tests in other
// packages: AT_SECURE set, every thread starting with the given permitted
// set, a full bounding set and nothing else. Threads are the goroutine ids a
// test hands to Privileged by calling it (OnThread); every call that changes
// a set acts on the current one, as on Linux. exec models execve: the
// process continues as one thread with the exec'ing thread's sets, after
// the kernel's file-capability rules under no_new_privs.
type Sim struct {
	mu      sync.Mutex
	threads map[int]*caps
	cur     int
	// file is the binary's file permitted set and fileEffective its
	// effective bit, for exec.
	file          uint64
	fileEffective bool
	// Setuid makes the simulated start setuid.
	Setuid bool
	// Execs records each exec's argv.
	Execs [][]string
	// FailLower makes every capset that empties the effective set fail, as
	// a thread that can no longer be lowered.
	FailLower bool
	// Events records each call, for ordering assertions.
	Events []string
}

// Simulate installs a Sim with threads modelled threads and returns it with
// a restore func. Not safe for parallel tests.
func Simulate(permitted uint64, effective bool, threads int) (*Sim, func()) {
	s := &Sim{threads: map[int]*caps{}, file: permitted, fileEffective: effective}
	for i := 1; i <= threads; i++ {
		c := &caps{prm: permitted, bnd: 1<<41 - 1}
		if effective {
			c.eff = permitted
		}
		s.threads[i] = c
	}
	s.cur = 1
	mu.Lock()
	prev := k
	k = s
	detected, active, initErr, report, parked = false, false, nil, Report{}, false
	depth, dropped = map[int]int{}, map[int]bool{}
	mu.Unlock()
	return s, func() {
		mu.Lock()
		k = prev
		detected, active, initErr, report, parked = false, false, nil, Report{}, false
		depth, dropped = map[int]int{}, map[int]bool{}
		mu.Unlock()
	}
}

// Threads returns every modelled thread's sets.
func (s *Sim) Threads() []Sets {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Sets, 0, len(s.threads))
	for i := 1; i <= len(s.threads); i++ {
		c := s.threads[i]
		out = append(out, c.sets())
	}
	return out
}

// OnThread makes later calling-thread calls act on thread n.
func (s *Sim) OnThread(n int) {
	s.mu.Lock()
	s.cur = n
	s.mu.Unlock()
}

// Effective is the calling thread's effective set, as f inside Privileged
// would see it.
func (s *Sim) Effective() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.threads[s.cur].eff
}

func (s *Sim) event(e string) { s.Events = append(s.Events, e) }

var errSimEPERM = errors.New("operation not permitted")

func (s *Sim) secure() (bool, error) { return true, nil }
func (s *Sim) ids() (int, int, int, int) {
	if s.Setuid {
		return 1000, 0, 1000, 1000
	}
	return 1000, 1000, 1000, 1000
}
func (s *Sim) tid() int { s.mu.Lock(); defer s.mu.Unlock(); return s.cur }
func (s *Sim) thread() (caps, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return *s.threads[s.cur], nil
}

// capset's rules for an unprivileged thread: the permitted set never grows,
// effective is a subset of permitted, and inheritable grows only within
// permitted unless CAP_SETPCAP is effective (bounded by the bounding set).
func capset(c *caps, prm, eff, inh uint64) error {
	if prm&^c.prm != 0 || eff&^prm != 0 {
		return errSimEPERM
	}
	if inh&^c.inh&^c.prm != 0 && c.eff&Mask(CapSetpcap) == 0 {
		return errSimEPERM
	}
	c.prm, c.eff, c.inh = prm, eff, inh
	c.amb &= prm & inh
	return nil
}

func (s *Sim) setThread(prm, eff, inh uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.event("set-thread")
	if s.FailLower && eff == 0 {
		return errors.New("simulated capset failure")
	}
	return capset(s.threads[s.cur], prm, eff, inh)
}

// on applies f to the current thread.
func (s *Sim) on(name string, f func(c *caps) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.event(name)
	return f(s.threads[s.cur])
}

func (s *Sim) dropBounding(n int) error {
	return s.on("bounding", func(c *caps) error {
		if c.eff&Mask(CapSetpcap) == 0 {
			return errSimEPERM
		}
		c.bnd &^= Mask(n)
		return nil
	})
}
func (s *Sim) clearAmbient() error {
	return s.on("ambient", func(c *caps) error { c.amb = 0; return nil })
}
func (s *Sim) noNewPrivs() error {
	return s.on("nnp", func(c *caps) error { c.nnp = true; return nil })
}

// exec leaves one thread, thread 1, with the exec'ing thread's sets as the
// kernel recomputes them for this binary: its file permitted set masked by
// the bounding set, and, under no_new_privs, intersected with what the
// thread held. A file with the effective bit whose permitted set would not
// be granted whole is refused (EPERM), as the kernel refuses it. Effective and inheritable start empty (=p, a caller with no
// inheritable set); the ambient set is cleared.
func (s *Sim) exec(argv, _ []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.event("exec")
	s.Execs = append(s.Execs, append([]string(nil), argv...))
	c := *s.threads[s.cur]
	prm := s.file & c.bnd
	if c.nnp {
		prm &= c.prm
	}
	// A file with the effective bit must get its whole permitted set.
	if s.fileEffective && prm != s.file {
		return errSimEPERM
	}
	s.threads = map[int]*caps{1: {prm: prm, bnd: c.bnd, nnp: c.nnp}}
	s.cur = 1
	return nil
}
func (s *Sim) tasks() ([]caps, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []caps{}
	for i := 1; i <= len(s.threads); i++ {
		out = append(out, *s.threads[i])
	}
	return out, nil
}
func (s *Sim) lastCap() int { return 40 }
