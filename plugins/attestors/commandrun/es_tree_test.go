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

package commandrun

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

var (
	esTracer  = esToken{PID: 50, Version: 1}
	esLaunchd = esToken{PID: 1, Version: 1}
)

func esProcOf(tok, parent esToken) esProcess {
	return esProcess{
		AuditToken:       esAuditToken{PID: tok.PID, PIDVersion: tok.Version},
		ParentAuditToken: esAuditToken{PID: parent.PID, PIDVersion: parent.Version},
		PPID:             parent.PID,
	}
}

func esFork(actor, parent, child esToken) *esMessage {
	return &esMessage{Process: esProcOf(actor, parent), Event: esEventBody{Fork: &esForkEvent{Child: esProcOf(child, actor)}}}
}

func esExec(actor, parent, target esToken, path string, args ...string) *esMessage {
	t := esProcOf(target, parent)
	t.Executable = esFile{Path: path}
	return &esMessage{Process: esProcOf(actor, parent), Event: esEventBody{Exec: &esExecEvent{Target: t, Args: args}}}
}

func esExit(actor, parent esToken, stat int) *esMessage {
	return &esMessage{Process: esProcOf(actor, parent), Event: esEventBody{Exit: &esExitEvent{Stat: stat}}}
}

func esRecs(s *esState) []string {
	recs, _ := s.build()
	out := make([]string, 0, len(recs))
	for _, r := range recs {
		out = append(out, fmt.Sprintf("%d<-%d %s exit=%d", r.ProcessID, r.ParentPID, r.Program, r.ExitCode))
	}
	return out
}

// esRefusedFor reports whether the run is refused for the named cause, so a
// test is not satisfied by another refusal.
func esRefusedFor(s *esState, cause string) bool {
	err := s.refusal()
	return err != nil && strings.Contains(err.Error(), cause)
}

// esLaunched is a state whose root (pid 100) forked and exec'd /bin/sh.
func esLaunched() *esState {
	s := newESState(esTracer)
	s.noteRoot(100, 0)
	s.apply(esFork(esTracer, esLaunchd, esToken{100, 5}))
	s.apply(esExec(esToken{100, 5}, esTracer, esToken{100, 6}, "/bin/sh", "sh", "-c", "x"))
	return s
}

// A tracer child on the command's pid at or before the boundary (the
// readiness probe) is not the root; the first one after it is, and a later
// one (a drain probe on the recycled pid) is not.
func TestESRootIsAfterTheBoundary(t *testing.T) {
	s := newESState(esTracer)
	s.apply(esFork(esTracer, esLaunchd, esToken{100, 10}))
	s.apply(esExec(esToken{100, 10}, esTracer, esToken{100, 11}, "/usr/bin/true"))
	boundary := s.observed()
	s.apply(esExit(esToken{100, 11}, esTracer, 0))
	s.apply(esFork(esTracer, esLaunchd, esToken{100, 12}))
	s.apply(esExec(esToken{100, 12}, esTracer, esToken{100, 13}, "/usr/bin/make", "make", "-j"))
	s.noteRoot(100, boundary)
	s.apply(esExit(esToken{100, 13}, esTracer, 0))
	s.apply(esFork(esTracer, esLaunchd, esToken{100, 14}))
	s.apply(esExec(esToken{100, 14}, esTracer, esToken{100, 15}, "/usr/bin/true"))
	if err := s.refusal(); err != nil {
		t.Fatal(err)
	}
	if got := esRecs(s); !slices.Equal(got, []string{"100<-50 /usr/bin/make exit=0"}) {
		t.Fatalf("records = %v", got)
	}
}

// The parent must be the tracer's exact token, on the fork and, when the
// fork was dropped, on the exec. A process holding cilock's pid under
// another pidversion is not cilock, and PPID names only a pid.
func TestESRootNeedsTheTracerToken(t *testing.T) {
	impostor := esToken{PID: esTracer.PID, Version: 9}
	for name, msgs := range map[string][]*esMessage{
		"fork": {esFork(impostor, esLaunchd, esToken{100, 5}), esExec(esToken{100, 5}, impostor, esToken{100, 6}, "/bin/sh")},
		"exec": {esExec(esToken{100, 5}, impostor, esToken{100, 6}, "/bin/sh")},
	} {
		s := newESState(esTracer)
		s.noteRoot(100, 0)
		for _, m := range msgs {
			s.apply(m)
		}
		if !esRefusedFor(s, "the tree has no root") {
			t.Errorf("%s: a child of cilock's pid but not its token was admitted as the root: %v", name, esRecs(s))
		}
	}
	s := newESState(esTracer)
	s.noteRoot(100, 0)
	s.apply(esExec(esToken{100, 5}, esTracer, esToken{100, 6}, "/bin/sh"))
	if err := s.refusal(); err != nil || !slices.Equal(esRecs(s), []string{"100<-50 /bin/sh exit=0"}) {
		t.Errorf("root by exec with the tracer's token: err=%v records=%v", err, esRecs(s))
	}
}

// Every exec opens a new record; the image before it keeps its own, and a
// fork child's inherited image is not overwritten by its exec.
func TestESRecordPerImage(t *testing.T) {
	s := esLaunched()
	s.apply(esFork(esToken{100, 6}, esTracer, esToken{101, 7}))
	s.mu.Lock()
	inherited := s.byToken[esToken{101, 7}].current().info
	s.mu.Unlock()
	s.apply(esExec(esToken{101, 7}, esToken{100, 6}, esToken{101, 8}, "/bin/echo"))
	s.apply(esExec(esToken{100, 6}, esTracer, esToken{100, 9}, "/usr/bin/cc"))
	s.apply(esExit(esToken{100, 9}, esTracer, 1<<8))
	if inherited.Program != "/bin/sh" || inherited.ParentPID != 100 {
		t.Errorf("inherited record = %+v", inherited)
	}
	want := []string{"100<-50 /bin/sh exit=0", "100<-50 /usr/bin/cc exit=1", "101<-100 /bin/echo exit=0"}
	if got := esRecs(s); !slices.Equal(got, want) {
		t.Fatalf("records = %v, want %v", got, want)
	}
}

// A token with no pid, on the actor, a fork child or an exec target,
// refuses the run; so do the two limits.
func TestESRefusals(t *testing.T) {
	for name, m := range map[string]*esMessage{
		"actor":       esExit(esToken{}, esLaunchd, 0),
		"fork child":  esFork(esToken{100, 6}, esTracer, esToken{}),
		"exec target": esExec(esToken{100, 6}, esTracer, esToken{}, "/bin/x"),
	} {
		s := esLaunched()
		if err := s.refusal(); err != nil {
			t.Fatalf("%s: refused before the bad token: %v", name, err)
		}
		if s.apply(m); !esRefusedFor(s, "no pid") {
			t.Errorf("%s: a token with no pid did not refuse the run", name)
		}
	}
	// Out of the tree too: a missing child or target could be the command's,
	// so it is never filed as foreign, even when a valid root follows.
	// Each sequence ends with a valid root, so only the bad token can refuse.
	root := []*esMessage{
		esFork(esTracer, esLaunchd, esToken{100, 5}),
		esExec(esToken{100, 5}, esTracer, esToken{100, 6}, "/bin/sh"),
	}
	for name, msgs := range map[string][]*esMessage{
		"tracer fork, then root by exec": {
			esFork(esTracer, esLaunchd, esToken{}),
			esExec(esToken{100, 5}, esTracer, esToken{100, 6}, "/bin/sh"),
		},
		"foreign fork child":  append([]*esMessage{esFork(esToken{200, 1}, esLaunchd, esToken{})}, root...),
		"foreign exec target": append([]*esMessage{esExec(esToken{200, 1}, esLaunchd, esToken{}, "/bin/x")}, root...),
	} {
		s := newESState(esTracer)
		s.noteRoot(100, 0)
		for _, m := range msgs {
			s.apply(m)
		}
		if !esRefusedFor(s, "no pid") {
			t.Errorf("%s: a token with no pid outside the tree did not refuse the run", name)
		}
	}
	defer func(p, r int) { maxESPending, maxESRecords = p, r }(maxESPending, maxESRecords)
	maxESRecords = 2
	if s := esLaunched(); s.refusal() != nil {
		t.Error("refused at the record cap")
	} else if s.apply(esExec(esToken{100, 6}, esTracer, esToken{100, 7}, "/bin/cc")); !esRefusedFor(s, "exceeded") {
		t.Error("a record over the cap did not refuse")
	}
	maxESPending = 2
	// The held messages admit a valid root, so only the overflow can refuse.
	s := newESState(esTracer)
	s.apply(esFork(esTracer, esLaunchd, esToken{100, 5}))
	s.apply(esExec(esToken{100, 5}, esTracer, esToken{100, 6}, "/bin/sh"))
	s.apply(esExit(esToken{7, 7}, esLaunchd, 0))
	s.noteRoot(100, 0)
	if err := s.refusal(); err == nil || !strings.Contains(err.Error(), "before the traced command's pid was known") {
		t.Errorf("a pending overflow did not refuse: %v (records %v)", err, esRecs(s))
	}
	for stat, want := range map[int]int{0: 0, 2 << 8: 2, 9: 137} {
		if got := esExitCode(stat); got != want {
			t.Errorf("esExitCode(%#x) = %d, want %d", stat, got, want)
		}
	}
}
