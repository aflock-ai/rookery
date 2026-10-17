// jade:ring local
// Copyright 2026 The Rookery Contributors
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

// #13426: on the EC2 Macs launchd respawns oahd and bluetoothd every 10 s.
// Each lives ~20 ms and leaves a burst of sandbox reports from a pid whose
// facts are gone, which kept the drain's quiet clock running until the
// fail-closed deadline on most attempts. Two report shapes from a pid nothing
// has linked to the tree PROVE they did not come from this run's sandbox: a
// network report without this run's tag, and a denial of an operation the
// tracer records (this run's profile allows each with report, and macOS
// refuses any second profile, which TestBuildTreeCannotDenyARecordedOperation
// measures). Every other report from an unreadable pid still holds the drain
// open, including the tree's own forbidden-sandbox-reinit denial, and so does
// every report from a pid already linked to the tree.

package commandrun

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestQuietClockIgnoresReportsProvenNotFromThisRunsSandbox(t *testing.T) {
	const gone = 99999999 // no such process: its facts cannot be read
	past := time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name     string
		ev       sandboxEvent
		refreshe bool
	}{
		{"untagged network report", sandboxEvent{pid: gone, op: opNetworkOutbound, detail: "remote:*:443"}, false},
		{"denied untagged network report", sandboxEvent{pid: gone, op: opNetworkOutbound, detail: "remote:*:443", denied: true}, false},
		{"network report with this run's tag", sandboxEvent{pid: gone, op: opNetworkOutbound, detail: "remote:*:443", ownTag: true}, true},
		{"allowed exec from an unreadable pid", sandboxEvent{pid: gone, op: opExec, detail: "/usr/bin/true"}, true},
		{"allowed fork from an unreadable pid", sandboxEvent{pid: gone, op: opFork}, true},
		// A build child refused an operation and exited before its facts
		// were read: nothing about the report says it was not this build's.
		// A denial of a recorded operation: this run's profile allows each
		// of them, and no other profile can apply to the tree
		// (TestBuildTreeCannotDenyARecordedOperation), so it is foreign.
		{"denied file read from an unreadable pid (oahd)", sandboxEvent{pid: gone, op: opFileRead, detail: "/private/etc/passwd", denied: true}, false},
		{"denied exec from an unreadable pid", sandboxEvent{pid: gone, op: opExec, detail: "/usr/bin/true", denied: true}, false},
		{"denied fork from an unreadable pid", sandboxEvent{pid: gone, op: opFork, denied: true}, false},
		// The one denial the tree produces: a child refused a second
		// profile. Its pid gone, it still holds the drain open.
		{"forbidden-sandbox-reinit denial from an unreadable pid", sandboxEvent{pid: gone, op: "forbidden-sandbox-reinit", denied: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := drainSession()
			s.rootPid = 1 << 30 // published; a pid nothing reports under
			s.reportTag = "thisrun"
			s.lastInTree = past
			s.record(tc.ev)
			s.mu.Lock()
			refreshed := !s.lastInTree.Equal(past)
			s.mu.Unlock()
			if refreshed != tc.refreshe {
				t.Errorf("refreshed the quiet clock = %v, want %v", refreshed, tc.refreshe)
			}
		})
	}
}

// A build child whose pid was already linked to the tree, then exited so its
// facts can no longer be read, is this build's whatever its report says. Its
// denial (a refused nested sandbox_init, say) and even an untagged network
// report must hold the drain open: the shape rule decides only pids nothing
// has linked.
func TestQuietClockKeepsLinkedBuildChildAfterItsPidBecomesUnreadable(t *testing.T) {
	const child = 99999998 // linked earlier; no such process now
	past := time.Now().Add(-time.Hour)
	for _, ev := range []sandboxEvent{
		{pid: child, op: opExec, detail: "/usr/bin/sandbox-exec", denied: true},
		{pid: child, op: opFileRead, detail: "/private/etc/passwd", denied: true},
		{pid: child, op: opNetworkOutbound, detail: "remote:*:443"},
	} {
		s := drainSession()
		s.rootPid = 1 << 30
		s.reportTag = "thisrun"
		s.ourPids[child] = true
		s.lastInTree = past
		s.record(ev)
		s.mu.Lock()
		refreshed := !s.lastInTree.Equal(past)
		s.mu.Unlock()
		if !refreshed {
			t.Errorf("%s (denied=%v) from a linked child with an unreadable pid left the quiet clock alone; it must hold the drain open", ev.op, ev.denied)
		}
	}
}

// The claim the denial rule rests on, measured rather than assumed: a process
// in this run's tree cannot get an operation the tracer records DENIED. It
// tries to apply a deny-everything profile with sandbox-exec (refused:
// forbidden-sandbox-reinit, which is not a recorded operation), then execs,
// forks, reads and connects. Every recorded-operation report from the tree
// must be an allow.
func TestBuildTreeCannotDenyARecordedOperation(t *testing.T) {
	holdHostForChurn(t)
	s, err := startSandboxSession()
	if err != nil {
		t.Skipf("no sandbox session on this host: %v", err)
	}
	defer s.shutdown()
	port := listenLoopback(t)
	script := writeScript(t, "#!/bin/sh\n"+
		"/usr/bin/sandbox-exec -p '(version 1)(deny default)' /usr/bin/true\n"+
		"/bin/cat /etc/hosts >/dev/null\n"+
		"/bin/cat /etc/sudoers >/dev/null 2>&1\n"+
		"/usr/bin/nc -z 127.0.0.1 "+strconv.Itoa(port)+"\n"+
		"/usr/bin/true\n")
	c := exec.Command(script)
	s.wrap(c)
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	s.noteRoot(c.Process.Pid)
	_ = c.Wait()
	if err := s.drain(); err != nil {
		t.Fatalf("drain: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tree := map[int]bool{c.Process.Pid: true}
	for pid := range s.ourPids {
		tree[pid] = true
	}
	sawNested := false
	for _, ev := range s.events {
		if !tree[ev.pid] {
			continue
		}
		if isExecOp(ev.op) && strings.HasSuffix(ev.detail, "sandbox-exec") {
			sawNested = true
		}
		if ev.denied && isRecordedOp(ev.op) {
			t.Errorf("the build tree produced a denial of a recorded operation: %+v", ev)
		}
	}
	if !sawNested {
		t.Fatal("the nested sandbox-exec was not observed; the test proved nothing")
	}
}
