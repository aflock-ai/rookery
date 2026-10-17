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
// fail-closed deadline on most attempts. One report shape PROVES it did not
// come from this run's sandbox, whatever its pid: a network report without
// this run's tag (every process in the tree narrates network under the tagged
// rule). A denial proves nothing about whose it is: a build child's refused
// operation is reported as a deny too, and a child that exits before its
// facts are read leaves exactly that shape. Every report from an unreadable
// pid other than an untagged network one still holds the drain open, and so
// does every report from a pid already linked to the tree.

package commandrun

import (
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
		{"denied file read from an unreadable pid", sandboxEvent{pid: gone, op: opFileRead, detail: "/private/etc/passwd", denied: true}, true},
		{"denied exec from an unreadable pid", sandboxEvent{pid: gone, op: opExec, detail: "/usr/bin/true", denied: true}, true},
		{"denied fork from an unreadable pid", sandboxEvent{pid: gone, op: opFork, denied: true}, true},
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
