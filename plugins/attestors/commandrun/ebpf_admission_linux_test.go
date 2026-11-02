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

//go:build linux

package commandrun

import (
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The kernel decides which tasks belong to the trace: a task forked by a
// traced one carries task_storage.lineage and every event it emits says so
// (HdrLineage). Userspace used to re-decide from the pid numbers it had seen,
// and in a container (a nested pid namespace, where cilock cannot read the
// kernel's pids from /proc) a parent that only forks never emitted, so its
// descendants' events were held, then rejected: millions per Go build. These
// drive the admission with the event orders a build produces.

const testRoot = 100

func openEv(pid, ppid uint32) *ebpf.Event {
	return &ebpf.Event{Openat: &ebpf.OpenatEvent{PID: pid, TGID: pid, PPID: ppid, Path: fmt.Sprintf("/f%d", pid)}}
}

func execEv(pid, ppid uint32) *ebpf.Event {
	return &ebpf.Event{Execve: &ebpf.ExecveEvent{EventHeader: ebpf.EventHeader{PID: pid, TGID: pid, PPID: ppid}}}
}

func threadEv(tid, tgid, ppid uint32) *ebpf.Event {
	return &ebpf.Event{Write: &ebpf.WriteEvent{EventHeader: ebpf.EventHeader{PID: tid, TGID: tgid, PPID: ppid}}}
}

func writeEv(pid, ppid uint32) *ebpf.Event {
	return &ebpf.Event{Write: &ebpf.WriteEvent{EventHeader: ebpf.EventHeader{PID: pid, TGID: pid, PPID: ppid}}}
}

// flagged sets the header's admission bits on ev.
func flagged(f ebpf.HeaderFlags, ev *ebpf.Event) *ebpf.Event {
	switch {
	case ev.Openat != nil:
		ev.Openat.Admission = f
	case ev.Execve != nil:
		ev.Execve.Admission = f
	case ev.Write != nil:
		ev.Write.Admission = f
	}
	return ev
}

func lin(ev *ebpf.Event) *ebpf.Event { return flagged(ebpf.HdrLineage, ev) }
func heu(ev *ebpf.Event) *ebpf.Event { return flagged(ebpf.HdrHeuristic, ev) }

// tagged records the order events reach the dispatcher as "pid:kind".
func tagged(ev *ebpf.Event) string {
	pid, _, _, _ := eventTask(ev)
	kind := "?"
	switch {
	case ev.Openat != nil:
		kind = "open"
	case ev.Execve != nil:
		kind = "exec"
	case ev.Write != nil:
		kind = "write"
	}
	return fmt.Sprintf("%d:%s", pid, kind)
}

// recorder is a dispatcher that records what it was handed, in order, and
// which of it arrived flagged HdrUnproven.
type recorder struct {
	got      []string
	unproven map[string]bool
}

func (r *recorder) dispatch(ev *ebpf.Event) bool {
	tag := tagged(ev)
	r.got = append(r.got, tag)
	if eventAdmissionFlags(ev).Unproven() {
		if r.unproven == nil {
			r.unproven = map[string]bool{}
		}
		r.unproven[tag] = true
	}
	return true
}

// feed admits evs in order; it fails the test if admit reports a stop.
func feed(t *testing.T, a *eventAdmission, r *recorder, evs ...*ebpf.Event) {
	t.Helper()
	for _, ev := range evs {
		require.True(t, a.admit(ev, r.dispatch), "admit reported a stop")
	}
}

// A lineage event is the kernel's proof of descent: it is dispatched when it
// arrives, proven, whatever userspace has seen of its parent. The container
// case: the parent only forked, so its pid is one this process never saw.
func TestEventAdmissionDispatchesLineageAtOnce(t *testing.T) {
	cases := []struct {
		name string
		evs  []*ebpf.Event
		want []string
	}{
		{
			name: "fork-only parent",
			evs:  []*ebpf.Event{lin(execEv(102, 101)), lin(openEv(102, 101))},
			want: []string{"102:exec", "102:open"},
		},
		{
			name: "deep chain, leaf first",
			evs:  []*ebpf.Event{lin(openEv(105, 104)), lin(openEv(104, 103)), lin(openEv(103, 102))},
			want: []string{"105:open", "104:open", "103:open"},
		},
		{
			name: "thread of an unseen process",
			evs:  []*ebpf.Event{lin(threadEv(202, 201, 101)), lin(openEv(201, 101))},
			want: []string{"202:write", "201:open"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newEventAdmission(newWatchedSet(testRoot, 0))
			var r recorder
			feed(t, a, &r, tc.evs...)
			assert.Equal(t, tc.want, r.got, "dispatched on arrival, in arrival order")
			assert.Empty(t, r.unproven)
			assert.Zero(t, a.rejected)
			assert.Zero(t, a.heuristicEvents)
			assert.Empty(t, a.groupOnly)
			assert.Equal(t, uint64(len(tc.evs)), a.lineageEvents)
		})
	}
}

// Every event without the lineage bit (heuristic, or no bit at all from an
// object or kernel that sets none) is dispatched when it arrives, flagged,
// whatever its parent: nothing waits, so a process's syscalls reach the
// dispatcher in the order they were made, and nothing is rejected. Its
// process is counted once however many events it had.
func TestEventAdmissionDispatchesEveryOtherEventAtOnceFlagged(t *testing.T) {
	none := func(ev *ebpf.Event) *ebpf.Event { return ev }
	for name, mark := range map[string]func(*ebpf.Event) *ebpf.Event{"heuristic": heu, "no admission bit": none} {
		t.Run(name, func(t *testing.T) {
			a := newEventAdmission(newWatchedSet(testRoot, 0))
			var r recorder
			feed(t, a, &r,
				mark(execEv(102, 101)), // its parent never seen
				mark(openEv(102, 101)),
				mark(openEv(101, testRoot)),
				mark(threadEv(112, 102, 101)),
				mark(writeEv(102, 1)), // reparented
			)
			want := []string{"102:exec", "102:open", "101:open", "112:write", "102:write"}
			assert.Equal(t, want, r.got)
			for _, tag := range want {
				assert.True(t, r.unproven[tag], "%s dispatched proven", tag)
			}
			assert.Equal(t, uint64(5), a.heuristicEvents)
			assert.Equal(t, map[uint32]bool{101: true, 102: true}, a.groupOnly)
			assert.Zero(t, a.lineageEvents)
			assert.Zero(t, a.rejected)
		})
	}
}

// A task's heuristic events and its lineage ones keep their order (a write
// recorded before the open that named its descriptor would be a write to the
// wrong file), each with its own verdict: the lineage bit proves its own
// event, never the task's earlier ones. A pid number is not a task: the
// earlier events may be another process's that exited and left the number.
func TestEventAdmissionLineageProvesOnlyItsOwnEvent(t *testing.T) {
	a := newEventAdmission(newWatchedSet(testRoot, 0))
	var r recorder
	feed(t, a, &r,
		heu(openEv(302, 301)),
		heu(threadEv(312, 302, 301)),
		lin(writeEv(302, 1)),
		heu(openEv(500, 1)),  // an unproven process, then
		lin(writeEv(500, 1)), // a lineage task with its number
	)
	assert.Equal(t, []string{"302:open", "312:write", "302:write", "500:open", "500:write"}, r.got)
	assert.True(t, r.unproven["302:open"] && r.unproven["312:write"] && r.unproven["500:open"], "%v", r.unproven)
	assert.False(t, r.unproven["302:write"] || r.unproven["500:write"], "a lineage event is proven: %v", r.unproven)
	assert.Equal(t, uint64(3), a.heuristicEvents)
	assert.Equal(t, uint64(2), a.lineageEvents)
}

// The event the dispatcher refuses (the trace is stopping) is the one counted
// as rejected, an exec among the execs, whichever way it came in; admit
// reports the stop.
func TestEventAdmissionCountsWhatAStopLoses(t *testing.T) {
	for name, mark := range map[string]func(*ebpf.Event) *ebpf.Event{"heuristic": heu, "lineage": lin} {
		t.Run(name, func(t *testing.T) {
			a := newEventAdmission(newWatchedSet(testRoot, 0))
			calls := 0
			dispatch := func(*ebpf.Event) bool { calls++; return calls < 2 }
			require.True(t, a.admit(mark(openEv(102, 101)), dispatch))
			require.False(t, a.admit(mark(execEv(102, 101)), dispatch), "admit never reported the stop")
			assert.Equal(t, 2, calls)
			assert.Equal(t, uint64(1), a.rejected)
			assert.Equal(t, uint64(1), a.execsRejected)
			assert.Equal(t, uint64(1), a.heuristicEvents+a.lineageEvents, "only the recorded event is counted as admitted")
		})
	}
}

// An unproven event marks its process in the record and the four artifact
// views leave that process out; a proven process's files stay in.
func TestUnprovenProcessContributesNoArtifacts(t *testing.T) {
	rc := &CommandRun{Processes: []ProcessInfo{
		{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{"/in/proven.txt": {cryptoutil.DigestValue{Hash: crypto.SHA256}: "aa"}}},
		{ProcessID: 11, DescentUnproven: true, OpenedFiles: map[string]cryptoutil.DigestSet{"/in/unproven.txt": {cryptoutil.DigestValue{Hash: crypto.SHA256}: "bb"}},
			FileOps: &FileActivity{Writes: []FileWrite{{Path: "/out/unproven.bin"}}}},
	}}
	for name, m := range map[string]map[string]attestation.CaptureEntry{
		"inputs": rc.TraceInputs(), "outputs": rc.TraceOutputs(), "cache": rc.TraceCacheArtifacts(), "intermediates": rc.TraceIntermediates(),
	} {
		for path := range m {
			assert.NotContains(t, path, "unproven", "%s lists a flagged process's file", name)
		}
	}
	assert.Contains(t, rc.TraceInputs(), "/in/proven.txt")
	subjects := (&LegacyDecoder{cmd: rc}).Subjects()
	assert.Contains(t, subjects, "file:/in/proven.txt")
	assert.NotContains(t, subjects, "file:/in/unproven.txt")
}

// Without a lineage bit the old hold applies: an event whose parent is not
// lineage bit, set at fork on the task itself, does. Each case is a heuristic
// event whose task or parent number userspace has seen as the build's; each
// may be an unrelated process that reused that number, so each is admitted
// flagged, never proven.
func TestEventAdmissionNoPIDMatchProvesDescent(t *testing.T) {
	cases := []struct {
		name string
		evs  []*ebpf.Event
		// the heuristic event that must arrive flagged
		heuristic string
	}{
		{
			// Codex on #16264: an unrelated child's open is held under parent
			// 899; 899 exits and a lineage task reuses it.
			name:      "parent pid reused by a lineage task",
			evs:       []*ebpf.Event{heu(openEv(900, 899)), lin(execEv(899, testRoot))},
			heuristic: "900:open",
		},
		{
			name:      "parent pid already proven, then reused",
			evs:       []*ebpf.Event{lin(execEv(899, testRoot)), heu(openEv(900, 899))},
			heuristic: "900:open",
		},
		{
			name:      "own pid already proven, then reused",
			evs:       []*ebpf.Event{lin(execEv(899, testRoot)), heu(writeEv(899, 1))},
			heuristic: "899:write",
		},
		{
			name:      "parent is the trace root's number",
			evs:       []*ebpf.Event{heu(openEv(901, testRoot))},
			heuristic: "901:open",
		},
		{
			name:      "parent is cilock's global tgid (the root child)",
			evs:       []*ebpf.Event{heu(openEv(902, 77))},
			heuristic: "902:open",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newEventAdmission(newWatchedSet(testRoot, 77))
			var r recorder
			feed(t, a, &r, tc.evs...)
			assert.Contains(t, r.got, tc.heuristic, "the event is recorded")
			assert.True(t, r.unproven[tc.heuristic], "%s was admitted as proven by a pid match (dispatched %v, flagged %v)", tc.heuristic, r.got, r.unproven)
			assert.Zero(t, a.rejected)
		})
	}
}

// life sets the header's start times on ev: the task's own (its leader's
// too, a single-threaded process being its own leader) and its parent's.
func life(start, parentStart uint64, ev *ebpf.Event) *ebpf.Event {
	return lifeOf(start, start, parentStart, ev)
}

func lifeOf(taskStart, leaderStart, parentStart uint64, ev *ebpf.Event) *ebpf.Event {
	lt := ebpf.TaskLifetime{TaskStart: taskStart, LeaderStart: leaderStart, ParentStart: parentStart}
	switch {
	case ev.Openat != nil:
		ev.Openat.TaskLifetime = lt
	case ev.Execve != nil:
		ev.Execve.TaskLifetime = lt
	case ev.Write != nil:
		ev.Write.TaskLifetime = lt
	}
	return ev
}

// A lineage event proves its process for that process's lifetime (#16198):
// a heuristic event carrying the same (tgid, leader start) is the same
// process, so it is proven; one carrying the number under another start is a
// later process that reused it, and stays flagged. The parent's lifetime
// proves nothing, and a zero start (unread) names no process.
func TestEventAdmissionProvesByProcessLifetime(t *testing.T) {
	cases := []struct {
		name   string
		evs    []*ebpf.Event
		target string
		proven bool
	}{
		{
			name:   "own process, task storage unread",
			evs:    []*ebpf.Event{lin(life(1000, 10, execEv(899, testRoot))), heu(life(1000, 10, writeEv(899, testRoot)))},
			target: "899:write", proven: true,
		},
		{
			name:   "own pid reused by a later process",
			evs:    []*ebpf.Event{lin(life(1000, 10, execEv(899, testRoot))), heu(life(2000, 10, writeEv(899, 1)))},
			target: "899:write",
		},
		{
			name:   "thread of a proven process",
			evs:    []*ebpf.Event{lin(life(1000, 10, openEv(500, testRoot))), heu(lifeOf(1500, 1000, 10, threadEv(501, 500, testRoot)))},
			target: "501:write", proven: true,
		},
		{
			name:   "thread of a later process that reused the tgid",
			evs:    []*ebpf.Event{lin(life(1000, 10, openEv(500, testRoot))), heu(lifeOf(2500, 2000, 10, threadEv(501, 500, testRoot)))},
			target: "501:write",
		},
		{
			name:   "child of a proven process",
			evs:    []*ebpf.Event{lin(life(1000, 10, execEv(899, testRoot))), heu(life(1100, 1000, openEv(900, 899)))},
			target: "900:open",
		},
		{
			name:   "zero starts",
			evs:    []*ebpf.Event{lin(execEv(899, testRoot)), heu(writeEv(899, testRoot))},
			target: "899:write",
		},
		{
			name:   "heuristic before its process was proven",
			evs:    []*ebpf.Event{heu(life(1000, 10, writeEv(899, testRoot))), lin(life(1000, 10, execEv(899, testRoot)))},
			target: "899:write",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newEventAdmission(newWatchedSet(testRoot, 0))
			var r recorder
			feed(t, a, &r, tc.evs...)
			require.Contains(t, r.got, tc.target)
			assert.Equal(t, !tc.proven, r.unproven[tc.target], "dispatched %v, flagged %v", r.got, r.unproven)
			if tc.proven {
				assert.Equal(t, uint64(1), a.lifetimeEvents)
				assert.Zero(t, a.heuristicEvents)
			} else {
				assert.Zero(t, a.lifetimeEvents)
			}
		})
	}
}

// A task joins the watched set even when its parent was never seen, with its
// cwd (which resolves its relative paths; membership proves nothing).
func TestWatchedSetAddTask(t *testing.T) {
	w := newWatchedSet(testRoot, 0)
	self := uint32(os.Getpid()) //nolint:gosec // a pid fits in u32
	w.addTask(self, self, 1, self)
	assert.True(t, w.has(self))
	wd, err := os.Getwd()
	require.NoError(t, err)
	want, err := filepath.EvalSymlinks(wd)
	require.NoError(t, err)
	assert.Equal(t, want, w.cwdFor(self))
	assert.True(t, w.matchAndAdd(self+1_000_000, self+1_000_000, self, 0))

	w.addTask(7001, 7000, 6999, 0) // a thread: both ids join
	assert.True(t, w.has(7001))
	assert.True(t, w.has(7000))
}

// silentParentCSource: the traced program forks an intermediate that makes
// no traced syscall; the intermediate forks a child that opens the sentinel,
// then waits for it and stays alive a second longer. Every event of the
// child names a parent that never emitted one. Argv: <self> <sentinel>.
const silentParentCSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    pid_t mid = fork();
    if (mid < 0) return 3;
    if (mid == 0) {
        pid_t leaf = fork();
        if (leaf < 0) _exit(4);
        if (leaf == 0) {
            char b[16];
            int fd = open(argv[1], O_RDONLY);
            if (fd < 0 || read(fd, b, sizeof b) < 0) _exit(5);
            _exit(0);
        }
        int st;
        waitpid(leaf, &st, 0);
        struct timespec ts = {1, 0};
        nanosleep(&ts, NULL);
        _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 6);
    }
    int st;
    waitpid(mid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 7;
}
`

func TestEBPFRecordsAChildOfASilentParent(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	prog := compileC(t, dir, "silentparent", silentParentCSource)
	sentinel := filepath.Join(dir, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("read by a grandchild\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rc := runUnderEBPFRun(t, []string{prog, sentinel})
	found := false
	for _, p := range rc.Processes {
		if _, ok := p.OpenedFiles[sentinel]; ok {
			found = true
		}
	}
	if !found {
		t.Errorf("the grandchild's open of %s is not in the trace\n%s", sentinel, summarizeProcessTree(rc.Processes))
	}
	if rc.Summary != nil && rc.Summary.Diagnostics.EventsRejectedByUserspace != 0 {
		t.Errorf("eventsRejectedByUserspace = %d, want 0", rc.Summary.Diagnostics.EventsRejectedByUserspace)
	}
}
