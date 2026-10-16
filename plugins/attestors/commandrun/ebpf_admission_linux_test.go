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
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// #13342 (Adobe F33): the kernel's ancestry filter emitted an event and the
// userspace watched set discarded it because the event's parent had not
// emitted anything yet. Every ordinary eBPF build then listed
// events-rejected-by-userspace, so a policy could not require a gap-free
// trace. These drive the admission with the event orders a build produces.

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

// admitAll feeds events in order and returns the pids dispatched, in order.
func admitAll(t *testing.T, a *eventAdmission, evs ...*ebpf.Event) []uint32 {
	t.Helper()
	var got []uint32
	dispatch := func(ev *ebpf.Event) bool {
		pid, _, _, _ := eventTask(ev)
		got = append(got, pid)
		return true
	}
	for _, ev := range evs {
		if !a.admit(ev, dispatch) {
			t.Fatal("admit reported a stop")
		}
	}
	a.flush(dispatch)
	return got
}

func TestEventAdmissionHoldsAChildUntilItsParentIsSeen(t *testing.T) {
	cases := []struct {
		name string
		evs  []*ebpf.Event
		want []uint32
	}{
		{
			// A subshell (101) forks a child (102) before it emits anything.
			name: "child before parent",
			evs:  []*ebpf.Event{execEv(102, 101), openEv(102, 101), openEv(101, testRoot)},
			want: []uint32{101, 102, 102},
		},
		{
			// Three generations, each silent until after its child acted.
			name: "grandchildren in reverse",
			evs:  []*ebpf.Event{openEv(103, 102), openEv(102, 101), openEv(101, testRoot)},
			want: []uint32{101, 102, 103},
		},
		{
			// A thread of an unseen process is held under the process's
			// parent and admitted with it.
			name: "thread of an unseen process",
			evs:  []*ebpf.Event{threadEv(202, 201, 101), openEv(101, testRoot), openEv(201, 101)},
			want: []uint32{101, 202, 201},
		},
		{
			name: "in order needs no hold",
			evs:  []*ebpf.Event{openEv(101, testRoot), openEv(102, 101)},
			want: []uint32{101, 102},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := newEventAdmission(newWatchedSet(testRoot, 0), "")
			got := admitAll(t, a, tc.evs...)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("dispatched %v, want %v", got, tc.want)
			}
			if a.rejected != 0 {
				t.Errorf("rejected %d events of the trace's own descendants", a.rejected)
			}
		})
	}
}

// An event whose ancestry never reaches the trace is still rejected and
// counted, an exec among them separately; nothing of it is dispatched.
func TestEventAdmissionRejectsWhatNeverJoinsTheTrace(t *testing.T) {
	a := newEventAdmission(newWatchedSet(testRoot, 0), "")
	got := admitAll(t, a, execEv(900, 899), openEv(900, 899), openEv(101, testRoot))
	if !reflect.DeepEqual(got, []uint32{101}) {
		t.Errorf("dispatched %v, want only the trace's own 101", got)
	}
	if a.rejected != 2 || a.execsRejected != 1 {
		t.Errorf("rejected=%d execs=%d, want 2 and 1", a.rejected, a.execsRejected)
	}
}

func TestEventAdmissionBoundsWhatItHolds(t *testing.T) {
	a := newEventAdmission(newWatchedSet(testRoot, 0), "")
	evs := make([]*ebpf.Event, 0, maxHeldEvents+3)
	for i := 0; i < maxHeldEvents+3; i++ {
		evs = append(evs, openEv(500, 499))
	}
	dispatch := func(*ebpf.Event) bool { return true }
	for _, ev := range evs {
		a.admit(ev, dispatch)
	}
	if a.nHeld != maxHeldEvents || a.rejected != 3 {
		t.Fatalf("before the stream ends: held=%d rejected=%d, want %d held and the 3 past the bound rejected at once",
			a.nHeld, a.rejected, maxHeldEvents)
	}
	a.flush(dispatch)
	if a.rejected != maxHeldEvents+3 || a.nHeld != 0 {
		t.Errorf("after flush: rejected=%d held=%d, want every one of the %d unadmitted events rejected", a.rejected, a.nHeld, maxHeldEvents+3)
	}
}

// A trace that stops while replaying held events counts every event it took
// off the held set and did not record, the one dispatch refused included,
// and the events still held when the dispatcher returns.
func TestEventAdmissionCountsWhatAStoppedReplayLoses(t *testing.T) {
	a := newEventAdmission(newWatchedSet(testRoot, 0), "")
	calls := 0
	dispatch := func(*ebpf.Event) bool {
		calls++
		return calls < 3 // the parent and the first held child go through, then the trace stops
	}
	ok := true
	for _, ev := range []*ebpf.Event{
		openEv(102, 101), execEv(103, 101), openEv(104, 101), // held under 101
		openEv(202, 201), // held under 201, never released
		openEv(101, testRoot),
	} {
		ok = a.admit(ev, dispatch) && ok
	}
	if ok {
		t.Fatal("admit never reported the stop")
	}
	a.rejectHeld() // what the dispatcher's deferred accounting does
	if calls != 3 {
		t.Fatalf("dispatch called %d times, want 3", calls)
	}
	// Lost: 103 (refused, an exec) and 104 from the replayed batch, 202 held.
	if a.rejected != 3 || a.execsRejected != 1 {
		t.Errorf("rejected=%d execs=%d, want 3 events (1 exec) the trace does not contain", a.rejected, a.execsRejected)
	}
}

// A parent that never emits but is alive and descends from the trace is
// found through /proc, the way the kernel's ancestor walk found it.
func TestEventAdmissionAdoptsALiveSilentParentThroughProc(t *testing.T) {
	proc := t.TempDir()
	status := func(pid, ppid int) {
		d := filepath.Join(proc, fmt.Sprint(pid))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "status"), []byte(fmt.Sprintf("Name:\tx\nPid:\t%d\nPPid:\t%d\n", pid, ppid)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	status(301, 300) // silent
	status(300, testRoot)
	status(901, 900) // not the trace's
	status(900, 1)
	status(1, 0)

	a := newEventAdmission(newWatchedSet(testRoot, 0), proc)
	got := admitAll(t, a, openEv(302, 301), openEv(902, 901))
	if !reflect.DeepEqual(got, []uint32{302}) {
		t.Errorf("dispatched %v, want 302 only", got)
	}
	for _, pid := range []uint32{300, 301, 302} {
		if !a.watched.has(pid) {
			t.Errorf("%d not added to the watched set", pid)
		}
	}
	if a.watched.has(900) || a.watched.has(901) {
		t.Error("a process outside the trace was adopted")
	}
	if a.rejected != 1 {
		t.Errorf("rejected %d, want 1 (the outsider)", a.rejected)
	}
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

func writeEv(pid, ppid uint32) *ebpf.Event {
	return &ebpf.Event{Write: &ebpf.WriteEvent{EventHeader: ebpf.EventHeader{PID: pid, TGID: pid, PPID: ppid}}}
}

// A process's held events are replayed before its next one whatever admitted
// its parent: adoption through /proc, or the hasher adding the parent to the
// watched set with no release. Otherwise a write is recorded before the open
// that named its descriptor.
func TestEventAdmissionReplaysHeldEventsBeforeANewerOne(t *testing.T) {
	t.Run("parent adopted through proc", func(t *testing.T) {
		proc := t.TempDir()
		for pid, ppid := range map[int]int{301: 300, 300: 299, 299: 1, 1: 0} {
			d := filepath.Join(proc, fmt.Sprint(pid))
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "status"), []byte(fmt.Sprintf("PPid:\t%d\n", ppid)), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		a := newEventAdmission(newWatchedSet(testRoot, 0), proc)
		var got []string
		dispatch := func(ev *ebpf.Event) bool { got = append(got, tagged(ev)); return true }
		// 302's open is held: its ancestry (301, 300, 299) reaches nothing
		// watched yet. 299 then joins the trace, and 302's write is adopted
		// through 301 -> 300 -> 299.
		for _, ev := range []*ebpf.Event{openEv(302, 301), openEv(299, testRoot), writeEv(302, 301)} {
			a.admit(ev, dispatch)
		}
		want := []string{"299:open", "302:open", "302:write"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("dispatched %v, want %v", got, want)
		}
	})
	t.Run("parent added without a release", func(t *testing.T) {
		a := newEventAdmission(newWatchedSet(testRoot, 0), "")
		var got []string
		dispatch := func(ev *ebpf.Event) bool { got = append(got, tagged(ev)); return true }
		a.admit(openEv(102, 101), dispatch) // held under 101
		a.watched.addAndReturnNew(101, testRoot)
		a.admit(writeEv(102, 101), dispatch)
		want := []string{"102:open", "102:write"}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("dispatched %v, want %v", got, want)
		}
	})
}
