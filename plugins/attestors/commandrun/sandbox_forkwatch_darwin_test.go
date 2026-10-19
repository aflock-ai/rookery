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

//go:build darwin

// jade:ring local

package commandrun

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

// The event order CPU starvation produces (#13320): a child execs, exits and
// is reaped by its parent, and only THEN does its first report reach the
// collector, grandchild before child. The poll at first sighting finds no
// process. Before the fork watch each such pid was unproven and its exec left
// the tree; the facts read at fork time must now prove both.
//
// Deterministic: the grandchild blocks on a fifo until the watch has read both
// processes, and the reports are fed to record() by hand only once both are
// verifiably gone, so the late order is guaranteed rather than hoped for. (On
// main before the watch, the same sequence with a timed grandchild failed 5/5:
// both pids unproven.)
func TestLateReportForAReapedChildStillProvesMembership(t *testing.T) {
	readerDone := make(chan struct{})
	close(readerDone)
	s := &sandboxSession{
		facts:      map[int]procFacts{},
		pinned:     map[imageIdentity]pinnedImage{},
		canaryPIDs: map[int]procFacts{},
		ourPids:    map[int]bool{},
		collector:  &exec.Cmd{},
		readerDone: readerDone,
	}
	t.Cleanup(s.shutdown)

	// root -> child (sh) -> grandchild (cat, held on a fifo). The child prints
	// its own pid and the grandchild's, then waits; the root then holds on
	// stdin so it stays the live parent the chain leads to.
	fifo := filepath.Join(t.TempDir(), "hold")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	root := exec.Command("/bin/sh", "-c", `/bin/sh -c 'echo $$; /bin/cat "$1" >/dev/null & echo $!; wait' inner "$1"; read _`, "root", fifo)
	root.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	stdin, err := root.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := root.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-root.Process.Pid, syscall.SIGKILL); _ = stdin.Close(); _ = root.Wait() })
	s.noteRoot(root.Process.Pid)
	if !s.rootFacts.ok {
		t.Fatal("root facts unreadable at start")
	}

	sc := bufio.NewScanner(stdout)
	pids := make([]int, 0, 2)
	for len(pids) < 2 && sc.Scan() {
		pid, err := strconv.Atoi(sc.Text())
		if err != nil {
			t.Fatalf("pid line %q: %v", sc.Text(), err)
		}
		pids = append(pids, pid)
	}
	if len(pids) != 2 {
		t.Fatalf("read %d pids from the tree, want 2", len(pids))
	}
	child, grandchild := pids[0], pids[1]
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		s.mu.Lock()
		read := s.prefetched[child].ok && s.prefetched[grandchild].ok
		s.mu.Unlock()
		if read {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the fork watch never read child %d / grandchild %d while they were alive", child, grandchild)
		}
	}
	release, err := os.OpenFile(fifo, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_ = release.Close()
	for _, pid := range pids {
		deadline := time.Now().Add(10 * time.Second)
		for pollProcFacts(pid).ok {
			if time.Now().After(deadline) {
				t.Fatalf("pid %d still exists after 10s; the late-report order was not set up", pid)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	stamp := time.Now().Format("2006-01-02 15:04:05.000000-0700")
	s.record(sandboxEvent{pid: grandchild, op: opExec, detail: "/bin/cat", timestamp: stamp})
	s.record(sandboxEvent{pid: child, op: opExec, detail: "/bin/sh", timestamp: stamp})

	s.mu.Lock()
	facts := make(map[int]procFacts, len(s.facts))
	for pid, f := range s.facts {
		facts[pid] = f
	}
	s.mu.Unlock()
	members, unproven, _ := resolveTreeMembers(root.Process.Pid, s.rootFacts.pgid, facts, nil)
	if !members[child] || !members[grandchild] {
		t.Errorf("reaped child %d / grandchild %d in tree = %v / %v, want both: their facts were readable at fork time",
			child, grandchild, members[child], members[grandchild])
	}
	if unproven != 0 {
		t.Errorf("unproven = %d, want 0", unproven)
	}
}

// A late report must not inherit facts the watch read for an EARLIER process:
// a report stamped before the watched process started cannot be its report.
func TestPrefetchedFactsDoNotProveAReportOlderThanTheProcess(t *testing.T) {
	const gone = 99998 // above any pid this host hands out in a test run
	if pollProcFacts(gone).ok {
		t.Skip("pid 99998 is live on this host")
	}
	start := time.Now()
	s := &sandboxSession{
		facts:      map[int]procFacts{},
		pinned:     map[imageIdentity]pinnedImage{},
		canaryPIDs: map[int]procFacts{},
		ourPids:    map[int]bool{},
		prefetched: map[int]procFacts{gone: {ppid: 1, pgid: 1, startSec: start.Unix(), startUsec: int32(start.Nanosecond() / 1000), ok: true}},
	}
	before := start.Add(-time.Second).Format("2006-01-02 15:04:05.000000-0700")
	after := start.Add(time.Second).Format("2006-01-02 15:04:05.000000-0700")
	if f := s.factsAtFirstSighting(sandboxEvent{pid: gone, op: opExec, timestamp: before}); f.ok {
		t.Errorf("a report from before the process started was given its facts: %+v", f)
	}
	if f := s.factsAtFirstSighting(sandboxEvent{pid: gone, op: opExec, timestamp: "garbled"}); f.ok {
		t.Errorf("a report with no readable time was given prefetched facts: %+v", f)
	}
	if f := s.factsAtFirstSighting(sandboxEvent{pid: gone, op: opExec, timestamp: after}); !f.ok {
		t.Error("a report from after the process started was not given its prefetched facts")
	}
}
