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
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// alive reports whether pid is a running (not zombie) process.
func alive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	i := bytes.LastIndexByte(b, ')')
	return i < 0 || len(b) < i+3 || b[i+2] != 'Z'
}

// A descendant still running when the traced command exits must not outlive
// the trace. Left alone it sat in a ptrace stop until cilock exited and then
// ran on untraced; under the seccomp filter it would also get ENOSYS for
// every syscall the filter traps once no tracer is attached, and could break
// a later, unrelated build that reuses it (a Gradle daemon). So the tracer
// kills it, waits for it, and counts it. Covered for a background child in
// the command's process group, for one that left it with setsid, and for one
// that exec'd twice, each killed either at once or only after its last exec
// (sleep) is running, and for several survivors in one trace.
func TestPtraceKillsDescendantsThatOutliveTheCommand(t *testing.T) {
	// Spawns one descendant and appends "pid:w" (waited) or "pid:-" to
	// $PIDS. With wait, the command does not exit until the descendant runs
	// its final image, sleep, and is asleep in it: by then the tracer has
	// handled every one of its execs, so the kill always lands on a pid with
	// more than one image when the spawn execs more than once (#14049).
	spawn := func(cmd string, wait bool) string {
		if !wait {
			return cmd + ` & echo "$!:-" >> "$PIDS";`
		}
		return cmd + ` & p=$!; echo "$p:w" >> "$PIDS";` +
			` until read -r st < /proc/$p/stat && case "$st" in *"(sleep) S"*) true;; *) false;; esac; do :; done;`
	}
	const (
		background = "sleep 300"
		setsid     = "setsid sleep 300"
		execChain  = "sh -c 'exec sleep 300'"
	)
	for _, tc := range []struct {
		name   string
		script string
	}{
		{"background", spawn(background, false)},
		{"setsid", spawn(setsid, false)},
		{"exec chain", spawn(execChain, false)},
		{"background after its exec", spawn(background, true)},
		{"setsid after its last exec", spawn(setsid, true)},
		{"exec chain after its last exec", spawn(execChain, true)},
		{"several", spawn(background, true) + spawn(setsid, true) + spawn(execChain, true) + spawn(setsid, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forceEBPFUnavailable(t)
			t.Setenv(EnvVarTraceMode, "")
			t.Setenv(EnvVarFanotify, "off")
			if _, err := exec.LookPath("setsid"); err != nil {
				t.Skip("no setsid")
			}
			dir := t.TempDir()
			pidFile := filepath.Join(dir, "pids")
			t.Setenv("PIDS", pidFile)
			start := time.Now()
			rc, err := runAutoTraced(t, dir, []string{"sh", "-c", tc.script + " exit 0"})
			if err != nil {
				t.Fatalf("traced run failed: %v", err)
			}
			if took := time.Since(start); took > 60*time.Second {
				t.Fatalf("the trace took %s; it waited for the 300 s descendant", took)
			}
			b, err := os.ReadFile(pidFile) //nolint:gosec // test temp file
			if err != nil {
				t.Fatal(err)
			}
			fields := strings.Fields(string(b))
			pids := make([]int, 0, len(fields))
			waited := map[int]bool{}
			for _, f := range fields {
				num, mark, _ := strings.Cut(f, ":")
				pid, err := strconv.Atoi(num)
				if err != nil {
					t.Fatal(err)
				}
				pids = append(pids, pid)
				waited[pid] = mark == "w"
			}
			deadline := time.Now().Add(5 * time.Second)
			for _, pid := range pids {
				for alive(pid) && time.Now().Before(deadline) {
					time.Sleep(10 * time.Millisecond)
				}
				if alive(pid) {
					_ = unix.Kill(pid, unix.SIGKILL)
					t.Errorf("descendant %d is still running after the trace ended", pid)
				}
			}
			for _, pid := range pids {
				checkKilledRecords(t, rc.Processes, pid, waited[pid])
			}
			if got := rc.Summary.Diagnostics.PtraceDescendantsKilled; got != uint64(len(pids)) {
				t.Errorf("diagnostics.ptraceDescendantsKilled = %d, want %d", got, len(pids))
			}
		})
	}
}

// checkKilledRecords holds the records of a pid the tracer killed to the
// ExitCode contract (commandrun.go, ProcessInfo.ExitCode). A pid that exec'd
// more than once has one record per image (recordForExec). The kill ends the
// image that was running, so exactly one record carries 128 + SIGKILL. Every
// other record is an image a later exec replaced: it did not exit, so it
// carries no exit code (0, omitted from the signed JSON, which verifiers must
// not read as a clean exit). When the trace waited for the final image, the
// killed record is that image, sleep.
func checkKilledRecords(t *testing.T, records []ProcessInfo, pid int, waitedForFinalImage bool) {
	t.Helper()
	killed := 128 + int(unix.SIGKILL)
	var mine []ProcessInfo
	nKilled := 0
	for _, p := range records {
		if p.ProcessID != pid {
			continue
		}
		mine = append(mine, p)
		switch p.ExitCode {
		case killed:
			nKilled++
			if waitedForFinalImage && p.Comm != "sleep" {
				t.Errorf("descendant %d: the kill is recorded on its %q image, want the running image, sleep", pid, p.Comm)
			}
		case 0:
		default:
			t.Errorf("descendant %d: its %q image recorded exit code %d; a killed process's records carry %d or none", pid, p.Comm, p.ExitCode, killed)
		}
	}
	if nKilled != 1 {
		images := make([]string, 0, len(mine))
		for _, p := range mine {
			images = append(images, fmt.Sprintf("%s=%d", p.Comm, p.ExitCode))
		}
		t.Errorf("descendant %d: %d of its %d records carry the kill (%d), want exactly 1: %s", pid, nKilled, len(mine), killed, strings.Join(images, " "))
	}
}

// The kill notice names each process so an operator can tell what was killed.
func TestDescribeSurvivorNamesThePidCommAndCmdline(t *testing.T) {
	got := describeSurvivor(os.Getpid())
	comm, _ := os.ReadFile("/proc/self/comm")
	want := fmt.Sprintf("pid %d %s (", os.Getpid(), strings.TrimSpace(string(comm)))
	if !strings.HasPrefix(got, want) {
		t.Fatalf("describeSurvivor = %q, want prefix %q", got, want)
	}
	if len(got) > len(want)+80+len("...)") {
		t.Errorf("describeSurvivor = %q: the command line is not cut to 80 bytes", got)
	}
}

// A process killSurvivors cannot wait for is not reported as killed: it is
// counted as unconfirmed, a coverage gap.
func TestKillSurvivorsDoesNotClaimAKillItCouldNotConfirm(t *testing.T) {
	const gone = 1<<23 + 1 // above PID_MAX_LIMIT (1<<22): no process can have it
	p := &ptraceContext{parentPid: 1 << 22, seen: map[int]bool{gone: true}, processes: map[int]*ProcessInfo{}}
	if killed := p.killSurvivors(time.Now().Add(time.Second)); killed != 0 {
		t.Errorf("killSurvivors reported %d killed for a process it never saw die", killed)
	}
	if p.survivorsUnconfirmed != 1 {
		t.Errorf("survivorsUnconfirmed = %d, want 1", p.survivorsUnconfirmed)
	}
}

// pgidOf is the process group in /proc/<pid>/stat, or -1.
func pgidOf(pid int) int {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return -1
	}
	i := bytes.LastIndexByte(b, ')')
	f := strings.Fields(string(b[i+2:]))
	if len(f) < 3 {
		return -1
	}
	n, _ := strconv.Atoi(f[2])
	return n
}

// A descendant that keeps forking while the command exits: children appear
// whose first stop the loop never saw, and parents die before their fork
// events are read. None may outlive the trace, and the count stays sane.
func TestPtraceKillsADescendantThatKeepsForking(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	dir := t.TempDir()
	// The forking shell records its own process group (field 5 of its stat)
	// before it starts: its children inherit that group, which is not its pid,
	// and it can be gone by the time the test looks.
	pgidFile := filepath.Join(dir, "pgid")
	rc, err := runAutoTraced(t, dir, []string{"sh", "-c",
		"sh -c 'read -r _ _ _ _ pg _ < /proc/$$/stat; echo $pg > " + pgidFile + "; while :; do sleep 300 & done' & " +
			"until [ -s " + pgidFile + " ]; do :; done; sleep 0.2; exit 0"})
	if err != nil {
		t.Fatalf("traced run failed: %v", err)
	}
	b, err := os.ReadFile(pgidFile) //nolint:gosec // test temp file
	if err != nil {
		t.Fatal(err)
	}
	pgid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pgid <= 0 {
		t.Fatalf("the forking shell recorded process group %q", b)
	}
	deadline := time.Now().Add(5 * time.Second)
	var left []int
	for {
		left = left[:0]
		entries, _ := os.ReadDir("/proc")
		for _, e := range entries {
			if n, err := strconv.Atoi(e.Name()); err == nil && pgidOf(n) == pgid && alive(n) && n != os.Getpid() {
				left = append(left, n)
			}
		}
		if len(left) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, n := range left {
		_ = unix.Kill(n, unix.SIGKILL)
	}
	if len(left) > 0 {
		t.Fatalf("%d process(es) of the command's group still running after the trace: %v", len(left), left)
	}
	d := rc.Summary.Diagnostics
	if d.PtraceDescendantsKilled == 0 || d.PtraceDescendantsKilled > 100000 {
		t.Errorf("diagnostics.ptraceDescendantsKilled = %d, want a positive, sane count", d.PtraceDescendantsKilled)
	}
	if d.PtraceDescendantsUnconfirmed != 0 {
		t.Errorf("diagnostics.ptraceDescendantsUnconfirmed = %d", d.PtraceDescendantsUnconfirmed)
	}
}

// A tracee the loop never saw (its first stop was never reported, or its
// parent died before its fork event was read) is still found, from the
// kernel's TracerPid, and killed.
func TestKillSurvivorsFindsATraceeTheLoopNeverSaw(t *testing.T) {
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	type result struct {
		killed, unconfirmed uint64
		pid                 int
		err                 error
	}
	done := make(chan result)
	go func() {
		// Start and kill from one locked thread: TracerPid names it.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		c := exec.Command(sleep, "300") //nolint:gosec // fixed test binary
		configureTraceeForMode(c, traceModePtrace)
		if err := c.Start(); err != nil {
			done <- result{err: err}
			return
		}
		p := &ptraceContext{parentPid: 1 << 23, processes: map[int]*ProcessInfo{}} // the loop saw nothing
		k := p.killSurvivors(time.Now().Add(5 * time.Second))
		done <- result{killed: k, unconfirmed: p.survivorsUnconfirmed, pid: c.Process.Pid}
		_ = c.Wait()
	}()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	if alive(r.pid) {
		_ = unix.Kill(r.pid, unix.SIGKILL)
		t.Fatalf("tracee %d the loop never saw is still running", r.pid)
	}
	if r.killed != 1 || r.unconfirmed != 0 {
		t.Errorf("killed=%d unconfirmed=%d, want 1 and 0", r.killed, r.unconfirmed)
	}
}

// childrenOf lists the processes whose parent is pid, from /proc.
func childrenOf(pid int) []int {
	entries, _ := os.ReadDir("/proc")
	var kids []int
	for _, e := range entries {
		n, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", n)) //nolint:gosec // test reads /proc
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(status), "\n") {
			if v, ok := strings.CutPrefix(line, "PPid:"); ok && strings.TrimSpace(v) == strconv.Itoa(pid) {
				kids = append(kids, n)
			}
		}
	}
	return kids
}

// SIGKILL takes a tracee out of its ptrace stop, so a fork event that was
// pending when the kill landed is never reported, and the auto-attached child
// is named nowhere else. The tracer must find it anyway, kill it, and count
// it with the process that forked it. Here the trace never read the fork
// event at all: the child is known only to the kernel.
func TestKillSurvivorsFindsAChildWhoseForkEventWasNeverRead(t *testing.T) {
	runtime.LockOSThread() // the tracer is the thread that started the tracee
	defer runtime.UnlockOSThread()
	cmd := exec.Command("sh", "-c", "sleep 300 & wait")
	cmd.SysProcAttr = &unix.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	var status unix.WaitStatus
	if _, err := unix.Wait4(pid, &status, unix.WALL, nil); err != nil || !status.Stopped() {
		t.Fatalf("tracee did not stop at its exec: %v (status %#x)", err, uint32(status))
	}
	if err := unix.PtraceSetOptions(pid, unix.PTRACE_O_TRACEFORK|unix.PTRACE_O_TRACEVFORK|
		unix.PTRACE_O_TRACECLONE|unix.PTRACE_O_TRACEEXIT); err != nil {
		t.Fatal(err)
	}
	if err := unix.PtraceCont(pid, 0); err != nil {
		t.Fatal(err)
	}
	var child int
	for deadline := time.Now().Add(10 * time.Second); child == 0 && time.Now().Before(deadline); {
		if kids := childrenOf(pid); len(kids) > 0 {
			child = kids[0]
		} else {
			time.Sleep(5 * time.Millisecond)
		}
	}
	if child == 0 {
		_ = unix.Kill(pid, unix.SIGKILL)
		t.Fatal("the shell never forked")
	}
	t.Cleanup(func() { _ = unix.Kill(child, unix.SIGKILL) })

	p := &ptraceContext{parentPid: 1 << 22, seen: map[int]bool{pid: true}, processes: map[int]*ProcessInfo{}}
	killed := p.killSurvivors(time.Now().Add(5 * time.Second))
	for deadline := time.Now().Add(5 * time.Second); alive(child) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if alive(child) {
		t.Fatalf("child %d, forked by a survivor whose fork event was never read, outlived the trace", child)
	}
	if killed != 2 || p.survivorsUnconfirmed != 0 {
		t.Errorf("killed=%d unconfirmed=%d, want 2 killed (the shell and its child), 0 unconfirmed",
			killed, p.survivorsUnconfirmed)
	}
}

// When the root exits, the loop may still hold reports it took from the
// kernel and never handled. A tid whose exit is among them is already reaped:
// waiting on it gives ECHILD, which is not evidence that it is still alive.
func TestKillSurvivorsReadsTheReportsTheLoopLeftQueued(t *testing.T) {
	const gone = 1<<23 + 1 // above PID_MAX_LIMIT (1<<22): no process can have it
	p := &ptraceContext{
		parentPid: 1 << 22,
		seen:      map[int]bool{gone: true},
		stopQueue: []stopReport{{pid: gone, status: 0}}, // status 0: exited, code 0
	}
	if killed := p.killSurvivors(time.Now().Add(time.Second)); killed != 0 || p.survivorsUnconfirmed != 0 {
		t.Errorf("killed=%d unconfirmed=%d for a tid whose exit the loop already took, want 0 and 0",
			killed, p.survivorsUnconfirmed)
	}
}

// Finding no survivor is a claim too. A cleanup that never got to ask the
// kernel which tracees remain (here its deadline has already passed) cannot
// make it, so it records the coverage gap instead of reporting a clean exit.
func TestKillSurvivorsThatCouldNotLookRecordsAGap(t *testing.T) {
	p := &ptraceContext{parentPid: 1 << 22, processes: map[int]*ProcessInfo{}}
	if killed := p.killSurvivors(time.Now().Add(-time.Second)); killed != 0 || p.survivorsUnconfirmed != 1 {
		t.Errorf("killed=%d unconfirmed=%d after a cleanup that never listed the tracees, want 0 and 1",
			killed, p.survivorsUnconfirmed)
	}
}

// fakeProc writes a process table under a temp dir and points traceesOf at
// it. Each entry is a path under the root and its content; content "/" makes
// a directory where a file is read, so reading it fails with EISDIR, an
// error that does not mean the process is gone.
func fakeProc(t *testing.T, entries map[string]string) {
	t.Helper()
	root := t.TempDir()
	for path, content := range entries {
		full := filepath.Join(root, path)
		if content == "/" {
			if err := os.MkdirAll(full, 0o750); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	prev := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = prev })
}

// The walk may skip a process only when it is gone. Any other failure to
// read the table (permissions, a resource limit) leaves a tracee that could
// be in the part not read, so the walk fails and the cleanup records the
// gap instead of settling on "none left".
func TestTraceesOfFailsOnATableItCannotRead(t *testing.T) {
	runtime.LockOSThread() // killSurvivors asks for this thread's tracees
	defer runtime.UnlockOSThread()
	tracer := unix.Gettid()
	traced := fmt.Sprintf("Name:\tx\nTracerPid:\t%d\n", tracer)
	// Ids above PID_MAX_LIMIT (1<<22): a kill that reaches one signals nobody.
	ok := map[string]string{
		"8388610/status": traced, "8388610/task/8388610/status": traced, "8388610/task/8388612/status": traced,
		"8388611/status": "Name:\ty\nTracerPid:\t0\n", "8388611/task/8388611/status": "TracerPid:\t0\n",
		"8388613/task/8388613/status": traced, // its status is gone: it exited mid-walk
		"8388614/status":              traced, // it exited after its status was read
	}
	fakeProc(t, ok)
	got, err := traceesOf(tracer)
	if err != nil || len(got) != 2 || got[0]+got[1] != 8388610+8388612 {
		t.Fatalf("traceesOf = %v, %v; want tids 8388610 and 8388612, no error", got, err)
	}
	for name, broken := range map[string]map[string]string{
		"process status": {"8388620/status": "/"},
		"task list":      {"8388620/status": traced, "8388620/task": "not a directory"},
		"thread status":  {"8388620/status": traced, "8388620/task/8388621/status": "/"},
	} {
		// Inline, not t.Run: a subtest runs on another goroutine, off the
		// thread whose tid the table names.
		entries := map[string]string{}
		for k, v := range ok {
			entries[k] = v
		}
		for k, v := range broken {
			entries[k] = v
		}
		fakeProc(t, entries)
		if got, err := traceesOf(tracer); err == nil {
			t.Errorf("traceesOf = %v with no error, though the %s could not be read", got, name)
		}
		p := &ptraceContext{parentPid: 1 << 22, processes: map[int]*ProcessInfo{}}
		if p.killSurvivors(time.Now().Add(time.Second)); p.survivorsUnconfirmed != 1 {
			t.Errorf("survivorsUnconfirmed = %d after a walk that could not read the %s, want 1", p.survivorsUnconfirmed, name)
		}
	}
}
