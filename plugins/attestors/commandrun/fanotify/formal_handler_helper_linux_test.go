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

package fanotify

import (
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The hand-written half of formal_handler_leangen_linux_test.go: it turns
// each model event (formal/fanotify-trace, Handler.lean) into a real one and
// drives the real handleEvent. It is trusted and unverified, so it checks
// every concretization it makes (see realize) and keeps to what the
// contract observes: the responses written to the group fd, whether the file
// was hashed, and how long the call took.

type formalEv struct {
	kind     string // perm, closeWrite, overflow, other
	fdOk     bool
	self     bool
	gate     string // member, unset, foreign, gone
	skip     bool
	inWs     bool
	fileType string // regular, fifo
	hash     string // ok, err, slow
	capFull  bool
}

type formalHandlerCase struct {
	name        string
	ev          formalEv
	wantAnswers int
	mayRead     bool
}

// formalBudget is the HandlerBudget every case runs with: a hash=slow case
// waits it out once. formalSlack is what FAN-3 allows on top for the metadata
// calls (H1, a local tmpfs here) and a loaded CI runner.
const (
	formalBudget = 50 * time.Millisecond
	formalSlack  = 5 * time.Second
)

// formalPids are the openers a case can name: a child in this test's process
// group (the build's, for gate=member), the pgid of another group (gate=
// foreign), and a pid that has exited and been reaped (gate=gone).
type formalPids struct {
	member, foreignPgid, gone int
}

func startFormalPids(t *testing.T) formalPids {
	t.Helper()
	member := exec.Command("sleep", "600")
	if err := startArmed(member); err != nil {
		t.Fatalf("start member child: %v", err)
	}
	foreign := exec.Command("sleep", "600")
	foreign.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(foreign); err != nil {
		t.Fatalf("start foreign child: %v", err)
	}
	t.Cleanup(func() {
		for _, c := range []*exec.Cmd{member, foreign} {
			_ = c.Process.Kill()
			_ = c.Wait()
		}
	})
	gone := exec.Command("true")
	if err := runArmed(gone); err != nil {
		t.Fatalf("run exited child: %v", err)
	}
	p := formalPids{member: member.Process.Pid, foreignPgid: foreign.Process.Pid, gone: gone.Process.Pid}
	// The concretizations the gate cases rest on.
	if g, err := unix.Getpgid(p.member); err != nil || g != unix.Getpgrp() {
		t.Fatalf("member child pgid %d (%v), want this test's %d", g, err, unix.Getpgrp())
	}
	if g, err := unix.Getpgid(p.foreignPgid); err != nil || g != p.foreignPgid {
		t.Fatalf("foreign child pgid %d (%v), want its own %d", g, err, p.foreignPgid)
	}
	if _, err := unix.Getpgid(p.gone); !errors.Is(err, unix.ESRCH) {
		t.Fatalf("exited child %d: getpgid err %v, want ESRCH", p.gone, err)
	}
	return p
}

func runFormalHandler(t *testing.T, cases []formalHandlerCase) {
	pids := startFormalPids(t)
	stuck := make(chan struct{}) // a hash=slow hash blocks until the test ends
	t.Cleanup(func() { close(stuck) })
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			runFormalHandlerCase(t, tc, pids, stuck)
		})
	}
}

func runFormalHandlerCase(t *testing.T, tc formalHandlerCase, pids formalPids, stuck chan struct{}) {
	e := tc.ev
	ws, outside := t.TempDir(), t.TempDir()
	dir := ws
	if !e.inWs {
		dir = outside
	}

	// The group fd is a pipe: respond writes its 8-byte responses there.
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		t.Fatal(err)
	}
	// A handleEvent that never returns may still write to the pipe, so the
	// pipe is closed only once it has returned.
	returned := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-returned:
			_ = unix.Close(p[0])
			_ = unix.Close(p[1])
		default:
		}
	})

	var hashed, answeredBeforeHash atomic.Bool
	h := newCloseWriteHandler(t, ws)
	h.fd = p[1]
	h.HandlerBudget = formalBudget
	h.hashFn = func(fd int) ([32]byte, int64, error) {
		hashed.Store(true)
		// FAN-1: the answer is the last step, so nothing is on the pipe yet.
		if pending := []unix.PollFd{{Fd: int32(p[0]), Events: unix.POLLIN}}; func() bool { //nolint:gosec // G115: an fd
			n, err := unix.Poll(pending, 0)
			return err == nil && n > 0 && pending[0].Revents&unix.POLLIN != 0
		}() {
			answeredBeforeHash.Store(true)
		}
		switch e.hash {
		case "err":
			return [32]byte{}, 0, errors.New("formal: read error")
		case "slow":
			<-stuck
			return [32]byte{}, 0, errors.New("formal: released at test end")
		}
		return hashFD(fd)
	}
	if e.skip {
		h.SkipHash = func(string) bool { return true }
	}
	if e.capFull {
		h.MaxDigests = 1
		h.digests[filepath.Join(outside, "already-held")] = [32]byte{1}
	}
	switch e.gate {
	case "member", "gone":
		h.SetBuildPgid(unix.Getpgrp())
		if e.gate == "member" && h.buildLeader.Load() == nil {
			if !pidfdOpenWorks() {
				t.Skip(skipWithoutPidfdMsg)
			}
			t.Fatalf("no pidfd for this test's group leader %d: gate=member cannot be built here", unix.Getpgrp())
		}
	case "leaderRejected":
		// The build's pgid with no pidfd held for its leader: the gate
		// fails closed. (A reaped leader takes the same branch.)
		h.pidfdOpen = func(int, int) (int, error) { return -1, unix.ENOSYS }
		h.SetBuildPgid(unix.Getpgrp())
	case "foreign":
		h.SetBuildPgid(pids.foreignPgid)
	case "lineage":
		// The sender is outside the build's group and of its lineage: the
		// lineage read alone admits it (a setsid build child, #16395).
		if !pidfdOpenWorks() {
			t.Skip(skipWithoutPidfdMsg)
		}
		h.SetBuildPgid(pids.foreignPgid)
		h.SetBuildLineage(func(int) (bool, error) { return true, nil })
	case "notLineage":
		// The sender is in the build's group and not of its lineage: foreign,
		// the dispute counted.
		if !pidfdOpenWorks() {
			t.Skip(skipWithoutPidfdMsg)
		}
		h.SetBuildPgid(unix.Getpgrp())
		h.SetBuildLineage(func(int) (bool, error) { return false, nil })
	}

	meta := unix.FanotifyEventMetadata{Fd: -1}
	switch e.kind {
	case "perm":
		meta.Mask = unix.FAN_OPEN_PERM
	case "closeWrite":
		meta.Mask = unix.FAN_CLOSE_WRITE
	case "overflow":
		meta.Mask = unix.FAN_Q_OVERFLOW
	case "other":
		meta.Mask = unix.FAN_ACCESS
	default:
		t.Fatalf("unknown kind %q", e.kind)
	}
	switch {
	case e.self:
		meta.Pid = int32(os.Getpid())
	case e.gate == "gone":
		meta.Pid = int32(pids.gone)
	default:
		meta.Pid = int32(pids.member)
	}
	if e.fdOk && e.kind != "overflow" {
		meta.Fd = int32(openFormalFile(t, dir, e.fileType))
	}

	// FAN-4: cilock's own open takes no lock. Held here, any lock on that
	// path blocks handleEvent past the limit below. A close-write in its name
	// marks the file written (digestMu), and nothing waits on a notification.
	if e.self && e.kind != "closeWrite" {
		h.digestMu.Lock()
		h.ignoreMu.Lock()
		defer h.digestMu.Unlock()
		defer h.ignoreMu.Unlock()
	}
	limit := formalBudget + formalSlack
	start := time.Now()
	go func() {
		h.handleEvent(&meta, h.seq.Add(1))
		close(returned)
	}()
	select {
	case <-returned:
	case <-time.After(limit):
		// FAN-3 on its own clock: a regressed deadline must fail this case,
		// not hold the test until the stuck hash is released at the end.
		t.Fatalf("FAN-3/FAN-4: handleEvent did not return within %v (self=%v hash=%s)", limit, e.self, e.hash)
	}
	elapsed := time.Since(start)
	if answeredBeforeHash.Load() {
		t.Errorf("FAN-1: the handler answered before it hashed: the answer must be its last step")
	}

	answers, strays := readFormalResponses(t, p[0], meta.Fd)
	if answers != tc.wantAnswers {
		t.Errorf("FAN-1/FAN-2: %d responses named the event's fd %d, want %d", answers, meta.Fd, tc.wantAnswers)
	}
	if strays != 0 {
		t.Errorf("FAN-2: %d responses named an fd that is not the event's", strays)
	}
	if hashed.Load() && !tc.mayRead {
		t.Errorf("FAN-5: the handler read a file it must not (self=%v gate=%s file=%s)", e.self, e.gate, e.fileType)
	}
	if elapsed > limit {
		t.Errorf("FAN-3: handleEvent took %v, more than the budget plus slack (%v)", elapsed, limit)
	}
}

// openFormalFile opens a regular file or a FIFO in dir, as the kernel would
// hand the handler an fd for one, and checks it is what the case names.
func openFormalFile(t *testing.T, dir, fileType string) int {
	t.Helper()
	path := filepath.Join(dir, "f")
	var fd int
	var err error
	switch fileType {
	case "regular":
		if err = os.WriteFile(path, []byte("formal content"), 0o644); err != nil {
			t.Fatal(err)
		}
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	case "fifo":
		if err = unix.Mkfifo(path, 0o644); err != nil {
			t.Fatal(err)
		}
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	default:
		t.Fatalf("unknown file type %q", fileType)
	}
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatal(err)
	}
	if isReg := st.Mode&unix.S_IFMT == unix.S_IFREG; isReg != (fileType == "regular") {
		t.Fatalf("opened %s: regular=%v, case wants %s", path, isReg, fileType)
	}
	return fd
}

// readFormalResponses drains the responses written to the pipe. answers
// counts the ones naming fd (fd ≥ 0); strays counts the ones naming another
// fd ≥ 0. A response naming a negative fd answers nothing (K2).
func readFormalResponses(t *testing.T, r int, fd int32) (answers, strays int) {
	t.Helper()
	buf := make([]byte, 8*16)
	n, err := unix.Read(r, buf)
	if errors.Is(err, unix.EAGAIN) {
		return 0, 0 // nothing was written
	}
	if err != nil {
		t.Fatal(err)
	}
	if n%8 != 0 {
		t.Fatalf("short response: %d bytes", n)
	}
	for i := 0; i+8 <= n; i += 8 {
		got := int32(binary.LittleEndian.Uint32(buf[i:]))
		if resp := binary.LittleEndian.Uint32(buf[i+4:]); resp != unix.FAN_ALLOW {
			t.Errorf("response %#x for fd %d, want FAN_ALLOW", resp, got)
		}
		switch {
		case got < 0:
		case got == fd:
			answers++
		default:
			strays++
		}
	}
	return answers, strays
}
