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
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/fanotify"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
)

// A build's compiler writes its output and exits; under load fanotify reads
// the close-write after the exit, when getpgid can no longer say whose it
// was (forge, c-make on 6.8: 658 of 658 such closers were gcc processes in
// the traced tree). These tests hold every close-write in the handler
// (fanotify.CloseWriteDelay) so the writer has always exited first, and run a
// real traced build under each tracer:
//
//   - the exited writer is of the build's fork lineage, so its output is a
//     product (unresolved: hashed at attestation);
//   - a writer outside the build that enters its mount namespace and exits
//     is not, and is counted unread in the coverage gap (the record can only
//     show a closer to be the build's, never that it was outside it);
//   - a pid the build's writer held, handed to a foreign writer of the same
//     file, makes the close not the build's, and counted the same way;
//   - a build task that lost its lineage mark is counted the same way;
//   - a build in a child pid namespace is attributed by its pids in cilock's;
//   - with no close record (ptrace, or fentry/__fput not loaded) every
//     exited closer is foreign and the coverage names the gap.

// tracedBuild is one traced run of script (sh -c) in ws, with during run once
// the build has written out.o and given its pid; the build then exits.
func tracedBuild(t *testing.T, ws, script string, during func(buildPid int)) *CommandRun {
	t.Helper()
	t.Setenv(EnvVarFanotify, "1")
	prevDelay := fanotify.CloseWriteDelay
	fanotify.CloseWriteDelay = 300 * time.Millisecond
	t.Cleanup(func() { fanotify.CloseWriteDelay = prevDelay })
	// Root is not enough: a container runner can be uid 0 without
	// CAP_SYS_ADMIN, where fanotify_init is refused.
	if err := fanotify.Probe(ws); err != nil {
		t.Skipf("fanotify unavailable: %v", err)
	}
	// The run marks whole filesystems; on a shared host as root it is
	// refused (#11877), so the test skips there instead of failing.
	hosttracing.SkipUnlessIsolated(t)
	if err := os.Chmod(ws, 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
		t.Fatal(err)
	}
	done, stop := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = os.WriteFile(filepath.Join(ws, "go"), nil, 0o600) }()
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-stop:
				return
			default:
			}
			b, err := os.ReadFile(filepath.Join(ws, "pid"))
			_, oerr := os.Stat(filepath.Join(ws, "out.o"))
			if pid, perr := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && perr == nil && oerr == nil {
				during(pid)
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Error("the build never wrote out.o and its pid")
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	actx, err := attestation.NewContext("exited-closer",
		[]attestation.Attestor{},
		attestation.WithContext(ctx),
		attestation.WithWorkingDir(ws),
		attestation.WithHashes(defaultHashes()),
		attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
	)
	if err != nil {
		t.Fatal(err)
	}
	rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
	err = rc.Attest(actx)
	if err != nil {
		// The watcher must not outlive the test: a t.Error from it after
		// the test ends panics the whole package binary.
		close(stop)
	}
	<-done
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	return rc
}

// The build records its pid, has a short-lived child record its own pid and
// write out.o, notes that the child is gone, and waits for the test to let it
// finish.
const exitedWriterScript = `echo $$ > pid; sh -c 'echo $$ > cpid; echo built > out.o'; : > child-gone; while [ ! -e go ]; do sleep 0.05; done`

func exitedCloserModes(t *testing.T) []string {
	t.Helper()
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("fanotify and ptrace need root")
	}
	return []string{traceModeNamePtrace, "ebpf"}
}

// useTraceMode selects the tracer for one subtest; eBPF goes through the
// kernel probe, which skips the subtest where it cannot load.
func useTraceMode(t *testing.T, mode string) {
	t.Helper()
	if mode == "ebpf" {
		t.Setenv(EnvVarTraceMode, "ebpf")
		skipIfNoEBPFCaps(t)
		return
	}
	t.Setenv(EnvVarTraceMode, mode)
}

// waitFile waits for path to exist.
func waitFile(t *testing.T, path string) bool {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%s never appeared", path)
	return false
}

func readInt(t *testing.T, path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Error(err)
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Error(err)
	}
	return n
}

// startForeignWriter starts, before the trace, a writer outside the build's
// fork lineage: anything this test process forked during the trace would be
// cilock's child, which the tracer takes as the build. It detaches (setsid;
// its parent exits and init adopts it) and waits for triggerForeignWriter to
// write "<pid to take or 0> <build pid>". Then it sets the pid allocator so
// its next fork takes that pid (when not 0), enters the build's mount
// namespace (where the marks are) in that fork, appends to target, records
// the pid it ran as, and exits. Only builtins run between the allocator write
// and the fork. pid and done are written to a temp name and renamed, so a
// reader that sees the file never reads it half written.
func startForeignWriter(t *testing.T, ctl, target string) int {
	t.Helper()
	return startForeign(t, ctl,
		`if [ "$want" -gt 0 ]; then echo $((want - 1)) > /proc/sys/kernel/ns_last_pid; fi; `,
		`/bin/sh -c 'echo $$ > `+ctl+`/ran-as; echo foreign >> `+target+`'`)
}

// startForeign is startForeignWriter with the step before the fork (pre,
// shell text that may read $want) and the command run in the build's mount
// namespace (run, which records the number it ran as in ctl/ran-as) given.
func startForeign(t *testing.T, ctl, pre, run string) int {
	t.Helper()
	loop := `echo $$ > ` + ctl + `/pid.tmp; mv ` + ctl + `/pid.tmp ` + ctl + `/pid; ` +
		`while [ ! -s ` + ctl + `/trigger ]; do sleep 0.02; done; ` +
		`read want build < ` + ctl + `/trigger; ` + pre +
		`nsenter -t "$build" -m -- ` + run + `; ` +
		`echo $? > ` + ctl + `/done.tmp; mv ` + ctl + `/done.tmp ` + ctl + `/done`
	cmd := exec.Command("/bin/sh", "-c", "setsid /bin/sh -c \"$0\" </dev/null >/dev/null 2>&1 &", loop)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("start foreign writer: %v: %s", err, out)
	}
	if !waitFile(t, filepath.Join(ctl, "pid")) {
		return 0
	}
	pid := readInt(t, filepath.Join(ctl, "pid"))
	if pid <= 0 {
		t.Fatalf("foreign writer recorded pid %d", pid) // kill(0) would hit our own group
	}
	// Hold a pidfd from now on, so the stop below can never signal a
	// process that reused the pid after the writer exited.
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		pidfd = -1 // before 5.3: signal by pid
	}
	// Registered after the caller's TempDir, so it runs before ctl is
	// removed: kill the writer and wait for it to be gone.
	t.Cleanup(func() { stopForeignWriter(t, pid, pidfd) })
	return pid
}

// stopForeignWriter kills the detached writer (a no-op once it has run) and
// waits for it to exit. It is init's child, not ours, so it cannot be waited
// for; the pidfd turns readable on exit, and without one /proc is polled.
func stopForeignWriter(t *testing.T, pid, pidfd int) {
	if pidfd >= 0 {
		defer unix.Close(pidfd)
		_ = unix.PidfdSendSignal(pidfd, unix.SIGKILL, nil, 0)
		if err := pollReadable(pidfd, time.Now().Add(10*time.Second), unix.Poll); err != nil {
			t.Errorf("foreign writer %d did not exit after SIGKILL: %v", pid, err)
		}
		return
	}
	_ = unix.Kill(pid, unix.SIGKILL)
	deadline := time.Now().Add(10 * time.Second)
	for processRuns(pid) {
		if time.Now().After(deadline) {
			t.Errorf("foreign writer %d did not exit after SIGKILL", pid)
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pollReadable waits until fd is readable or the deadline passes. The Go
// runtime's preemption signal interrupts a blocking poll with EINTR, which is
// not a verdict on the fd; the wait resumes with the time that is left.
func pollReadable(fd int, deadline time.Time, poll func([]unix.PollFd, int) (int, error)) error {
	for {
		left := time.Until(deadline)
		if left <= 0 {
			return errors.New("poll timed out")
		}
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		n, err := poll(fds, int(left/time.Millisecond)+1)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return errors.New("poll timed out")
		}
		return nil
	}
}

func TestPollReadableResumesAfterEINTR(t *testing.T) {
	t.Parallel()
	calls := 0
	poll := func(fds []unix.PollFd, timeout int) (int, error) {
		calls++
		if calls == 1 {
			return -1, unix.EINTR
		}
		if timeout <= 0 {
			t.Fatalf("poll resumed with timeout %d", timeout)
		}
		return 1, nil
	}
	if err := pollReadable(3, time.Now().Add(time.Second), poll); err != nil {
		t.Fatalf("pollReadable: %v", err)
	}
	if calls != 2 {
		t.Fatalf("poll called %d times, want 2", calls)
	}
	stuck := func([]unix.PollFd, int) (int, error) { return -1, unix.EINTR }
	if err := pollReadable(3, time.Now().Add(20*time.Millisecond), stuck); err == nil {
		t.Fatal("a poll that is only ever interrupted must still time out")
	}
	if err := pollReadable(3, time.Now().Add(time.Second), func([]unix.PollFd, int) (int, error) { return 0, nil }); err == nil {
		t.Fatal("a poll that returns nothing ready must report the timeout")
	}
}

// triggerForeignWriter runs the foreign writer and returns the pid it ran as.
func triggerForeignWriter(t *testing.T, ctl string, want, buildPid int) int {
	tmp := filepath.Join(ctl, "trigger.tmp")
	if err := os.WriteFile(tmp, []byte(strconv.Itoa(want)+" "+strconv.Itoa(buildPid)+"\n"), 0o600); err != nil {
		t.Error(err)
		return 0
	}
	if err := os.Rename(tmp, filepath.Join(ctl, "trigger")); err != nil {
		t.Error(err)
		return 0
	}
	if !waitFile(t, filepath.Join(ctl, "done")) {
		return 0
	}
	if rc := readInt(t, filepath.Join(ctl, "done")); rc != 0 {
		t.Errorf("foreign writer exited %d", rc)
	}
	return readInt(t, filepath.Join(ctl, "ran-as"))
}

// TestForeignWriterDoesNotOutliveItsTest: the writer is detached, so nothing
// reaps it when its test ends. A test that skips or fails before triggering
// it (fanotify.Probe refusing, say) must still stop it, or it polls a
// control directory TempDir cleanup has already removed, forever.
func TestForeignWriterDoesNotOutliveItsTest(t *testing.T) {
	var pid int
	// The subtest ends before the trigger, as an e2e test does when
	// fanotify.Probe refuses. It returns rather than skips: the kernel
	// matrix counts every skip as a finding, and what matters here is
	// only that the test ended and its cleanup ran.
	t.Run("ends before the trigger", func(t *testing.T) {
		ctl := t.TempDir()
		pid = startForeignWriter(t, ctl, filepath.Join(ctl, "target"))
	})
	if pid <= 0 {
		t.Fatal("foreign writer recorded no pid")
	}
	deadline := time.Now().Add(5 * time.Second)
	for processRuns(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("foreign writer %d still running 5s after its test ended", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// processRuns reports whether pid is a live (not zombie) process.
func processRuns(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	i := strings.LastIndexByte(string(b), ')')
	return i < 0 || i+2 >= len(b) || b[i+2] != 'Z'
}

func gapCount(rc *CommandRun, kind string) uint64 {
	if rc.Summary == nil || rc.Summary.Coverage == nil {
		return 0
	}
	for _, g := range rc.Summary.Coverage.Gaps {
		if g.Kind == kind {
			return g.Count
		}
	}
	return 0
}

// assertNoRecordFallback checks the behaviour without a close record (eBPF
// without fentry/__fput): no exited closer attributed, out.o no product, the
// gap named and counted.
func assertNoRecordFallback(t *testing.T, rc *CommandRun, out string) {
	t.Helper()
	ex := rc.fanotifyExited
	if ex.off != closerRecordAbsent {
		t.Fatalf("attribution off %q, want %q", ex.off, closerRecordAbsent)
	}
	if ex.attributed != 0 || !slices.Contains(ex.foreignPaths, out) {
		t.Fatalf("attributed %d, foreign %v: with no close record nothing is the build's", ex.attributed, ex.foreignPaths)
	}
	if rc.fanotifyUnresolvedProducts[out] {
		t.Fatal("out.o became a product with no record of its closer")
	}
	if n := gapCount(rc, GapFanotifyClosersUnattributed); n == 0 || n != ex.foreign {
		t.Fatalf("gap %s count %d, want %d", GapFanotifyClosersUnattributed, n, ex.foreign)
	}
}

func TestExitedWriterOfTheBuildKeepsItsProduct(t *testing.T) {
	for _, mode := range exitedCloserModes(t) {
		t.Run(mode, func(t *testing.T) {
			useTraceMode(t, mode)
			ws, ctl := t.TempDir(), t.TempDir()
			out, foreign := filepath.Join(ws, "out.o"), filepath.Join(ws, "foreign.o")
			startForeignWriter(t, ctl, foreign)
			rc := tracedBuild(t, ws, exitedWriterScript, func(pid int) {
				triggerForeignWriter(t, ctl, 0, pid)
			})
			// Both tracers keep a close record: eBPF's from __fput, ptrace's
			// from the files each tracee held to write (ptraceCloseRecord).
			ex := rc.fanotifyExited
			if slices.Contains(ex.foreignPaths, out) || ex.attributed == 0 {
				t.Fatalf("out.o not attributed (attributed %d, foreign %v, pids %v)", ex.attributed, ex.foreignPaths, ex.foreignPids)
			}
			if !rc.fanotifyUnresolvedProducts[out] {
				t.Fatalf("out.o is not an unresolved product (%v)", rc.fanotifyUnresolvedProducts)
			}
			if !slices.Contains(ex.foreignPaths, foreign) || rc.fanotifyUnresolvedProducts[foreign] {
				t.Fatalf("foreign.o (foreign %v) became the build's", ex.foreignPaths)
			}
			// The foreign writer's close carries no lineage mark, which is
			// no proof it was outside the build: unread, and in the gap.
			if ex.off != closerRecordUnread || ex.unread != ex.foreign {
				t.Fatalf("off %q unread %d foreign %d: every close not the build's is unread", ex.off, ex.unread, ex.foreign)
			}
			if n := gapCount(rc, GapFanotifyClosersUnattributed); n != ex.foreign {
				t.Fatalf("gap %s = %d, want the %d not the build's", GapFanotifyClosersUnattributed, n, ex.foreign)
			}
		})
	}
}

// The build's writer exits; a foreign writer is handed its exact pid (the
// allocator set back below it) and appends to the same file. Both closes
// carry one pid on one file: the record holds both a build closer and
// another, so neither is the build's. However a pid number comes round (a
// wrap, a nearly full pid space, clone3 set_tid), this is what it looks like
// to the record, so one honest reuse covers the class. Under ptrace the
// record names only the build's closers, and it is the fence that refuses the
// foreign close: it was queued after the tracer freed the number
// (ptraceCloseRecord.NumberHeld).
func TestExitedWriterWhosePidAForeignWriterReusesIsForeign(t *testing.T) {
	for _, mode := range exitedCloserModes(t) {
		t.Run(mode, func(t *testing.T) {
			useTraceMode(t, mode)
			if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); err != nil {
				t.Skip("no ns_last_pid to hand out a chosen pid (CONFIG_CHECKPOINT_RESTORE off)")
			}
			ws, ctl := t.TempDir(), t.TempDir()
			out := filepath.Join(ws, "out.o")
			startForeignWriter(t, ctl, out)
			var cpid, ranAs int
			rc := tracedBuild(t, ws, exitedWriterScript, func(pid int) {
				if !waitFile(t, filepath.Join(ws, "child-gone")) {
					return
				}
				cpid = readInt(t, filepath.Join(ws, "cpid"))
				ranAs = triggerForeignWriter(t, ctl, cpid, pid)
			})
			if ranAs != cpid {
				t.Skipf("the foreign writer ran as %d, not the build writer's %d: another fork took the number", ranAs, cpid)
			}
			ex := rc.fanotifyExited
			if ex.off != closerRecordUnread || ex.unread == 0 {
				t.Fatalf("off %q unread %d: the reused pid's close is not the build's and must be in the gap", ex.off, ex.unread)
			}
			if !slices.Contains(ex.foreignPaths, out) || rc.fanotifyUnresolvedProducts[out] {
				t.Fatalf("out.o attributed (foreign %v, pids %v): pid %d had a foreign owner on the same file", ex.foreignPaths, ex.foreignPids, cpid)
			}
			for i, p := range ex.foreignPaths {
				if p == out && ex.foreignPids[i] != cpid {
					t.Errorf("out.o foreign close by %d, want %d", ex.foreignPids[i], cpid)
				}
			}
		})
	}
}

// The close record knows a closer is the build's only by the lineage mark in
// its task storage, made at fork. A build task whose storage the fork could
// not allocate (or a lookup could not read) carries no mark, and the record
// cannot tell it from a closer outside the build: its close must be counted
// unread, in the coverage gap, never decided foreign without one. Staged by
// deleting the build child's storage, from userspace through its pidfd,
// before it writes.
func TestExitedWriterWithoutItsLineageMarkIsUnread(t *testing.T) {
	_ = exitedCloserModes(t)
	useTraceMode(t, "ebpf")
	ws := t.TempDir()
	out := filepath.Join(ws, "out.o")
	script := `echo $$ > pid; sh -c 'echo $$ > cpid; while [ ! -e forgot ]; do sleep 0.02; done; echo built > out.o'; : > child-gone; while [ ! -e go ]; do sleep 0.05; done`
	stop, done := make(chan struct{}), make(chan struct{})
	var forgetErr error
	go func() {
		defer close(done)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case <-stop:
				forgetErr = errors.New("the build never recorded its child's pid")
				return
			default:
			}
			if b, err := os.ReadFile(filepath.Join(ws, "cpid")); err == nil {
				if cpid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && cpid > 0 {
					forgetErr = forgetLineage(cpid)
					_ = os.WriteFile(filepath.Join(ws, "forgot"), nil, 0o600)
					return
				}
			}
			time.Sleep(10 * time.Millisecond)
		}
		forgetErr = errors.New("timed out waiting for the child's pid")
		_ = os.WriteFile(filepath.Join(ws, "forgot"), nil, 0o600)
	}()
	rc := tracedBuild(t, ws, script, func(int) {})
	close(stop)
	<-done
	if forgetErr != nil {
		t.Fatalf("staging the lost mark: %v", forgetErr)
	}
	ex := rc.fanotifyExited
	// cpid's own record (written before the mark went) may be the build's;
	// out.o, closed after, must not be, and must be in the gap.
	if rc.fanotifyUnresolvedProducts[out] || !slices.Contains(ex.foreignPaths, out) {
		t.Fatalf("out.o attributed (foreign %v) with no lineage mark on its closer", ex.foreignPaths)
	}
	if ex.unread != ex.foreign || ex.off != closerRecordUnread {
		t.Fatalf("unread %d of %d not the build's, off %q: out.o's close was decided foreign without proof, outside the gap", ex.unread, ex.foreign, ex.off)
	}
	if n := gapCount(rc, GapFanotifyClosersUnattributed); n != ex.unread {
		t.Fatalf("gap %s = %d, want the %d unread", GapFanotifyClosersUnattributed, n, ex.unread)
	}
}

// forgetLineage deletes pid's task storage in the newest loaded task_storage
// map (the tracer's), as a fork that could not allocate it would leave it.
func forgetLineage(pid int) error {
	var m *cebpf.Map
	for id := cebpf.MapID(0); ; {
		next, err := cebpf.MapGetNextID(id)
		if err != nil {
			break
		}
		id = next
		c, err := cebpf.NewMapFromID(id)
		if err != nil {
			continue
		}
		info, err := c.Info()
		if err != nil || c.Type() != cebpf.TaskStorage || info.Name != "task_storage" {
			_ = c.Close()
			continue
		}
		if m != nil {
			_ = m.Close()
		}
		m = c
	}
	if m == nil {
		return errors.New("no task_storage map loaded")
	}
	defer m.Close()
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return err
	}
	defer unix.Close(pidfd)
	return m.Delete(int32(pidfd)) //nolint:gosec // an fd fits int32
}

// A build that makes its own pid namespace: its tasks' numbers there are not
// the ones fanotify reports, which are cilock's.
func TestExitedWriterInAChildPidNamespaceIsAttributed(t *testing.T) {
	for _, mode := range exitedCloserModes(t) {
		t.Run(mode, func(t *testing.T) {
			useTraceMode(t, mode)
			if _, err := exec.LookPath("unshare"); err != nil {
				t.Skip("no unshare")
			}
			// unshare -p needs CAP_SYS_ADMIN, which a traced build under a
			// root tracer no longer has unless the operator keeps it.
			t.Setenv(traceeUserEnv, traceeUserInherit)
			ws := t.TempDir()
			out := filepath.Join(ws, "out.o")
			script := `echo $$ > pid; unshare -p -f sh -c 'echo built > out.o'; while [ ! -e go ]; do sleep 0.05; done`
			rc := tracedBuild(t, ws, script, func(int) {})
			ex := rc.fanotifyExited
			if ex.off != "" {
				t.Fatalf("attribution off: %s", ex.off)
			}
			if slices.Contains(ex.foreignPaths, out) || ex.attributed == 0 || !rc.fanotifyUnresolvedProducts[out] {
				t.Fatalf("out.o not attributed (attributed %d, foreign %v, pids %v)", ex.attributed, ex.foreignPaths, ex.foreignPids)
			}
		})
	}
}

// Without fentry/__fput (a kernel that will not attach it, or no BTF; staged
// here by not loading it) the eBPF tracer has no close record either: every
// exited closer is foreign and the coverage says why, never the old ledger.
func TestExitedWriterWithoutTheCloseHookIsForeign(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("fanotify needs root")
	}
	useTraceMode(t, "ebpf")
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", "fentry___fput")
	ws := t.TempDir()
	out := filepath.Join(ws, "out.o")
	rc := tracedBuild(t, ws, exitedWriterScript, func(int) {})
	assertNoRecordFallback(t, rc, out)
}
