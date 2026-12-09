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

// Rootless buildah under the ptrace tracer (#17182). buildah writes its user
// namespace's uid map with the set-uid helper newuidmap. A traced process
// cannot gain privilege at exec (the kernel ignores the set-uid bit when the
// tracer lacks CAP_SYS_PTRACE), so the helper ran unprivileged, the map write
// failed and the build died. The tracer now brokers that exec: it runs the
// verified helper itself and the task exits with its status. These drive the
// real tracer, and the attacks on an earlier design that detached the task
// at the exec instead.

package commandrun

import (
	"bufio"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"golang.org/x/sys/unix"
)

// subUIDStart returns the first subordinate uid /etc/subuid grants user.
func subUIDStart(t *testing.T, user string, uid int) (int, bool) {
	t.Helper()
	f, err := os.Open("/etc/subuid")
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		parts := strings.Split(strings.TrimSpace(s.Text()), ":")
		if len(parts) != 3 || (parts[0] != user && parts[0] != strconv.Itoa(uid)) {
			continue
		}
		start, err := strconv.Atoi(parts[1])
		count, err2 := strconv.Atoi(parts[2])
		if err == nil && err2 == nil && count > 0 {
			return start, true
		}
	}
	if err := s.Err(); err != nil {
		t.Fatalf("reading /etc/subuid: %v", err)
	}
	return 0, false
}

// usernsUnavailable is the script's exit status when no user namespace
// could be made: a host that refuses them says nothing about the tracer.
const usernsUnavailable = 98

// newuidmapScript maps uid 0 and one subordinate uid into a fresh user
// namespace through newuidmap. Two extents, one of them not the caller's own
// uid, is a write only CAP_SETUID permits, so it succeeds only when the
// helper's set-uid bit took effect. The namespace's process says it exists
// on a file the outer shell polls, for at most about ten seconds and only
// while that process lives: an unshare that fails ends the script with
// usernsUnavailable instead of a wait with no end.
func newuidmapScript(newuidmap, unshare, dir string, uid, sub int) string {
	ready := filepath.Join(dir, "ready")
	return strings.Join([]string{
		unshare + " -U sh -c 'echo ready; exec sleep 30' > " + ready + " &",
		"p=$!",
		"i=0",
		"while [ ! -s " + ready + " ]; do",
		"  kill -0 $p 2>/dev/null || exit " + strconv.Itoa(usernsUnavailable),
		"  i=$((i+1))",
		"  if [ $i -gt 200 ]; then kill $p; exit " + strconv.Itoa(usernsUnavailable) + "; fi",
		"  sleep 0.05",
		"done",
		newuidmap + " $p 0 " + strconv.Itoa(uid) + " 1 1 " + strconv.Itoa(sub) + " 1",
		"rc=$?",
		"kill $p",
		"wait $p",
		"exit $rc",
	}, "\n")
}

// trustedNewuidmap skips unless the broker can run here: an unprivileged
// tracer and a newuidmap the broker verifies. It returns that helper's path.
func trustedNewuidmap(t *testing.T) string {
	t.Helper()
	if nativeAuditArch == 0 {
		t.Skip("the broker is implemented for amd64 and arm64 only: on this architecture a helper's exec is traced, not brokered")
	}
	if tracerHoldsSysPtrace() {
		t.Skip("the tracer holds CAP_SYS_PTRACE: the kernel honours the set-uid bit and nothing is brokered")
	}
	if self, err := os.ReadFile("/proc/self/status"); err != nil || setIDBrokerPrivilegeRefusal(self) != "" {
		t.Skip("the tracer is root or holds capabilities: the broker refuses a task with its credentials")
	}
	f, path, _, why := openSetIDHelper("newuidmap")
	if why != "" {
		t.Skipf("no newuidmap the broker would run: %s", why)
	}
	_ = f.Close()
	if !kernelReportsSyscallInfo(t) {
		t.Skip("the kernel has no PTRACE_GET_SYSCALL_INFO (before 5.3): it cannot say which syscall ABI a task entered, so nothing is brokered")
	}
	return path
}

// kernelReportsSyscallInfo stops a child at its exec under ptrace and asks
// PTRACE_GET_SYSCALL_INFO about it. Linux 5.3 and later answer, with op 0 at
// a stop that is not a syscall's; an older kernel answers EIO.
func kernelReportsSyscallInfo(t *testing.T) bool {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command("/bin/true")
	cmd.SysProcAttr = &syscall.SysProcAttr{Ptrace: true}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a traced child here: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	var ws unix.WaitStatus
	if _, err := unix.Wait4(cmd.Process.Pid, &ws, 0, nil); err != nil || !ws.Stopped() {
		t.Fatalf("traced child did not stop at its exec: %v (status %v)", err, ws)
	}
	_, err := ptraceSyscallInfo(cmd.Process.Pid)
	if err != nil && !errors.Is(err, unix.EIO) {
		t.Fatalf("PTRACE_GET_SYSCALL_INFO on a stopped child: %v", err)
	}
	return err == nil
}

// runSetIDTraced runs argv under the ptrace fallback, bounded, and keeps
// the command's own exit status rather than failing on it.
func runSetIDTraced(t *testing.T, dir string, argv []string) *CommandRun {
	t.Helper()
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	ctx, cancel := context.WithTimeout(context.Background(), autoTracedDeadline)
	defer cancel()
	actx, err := attestation.NewContext("setid-broker",
		[]attestation.Attestor{},
		attestation.WithContext(ctx),
		attestation.WithWorkingDir(dir),
		attestation.WithHashes(defaultHashes()),
	)
	if err != nil {
		t.Fatalf("attestation ctx: %v", err)
	}
	rc := New(WithCommand(argv), WithTracing(true), WithSilent(true), WithIgnoreExitCode(true))
	err = rc.Attest(actx)
	if ctx.Err() != nil {
		t.Fatalf("traced %q did not finish within %s: %v", argv, autoTracedDeadline, err)
	}
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	return rc
}

// brokeredRecords returns the records the broker filed.
func brokeredRecords(rc *CommandRun) []*ProcessInfo {
	var out []*ProcessInfo
	for i := range rc.Processes {
		for _, ev := range rc.Processes[i].SyscallEvents {
			if ev.Syscall == "execve" && strings.HasPrefix(ev.Detail, setIDHelperBrokered) {
				out = append(out, &rc.Processes[i])
				break
			}
		}
	}
	return out
}

// assertBrokeredAreTheHelper checks every brokered record names the
// verified helper and carries its file's digest, never another program's.
func assertBrokeredAreTheHelper(t *testing.T, rc *CommandRun, helper string) []*ProcessInfo {
	t.Helper()
	want := fileSHA256(t, helper)
	recs := brokeredRecords(rc)
	for _, r := range recs {
		if r.Program != helper {
			t.Errorf("brokered record names %q, want %q", r.Program, helper)
		}
		if got := firstHex(r.ProgramDigest); got != want {
			t.Errorf("brokered record digest %s, want the helper's %s", got, want)
		}
	}
	if got := rc.ptraceSetIDBrokered; got != uint64(len(recs)) {
		t.Errorf("ptraceSetIDBrokered = %d, but %d records say brokered", got, len(recs))
	}
	return recs
}

func TestPtraceRunsSetIDUIDMapHelper(t *testing.T) {
	newuidmap := trustedNewuidmap(t)
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		t.Skip("no unshare on this host")
	}
	user := os.Getenv("USER")
	if user == "" {
		user = os.Getenv("LOGNAME")
	}
	sub, ok := subUIDStart(t, user, os.Getuid())
	if !ok {
		t.Skipf("no /etc/subuid range for %q (uid %d)", user, os.Getuid())
	}
	// Untraced first, bounded: a host whose kernel or security module
	// refuses the namespace or the map says nothing about the tracer.
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	untraced := exec.CommandContext(ctx, "/bin/sh", "-c", newuidmapScript(newuidmap, unshare, t.TempDir(), os.Getuid(), sub)) //nolint:gosec // test script
	untraced.WaitDelay = 5 * time.Second
	if out, err := untraced.CombinedOutput(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == usernsUnavailable {
			t.Skipf("no user namespace here even untraced: %s", out)
		}
		t.Skipf("newuidmap cannot map a subordinate uid here even untraced: %v: %s", err, out)
	}

	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	rc, err := runAutoTraced(t, t.TempDir(), []string{"/bin/sh", "-c", newuidmapScript(newuidmap, unshare, t.TempDir(), os.Getuid(), sub)})
	if err != nil {
		t.Fatalf("traced newuidmap must map the namespace as it does untraced: %v", err)
	}

	recs := assertBrokeredAreTheHelper(t, rc, newuidmap)
	if len(recs) != 1 {
		t.Fatalf("%d brokered records, want the one newuidmap exec", len(recs))
	}
	if !strings.Contains(recs[0].Cmdline, "newuidmap") || !strings.Contains(recs[0].Cmdline, strconv.Itoa(sub)) {
		t.Errorf("brokered cmdline = %q, want newuidmap's argv", recs[0].Cmdline)
	}
	if recs[0].ParentPID == 0 {
		t.Error("brokered record has no parent pid")
	}
	if recs[0].ExitCode != 0 {
		t.Errorf("brokered task exit %d, want the helper's 0", recs[0].ExitCode)
	}
	var gap bool
	for _, g := range rc.Summary.Coverage.Gaps {
		gap = gap || g.Kind == GapDescendantsUnobserved
	}
	if !gap || rc.Summary.Coverage.Complete {
		t.Errorf("a brokered helper must leave a %s gap; coverage %+v", GapDescendantsUnobserved, rc.Summary.Coverage)
	}
}

// escapeSource is execve(helper, valid argv, bad envp): the kernel faults
// on envp after the pathname. A tracer that let go of the task at the entry
// stop (the detach design) left it running here untraced. Whatever runs
// after the call leaves a marker and execs a probe, so the test can tell an
// escape from a traced continuation.
const escapeSource = `#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv) {
	char pid[16], uid[16];
	if (argc != 4) return 2;
	snprintf(pid, sizeof pid, "%d", (int)getpid());
	snprintf(uid, sizeof uid, "%d", (int)getuid());
	char *hargv[] = {"newuidmap", pid, "0", uid, "1", NULL};
	syscall(SYS_execve, argv[1], hargv, 8L);
	int fd = open(argv[2], O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd >= 0) {
		ssize_t w = write(fd, "escaped\n", 8);
		(void)w;
		close(fd);
	}
	char *pargv[] = {argv[3], NULL};
	execv(argv[3], pargv);
	return 42;
}
`

const probeSource = `int main(void) { return 0; }
`

// A helper exec whose own exec would fail must not release the task: the
// task never runs past the call outside the trace.
func TestSetIDBrokerFailedExecStaysTraced(t *testing.T) {
	helper := trustedNewuidmap(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "escape", escapeSource)
	probe := compileC(t, dir, "escape-probe", probeSource)
	marker := filepath.Join(dir, "marker")

	rc := runSetIDTraced(t, dir, []string{bin, helper, marker, probe})

	_, statErr := os.Stat(marker)
	escaped := statErr == nil
	if escaped && findProgram(rc, "escape-probe") == nil {
		t.Fatal("the task ran past its execve and exec'd a program the trace does not record: it escaped the tracer")
	}
	recs := assertBrokeredAreTheHelper(t, rc, helper)
	if len(recs) != 1 {
		t.Fatalf("%d brokered records, want 1 (the helper exec)", len(recs))
	}
	if escaped {
		t.Error("a brokered task ran past its execve; it must exit with the helper's status")
	}
	if recs[0].ExitCode == 42 {
		t.Error("the brokered task returned from its execve")
	}
}

// swapSource races a CLONE_VM (not CLONE_THREAD) peer that rewrites the
// exec pathname between the helper and the build's own program while the
// task calls execve. The tracer reads the name once; the kernel copies it
// later. Under the detach design the build's program could run untraced
// with the helper's digest on record.
const swapSource = `#define _GNU_SOURCE
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static char path[4096];
static const char *good, *evil;

static int flipper(void *arg) {
	(void)arg;
	for (long i = 0; i < 3000000; i++)
		strcpy(path, (i & 1) ? evil : good);
	return 0;
}

int main(int argc, char **argv) {
	if (argc != 4) return 2;
	good = argv[1];
	evil = argv[2];
	int attempts = atoi(argv[3]);
	for (int a = 0; a < attempts; a++) {
		pid_t child = fork();
		if (child < 0) return 3;
		if (child == 0) {
			char pid[16], uid[16];
			snprintf(pid, sizeof pid, "%d", (int)getpid());
			snprintf(uid, sizeof uid, "%d", (int)getuid());
			char *hargv[] = {"newuidmap", pid, "0", uid, "1", NULL};
			char *stack = malloc(1 << 16);
			if (!stack) _exit(90);
			strcpy(path, good);
			if (clone(flipper, stack + (1 << 16), CLONE_VM | SIGCHLD, NULL) < 0) _exit(91);
			execv(path, hargv);
			_exit(92);
		}
		int st;
		waitpid(child, &st, 0);
	}
	while (wait(NULL) > 0) {
	}
	return 0;
}
`

// A pathname a CLONE_VM peer rewrites cannot get the build's program run
// untraced, or filed under the helper's digest: the broker never execs the
// task's pathname, and the task's own exec, when it runs, is traced.
func TestSetIDBrokerCloneVMPathSwap(t *testing.T) {
	helper := trustedNewuidmap(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "evil-ran")
	evilDir := filepath.Join(dir, "evil")
	if err := os.Mkdir(evilDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// The build's program carries the helper's name, its best try at
	// passing for it.
	evil := compileC(t, evilDir, "newuidmap", `#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
	char line[32];
	int n = snprintf(line, sizeof line, "%d\n", (int)getpid());
	int fd = open("`+marker+`", O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd >= 0) {
		ssize_t w = write(fd, line, n);
		(void)w;
		close(fd);
	}
	return 0;
}
`)
	swap := compileC(t, dir, "swap", swapSource)

	rc := runSetIDTraced(t, dir, []string{swap, helper, evil, "40"})

	// Each run of the build's program wrote its pid. A traced run has a
	// record under that pid measuring the program's bytes, whatever name
	// the racing pathname left on it.
	evilHash := fileSHA256(t, evil)
	var ran []string
	if b, err := os.ReadFile(marker); err == nil { //nolint:gosec // test marker
		ran = strings.Fields(string(b))
	}
	runs, traced := len(ran), 0
	for _, pid := range ran {
		for i := range rc.Processes {
			r := &rc.Processes[i]
			if strconv.Itoa(r.ProcessID) == pid && (firstHex(r.ExeDigest) == evilHash || firstHex(r.ProgramDigest) == evilHash) {
				traced++
				break
			}
		}
	}
	recs := assertBrokeredAreTheHelper(t, rc, helper)
	for _, r := range recs {
		if r.Program == evil {
			t.Errorf("the build's program is filed as a brokered helper: %+v", r)
		}
	}
	t.Logf("40 attempts: %d brokered, %d runs of the build's program, %d of them traced", len(recs), runs, traced)
	if runs > traced {
		t.Fatalf("the build's program ran %d times but the trace records %d: it ran untraced", runs, traced)
	}
}

// Only the verified helper is brokered: another set-uid program, and a
// program of the build's that merely carries the helper's name, run traced
// as before.
func TestSetIDBrokerLeavesOtherExecsTraced(t *testing.T) {
	trustedNewuidmap(t)
	var setid string
	for _, name := range []string{"passwd", "chsh", "chfn", "gpasswd", "su"} {
		p, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if st, err := os.Stat(p); err == nil && st.Mode()&os.ModeSetuid != 0 {
			setid = p
			break
		}
	}
	if setid == "" {
		t.Skip("no set-uid program to run")
	}
	dir := t.TempDir()
	fake := compileC(t, dir, "newuidmap", probeSource)

	rc := runSetIDTraced(t, dir, []string{"/bin/sh", "-c",
		setid + " --help >/dev/null 2>&1; " + fake + " 4242 0 " + strconv.Itoa(os.Getuid()) + " 1"})

	if n := len(brokeredRecords(rc)); n != 0 || rc.ptraceSetIDBrokered != 0 {
		t.Fatalf("brokered %d execs (counter %d), want none", n, rc.ptraceSetIDBrokered)
	}
	if findProgram(rc, filepath.Base(setid)) == nil {
		t.Errorf("the %s exec is missing from the trace", setid)
	}
	var fakeTraced bool
	for i := range rc.Processes {
		fakeTraced = fakeTraced || rc.Processes[i].Program == fake
	}
	if !fakeTraced {
		t.Errorf("the build's own newuidmap (%s) is missing from the trace", fake)
	}
}
