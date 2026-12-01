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

//go:build linux && amd64

package commandrun

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// seccompTraced runs argv under the ptrace tracer with EnvVarPtraceSeccomp
// set to mode ("" leaves it unset) and returns the run and the tracer's own
// stop counts by kind (EnvVarPtraceStats).
func seccompTraced(t *testing.T, mode, ws string, argv ...string) (*CommandRun, map[string]uint64) {
	t.Helper()
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	t.Setenv(EnvVarPtraceSeccomp, mode)
	stats := filepath.Join(t.TempDir(), "stats.json")
	t.Setenv(EnvVarPtraceStats, stats)
	makeChainTraversable(ws)
	rc, err := runIOChannelTraced(t, ws, argv)
	if err != nil {
		t.Fatalf("attest (%s=%q): %v", EnvVarPtraceSeccomp, mode, err)
	}
	if rc.Summary == nil {
		t.Fatal("no summary")
	}
	var s struct {
		Total struct {
			Kinds map[string]struct {
				N uint64 `json:"n"`
			} `json:"kinds"`
		} `json:"total"`
	}
	b, err := os.ReadFile(stats)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	stops := map[string]uint64{}
	for k, v := range s.Total.Kinds {
		stops[k] = v.N
	}
	return rc, stops
}

// noSetIDHelpers stands in a host with no newuidmap or newgidmap, so the
// set-id helper broker is never the reason the filter is not installed.
func noSetIDHelpers(t *testing.T) {
	t.Helper()
	prev := setIDHelperDirs
	t.Cleanup(func() { setIDHelperDirs = prev })
	setIDHelperDirs = []string{t.TempDir()}
}

func seccompWorkspace(t *testing.T) string {
	t.Helper()
	ws, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return ws
}

// ownFilterCountSource prints the Seccomp_filters line of its own
// /proc/self/status: how many seccomp filters the traced command runs under.
// A program of the test's own, not a shell script, so what reads /proc/self
// is known (#14147).
const ownFilterCountSource = `
#include <stdio.h>
#include <string.h>
int main(void) {
    char line[256];
    FILE *f = fopen("/proc/self/status", "r");
    if (!f) return 2;
    while (fgets(line, sizeof line, f))
        if (strncmp(line, "Seccomp_filters:", 16) == 0) { fputs(line, stdout); return 0; }
    return 3;
}
`

// ownFilterCount builds ownFilterCountSource.
func ownFilterCount(t *testing.T) string {
	t.Helper()
	bin := compileC(t, t.TempDir(), "filtercount", ownFilterCountSource)
	makeTraceeWorkspaceAccessible(bin)
	return bin
}

// The filter is opt-in. Unset, or set to anything but "on", the traced
// command runs under no seccomp filter of the tracer's, every syscall stops,
// and the predicate carries no ptraceSeccomp. This test changes in the same
// commit that flips the default, and not before the named gaps the design doc
// lists exist.
func TestPtraceSeccompFilterIsOffUnlessAskedFor(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	if seccompDefaultOn {
		t.Fatal("seccompDefaultOn is true: the filter must stay opt-in (docs/design/planned/ptrace-seccomp-filter.md)")
	}
	for _, mode := range []string{"", "off", "1", "true", "ON "} {
		t.Run(fmt.Sprintf("%q", mode), func(t *testing.T) {
			rc, stops := seccompTraced(t, mode, seccompWorkspace(t), ownFilterCount(t))
			want := "Seccomp_filters:\t0\n"
			if strings.TrimSpace(strings.ToLower(mode)) == "on" {
				want = "Seccomp_filters:\t1\n"
			}
			if rc.ExitCode != 0 || rc.Stdout != want {
				t.Fatalf("exit %d, stdout %q; want %q", rc.ExitCode, rc.Stdout, want)
			}
			if want == "Seccomp_filters:\t1\n" {
				return
			}
			if got := rc.Summary.Diagnostics.PtraceSeccomp; got != "" {
				t.Errorf("diagnostics.ptraceSeccomp = %q with the filter not asked for, want it absent", got)
			}
			if stops["seccomp"] != 0 || stops["syscall"] == 0 {
				t.Errorf("stops = %v, want syscall stops and no seccomp stop", stops)
			}
		})
	}
}

// Asked for, the filter is on the whole process tree and the run says so.
func TestPtraceSeccompFilterOnIsReported(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	rc, stops := seccompTraced(t, "on", seccompWorkspace(t), ownFilterCount(t))
	if rc.ExitCode != 0 || rc.Stdout != "Seccomp_filters:\t1\n" {
		t.Fatalf("exit %d, stdout %q; want the command under exactly the tracer's filter", rc.ExitCode, rc.Stdout)
	}
	if got := rc.Summary.Diagnostics.PtraceSeccomp; !strings.HasPrefix(got, seccompStatusFilter) {
		t.Errorf("diagnostics.ptraceSeccomp = %q, want %q", got, seccompStatusFilter)
	}
	// The install sets no_new_privs exactly when the command lacks
	// CAP_SYS_ADMIN, and the run must say so: it changes what a set-id exec
	// in the build does.
	sawNNP := strings.Contains(rc.Summary.Diagnostics.PtraceSeccomp, "no_new_privs")
	if needsNNP := !capEffHas(t, 21) && statusLine(t, os.Getpid(), "NoNewPrivs") == "0"; sawNNP != needsNNP {
		t.Errorf("diagnostics.ptraceSeccomp = %q, but the install had to set no_new_privs: %v (it does only without CAP_SYS_ADMIN, on a command that does not have it set)", rc.Summary.Diagnostics.PtraceSeccomp, needsNNP)
	}
	if stops["seccomp"] == 0 {
		t.Errorf("stops = %v, want seccomp stops", stops)
	}
}

// spinSource makes 20,000 syscalls the tracer records nothing for, and one
// write. Per syscall, the tracer stops it 40,000 times.
const spinSource = `
#include <unistd.h>
#include <sys/syscall.h>
int main(void) {
    for (int i = 0; i < 20000; i++) syscall(SYS_getppid);
    return write(1, "done\n", 5) == 5 ? 0 : 1;
}
`

// The point of the filter: syscalls the tracer does not record do not stop.
func TestPtraceSeccompFilterStopsOnlyOnRecordedSyscalls(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	bin := compileC(t, t.TempDir(), "spin", spinSource)
	makeTraceeWorkspaceAccessible(bin)
	total := func(stops map[string]uint64) (n uint64) {
		for _, v := range stops {
			n += v
		}
		return n
	}
	rc, off := seccompTraced(t, "off", seccompWorkspace(t), bin)
	if rc.ExitCode != 0 || rc.Stdout != "done\n" {
		t.Fatalf("off: exit %d, stdout %q", rc.ExitCode, rc.Stdout)
	}
	if total(off) < 40000 {
		t.Fatalf("off: %d stops for 20,000 syscalls, want at least 40,000: this test no longer measures what it says", total(off))
	}
	rc, on := seccompTraced(t, "on", seccompWorkspace(t), bin)
	if rc.ExitCode != 0 || rc.Stdout != "done\n" {
		t.Fatalf("on: exit %d, stdout %q", rc.ExitCode, rc.Stdout)
	}
	if got := rc.Summary.Diagnostics.PtraceSeccomp; !strings.HasPrefix(got, seccompStatusFilter) {
		t.Fatalf("diagnostics.ptraceSeccomp = %q, want %q", got, seccompStatusFilter)
	}
	if total(on) > 1000 {
		t.Fatalf("on: %d stops (%v); the 20,000 getppid calls still stop the tracee", total(on), on)
	}
}

// seccompWorkload is deterministic: no background job, no pid in a name. It
// opens, creates, appends, renames, links, deletes, makes directories and
// changes a mode, through a shell, coreutils and a pipeline.
const seccompWorkload = `
set -e
mkdir -p src/deep out
printf 'alpha\n' > src/a.txt
printf 'beta\n' > src/deep/b.txt
cat src/a.txt src/deep/b.txt > out/joined.txt
cat out/joined.txt | tr a-z A-Z > out/upper.txt
cp out/upper.txt out/copy.txt
mv out/copy.txt out/moved.txt
ln out/moved.txt out/linked.txt
chmod 600 out/linked.txt
rm src/a.txt
rmdir src/deep 2>/dev/null || true
for i in 1 2 3; do (echo "$i" >> out/loop.txt); done
test -e /nonexistent/x || true
sort out/loop.txt > out/sorted.txt
"$0" > /dev/null
`

// procPidPath is the start of a /proc path that names a process by number.
var procPidPath = regexp.MustCompile(`/proc/[0-9]+/`)

// traceProjection is what a trace recorded, without what differs from run to
// run: pids, times and the workspace's own path.
func traceProjection(t *testing.T, rc *CommandRun, ws string) string {
	t.Helper()
	// A file under /proc/self is recorded under the process's own number
	// (/proc/<pid>/maps), which differs from run to run like any pid.
	rel := func(p string) string {
		return procPidPath.ReplaceAllString(strings.ReplaceAll(p, ws, "$WS"), "/proc/$$PID/")
	}
	procs := make([]string, 0, len(rc.Processes))
	for _, pi := range rc.Processes {
		var b strings.Builder
		fmt.Fprintf(&b, "program=%s cmdline=%q exit=%d\n", rel(pi.Program), rel(pi.Cmdline), pi.ExitCode)
		var opened []string
		for p := range pi.OpenedFiles {
			opened = append(opened, rel(p))
		}
		sort.Strings(opened)
		fmt.Fprintf(&b, "  opened=%v\n", opened)
		if fo := pi.FileOps; fo != nil {
			for _, w := range fo.Writes {
				fmt.Fprintf(&b, "  write %s %d\n", rel(w.Path), w.Bytes)
			}
			for _, r := range fo.Renames {
				fmt.Fprintf(&b, "  rename %s -> %s\n", rel(r.OldPath), rel(r.NewPath))
			}
			for _, d := range fo.Deletes {
				fmt.Fprintf(&b, "  delete %s\n", rel(d.Path))
			}
			for _, c := range fo.PermChanges {
				fmt.Fprintf(&b, "  chmod %s %o\n", rel(c.Path), c.Mode)
			}
		}
		for _, e := range pi.SyscallEvents {
			fmt.Fprintf(&b, "  event %s %s\n", e.Syscall, rel(e.Detail))
		}
		procs = append(procs, b.String())
	}
	sort.Strings(procs)
	gaps := make([]string, 0, len(rc.Summary.Coverage.Gaps))
	for _, g := range rc.Summary.Coverage.Gaps {
		gaps = append(gaps, fmt.Sprintf("gap %s %d", g.Kind, g.Count))
	}
	sort.Strings(gaps)
	return fmt.Sprintf("processes=%d\n%s%s\n", len(rc.Processes), strings.Join(procs, ""), strings.Join(gaps, "\n"))
}

// The filter changes how often the tracer stops, not what it records: the
// same workload leaves the same processes, opens, writes, renames, deletes,
// mode changes, syscall events and coverage gaps in both modes.
func TestPtraceSeccompFilterRecordsWhatThePerSyscallPathRecords(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	// A program of the test's own that reads its /proc/self/status, run by
	// the workload as "$0" (a shell script must not read /proc/self itself,
	// #14147).
	selfReader := ownFilterCount(t)
	run := func(mode string) string {
		ws := seccompWorkspace(t)
		rc, _ := seccompTraced(t, mode, ws, "/bin/sh", "-c", seccompWorkload, selfReader)
		if rc.ExitCode != 0 {
			t.Fatalf("%s: workload exit %d: %s", mode, rc.ExitCode, rc.Stderr)
		}
		if mode == "on" && !strings.HasPrefix(rc.Summary.Diagnostics.PtraceSeccomp, seccompStatusFilter) {
			t.Fatalf("on: diagnostics.ptraceSeccomp = %q", rc.Summary.Diagnostics.PtraceSeccomp)
		}
		return traceProjection(t, rc, ws)
	}
	off, on := run("off"), run("on")
	if !strings.Contains(off, "write $WS/out/sorted.txt") || !strings.Contains(off, "rename $WS/out/copy.txt -> $WS/out/moved.txt") {
		t.Fatalf("the per-syscall trace does not hold the workload's own writes and rename; the projection is empty of what it compares:\n%s", off)
	}
	// The workload's last step reads /proc/self/status, as Ubuntu 26.04's coreutils
	// read /proc/self/maps at start: the record is under the pid, and the
	// projection must not carry it.
	if !strings.Contains(off, "/proc/$PID/status") {
		t.Fatalf("the per-syscall trace does not hold the workload's read of /proc/self/status under a normalised pid:\n%s", off)
	}
	if off != on {
		t.Fatalf("the two modes recorded different traces.\n--- off ---\n%s\n--- on ---\n%s", off, on)
	}
}

// A traced process that sets a seccomp policy of its own can hide syscalls
// from the tracer's filter, so under the filter the install is refused with
// ENOSYS, counted and said. With the filter off it runs, and a syscall its
// policy answers with SECCOMP_RET_TRACE fails with ENOSYS, as the kernel
// fails it for a tracer that does not listen for seccomp events, and the
// trace is what it was before the filter existed: no seccomp event.
func TestPtraceSeccompFilterRefusesATraceesOwnSeccompPolicy(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	bin := compileC(t, t.TempDir(), "owntrace", ownTraceSource)
	makeTraceeWorkspaceAccessible(bin)
	for _, c := range []struct {
		mode, stdout string
		exit         int
		refused      bool
	}{
		{"off", "getppid=38 mkdir=38\n", 0, false},
		// seccomp(2) failed: the program stops there (exit 3), with its own policy never installed.
		{"on", "", 3, true},
	} {
		t.Run(c.mode, func(t *testing.T) {
			ws := seccompWorkspace(t)
			dir := filepath.Join(ws, "made")
			rc, _ := seccompTraced(t, c.mode, ws, bin, dir)
			if rc.ExitCode != c.exit || rc.Stdout != c.stdout {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit %d and %q", rc.ExitCode, rc.Stdout, rc.Stderr, c.exit, c.stdout)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Fatalf("the mkdir ran: stat %v", err)
			}
			events := 0
			for _, pi := range rc.Processes {
				for _, e := range pi.SyscallEvents {
					if e.Syscall == "seccomp" {
						events++
						if c.refused != strings.Contains(e.Detail, "refused with ENOSYS") {
							t.Errorf("seccomp event %q, refused should be %v", e.Detail, c.refused)
						}
					}
				}
			}
			if want := map[bool]int{false: 0, true: 1}[c.refused]; events != want {
				t.Errorf("%d seccomp events, want %d: one for a refused attempt, none with the filter off", events, want)
			}
			d := rc.Summary.Diagnostics
			if got := strings.Contains(d.PtraceSeccomp, "refused 1 attempt(s)"); got != c.refused {
				t.Errorf("diagnostics.ptraceSeccomp = %q, want it to count one refusal: %v", d.PtraceSeccomp, c.refused)
			}
			if c.refused && !strings.Contains(rc.Stderr, "Function not implemented") {
				t.Errorf("stderr %q, want the program's seccomp(2) to have failed with ENOSYS", rc.Stderr)
			}
			if d.PtraceSyscallStopsLost != 0 {
				t.Errorf("ptraceSyscallStopsLost = %d: a refused install hides nothing", d.PtraceSyscallStopsLost)
			}
		})
	}
}

// The same refusal holds for an install made through another syscall ABI,
// where the native registers do not say what the call is: the kernel's own
// decoding does. Strict mode through ia32 prctl (172) is the smallest such
// install.
func TestPtraceSeccompFilterRefusesAnInstallThroughAnotherABI(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	skipWithoutIA32(t)
	// A native getpid first, so the install has a native entry to use. Then
	// ia32 prctl(PR_SET_SECCOMP, SECCOMP_MODE_STRICT), and an ia32 exit
	// (allowed in strict mode) with 10 when it took effect, 20 when it
	// failed with ENOSYS, 30 otherwise.
	bin := compileCWithFlags(t, t.TempDir(), "strict80", `
void _start(void) {
    __asm__("mov $39, %eax\n syscall\n"
            "mov $172, %eax\n mov $22, %ebx\n mov $1, %ecx\n xor %edx, %edx\n int $0x80\n"
            "mov $10, %ebx\n cmp $0, %eax\n je 1f\n"
            "mov $20, %ebx\n cmp $-38, %eax\n je 1f\n"
            "mov $30, %ebx\n"
            "1: mov $1, %eax\n int $0x80\n");
}`, []string{"-nostdlib", "-static"})
	makeTraceeWorkspaceAccessible(bin)
	for _, c := range []struct {
		mode string
		exit int
	}{{"off", 10}, {"on", 20}} {
		t.Run(c.mode, func(t *testing.T) {
			rc, _ := seccompTraced(t, c.mode, seccompWorkspace(t), bin)
			if rc.ExitCode != c.exit {
				t.Fatalf("exit %d, want %d (10: strict mode took effect, 20: refused with ENOSYS)", rc.ExitCode, c.exit)
			}
			got := rc.Summary.Diagnostics.PtraceSeccomp
			if c.mode == "on" && (!strings.HasPrefix(got, seccompStatusFilter) || !strings.Contains(got, "refused 1 attempt(s)")) {
				t.Fatalf("diagnostics.ptraceSeccomp = %q, want the filter on and one refusal", got)
			}
		})
	}
}

// A number means seccomp only in the native table. For an ia32 caller 317 is
// move_pages: it is no seccomp event in either mode, and the filter does not
// refuse it.
func TestPtraceSeccompFilterDoesNotTakeAnotherABIsSyscallForSeccomp(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	skipWithoutIA32(t)
	// A native getpid, then ia32 syscall 317 with no pages to move, which
	// returns 0; an ia32 exit with 10 for 0, 20 for ENOSYS, 30 otherwise.
	bin := compileCWithFlags(t, t.TempDir(), "movepages80", `
void _start(void) {
    __asm__("mov $39, %eax\n syscall\n"
            "mov $317, %eax\n xor %ebx, %ebx\n xor %ecx, %ecx\n xor %edx, %edx\n"
            "xor %esi, %esi\n xor %edi, %edi\n xor %ebp, %ebp\n int $0x80\n"
            "mov $10, %ebx\n cmp $0, %eax\n je 1f\n"
            "mov $20, %ebx\n cmp $-38, %eax\n je 1f\n"
            "mov $30, %ebx\n"
            "1: mov $1, %eax\n int $0x80\n");
}`, []string{"-nostdlib", "-static"})
	makeTraceeWorkspaceAccessible(bin)
	exits := map[string]int{}
	for _, mode := range []string{"off", "on"} {
		rc, _ := seccompTraced(t, mode, seccompWorkspace(t), bin)
		exits[mode] = rc.ExitCode
		for _, pi := range rc.Processes {
			for _, e := range pi.SyscallEvents {
				if e.Syscall == "seccomp" {
					t.Errorf("%s: an ia32 move_pages is recorded as a seccomp event: %s", mode, e.Detail)
				}
			}
		}
		if got := rc.Summary.Diagnostics.PtraceSeccomp; strings.Contains(got, "refused") {
			t.Errorf("%s: diagnostics.ptraceSeccomp = %q for a program that never touched seccomp", mode, got)
		}
		if mode == "on" && !strings.HasPrefix(rc.Summary.Diagnostics.PtraceSeccomp, seccompStatusFilter) {
			t.Fatalf("on: diagnostics.ptraceSeccomp = %q, want the filter on", rc.Summary.Diagnostics.PtraceSeccomp)
		}
	}
	if exits["on"] != exits["off"] {
		t.Fatalf("ia32 move_pages exit: off %d, on %d (20 is ENOSYS); the filter changed what it returns", exits["off"], exits["on"])
	}
}

// A seccomp stop the tracer cannot read is a syscall it cannot judge, and it
// may be one it refuses. A task that is gone (ESRCH) runs nothing more and is
// settled by its next report. A live one is killed at the stop, where it
// never runs the syscall, and the stop is counted lost.
func TestAnUnreadSeccompStopDoesNotLetItsSyscallRun(t *testing.T) {
	prev := seccompStopKill
	t.Cleanup(func() { seccompStopKill = prev })
	var killed []int
	seccompStopKill = func(pid int) error { killed = append(killed, pid); return nil }

	p := &ptraceContext{}
	p.unreadSeccompStop(41, unix.ESRCH)
	if len(killed) != 0 || p.syscallStopsLost != 0 || !p.heldLostStops[41] {
		t.Fatalf("a gone task: killed %v, lost %d, held %v; want it held for its next report and nothing else", killed, p.syscallStopsLost, p.heldLostStops)
	}
	for _, err := range []error{unix.ENOMEM, unix.EIO, unix.EFAULT} {
		p, killed = &ptraceContext{}, nil
		p.unreadSeccompStop(42, err)
		if len(killed) != 1 || killed[0] != 42 || p.syscallStopsLost != 1 {
			t.Fatalf("%v on a live task: killed %v, lost %d; want the task killed and one lost stop", err, killed, p.syscallStopsLost)
		}
	}
}

func TestForeignSeccompInstall(t *testing.T) {
	for _, c := range []struct {
		name string
		info syscallArgsInfo
		want bool
	}{
		{"ia32 open", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 5}, false},
		{"ia32 move_pages, seccomp's number in x86_64", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 317}, false},
		{"ia32 seccomp filter", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 354, args: [6]uint64{unix.SECCOMP_SET_MODE_FILTER}}, true},
		{"ia32 seccomp, high bits in op", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 354, args: [6]uint64{1 << 40}}, true},
		{"ia32 seccomp query", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 354, args: [6]uint64{unix.SECCOMP_GET_ACTION_AVAIL}}, false},
		{"ia32 prctl set seccomp", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 172, args: [6]uint64{unix.PR_SET_SECCOMP, 1}}, true},
		{"ia32 prctl set name", syscallArgsInfo{arch: unix.AUDIT_ARCH_I386, nr: 172, args: [6]uint64{unix.PR_SET_NAME}}, false},
		{"x32 getpid", syscallArgsInfo{arch: unix.AUDIT_ARCH_X86_64, nr: x32SyscallBit | 39}, false},
		{"x32 seccomp filter", syscallArgsInfo{arch: unix.AUDIT_ARCH_X86_64, nr: x32SyscallBit | 317, args: [6]uint64{1}}, true},
		{"x32 prctl set seccomp", syscallArgsInfo{arch: unix.AUDIT_ARCH_X86_64, nr: x32SyscallBit | 157, args: [6]uint64{unix.PR_SET_SECCOMP}}, true},
		{"x32-only number", syscallArgsInfo{arch: unix.AUDIT_ARCH_X86_64, nr: 520}, false},
		{"an arch the tracer does not know", syscallArgsInfo{arch: unix.AUDIT_ARCH_AARCH64, nr: 5}, true},
	} {
		if got := foreignSeccompInstall(c.info); got != c.want {
			t.Errorf("%s: install = %v, want %v", c.name, got, c.want)
		}
	}
}

// The kernel's record of a syscall entry is decoded at its documented offsets,
// and anything shorter or of another kind is an error, never a zero number.
func TestDecodeSyscallArgsInfo(t *testing.T) {
	b := make([]byte, 84)
	b[0] = unix.PTRACE_SYSCALL_INFO_SECCOMP
	binary.NativeEndian.PutUint32(b[4:], unix.AUDIT_ARCH_I386)
	binary.NativeEndian.PutUint64(b[24:], 172)
	binary.NativeEndian.PutUint64(b[32:], unix.PR_SET_SECCOMP)
	binary.NativeEndian.PutUint64(b[72:], 6)
	info, err := decodeSyscallArgsInfo(b)
	if err != nil || info.arch != unix.AUDIT_ARCH_I386 || info.nr != 172 || info.args[0] != unix.PR_SET_SECCOMP || info.args[5] != 6 {
		t.Fatalf("decoded %+v, %v", info, err)
	}
	if _, err := decodeSyscallArgsInfo(b[:79]); err == nil {
		t.Error("a record too short for six arguments was decoded")
	}
	b[0] = unix.PTRACE_SYSCALL_INFO_ENTRY
	if info, err := decodeSyscallArgsInfo(b); err != nil || info.nr != 172 {
		t.Errorf("an entry-stop record, which has the same layout, decoded to %+v, %v", info, err)
	}
	b[0] = unix.PTRACE_SYSCALL_INFO_EXIT
	if _, err := decodeSyscallArgsInfo(b); err == nil {
		t.Error("an exit-stop record was decoded as a syscall entry")
	}
	if _, err := decodeSyscallArgsInfo(nil); err == nil {
		t.Error("an empty record was decoded")
	}
}

// io_uring is refused under the filter for a syscall from another ABI too.
// Such a syscall traps whatever its number, and its entry is handled as the
// per-syscall path handles it; a tracer that only counted it and let it run
// would let a 32-bit entry reach io_uring past CILOCK_PTRACE_IOURING=deny.
func TestPtraceSeccompFilterRefusesIOUringFromAnotherABI(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	skipWithoutIA32(t)
	// A native getpid first, so the install has a native entry to use; then
	// io_uring_setup (425 in every ABI) through int 0x80. Exit 0 only when
	// it returned ENOSYS, which no kernel with io_uring gives for it.
	bin := compileCWithFlags(t, t.TempDir(), "uring80", `
void _start(void) {
    __asm__("mov $39, %eax\n syscall\n"
            "mov $425, %eax\n xor %ebx, %ebx\n xor %ecx, %ecx\n int $0x80\n"
            "cmp $-38, %eax\n jne 1f\n"
            "mov $60, %eax\n xor %edi, %edi\n syscall\n"
            "1: mov $60, %eax\n mov $1, %edi\n syscall\n");
}`, []string{"-nostdlib", "-static"})
	makeTraceeWorkspaceAccessible(bin)
	for _, mode := range []string{"off", "on"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(EnvVarPtraceIOUring, "")
			rc, _ := seccompTraced(t, mode, seccompWorkspace(t), bin)
			if mode == "on" && !strings.HasPrefix(rc.Summary.Diagnostics.PtraceSeccomp, seccompStatusFilter) {
				t.Fatalf("diagnostics.ptraceSeccomp = %q, want the filter on", rc.Summary.Diagnostics.PtraceSeccomp)
			}
			if rc.ExitCode != 0 || rc.Summary.Diagnostics.PtraceIOUringDenied != 1 {
				t.Fatalf("exit %d, ptraceIoUringDenied %d: the ia32 io_uring_setup was not refused with ENOSYS", rc.ExitCode, rc.Summary.Diagnostics.PtraceIOUringDenied)
			}
			// In both modes the call is one the tracer did not decode.
			if rc.Summary.Diagnostics.PtraceSyscallStopsLost != 1 || rc.Summary.Coverage.Complete {
				t.Errorf("ptraceSyscallStopsLost = %d, complete = %v; want the one ia32 syscall counted and the trace incomplete",
					rc.Summary.Diagnostics.PtraceSyscallStopsLost, rc.Summary.Coverage.Complete)
			}
		})
	}
}

// Where the set-id helper broker could be needed, the filter is not
// installed: under it the broker would refuse every helper, and a rootless
// build's id map write would fail where it works with the filter off.
func TestPtraceSeccompFilterKeepsThePerSyscallPathWhereTheBrokerMayRun(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "newuidmap"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	prevDirs, prevCap := setIDHelperDirs, tracerHoldsSysPtrace
	t.Cleanup(func() { setIDHelperDirs, tracerHoldsSysPtrace = prevDirs, prevCap })
	setIDHelperDirs = []string{dir}
	for _, c := range []struct {
		name      string
		holds     bool
		wantCount string
	}{
		{"an unprivileged tracer with a helper installed", false, "Seccomp_filters:\t0\n"},
		{"a tracer with CAP_SYS_PTRACE, under which nothing is brokered", true, "Seccomp_filters:\t1\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tracerHoldsSysPtrace = func() bool { return c.holds }
			rc, _ := seccompTraced(t, "on", seccompWorkspace(t), ownFilterCount(t))
			if rc.ExitCode != 0 || rc.Stdout != c.wantCount {
				t.Fatalf("exit %d, stdout %q; want %q", rc.ExitCode, rc.Stdout, c.wantCount)
			}
			got := rc.Summary.Diagnostics.PtraceSeccomp
			if c.holds != strings.HasPrefix(got, seccompStatusFilter) || (!c.holds && !strings.Contains(got, "set-id helper broker")) {
				t.Fatalf("diagnostics.ptraceSeccomp = %q", got)
			}
		})
	}
}

// seccompUntracedCloneSource asks for a CLONE_UNTRACED child through clone
// and then through clone3, has each child exec /bin/true, and prints how
// each call and child ended (-1: no child).
const seccompUntracedCloneSource = `
#define _GNU_SOURCE
#include <errno.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
static int run(long pid) {
    int st = 0;
    if (pid == 0) { execl("/bin/true", "true", (char *)0); _exit(111); }
    if (pid < 0) return -1;
    return waitpid((pid_t)pid, &st, 0) == pid && WIFEXITED(st) ? WEXITSTATUS(st) : -2;
}
int main(void) {
    long pid = syscall(SYS_clone, CLONE_UNTRACED | SIGCHLD, 0, 0, 0, 0);
    int e1 = pid < 0 ? errno : 0;
    int c1 = run(pid);
    struct clone_args a;
    memset(&a, 0, sizeof a);
    a.flags = CLONE_UNTRACED;
    a.exit_signal = SIGCHLD;
    long p3 = syscall(SYS_clone3, &a, sizeof a);
    int e3 = p3 < 0 ? errno : 0;
    int c3 = run(p3);
    printf("clone errno=%d child=%d clone3 errno=%d child=%d\n", e1, c1, e3, c3);
    return 0;
}
`

// A CLONE_UNTRACED child has no tracer and inherits the tracer's filter, so
// its execve, which the filter traps, would fail with ENOSYS: it would be
// made and could do nothing. Under the filter a clone that asks for one is
// refused with ENOSYS, and so is every clone3, whose flags the tracer cannot
// hold still. With the filter off both children run untraced, as always, and
// are counted.
func TestPtraceSeccompFilterRefusesACloneUntracedChild(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	bin := compileC(t, t.TempDir(), "untracedclone", seccompUntracedCloneSource)
	makeTraceeWorkspaceAccessible(bin)
	for _, c := range []struct {
		mode, stdout string
		untraced     uint64
	}{
		{"off", "clone errno=0 child=0 clone3 errno=0 child=0\n", 2},
		{"on", "clone errno=38 child=-1 clone3 errno=38 child=-1\n", 0},
	} {
		t.Run(c.mode, func(t *testing.T) {
			rc, _ := seccompTraced(t, c.mode, seccompWorkspace(t), bin)
			if rc.ExitCode != 0 || rc.Stdout != c.stdout {
				t.Fatalf("exit %d, stdout %q; want %q", rc.ExitCode, rc.Stdout, c.stdout)
			}
			if got := rc.Summary.Diagnostics.PtraceClonesUntraced; got != c.untraced {
				t.Errorf("ptraceClonesUntraced = %d, want %d", got, c.untraced)
			}
			// The trace says what the tracer did, the one clone3 it
			// refused, and nothing about what the program did next: this
			// one does not try again.
			got := rc.Summary.Diagnostics.PtraceSeccomp
			if want := "refused 1 clone3 call(s) (ENOSYS)"; (c.mode == "on") != strings.HasSuffix(got, want) {
				t.Errorf("diagnostics.ptraceSeccomp = %q; ending in %q should be %v", got, want, c.mode == "on")
			}
		})
	}
}

// The same holds for a CLONE_UNTRACED clone made through another ABI, whose
// flags the tracer reads from the kernel's decoding: under the filter it is
// refused with ENOSYS, so no child is left that cannot exec.
func TestPtraceSeccompFilterRefusesAnUntracedCloneThroughAnotherABI(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	skipWithoutIA32(t)
	// A native getpid, then ia32 clone(CLONE_UNTRACED|SIGCHLD) (120). The
	// child exits 0 at once. The parent exits 10 when a child was made, 20
	// when the call returned ENOSYS, 30 otherwise.
	bin := compileCWithFlags(t, t.TempDir(), "clone80", `
void _start(void) {
    __asm__("mov $39, %eax\n syscall\n"
            "mov $120, %eax\n mov $0x00800011, %ebx\n xor %ecx, %ecx\n xor %edx, %edx\n"
            "xor %esi, %esi\n xor %edi, %edi\n int $0x80\n"
            "xor %edi, %edi\n cmp $0, %eax\n je 1f\n"
            "mov $10, %edi\n jg 1f\n"
            "mov $20, %edi\n cmp $-38, %eax\n je 1f\n"
            "mov $30, %edi\n"
            "1: mov $60, %eax\n syscall\n");
}`, []string{"-nostdlib", "-static"})
	makeTraceeWorkspaceAccessible(bin)
	for _, c := range []struct {
		mode string
		exit int
	}{{"off", 10}, {"on", 20}} {
		t.Run(c.mode, func(t *testing.T) {
			rc, _ := seccompTraced(t, c.mode, seccompWorkspace(t), bin)
			if rc.ExitCode != c.exit {
				t.Fatalf("exit %d, want %d (10: an untraced child was made, 20: refused with ENOSYS)", rc.ExitCode, c.exit)
			}
		})
	}
}

// When the install cannot happen the trace runs as it does with the filter
// off, and says why. A first syscall entered through int 0x80 is one such
// case, and the one where the root is left at an entry stop the trace loop
// never sees.
func TestPtraceSeccompFilterFallsBackAndSaysWhy(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	skipWithoutIA32(t)
	bin := compileCWithFlags(t, t.TempDir(), "int80", `
void _start(void) {
    __asm__("mov $20, %eax\n int $0x80\n" /* ia32 getpid */
            "mov $60, %eax\n xor %edi, %edi\n syscall\n");
}`, []string{"-nostdlib", "-static"})
	makeTraceeWorkspaceAccessible(bin)
	rc, stops := seccompTraced(t, "on", seccompWorkspace(t), bin)
	if rc.ExitCode != 0 {
		t.Fatalf("the int 0x80 program exited %d traced; untraced it exits 0 here", rc.ExitCode)
	}
	got := rc.Summary.Diagnostics.PtraceSeccomp
	if !strings.HasPrefix(got, "off: ") || !strings.Contains(got, "not a native x86_64") {
		t.Fatalf("diagnostics.ptraceSeccomp = %q, want off with the foreign entry named", got)
	}
	if stops["seccomp"] != 0 {
		t.Errorf("stops = %v, want no seccomp stop on the fallback path", stops)
	}
}

// capEffHas reports whether this process, and so the command it starts, holds
// capability number n.
func capEffHas(t *testing.T, n uint) bool {
	t.Helper()
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "CapEff:"); ok {
			var caps uint64
			if _, err := fmt.Sscanf(strings.TrimSpace(v), "%x", &caps); err != nil {
				t.Fatal(err)
			}
			return caps&(1<<n) != 0
		}
	}
	t.Fatal("no CapEff in /proc/self/status")
	return false
}

// ordinaryCloneSource starts a thread and spawns a child the way programs
// do: pthread_create and posix_spawn, which glibc 2.34 and later make with
// clone3. The thread reads argv[1], the spawned cat reads argv[2].
const ordinaryCloneSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char **environ;
static void *reader(void *path) {
    char b[16];
    int fd = open((const char *)path, O_RDONLY);
    if (fd < 0 || read(fd, b, sizeof b) <= 0) return (void *)1;
    close(fd);
    return NULL;
}
int main(int argc, char **argv) {
    pthread_t t;
    void *r = NULL;
    pid_t pid;
    int st = 0;
    if (argc < 3) return 2;
    if (pthread_create(&t, NULL, reader, argv[1]) != 0) return 3;
    if (pthread_join(t, &r) != 0 || r != NULL) return 4;
    char *cat[] = {"cat", argv[2], NULL};
    if (posix_spawn(&pid, "/bin/cat", NULL, NULL, cat, environ) != 0) return 5;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 6;
    return 0;
}
`

// Under the filter every clone3 is refused with ENOSYS, as on a kernel that
// has none, because its flags are in memory the tracer cannot hold still
// (refuseUntracedClone). Programs make their threads and children with clone
// instead, as they do on such a kernel: this runs the usual ways against this
// machine's C library, shell and Python, and holds that each still works and
// that every thread and child is in the trace.
func TestPtraceSeccompFilterLeavesOrdinaryThreadsAndChildrenAlone(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	skipWithoutSeccompInstall(t)
	noSetIDHelpers(t)
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skipf("no C compiler (cc) on this machine: %v", err)
	}
	cbin := compileCWithFlags(t, t.TempDir(), "ordinaryclone", ordinaryCloneSource, []string{"-pthread"})
	makeTraceeWorkspaceAccessible(cbin)
	const py = `
import subprocess, sys, threading
def reader(p):
    open(p).read()
t = threading.Thread(target=reader, args=(sys.argv[1],))
t.start(); t.join()
subprocess.run(["/bin/cat", sys.argv[2]], check=True, stdout=subprocess.DEVNULL)
`
	for _, c := range []struct {
		name string
		argv func(a, b string) []string
		need string
	}{
		{"pthread_create and posix_spawn", func(a, b string) []string { return []string{cbin, a, b} }, ""},
		{"a shell's background job", func(a, b string) []string {
			return []string{"/bin/bash", "-c", `cat "$0" > /dev/null & cat "$1" > /dev/null; wait`, a, b}
		}, "/bin/bash"},
		{"Python threading and subprocess", func(a, b string) []string { return []string{"python3", "-c", py, a, b} }, "python3"},
	} {
		t.Run(c.name, func(t *testing.T) {
			argv0 := ""
			if c.need != "" {
				p, err := exec.LookPath(c.need)
				if err != nil {
					t.Skipf("no %s on this machine: %v", c.need, err)
				}
				argv0 = p
			}
			for _, mode := range []string{"off", "on"} {
				ws := seccompWorkspace(t)
				a, b := filepath.Join(ws, "a.txt"), filepath.Join(ws, "b.txt")
				for _, f := range []string{a, b} {
					if err := os.WriteFile(f, []byte("material\n"), 0o644); err != nil {
						t.Fatal(err)
					}
				}
				argv := c.argv(a, b)
				if argv0 != "" {
					argv[0] = argv0
				}
				rc, _ := seccompTraced(t, mode, ws, argv...)
				if rc.ExitCode != 0 {
					t.Fatalf("%s: exit %d, stderr %q", mode, rc.ExitCode, rc.Stderr)
				}
				if mode == "on" && !strings.HasPrefix(rc.Summary.Diagnostics.PtraceSeccomp, seccompStatusFilter) {
					t.Fatalf("on: diagnostics.ptraceSeccomp = %q, want the filter on", rc.Summary.Diagnostics.PtraceSeccomp)
				}
				// Every thread and child is traced: what each read is a
				// material, and no clone was refused, rewritten or left
				// untraced.
				read := map[string]bool{}
				for _, pi := range rc.Processes {
					for p := range pi.OpenedFiles {
						read[p] = true
					}
					for _, e := range pi.SyscallEvents {
						// (A clone3 also draws a "namespace flags" event in
						// both modes, read from its struct pointer as if it
						// were clone's flags; that predates the filter and is
						// not this test's.)
						if e.Syscall == "clone" && strings.Contains(e.Detail, "CLONE_UNTRACED") {
							t.Errorf("%s: %q for an ordinary thread or child", mode, e.Detail)
						}
					}
				}
				if !read[a] || !read[b] {
					t.Errorf("%s: read by a thread or child and missing from the trace: a=%v b=%v", mode, read[a], read[b])
				}
				if d := rc.Summary.Diagnostics; d.PtraceClonesUntraced != 0 || d.PtraceSyscallStopsLost != 0 {
					t.Errorf("%s: ptraceClonesUntraced %d, ptraceSyscallStopsLost %d; want 0 and 0", mode, d.PtraceClonesUntraced, d.PtraceSyscallStopsLost)
				}
				if mode == "on" {
					// Which C library, shell or interpreter makes its
					// threads with clone3 is its own business: the refusals
					// are logged, not required.
					t.Logf("%s", rc.Summary.Diagnostics.PtraceSeccomp)
				}
			}
		})
	}
}
