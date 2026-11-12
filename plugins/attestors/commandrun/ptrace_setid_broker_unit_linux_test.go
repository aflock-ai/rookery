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
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The broker runs a set-id program with the build's argv outside the trace,
// so the guard is tested from the build's side: every way an unprivileged
// build could get a program of its choosing run under an admitted name must
// be refused.
func TestSetIDHelperRefusal(t *testing.T) {
	rootDir := unix.Stat_t{Mode: unix.S_IFDIR | 0o755}
	rootFile := unix.Stat_t{Mode: unix.S_IFREG | unix.S_ISUID | 0o755, Nlink: 1}
	tree := func(over map[string]unix.Stat_t) func(string) (unix.Stat_t, error) {
		base := map[string]unix.Stat_t{
			"/": rootDir, "/usr": rootDir, "/usr/bin": rootDir,
			"/usr/bin/newuidmap": rootFile, "/usr/bin/newgidmap": rootFile, "/usr/bin/sudo": rootFile,
		}
		for k, v := range over {
			base[k] = v
		}
		return func(p string) (unix.Stat_t, error) {
			st, ok := base[p]
			if !ok {
				return unix.Stat_t{}, unix.ENOENT
			}
			return st, nil
		}
	}
	setuid := setIDFileFacts{mode: unix.S_IFREG | unix.S_ISUID | 0o755, nlink: 1}
	userDir := unix.Stat_t{Mode: unix.S_IFDIR | 0o755, Uid: 1000}

	cases := []struct {
		name  string
		path  string
		lstat map[string]unix.Stat_t
		file  setIDFileFacts
		admit bool
	}{
		{name: "distribution newuidmap", path: "/usr/bin/newuidmap", file: setuid, admit: true},
		{name: "distribution newgidmap", path: "/usr/bin/newgidmap", file: setuid, admit: true},
		{name: "file-capability helper (Fedora)", path: "/usr/bin/newuidmap",
			file: setIDFileFacts{mode: unix.S_IFREG | 0o755, nlink: 1, capability: true}, admit: true},
		{name: "another set-uid program", path: "/usr/bin/sudo", file: setuid},
		{name: "relative path", path: "newuidmap", file: setuid},
		{name: "unclean path", path: "/usr/bin/../bin/newuidmap", file: setuid},
		{name: "not set-id, no capability", path: "/usr/bin/newuidmap",
			file: setIDFileFacts{mode: unix.S_IFREG | 0o755, nlink: 1}},
		{name: "set-uid file the build owns", path: "/usr/bin/newuidmap",
			file: setIDFileFacts{uid: 1000, mode: unix.S_IFREG | unix.S_ISUID | 0o755, nlink: 1}},
		{name: "group-writable file", path: "/usr/bin/newuidmap",
			file: setIDFileFacts{mode: unix.S_IFREG | unix.S_ISUID | 0o775, nlink: 1}},
		{name: "hard link of another set-uid program", path: "/usr/bin/newuidmap",
			file: setIDFileFacts{mode: unix.S_IFREG | unix.S_ISUID | 0o755, nlink: 2}},
		{name: "in a directory the build owns", path: "/home/runner/newuidmap", file: setuid,
			lstat: map[string]unix.Stat_t{"/home": rootDir, "/home/runner": userDir, "/home/runner/newuidmap": rootFile}},
		{name: "in a world-writable directory", path: "/tmp/newuidmap", file: setuid,
			lstat: map[string]unix.Stat_t{"/tmp": {Mode: unix.S_IFDIR | 0o1777}, "/tmp/newuidmap": rootFile}},
		{name: "under a directory symlink", path: "/bin/newuidmap", file: setuid,
			lstat: map[string]unix.Stat_t{"/bin": {Mode: unix.S_IFLNK | 0o777}, "/bin/newuidmap": rootFile}},
		{name: "name is a symlink", path: "/usr/bin/newuidmap", file: setuid,
			lstat: map[string]unix.Stat_t{"/usr/bin/newuidmap": {Mode: unix.S_IFLNK | 0o777}}},
		{name: "missing directory", path: "/opt/x/newuidmap", file: setuid},
		{name: "opened file not regular", path: "/usr/bin/newuidmap",
			file: setIDFileFacts{mode: unix.S_IFDIR | unix.S_ISUID | 0o755, nlink: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			why := setIDHelperRefusal(tc.path, tree(tc.lstat), tc.file)
			if tc.admit && why != "" {
				t.Fatalf("refused: %s", why)
			}
			if !tc.admit && why == "" {
				t.Fatal("admitted a program the build can choose")
			}
		})
	}
}

// Only a plain helper invocation is brokered: the name, a pid, then triples
// of non-negative integers. Anything else, a flag, a pidfd form, a sign or a
// space, is left to run traced.
func TestSetIDHelperArgvRefusal(t *testing.T) {
	cases := []struct {
		name  string
		argv  []string
		admit bool
	}{
		{"one extent", []string{"newuidmap", "4242", "0", "1000", "1"}, true},
		{"two extents", []string{"newuidmap", "4242", "0", "1000", "1", "1", "100000", "65536"}, true},
		{"full path argv0", []string{"/usr/bin/newuidmap", "4242", "0", "1000", "1"}, true},
		{"max uint32", []string{"newuidmap", "4242", "0", "4294967295", "1"}, true},
		{"other helper's name", []string{"newgidmap", "4242", "0", "1000", "1"}, false},
		{"no extents", []string{"newuidmap", "4242"}, false},
		{"partial triple", []string{"newuidmap", "4242", "0", "1000"}, false},
		{"pid zero", []string{"newuidmap", "0", "0", "1000", "1"}, false},
		{"pidfd form", []string{"newuidmap", "fd:3", "0", "1000", "1"}, false},
		{"negative", []string{"newuidmap", "4242", "-1", "1000", "1"}, false},
		{"plus sign", []string{"newuidmap", "4242", "+0", "1000", "1"}, false},
		{"space", []string{"newuidmap", "4242", " 0", "1000", "1"}, false},
		{"over uint32", []string{"newuidmap", "4242", "0", "4294967296", "1"}, false},
		{"flag", []string{"newuidmap", "--help", "0", "1000", "1"}, false},
		{"empty", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			why := setIDHelperArgvRefusal("newuidmap", tc.argv)
			if tc.admit && why != "" {
				t.Fatalf("refused: %s", why)
			}
			if !tc.admit && why == "" {
				t.Fatal("admitted an argv the broker must not run")
			}
		})
	}
}

// The broker trusts the kernel's account of the syscall, never the registers
// (#17286): a 64-bit x86 task entering the ia32 table with int $0x80 keeps
// CS 0x33 and can put a helper's path and argv in RDI and RSI, so only the
// reported ABI tells compat syscall 59 from execve. Every answer that is not
// "entry of a native execve" must refuse.
func TestSetIDBrokerAsksTheKernelForTheSyscallABI(t *testing.T) {
	native := syscallStopInfo{op: unix.PTRACE_SYSCALL_INFO_ENTRY, arch: nativeAuditArch, nr: unix.SYS_EXECVE}
	compat := native
	compat.arch = unix.AUDIT_ARCH_I386
	if nativeAuditArch == unix.AUDIT_ARCH_AARCH64 {
		compat.arch = unix.AUDIT_ARCH_ARM
	}
	exit := native
	exit.op = unix.PTRACE_SYSCALL_INFO_EXIT
	other := native
	other.nr = unix.SYS_EXECVEAT
	cases := []struct {
		name  string
		info  syscallStopInfo
		err   error
		admit bool
	}{
		{name: "native execve entry", info: native, admit: nativeAuditArch != 0},
		{name: "compat entry with execve's native number", info: compat},
		{name: "native execve exit stop", info: exit},
		{name: "another native syscall", info: other},
		{name: "unknown arch", info: syscallStopInfo{op: native.op, nr: native.nr}},
		{name: "kernel before 5.3", err: unix.EIO},
		{name: "tracee gone", err: unix.ESRCH},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &ptraceContext{syscallInfo: func(int) (syscallStopInfo, error) { return tc.info, tc.err }}
			if got := p.kernelNativeExecveEntry(4242); got != tc.admit {
				t.Fatalf("kernelNativeExecveEntry = %v, want %v", got, tc.admit)
			}
		})
	}
}

// decodeSyscallInfo reads the kernel's struct layout, and a record too short
// for what its op carries is an error rather than a zero arch or number.
func TestDecodeSyscallInfo(t *testing.T) {
	entry := make([]byte, 80)
	entry[0] = unix.PTRACE_SYSCALL_INFO_ENTRY
	binary.NativeEndian.PutUint32(entry[4:8], unix.AUDIT_ARCH_I386)
	binary.NativeEndian.PutUint64(entry[8:16], 0x401000)  // instruction_pointer
	binary.NativeEndian.PutUint64(entry[16:24], 0x7ff000) // stack_pointer
	binary.NativeEndian.PutUint64(entry[24:32], 59)
	got, err := decodeSyscallInfo(entry)
	if err != nil {
		t.Fatal(err)
	}
	if want := (syscallStopInfo{op: unix.PTRACE_SYSCALL_INFO_ENTRY, arch: unix.AUDIT_ARCH_I386, nr: 59}); got != want {
		t.Fatalf("decoded %+v, want %+v", got, want)
	}
	if _, err := decodeSyscallInfo(entry[:24]); err == nil {
		t.Error("an entry record without its number decoded")
	}
	if _, err := decodeSyscallInfo(entry[:7]); err == nil {
		t.Error("a record without its arch decoded")
	}
	none := make([]byte, 24)
	if got, err := decodeSyscallInfo(none); err != nil || got.op != 0 || got.nr != 0 {
		t.Errorf("a non-syscall stop decoded as %+v, %v", got, err)
	}
}

// The helper runs with the tracer's credentials, so a task whose own exec
// would have run it with less must be refused (#17286): a task confined with
// CAP_SETUID dropped from its bounding set, an inheritable or ambient set
// that differs, or a seccomp filter the tracer does not have. Every one of
// them would let the brokered helper do what the task's exec could not. A
// task that is root in any uid, or holds any capability, is refused too: it
// can replace the root-owned helper (or open its directories) between the
// broker's checks and the exec, and the broker would then run build code
// outside the trace.
func TestSetIDBrokerStatusRefusal(t *testing.T) {
	const tracer = "Name:\tcilock\nTgid:\t4242\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 \n" +
		"NoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n" +
		"CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
	task := func(old, new string) string { return strings.Replace(tracer, old, new, 1) }
	cases := []struct {
		name  string
		task  string
		admit bool
	}{
		{"same credentials", tracer, true},
		{"not a thread-group leader", task("Tgid:\t4242", "Tgid:\t1"), false},
		{"no_new_privs", task("NoNewPrivs:\t0", "NoNewPrivs:\t1"), false},
		{"uid differs", task("Uid:\t1000\t1000\t1000\t1000", "Uid:\t1001\t1001\t1001\t1001"), false},
		// CAP_SETUID (bit 7) removed from the bounding set only.
		{"reduced bounding set", task("CapBnd:\t000001ffffffffff", "CapBnd:\t000001ffffffff7f"), false},
		{"effective set differs", task("CapEff:\t0000000000000000", "CapEff:\t0000000000000080"), false},
		{"permitted set differs", task("CapPrm:\t0000000000000000", "CapPrm:\t0000000000000080"), false},
		{"inheritable set differs", task("CapInh:\t0000000000000000", "CapInh:\t0000000000000080"), false},
		{"ambient set differs", task("CapAmb:\t0000000000000000", "CapAmb:\t0000000000000080"), false},
		{"seccomp filter added", task("Seccomp:\t0\nSeccomp_filters:\t0", "Seccomp:\t2\nSeccomp_filters:\t1"), false},
		{"capability line missing", task("CapBnd:\t000001ffffffffff\n", ""), false},
		{"seccomp_filters on one side only", task("Seccomp_filters:\t0\n", ""), false},
	}
	// Root, or any capability, refuses even when the tracer matches it: root
	// without CAP_SYS_PTRACE (a container's default set) owns the helper and
	// /usr/bin, and CAP_DAC_OVERRIDE, CAP_FOWNER or CAP_CHOWN reach them.
	privileged := []struct{ name, status string }{
		{"root, no capabilities", task("Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t0\t0")},
		{"root without CAP_SYS_PTRACE", strings.NewReplacer(
			"Uid:\t1000\t1000\t1000\t1000", "Uid:\t0\t0\t0\t0",
			"CapPrm:\t0000000000000000", "CapPrm:\t000001fffff7ffff",
			"CapEff:\t0000000000000000", "CapEff:\t000001fffff7ffff").Replace(tracer)},
		{"saved uid root", task("Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t1000\t0\t1000")},
		{"filesystem uid root", task("Uid:\t1000\t1000\t1000\t1000", "Uid:\t1000\t1000\t1000\t0")},
		{"CAP_DAC_OVERRIDE", strings.NewReplacer(
			"CapPrm:\t0000000000000000", "CapPrm:\t0000000000000002",
			"CapEff:\t0000000000000000", "CapEff:\t0000000000000002").Replace(tracer)},
		{"ambient CAP_FOWNER", strings.NewReplacer(
			"CapPrm:\t0000000000000000", "CapPrm:\t0000000000000008",
			"CapAmb:\t0000000000000000", "CapAmb:\t0000000000000008").Replace(tracer)},
	}
	for _, tc := range privileged {
		t.Run(tc.name, func(t *testing.T) {
			if why := setIDBrokerStatusRefusal([]byte(tc.status), []byte(tc.status), 4242); why == "" {
				t.Fatal("brokered for a task that can replace the helper it would run")
			}
		})
	}
	// A kernel before 5.9 prints no Seccomp_filters line for anyone.
	old := strings.Replace(tracer, "Seccomp_filters:\t0\n", "", 1)
	if why := setIDBrokerStatusRefusal([]byte(old), []byte(old), 4242); why != "" {
		t.Fatalf("refused on a kernel without Seccomp_filters: %s", why)
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			why := setIDBrokerStatusRefusal([]byte(tc.task), []byte(tracer), 4242)
			if tc.admit && why != "" {
				t.Fatalf("refused: %s", why)
			}
			if !tc.admit && why == "" {
				t.Fatal("admitted a task whose own exec would have run the helper with less")
			}
		})
	}
}

// No per-task LSM attribute the broker enumerates may differ from the
// tracer's without refusing (#17286): the helper runs under the tracer's
// confinement, so a task in a stricter profile, with a pending exec
// transition, or with a create-label of its own is traced, not brokered.
func TestNoLSMAttributeOfTheTaskMayDifferFromTheTracersAndBeBrokered(t *testing.T) {
	same := func(who, name string) (string, error) { return "unconfined\n", nil }
	if why := setIDBrokerLSMRefusal(same, "42"); why != "" {
		t.Fatalf("identical attributes refused: %s", why)
	}
	absent := func(who, name string) (string, error) { return "", unix.EINVAL }
	if why := setIDBrokerLSMRefusal(absent, "42"); why != "" {
		t.Fatalf("an LSM that has no attributes refused: %s", why)
	}
	for _, attr := range setIDBrokerLSMAttrs {
		differs := func(who, name string) (string, error) {
			if who == "42" && name == attr {
				return "restricted\n", nil
			}
			return "unconfined\n", nil
		}
		if why := setIDBrokerLSMRefusal(differs, "42"); !strings.Contains(why, attr) {
			t.Fatalf("a task whose %s differs was not refused for it: %q", attr, why)
		}
		oneSideUnreadable := func(who, name string) (string, error) {
			if who == "42" && name == attr {
				return "", errors.New("EACCES")
			}
			return "unconfined\n", nil
		}
		if why := setIDBrokerLSMRefusal(oneSideUnreadable, "42"); !strings.Contains(why, attr) {
			t.Fatalf("a task whose %s is unreadable was not refused for it: %q", attr, why)
		}
	}
}

// A task that reaches a syscall stop after its execve became exit_group did
// not exit (an inherited filter refused the call): it is killed, not resumed.
func TestEveryBrokeredTaskThatSurvivesItsExitGroupIsKilled(t *testing.T) {
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep: %v", err)
	}
	pid := cmd.Process.Pid
	p := &ptraceContext{brokeredExit: map[int]bool{pid: true}}
	p.handleSyscallStop(pid)
	err := cmd.Wait()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || !ee.Sys().(syscall.WaitStatus).Signaled() || ee.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("the surviving brokered task was not killed: %v", err)
	}
	if p.brokeredExit[pid] || p.setIDBrokerContinued != 1 {
		t.Fatalf("bookkeeping: brokeredExit=%v continued=%d", p.brokeredExit, p.setIDBrokerContinued)
	}
}

// confinementWorld is a fake procfs: files and links per who ("self" or a
// pid), each a field the broker's admission may or may not compare.
type confinementWorld struct {
	files map[string]map[string]string
	links map[string]map[string]string
}

func (w *confinementWorld) reader() procReader {
	return procReader{
		file: func(who, rel string) ([]byte, error) {
			if v, ok := w.files[who][rel]; ok {
				return []byte(v), nil
			}
			return nil, fmt.Errorf("%s: %w", rel, fs.ErrNotExist)
		},
		link: func(who, rel string) (string, error) {
			if v, ok := w.links[who][rel]; ok {
				return v, nil
			}
			return "", fmt.Errorf("%s: %w", rel, fs.ErrNotExist)
		},
	}
}

const sweepLimits = "Limit                     Soft Limit           Hard Limit           Units     \n" +
	"Max cpu time              unlimited            unlimited            seconds   \n" +
	"Max file size             unlimited            unlimited            bytes     \n" +
	"Max processes             63000                63000                processes \n" +
	"Max open files            1024                 524288               files     \n" +
	"Max nice priority         0                    0                    \n"

// sweepStatus is a status file for a task that is not root and holds no
// capability, with every compared line present.
func sweepStatus(pid string) string {
	return "Name:\tx\nTgid:\t" + pid + "\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t1000 \n" +
		"NoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n" +
		"CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n" +
		"CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n" +
		"Speculation_Store_Bypass:\tthread vulnerable\nSpeculationIndirectBranch:\tconditional enabled\n"
}

func newConfinementWorld() *confinementWorld {
	one := func(pid string) (map[string]string, map[string]string) {
		files := map[string]string{
			"status": sweepStatus(pid), "cgroup": "0::/user.slice/a.scope\n", "personality": "00000000\n",
			"limits": sweepLimits,
		}
		for _, a := range []string{"current", "exec", "fscreate", "keycreate", "sockcreate"} {
			files["attr/"+a] = "unconfined\n"
		}
		links := map[string]string{"root": "/"}
		for _, ns := range []string{"mnt", "user", "pid", "net", "ipc", "uts", "cgroup", "time"} {
			links["ns/"+ns] = ns + ":[4026531840]"
		}
		return files, links
	}
	w := &confinementWorld{files: map[string]map[string]string{}, links: map[string]map[string]string{}}
	w.files["self"], w.links["self"] = one("1")
	w.files["4242"], w.links["4242"] = one("4242")
	return w
}

// The confinement set the admission must compare. Hardcoded here, apart from
// the production lists, so dropping a field from them is a failure, not a
// silent shrink of the sweep.
var (
	sweepStatusFields = []string{"Uid", "Gid", "Groups", "CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb",
		"NoNewPrivs", "Seccomp", "Seccomp_filters", "Speculation_Store_Bypass", "SpeculationIndirectBranch"}
	sweepNamespaces = []string{"mnt", "user", "pid", "net", "ipc", "uts", "cgroup", "time"}
	sweepFiles      = []string{"cgroup", "personality", "limits"}
	sweepAttrs      = []string{"current", "exec", "fscreate", "keycreate", "sockcreate"}
)

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// No task whose confinement differs from the tracer's on ANY field is
// brokered (#17286). One mutation per field of the whole set, each applied
// to the task alone against a world that is otherwise admitted; and the
// admitted world itself must be admitted, or the sweep proves nothing.
func TestNoTaskWhoseConfinementDiffersOnAnyFieldIsBrokered(t *testing.T) {
	if why := setIDBrokerConfinementRefusal(newConfinementWorld().reader(), 4242); why != "" {
		t.Fatalf("the identical, unprivileged task was refused: %s", why)
	}
	for _, f := range sweepStatusFields {
		if !contains(setIDBrokerSameFields, f) {
			t.Errorf("status field %s is not in the compared set", f)
		}
	}
	for _, f := range sweepNamespaces {
		if !contains(setIDBrokerNamespaces, f) {
			t.Errorf("namespace %s is not in the compared set", f)
		}
	}
	for _, f := range sweepFiles {
		if !contains(setIDBrokerSameFiles, f) {
			t.Errorf("file %s is not in the compared set", f)
		}
	}
	type mutation struct {
		name  string
		apply func(w *confinementWorld)
		want  string // the refusal must name this
	}
	muts := make([]mutation, 0, 2*len(sweepStatusFields)+3*len(sweepNamespaces)+3*len(sweepFiles)+2*len(sweepAttrs)+7)
	statusValue := map[string]string{
		"Uid": "1001\t1001\t1001\t1001", "Gid": "1001\t1001\t1001\t1001", "Groups": "1000 1001 ",
		"CapInh": "0000000000000080", "CapPrm": "0000000000000080", "CapEff": "0000000000000080",
		"CapBnd": "000001ffffffff7f", "CapAmb": "0000000000000080", "NoNewPrivs": "1", "Seccomp": "2",
		"Seccomp_filters": "1", "Speculation_Store_Bypass": "thread force mitigated",
		"SpeculationIndirectBranch": "always enabled",
	}
	for _, f := range sweepStatusFields {
		muts = append(muts, mutation{"status " + f, func(w *confinementWorld) {
			w.files["4242"]["status"] = regexp.MustCompile(`(?m)^`+f+`:.*$`).ReplaceAllLiteralString(w.files["4242"]["status"], f+":\t"+statusValue[f])
		}, f})
		muts = append(muts, mutation{"status " + f + " missing on the task", func(w *confinementWorld) {
			w.files["4242"]["status"] = regexp.MustCompile(`(?m)^`+f+`:.*\n`).ReplaceAllLiteralString(w.files["4242"]["status"], "")
		}, ""})
	}
	for _, ns := range sweepNamespaces {
		muts = append(muts,
			mutation{"ns " + ns, func(w *confinementWorld) { w.links["4242"]["ns/"+ns] = ns + ":[4026532999]" }, ns},
			mutation{"ns " + ns + " unreadable on the task", func(w *confinementWorld) { delete(w.links["4242"], "ns/"+ns) }, ns},
			mutation{"ns " + ns + " unreadable on the tracer", func(w *confinementWorld) { delete(w.links["self"], "ns/"+ns) }, ns})
	}
	fileValue := map[string]string{
		"cgroup": "0::/system.slice/other.service\n", "personality": "00400000\n",
		"limits": strings.Replace(sweepLimits, "Max processes             63000                63000", "Max processes             10                   63000", 1),
	}
	for _, f := range sweepFiles {
		muts = append(muts,
			mutation{"file " + f, func(w *confinementWorld) { w.files["4242"][f] = fileValue[f] }, f},
			mutation{"file " + f + " unreadable on the task", func(w *confinementWorld) { delete(w.files["4242"], f) }, f},
			mutation{"file " + f + " unreadable on the tracer", func(w *confinementWorld) { delete(w.files["self"], f) }, f})
	}
	for _, a := range sweepAttrs {
		muts = append(muts,
			mutation{"attr " + a, func(w *confinementWorld) { w.files["4242"]["attr/"+a] = "restricted\n" }, a},
			mutation{"attr " + a + " unreadable on the task only", func(w *confinementWorld) { delete(w.files["4242"], "attr/"+a) }, a})
	}
	muts = append(muts,
		mutation{"hard limit", func(w *confinementWorld) {
			w.files["4242"]["limits"] = strings.Replace(sweepLimits, "63000                processes", "100                  processes", 1)
		}, "limits"},
		mutation{"root differs", func(w *confinementWorld) { w.links["4242"]["root"] = "/srv/jail" }, "root"},
		mutation{"root unreadable", func(w *confinementWorld) { delete(w.links["4242"], "root") }, "root"},
		mutation{"tracer root differs", func(w *confinementWorld) { w.links["self"]["root"] = "/srv/jail" }, "root"},
		mutation{"not a thread-group leader", func(w *confinementWorld) {
			w.files["4242"]["status"] = strings.Replace(w.files["4242"]["status"], "Tgid:\t4242", "Tgid:\t1", 1)
		}, "leader"},
		mutation{"status unreadable", func(w *confinementWorld) { delete(w.files["4242"], "status") }, "status"},
		mutation{"tracer status unreadable", func(w *confinementWorld) { delete(w.files["self"], "status") }, "status"})
	for _, m := range muts {
		t.Run(m.name, func(t *testing.T) {
			w := newConfinementWorld()
			m.apply(w)
			why := setIDBrokerConfinementRefusal(w.reader(), 4242)
			if why == "" {
				t.Fatal("brokered a task whose confinement differs from the tracer's")
			}
			if m.want != "" && !strings.Contains(why, m.want) {
				t.Fatalf("refused for the wrong reason: %q does not name %q", why, m.want)
			}
		})
	}
	// The one deliberate leniency: the soft open-files limit, which a Go
	// runtime raises at start, and a kernel with no time namespace.
	w := newConfinementWorld()
	w.files["4242"]["limits"] = strings.Replace(sweepLimits, "1024                 524288", "524288               524288", 1)
	delete(w.links["4242"], "ns/time")
	delete(w.links["self"], "ns/time")
	if why := setIDBrokerConfinementRefusal(w.reader(), 4242); why != "" {
		t.Fatalf("refused on a soft open-files difference or a kernel with no time namespace: %s", why)
	}
}

// Against the real procfs, a child of the tracer that changed nothing is
// admitted (unless the tracer itself is root or capable, which the broker
// never serves): the field formats the comparison parses are the kernel's.
func TestSetIDBrokerAdmitsAnUnchangedChildOnTheRealProcfs(t *testing.T) {
	if self, err := os.ReadFile("/proc/self/status"); err != nil || setIDBrokerPrivilegeRefusal(self) != "" {
		t.Skip("the tracer is root or holds capabilities: the broker refuses every task with its credentials")
	}
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start sleep: %v", err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if why := setIDBrokerTaskRefusal(cmd.Process.Pid); why != "" {
		t.Fatalf("an unchanged child of the tracer was refused: %s", why)
	}
}

// Every optional field the admission lets both sides lack (each LSM
// attribute, the time namespace) is waved through only on an error that says
// the kernel does not have it. Any other error on both sides, or a mix of an
// absence and another error, is confinement nobody verified and refuses
// (#17286).
func TestEveryOptionalConfinementFieldRefusesOnAnErrorThatIsNotAbsence(t *testing.T) {
	absent := []error{fs.ErrNotExist, unix.EINVAL, unix.EOPNOTSUPP, unix.ENOSYS}
	unverified := []error{unix.EACCES, unix.EPERM, unix.EIO, errors.New("boom")}
	for _, attr := range setIDBrokerLSMAttrs {
		for _, a := range absent {
			both := func(who, name string) (string, error) { return "", a }
			if why := setIDBrokerLSMRefusal(both, "42"); why != "" {
				t.Errorf("%s absent on both sides as %v refused: %s", attr, a, why)
			}
		}
		for _, u := range unverified {
			for _, other := range append([]error{u}, absent...) {
				read := func(who, name string) (string, error) {
					if name != attr {
						return "unconfined\n", nil
					}
					if who == "42" {
						return "", u
					}
					return "", other
				}
				if why := setIDBrokerLSMRefusal(read, "42"); !strings.Contains(why, attr) {
					t.Errorf("%s with task %v and tracer %v was not refused: %q", attr, u, other, why)
				}
			}
		}
	}
	for _, u := range unverified {
		w := newConfinementWorld()
		r := w.reader()
		inner := r.link
		r.link = func(who, rel string) (string, error) {
			if rel == "ns/time" {
				return "", u
			}
			return inner(who, rel)
		}
		if why := setIDBrokerConfinementRefusal(r, 4242); !strings.Contains(why, "time namespace") {
			t.Errorf("time namespace unreadable on both sides as %v was not refused: %q", u, why)
		}
	}
}
