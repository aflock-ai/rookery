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

// #13337 (Adobe F25): how a rename or unlink path is resolved for the tracee
// (chmod names the kernel walk's own object; see chmodTarget). Each case below was a
// review finding on #13350 or #13474: a lexical join against the cwd or dirfd
// names the wrong file for symlinked parents, `..` after a symlink,
// /proc/self, trailing slashes, a 40-link parent, and the tracee's own mounts.

package commandrun

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/internal/hosttracing"
	"golang.org/x/sys/unix"
)

func resolveName4(t *testing.T, pid int, dirfd int32, path string) string {
	t.Helper()
	got, ok := resolveAtPath(pid, dirfd, path, false)
	if !ok {
		t.Fatalf("resolveAtPath(%d, %d, %q): base unreadable", pid, dirfd, path)
	}
	return got
}

func TestResolveAtPathWalksTheParentForTheTracee(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"a/b", "other/in"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// link -> other/in, so link/../x is other/x, not ./x.
	if err := os.Symlink(filepath.Join(dir, "other", "in"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	// AT_FDCWD is the cwd of a tracee in dir, not this process's: ours is
	// read through the leader thread, which t.Chdir may not move (#14020).
	tracee, _ := standInTracee(t, dir, waitScript)
	dfd, err := unix.Open(filepath.Join(dir, "a"), unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	self := os.Getpid() // a dirfd is ours: the descriptor table is the process's

	for _, tc := range []struct {
		name  string
		dirfd int32
		path  string
		want  string
	}{
		{"cwd relative", unix.AT_FDCWD, "a/b/f", filepath.Join(dir, "a/b/f")},
		{"dirfd relative", int32(dfd), "b/f", filepath.Join(dir, "a/b/f")}, //nolint:gosec // a test fd
		{"absolute ignores dirfd", int32(dfd), "/x/./y", "/x/y"},           //nolint:gosec // a test fd
		{"dotdot through a symlink", unix.AT_FDCWD, "link/../x", filepath.Join(dir, "other/x")},
		{"last component not followed", unix.AT_FDCWD, "link", filepath.Join(dir, "link")},
		{"symlinked parent resolved", unix.AT_FDCWD, "link/f", filepath.Join(dir, "other/in/f")},
		{"absolute symlinked parent resolved", unix.AT_FDCWD, filepath.Join(dir, "link/f"), filepath.Join(dir, "other/in/f")},
		{"missing parent joined lexically", unix.AT_FDCWD, "nope/f", filepath.Join(dir, "nope/f")},
		{"trailing slash after a symlink and dotdot", unix.AT_FDCWD, "link/../x/", filepath.Join(dir, "other/x")},
		{"trailing slashes on a plain name", unix.AT_FDCWD, "a//", filepath.Join(dir, "a")},
		{"root", unix.AT_FDCWD, "//", "/"},
		// Review round 3: a last "." or ".." is walked, not kept as a name.
		{"last dot after a symlink walked", unix.AT_FDCWD, "link/.", filepath.Join(dir, "other/in")},
		{"last dotdot after a symlink walked", unix.AT_FDCWD, "link/..", filepath.Join(dir, "other")},
		{"last dot with a trailing slash walked", unix.AT_FDCWD, "link/./", filepath.Join(dir, "other/in")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid := tracee
			if tc.dirfd != unix.AT_FDCWD {
				pid = self
			}
			if got := resolveName4(t, pid, tc.dirfd, tc.path); got != tc.want {
				t.Errorf("resolveAtPath(%d, %q) = %q, want %q", tc.dirfd, tc.path, got, tc.want)
			}
		})
	}
}

// /proc/self names the reader. Resolved by the tracer it is cilock's; the
// kernel resolved it as the tracee's. The tracee here is a child elsewhere.
func TestResolveAtPathReadsProcSelfAsTheTracee(t *testing.T) {
	childDir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir()) // the tracer's cwd is somewhere else
	cmd := exec.Command("sleep", "60")
	cmd.Dir = childDir
	if err := cmd.Start(); err != nil {
		t.Skipf("no sleep: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	pid := cmd.Process.Pid
	// /dev/fd -> /proc/self/fd, so its .. is /proc/<tracee> too.
	for _, path := range []string{"/proc/self/cwd/a", "/proc/thread-self/cwd/a", "/dev/fd/../cwd/a"} {
		if got, want := resolveName4(t, pid, unix.AT_FDCWD, path), filepath.Join(childDir, "a"); got != want {
			t.Errorf("resolveAtPath(child, %q) = %q, want %q", path, got, want)
		}
	}
}

// /proc/self is the process (tgid), /proc/thread-self the thread: a thread
// that unshared its fs and changed directory still resolves /proc/self/cwd
// to the leader's cwd. It runs in a fresh child (printThreadCwdReadings),
// whose leader is chdir'd before any thread can take an fs of its own; this
// process's leader may already have one (#14020).
func TestResolveAtPathSelfIsTheProcessNotTheThread(t *testing.T) {
	leaderDir, threadDir := realTempDir(t), realTempDir(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self) //nolint:gosec // this test binary
	cmd.Env = append(os.Environ(), threadCwdEnv+"="+leaderDir+string(filepath.ListSeparator)+threadDir)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("thread-cwd child: %v\n%s", err, out)
	}
	line := strings.TrimSpace(string(out))
	if strings.HasPrefix(line, "skip: ") {
		t.Skipf("cannot give a thread its own cwd here: %s", strings.TrimPrefix(line, "skip: "))
	}
	var r [2]string
	if _, err := fmt.Sscanf(line, "thread %q %q", &r[0], &r[1]); err != nil {
		t.Fatalf("thread-cwd child said %q: %v", line, err)
	}
	if want := filepath.Join(leaderDir, "a"); r[0] != want {
		t.Errorf("/proc/self/cwd/a from a thread = %q, want the process's %q", r[0], want)
	}
	if want := filepath.Join(threadDir, "a"); r[1] != want {
		t.Errorf("/proc/thread-self/cwd/a from a thread = %q, want the thread's %q", r[1], want)
	}
}

// The kernel follows up to 40 links in a pathname, starting AT the cwd or
// dirfd: reaching that directory is not one of them.
func TestResolveAtPathAllowsFortyLinksInThePathname(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 40; i++ { // l1 -> l2 -> ... -> l40 -> src
		target := fmt.Sprintf("l%d", i+1)
		if i == 40 {
			target = "src"
		}
		if err := os.Symlink(target, filepath.Join(dir, fmt.Sprintf("l%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	tracee, _ := standInTracee(t, dir, waitScript)
	if got, want := resolveName4(t, tracee, unix.AT_FDCWD, "l1/f"), filepath.Join(dir, "src", "f"); got != want {
		t.Errorf("resolveAtPath(l1/f) = %q, want %q", got, want)
	}
}

// End to end: mv (renameat2) and sed -i (rename(2), renameat on arm64) run in
// a subdirectory are recorded with absolute paths in that directory.
func TestPtraceRecordsMvAndSedRenamesInTheTraceeCwd(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	sub := filepath.Join(dir, "src", "main")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "a.java"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "bin")
	sh := copyExecutable(t, "sh", bin)
	mv := copyExecutable(t, "mv", bin)
	sed := copyExecutable(t, "sed", bin)
	rc, err := runAutoTraced(t, dir, []string{sh, "-c", "cd src/main && " + mv + " a.java b.java && " + sed + " -i s/x/q/ b.java"})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	realSub, err := filepath.EvalSymlinks(sub)
	if err != nil {
		t.Fatal(err)
	}
	b := filepath.Join(realSub, "b.java")
	sawMv, sawSed := false, false
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, r := range fo.Renames {
			if r.OldPath == filepath.Join(realSub, "a.java") && r.NewPath == b {
				sawMv = true
			} else if r.NewPath == b && filepath.Dir(r.OldPath) == realSub {
				sawSed = true
			}
		}
	}
	if !sawMv || !sawSed {
		t.Errorf("mv recorded=%v, sed -i recorded=%v; want both under %s", sawMv, sawSed, realSub)
	}
}

// chrootEnv makes this test binary, as a child, chroot into the named
// directory, chdir to /work, say "ready", and wait for stdin to close.
// bindEnv ("src:dst"), in a child with its own mount namespace, bind-mounts
// src over dst instead, and newProcEnv mounts a new procfs instance at the
// named directory. bindEnv may join several by ',', and %PPID% and %PID% in a
// dst are the child's parent's pid and its own.
const (
	chrootEnv = "COMMANDRUN_TEST_CHROOT"
	// chrootCwdEnv is where the chrooted child changes directory ("/work"
	// when unset).
	chrootCwdEnv = "COMMANDRUN_TEST_CHROOT_CWD"
	bindEnv      = "COMMANDRUN_TEST_BIND_OVER"
	newProcEnv   = "COMMANDRUN_TEST_NEW_PROC"
)

func init() {
	jail, bind, newProc := os.Getenv(chrootEnv), os.Getenv(bindEnv), os.Getenv(newProcEnv)
	oracle := os.Getenv(oracleEnv)
	if jail == "" && bind == "" && newProc == "" && oracle == "" {
		return
	}
	if newProc != "" {
		if err := unix.Mount("proc", newProc, "proc", 0, ""); err != nil {
			fmt.Println("mount proc:", err)
			os.Exit(5)
		}
	}
	if jail != "" {
		if err := unix.Chroot(jail); err != nil {
			fmt.Println("chroot:", err)
			os.Exit(2)
		}
		cwd := os.Getenv(chrootCwdEnv)
		if cwd == "" {
			cwd = "/work"
		}
		if err := unix.Chdir(cwd); err != nil {
			fmt.Println("chdir:", err)
			os.Exit(3)
		}
	}
	for _, b := range strings.Split(bind, ",") {
		src, dst, ok := strings.Cut(b, ":")
		if !ok {
			continue
		}
		dst = strings.NewReplacer("%PPID%", strconv.Itoa(os.Getppid()), "%PID%", strconv.Itoa(os.Getpid())).Replace(dst)
		if err := unix.Mount(src, dst, "", unix.MS_BIND, ""); err != nil {
			fmt.Println("bind mount:", err)
			os.Exit(4)
		}
	}
	fmt.Println("ready")
	if oracle != "" {
		serveOracle(oracle)
		os.Exit(0)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// oracleEnv makes the child an oracle for the kernel's own path walk: it
// opens the directory named by the variable as a dirfd, a pipe and a deleted
// file, prints "fds <dirfd> <pipe-read-end> <deleted>", then answers each "<cwd|dirfd> <path>" line
// with what the kernel resolves for a rename or unlink of that path in this
// process's context: "OK <dev> <ino> <name>" for the parent directory it walks
// to and the last component it acts on, or "REFUSE" when the call would fail
// before acting (the parent cannot be walked, or the name is "." or "..").
// kernelChmodObject answers "chmod/<base>" and "chmodnf/<base>"
// (AT_SYMLINK_NOFOLLOW), base also "pipe" or "deleted".
const oracleEnv = "COMMANDRUN_TEST_PATH_ORACLE"

func serveOracle(dirfdPath string) {
	dirfd, err := unix.Open(dirfdPath, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		fmt.Println("open dirfd:", err)
		os.Exit(6)
	}
	var pipe [2]int
	if err := unix.Pipe(pipe[:]); err != nil {
		fmt.Println("pipe:", err)
		os.Exit(7)
	}
	name := fmt.Sprintf("oracle-deleted-%d", os.Getpid())
	deleted, err := unix.Openat(dirfd, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL, 0o600)
	if err != nil || unix.Unlinkat(dirfd, name, 0) != nil {
		fmt.Println("deleted file:", err)
		os.Exit(8)
	}
	fmt.Printf("fds %d %d %d\n", dirfd, pipe[0], deleted)
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		base, path, _ := strings.Cut(sc.Text(), " ")
		op, base, chmod := strings.Cut(base, "/")
		if !chmod {
			base = op
		}
		fd := unix.AT_FDCWD
		switch base {
		case "dirfd":
			fd = dirfd
		case "pipe":
			fd = pipe[0]
		case "deleted":
			fd = deleted
		}
		if chmod {
			fmt.Println(kernelChmodObject(fd, path, op == "chmodnf"))
			continue
		}
		fmt.Println(kernelPathOpTarget(fd, path))
	}
	if err := sc.Err(); err != nil {
		fmt.Println("read stdin:", err)
		os.Exit(9)
	}
}

// kernelChmodObject opens path from dirfd as chmod walks it (dirfd itself for
// ""), and answers "OK <dev> <ino>", or "REFUSE" when the chmod would fail.
func kernelChmodObject(dirfd int, path string, nofollow bool) string {
	fd := dirfd
	if path == "" && dirfd == unix.AT_FDCWD {
		path = "." // the cwd itself; Fstat(AT_FDCWD) is EBADF
	}
	if path != "" {
		flags := unix.O_PATH | unix.O_CLOEXEC
		if nofollow {
			flags |= unix.O_NOFOLLOW
		}
		var err error
		if fd, err = unix.Openat(dirfd, path, flags, 0); err != nil {
			return "REFUSE"
		}
		defer func() { _ = unix.Close(fd) }()
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "REFUSE"
	}
	return fmt.Sprintf("OK %d %d", uint64(st.Dev), st.Ino) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
}

// kernelPathOpTarget asks the kernel, in this process, which directory and
// name a rename or unlink of path acts on: the parent is opened exactly as
// the syscall walks it (every link and magic link followed), and the last
// component is the one the syscall takes as given.
func kernelPathOpTarget(dirfd int, path string) string {
	trimmed := strings.TrimRight(path, "/")
	if trimmed == "" {
		return "REFUSE"
	}
	parent, name := filepath.Split(trimmed)
	if name == "." || name == ".." {
		return "REFUSE"
	}
	if parent == "" {
		parent = "."
	}
	fd, err := unix.Openat(dirfd, parent, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "REFUSE"
	}
	defer func() { _ = unix.Close(fd) }()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "REFUSE"
	}
	return fmt.Sprintf("OK %d %d %s", uint64(st.Dev), st.Ino, name) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
}

// startNSChild runs this test binary as a child in dir ("" for this test's
// cwd) with env set and, unless
// cilock runs as root, its own user namespace (CAP_SYS_CHROOT and
// CAP_SYS_ADMIN there), and waits for it to say "ready". unshare is the
// namespaces the child unshares after that (CLONE_NEWNS: Go makes its mounts
// private, so nothing it mounts reaches this test's view). It skips where the
// host forbids any of it.
func startNSChild(t *testing.T, dir string, unshare uintptr, env ...string) int {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	// A new pid namespace must be a clone flag: unshare(CLONE_NEWPID) moves
	// only the caller's later children, and a procfs mounted by the caller
	// itself would still belong to the old namespace.
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: unshare &^ syscall.CLONE_NEWPID, Cloneflags: unshare & syscall.CLONE_NEWPID}
	if os.Getuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a child in its own namespaces here: %v", err)
	}
	t.Cleanup(func() { _ = stdin.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	line, _ := bufio.NewReader(stdout).ReadString('\n')
	if strings.TrimSpace(line) != "ready" {
		t.Skipf("child could not set up its namespaces here: %q", line)
	}
	return cmd.Process.Pid
}

// Review round 4 on #13474: a tracee with cilock's root but its own mount
// namespace (the fanotify gate runs the build in one) can bind-mount over a
// directory cilock sees unchanged. Walked in cilock's mounts, a symlink there
// named a file the tracee's chmod never touched. The walk goes through the
// tracee's mounts.
func TestResolveAtWalksTheTraceesMountsNotCilocks(t *testing.T) {
	dir := realTempDir(t)
	for _, d := range []string{"work", "theirs", "safe", "sensitive"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// cilock's view: work/link -> safe. The tracee's: theirs over work, and
	// theirs/link -> sensitive.
	if err := os.Symlink(filepath.Join(dir, "safe"), filepath.Join(dir, "work", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sensitive"), filepath.Join(dir, "theirs", "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"safe", "sensitive"} {
		if err := os.WriteFile(filepath.Join(dir, d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	pid := startNSChild(t, "", syscall.CLONE_NEWNS, bindEnv+"="+filepath.Join(dir, "theirs")+":"+filepath.Join(dir, "work"))
	want := filepath.Join(dir, "sensitive", "f")
	for _, path := range []string{
		filepath.Join(dir, "work", "link", "f"), // rename/unlink: the parent is walked
		filepath.Join(dir, "work", "link") + "/f/",
	} {
		got, ok := resolveAtPath(pid, unix.AT_FDCWD, path, false)
		if ok && got != want {
			t.Errorf("resolveAtPath(tracee with a bind mount, %q) = %q placed, want %q (the tracee's mounts) or unplaced", path, got, want)
		}
		if !ok {
			t.Errorf("resolveAtPath(tracee in its own mount namespace, %q) unplaced; the walk can go through its mounts", path)
		}
	}
}

// Review round 6 on #13474: a procfs magic link carries its object's mount,
// and the kernel walks the rest of the path through that mount's namespace.
// /proc/<helper>/root, or a descriptor opened there, stats to the same
// directory the tracee sees by that name, yet a bind mount only the helper
// has sits under it: the helper's work/link -> sensitive, the tracee's
// work/link -> safe. Walking on in the tracee's mounts signed safe/f for a
// chmod of sensitive/f. The tracee here is this test process.
func TestResolveAtKeepsAMagicLinksMountContext(t *testing.T) {
	dir := realTempDir(t)
	for _, d := range []string{"work", "theirs", "safe", "sensitive"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(dir, "safe"), filepath.Join(dir, "work", "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sensitive"), filepath.Join(dir, "theirs", "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"safe", "sensitive"} {
		if err := os.WriteFile(filepath.Join(dir, d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	helper := startNSChild(t, "", syscall.CLONE_NEWNS, bindEnv+"="+filepath.Join(dir, "theirs")+":"+filepath.Join(dir, "work"))
	helperRoot := fmt.Sprintf("/proc/%d/root", helper)
	if _, err := os.Stat(helperRoot + dir); err != nil {
		t.Skipf("cannot reach the helper's root here: %v", err)
	}
	// The kernel's answer: through the helper's root, work/link/f is sensitive/f.
	kernel, err := os.Stat(helperRoot + filepath.Join(dir, "work", "link", "f"))
	if err != nil {
		t.Fatal(err)
	}
	if sens, err := os.Stat(filepath.Join(dir, "sensitive", "f")); err != nil || !os.SameFile(kernel, sens) {
		t.Fatalf("the helper's bind mount is not visible through its root (err %v)", err)
	}
	fd, err := unix.Open(helperRoot+dir, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	want := filepath.Join(dir, "sensitive", "f")
	self := os.Getpid()
	for _, tc := range []struct {
		name  string
		dirfd int32
		path  string
	}{
		{"helper root", unix.AT_FDCWD, helperRoot + filepath.Join(dir, "work", "link", "f")},
		{"dirfd in the helper's mounts", int32(fd), "work/link/f"},
		{"fd link in the helper's mounts", unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d/work/link/f", fd)},
	} {
		got, ok := resolveAtPath(self, tc.dirfd, tc.path, false)
		if ok && got != want {
			t.Errorf("%s: resolveAtPath(%q) = %q placed, want %q or unplaced", tc.name, tc.path, got, want)
		}
	}
}

// Review round 7 on #13474: a tracee in cilock's mount namespace can chroot
// into a non-recursive bind mount of "/". Its root is cilock's root directory,
// so the old check took cilock's mounts as its own, but the mounts under "/"
// are not in that bind: here a tmpfs over work holds work/link -> sensitive
// for cilock, while the tracee sees the directory beneath, work/link -> safe.
// Needs root (the mounts are made in this test's own namespace and removed).
func TestResolveAtWalksAChrootedBindOfRootThroughItsOwnMounts(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to bind-mount / and chroot")
	}
	dir := realTempDir(t)
	for _, d := range []string{"work", "safe", "sensitive", "rootbind"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{"safe", "sensitive"} {
		if err := os.WriteFile(filepath.Join(dir, d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(dir, "work")
	if err := os.Symlink(filepath.Join(dir, "safe"), filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", work, "tmpfs", 0, ""); err != nil {
		t.Skipf("cannot mount a tmpfs here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(work, unix.MNT_DETACH) })
	if err := os.Symlink(filepath.Join(dir, "sensitive"), filepath.Join(work, "link")); err != nil {
		t.Fatal(err)
	}
	rootbind := filepath.Join(dir, "rootbind")
	if err := unix.Mount("/", rootbind, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("cannot bind-mount / here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(rootbind, unix.MNT_DETACH) })
	pid := startNSChild(t, "", 0, chrootEnv+"="+rootbind, chrootCwdEnv+"=/")
	want := filepath.Join(dir, "safe", "f")
	if got, ok := resolveAtPath(pid, unix.AT_FDCWD, filepath.Join(work, "link", "f"), false); ok && got != want {
		t.Errorf("work/link/f = %q placed, want %q (the tracee's mounts) or unplaced", got, want)
	}
}

// Review round 8 on #13474: a magic link to an object with no path (a pipe,
// a socket, an anon inode) reads as relative text, "pipe:[123]". Walked as an
// ordinary link that text fails, and the walk fell back to the lexical
// /proc/<pid>/fd/N/... as placed. Every link below procfs's root is a magic
// link; one with no path is not placed.
func TestResolveAtDoesNotPlaceAMagicLinkWithNoPath(t *testing.T) {
	var p [2]int
	if err := unix.Pipe2(p[:], unix.O_CLOEXEC); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(p[0]); _ = unix.Close(p[1]) })
	self := os.Getpid()
	for _, path := range []string{
		fmt.Sprintf("/proc/self/fd/%d", p[0]),
		fmt.Sprintf("/proc/%d/fd/%d", self, p[1]),
		fmt.Sprintf("/dev/fd/%d", p[0]),
	} {
		if got, ok := resolveAtPath(self, unix.AT_FDCWD, path+"/x", false); ok {
			t.Errorf("%q/x (a parent through a pipe) placed as %q; the pipe has no name", path, got)
		}
	}
	// The ordinary links at procfs's root are still walked.
	got, ok := resolveAtPath(self, unix.AT_FDCWD, "/proc/net/x", false)
	if want := fmt.Sprintf("/proc/%d/net/x", self); !ok || got != want {
		t.Errorf("/proc/net/x = %q (ok=%v), want %q", got, ok, want)
	}
}

// Review round 5 on #13474: procfs is known by what it is, not by being at
// /proc. With /proc bind-mounted at altproc, altproc/self is the tracee's
// process, not cilock's; read as cilock's it signed cilock's cwd. A procfs
// instance other than cilock's numbers processes its own way, so nothing is
// placed through it.
func TestResolveAtKnowsProcfsWhereverItIsMounted(t *testing.T) {
	dir := realTempDir(t)
	childDir := filepath.Join(dir, "child")
	for _, d := range []string{"altproc", "newproc", "child"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(t.TempDir()) // cilock's cwd is somewhere else
	t.Run("the same procfs elsewhere", func(t *testing.T) {
		pid := startNSChild(t, childDir, syscall.CLONE_NEWNS, bindEnv+"=/proc:"+filepath.Join(dir, "altproc"))
		got, ok := resolveAtPath(pid, unix.AT_FDCWD, filepath.Join(dir, "altproc", "self", "cwd", "f"), false)
		if want := filepath.Join(childDir, "f"); ok && got != want {
			t.Errorf("altproc/self/cwd/f = %q placed, want the tracee's %q", got, want)
		}
		if !ok {
			t.Error("altproc/self/cwd/f unplaced; it is cilock's own procfs and can be read as the tracee's")
		}
	})
	t.Run("another procfs instance", func(t *testing.T) {
		newproc := filepath.Join(dir, "newproc")
		pid := startNSChild(t, childDir, syscall.CLONE_NEWNS, newProcEnv+"="+newproc)
		got, ok := resolveAtPath(pid, unix.AT_FDCWD, filepath.Join(newproc, "self", "cwd", "f"), false)
		if sameSuperblockAsProc(t, pid, newproc) {
			// Before Linux 5.8 every procfs mounted in one pid namespace is
			// one superblock: the "new" mount is cilock's own instance,
			// numbering the same pids, so it is read as the tracee's (#15536,
			// measured on RHEL 8's 4.18: same st_dev).
			if want := filepath.Join(childDir, "f"); !ok || got != want {
				t.Errorf("newproc/self/cwd/f = %q (ok=%v) on a kernel where newproc is cilock's procfs, want the tracee's %q", got, ok, want)
			}
			return
		}
		if ok {
			t.Errorf("newproc/self/cwd/f = %q placed through a procfs that is not cilock's", got)
		}
	})
	// A container's own /proc: a procfs of another pid namespace. Its pids are
	// that namespace's, and its superblock is its own on every kernel, so
	// nothing is placed through it, whatever the kernel version.
	t.Run("a procfs of another pid namespace", func(t *testing.T) {
		pidproc := filepath.Join(dir, "pidproc")
		if err := os.Mkdir(pidproc, 0o755); err != nil {
			t.Fatal(err)
		}
		pid := startNSChild(t, childDir, syscall.CLONE_NEWNS|syscall.CLONE_NEWPID, newProcEnv+"="+pidproc)
		if sameSuperblockAsProc(t, pid, pidproc) {
			t.Fatal("a procfs mounted in a new pid namespace shares cilock's superblock; the child is not in its own pid namespace")
		}
		if got, ok := resolveAtPath(pid, unix.AT_FDCWD, filepath.Join(pidproc, "self", "cwd", "f"), false); ok {
			t.Errorf("pidproc/self/cwd/f = %q placed through another pid namespace's procfs", got)
		}
	})
}

// sameSuperblockAsProc reports whether dir, as the tracee pid sees it, is the
// procfs superblock cilock's /proc is.
func sameSuperblockAsProc(t *testing.T, pid int, dir string) bool {
	t.Helper()
	var theirs, ours unix.Stat_t
	if err := unix.Stat(fmt.Sprintf("/proc/%d/root%s", pid, dir), &theirs); err != nil {
		t.Fatalf("stat the tracee's %s: %v", dir, err)
	}
	if err := unix.Stat("/proc", &ours); err != nil {
		t.Fatal(err)
	}
	return theirs.Dev == ours.Dev
}

// Review round 2 on #13474: a chrooted tracee resolves an absolute symlink
// target, an absolute path, and ".." at its root under its own root. A walk
// from cilock's root signed /tmp/victim for an unlink of /jail/tmp/victim.
// Such a name must not be placed (ok false: counted, coverage incomplete).
func TestResolveAtRefusesToPlaceANameForAChrootedTracee(t *testing.T) {
	jail := realTempDir(t)
	for _, d := range []string{"work", "tmp"} {
		if err := os.Mkdir(filepath.Join(jail, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/tmp", filepath.Join(jail, "work", "alias")); err != nil {
		t.Fatal(err)
	}
	// It exists, so only the root can refuse a chmod's name (#13608).
	if err := os.WriteFile(filepath.Join(jail, "tmp", "victim"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	pid := startNSChild(t, "", 0, chrootEnv+"="+jail)
	for _, path := range []string{"alias/victim", "/tmp/victim", "../../tmp/victim"} {
		if got, ok := resolveAtPath(pid, unix.AT_FDCWD, path, false); ok {
			t.Errorf("resolveAtPath(chrooted, %q) = %q placed; want it unplaced (the tracee's root is %s)", path, got, jail)
		}
	}
	// "/tmp/victim" in the tracee's root is jail/tmp/victim here.
	for _, path := range []string{"alias/victim", "/tmp/victim", "../../tmp/victim", ""} {
		if got, ok := chmodTarget(pid, unix.AT_FDCWD, path, path == "", true); ok {
			t.Errorf("chmodTarget(chrooted, %q) = %q placed; want it unplaced (the tracee's root is %s)", path, got, jail)
		}
	}
}

// traceUnderPtraceErr is traceUnderPtrace returning the run's error instead
// of failing, for a program whose own refusal means "not on this host".
func traceUnderPtraceErr(t *testing.T, dir string, argv []string) (*CommandRun, error) {
	t.Helper()
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	return runAutoTraced(t, dir, argv)
}

// pathOracle is a child started with oracleEnv: its pid, the descriptors it
// holds, and a line protocol to ask it what the kernel acts on.
type pathOracle struct {
	pid, dirfd, pipe int
	in               io.Writer
	out              *bufio.Reader
	deleted          int
}

func (o *pathOracle) ask(t *testing.T, base, path string) string {
	t.Helper()
	if _, err := fmt.Fprintf(o.in, "%s %s\n", base, path); err != nil {
		t.Fatal(err)
	}
	line, err := o.out.ReadString('\n')
	if err != nil {
		t.Fatalf("oracle: %v", err)
	}
	return strings.TrimSpace(line)
}

// startPathOracle is startNSChild for an oracle child; dirfdPath is resolved
// in the child's own view after its setup. It skips where the host forbids
// the namespaces.
func startPathOracle(t *testing.T, dir string, unshare uintptr, dirfdPath string, env ...string) *pathOracle {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Dir = dir
	cmd.Env = append(append(os.Environ(), env...), oracleEnv+"="+dirfdPath)
	// A new pid namespace must be a clone flag: unshare(CLONE_NEWPID) moves
	// only the caller's later children, and a procfs mounted by the caller
	// itself would still belong to the old namespace.
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: unshare &^ syscall.CLONE_NEWPID, Cloneflags: unshare & syscall.CLONE_NEWPID}
	if os.Getuid() != 0 {
		cmd.SysProcAttr.Cloneflags |= syscall.CLONE_NEWUSER
		cmd.SysProcAttr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		cmd.SysProcAttr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Skipf("cannot start a child in its own namespaces here: %v", err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	out := bufio.NewReader(stdout)
	if line, _ := out.ReadString('\n'); strings.TrimSpace(line) != "ready" {
		if strings.Contains(line, "bind mount: permission denied") && selinuxPermissiveForThisTest(t) {
			_ = in.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return startPathOracle(t, dir, unshare, dirfdPath, env...)
		}
		t.Skipf("child could not set up its namespaces here: %q", line)
	}
	o := &pathOracle{pid: cmd.Process.Pid, in: in, out: out}
	line, _ := out.ReadString('\n')
	if _, err := fmt.Sscanf(line, "fds %d %d %d", &o.dirfd, &o.pipe, &o.deleted); err != nil {
		t.Fatalf("oracle child: %q", line)
	}
	return o
}

// selinuxPermissiveForThisTest puts an enforcing SELinux host into permissive
// mode until t ends, and reports whether it did. RHEL 8 (the kernel matrix's
// rocky8 cell, and Rocky/RHEL customers) runs enforcing, and its policy
// refuses a bind mount over /proc/<pid>/fdinfo with EACCES, so the
// environment that gives the /proc/self/fdinfo cells their teeth could not be
// set up and those cells went unmeasured on 4.18 (#15560). Permissive mode
// measures the resolver for a tracee whose domain may make that mount. Only
// on a host dedicated to these tests and declared disposable, as root: a
// t.Cleanup does not run when the binary is killed or times out, so a host
// that outlives the run could be left permissive (#15582). The kernel
// matrix guest is discarded after each run and declares
// COMMANDRUN_TEST_DISPOSABLE_HOST=1. The latest mounton denial is logged as
// the evidence that SELinux, not the kernel, refused.
// disposableHostEnv declares a host whose state the run may change because
// it is thrown away afterwards (the kernel matrix guest). Read with os.Getenv
// like every COMMANDRUN_TEST_* switch here; the rookery subtree carries no
// Viper.
const disposableHostEnv = "COMMANDRUN_TEST_DISPOSABLE_HOST"

func selinuxPermissiveForThisTest(t *testing.T) bool {
	t.Helper()
	const enforce = "/sys/fs/selinux/enforce"
	if os.Getuid() != 0 || os.Getenv(disposableHostEnv) != "1" {
		return false
	}
	if ok, _ := hosttracing.Isolated(); !ok {
		return false
	}
	if b, err := os.ReadFile(enforce); err != nil || strings.TrimSpace(string(b)) != "1" {
		return false
	}
	if log, err := os.ReadFile("/var/log/audit/audit.log"); err == nil {
		for _, l := range strings.Split(string(log), "\n") {
			if strings.Contains(l, "avc:") && strings.Contains(l, "mounton") {
				t.Logf("SELinux denial: %s", l)
			}
		}
	}
	if err := os.WriteFile(enforce, []byte("0"), 0); err != nil {
		t.Logf("cannot set SELinux permissive: %v", err)
		return false
	}
	t.Cleanup(func() {
		if err := os.WriteFile(enforce, []byte("1"), 0); err != nil {
			t.Errorf("restore SELinux enforcing: %v", err)
		}
	})
	t.Log("SELinux is enforcing and refused the bind mount; this environment runs permissive")
	return true
}

// TestPtracePathOpNameIsTheObjectOrUnplaced is the property #13474's review
// rounds kept finding one cell of at a time: for a rename or unlink, the name
// resolveAtPath places must be the directory and component the kernel acts
// on, in the tracee's own context, or nothing is placed. It is checked over
// environments x paths x bases against the kernel itself: an oracle child set
// up in each environment opens the parent the way the syscall walks it, and
// the placed name, looked up through /proc/<child>/root, must reach that same
// (dev, ino) with the same last component. A cell where the kernel refuses
// the call (the parent cannot be walked) is not judged here: the call fails,
// and it is recorded only at its exit stop, if at all (#13462).
func TestPtracePathOpNameIsTheObjectOrUnplaced(t *testing.T) {
	d := realTempDir(t)
	for _, sub := range []string{"work/sub", "safe", "sensitive", "theirs/sub", "altproc", "newproc", "rootbind"} {
		if err := os.MkdirAll(filepath.Join(d, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"work/f", "work/sub/x", "safe/f", "sensitive/f", "theirs/f"} {
		if err := os.WriteFile(filepath.Join(d, f), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"work/link":   filepath.Join(d, "safe"),      // absolute
		"work/rel":    "../safe",                     // relative
		"theirs/link": filepath.Join(d, "sensitive"), // what a bind over work shows instead
		"theirs/rel":  "../sensitive",
	} {
		if err := os.Symlink(target, filepath.Join(d, link)); err != nil {
			t.Fatal(err)
		}
	}
	// links to files, and one to nothing: a chmod follows the last link (#13608)
	for _, l := range [][2]string{
		{"work/flink", filepath.Join(d, "safe", "f")}, {"work/frel", "../safe/f"}, {"work/dangling", filepath.Join(d, "missing")},
		{"theirs/flink", filepath.Join(d, "sensitive", "f")}, {"theirs/frel", "../sensitive/f"},
	} {
		if err := os.Symlink(l[1], filepath.Join(d, l[0])); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(d, "work")
	sub := filepath.Join(work, "sub")

	type env struct {
		name    string
		unshare uintptr
		dir     string
		dirfd   string // in the child's own view
		vars    []string
		root    bool // needs root in this test's namespace
	}
	envs := []env{
		{name: "plain", dir: work, dirfd: sub},
		{name: "own mounts, theirs over work", unshare: syscall.CLONE_NEWNS, dir: work, dirfd: sub, vars: []string{bindEnv + "=" + filepath.Join(d, "theirs") + ":" + work}},
		{name: "procfs also at altproc", unshare: syscall.CLONE_NEWNS, dir: work, dirfd: sub, vars: []string{bindEnv + "=/proc:" + filepath.Join(d, "altproc")}},
		{name: "a new procfs at newproc", unshare: syscall.CLONE_NEWNS, dir: work, dirfd: sub, vars: []string{newProcEnv + "=" + filepath.Join(d, "newproc")}},
		{name: "chroot", dir: "", dirfd: "/work/sub", vars: []string{chrootEnv + "=" + d, chrootCwdEnv + "=/work"}},
		{name: "chroot into a bind of /", dir: "", dirfd: sub, vars: []string{chrootEnv + "=" + filepath.Join(d, "rootbind"), chrootCwdEnv + "=" + work}, root: true},
		// /proc/self is the reader: a path through it differs per reader (#14120)
		{name: "a directory over each reader's /proc/<pid>/fdinfo", unshare: syscall.CLONE_NEWNS, dir: work, dirfd: sub, vars: []string{bindEnv + "=" +
			filepath.Join(d, "safe") + ":/proc/%PPID%/fdinfo," + filepath.Join(d, "sensitive") + ":/proc/%PID%/fdinfo"}},
	}
	// another process, in its own mounts, whose /proc links a path can cross
	other := startPathOracle(t, work, syscall.CLONE_NEWNS, sub, bindEnv+"="+filepath.Join(d, "theirs")+":"+work)

	teeth := map[string]cellTeeth{}
	for _, e := range envs {
		t.Run(e.name, func(t *testing.T) {
			if e.root {
				if os.Getuid() != 0 {
					t.Skip("needs root")
				}
				// theirs over work for this test, made first so that the
				// non-recursive bind of / the child chroots into does not
				// carry it: the child sees work itself.
				if err := unix.Mount(filepath.Join(d, "theirs"), work, "", unix.MS_BIND, ""); err != nil {
					t.Skipf("bind over work: %v", err)
				}
				t.Cleanup(func() { _ = unix.Unmount(work, unix.MNT_DETACH) })
				if err := unix.Mount("/", filepath.Join(d, "rootbind"), "", unix.MS_BIND, ""); err != nil {
					t.Skipf("bind /: %v", err)
				}
				t.Cleanup(func() { _ = unix.Unmount(filepath.Join(d, "rootbind"), unix.MNT_DETACH) })
			}
			o := startPathOracle(t, e.dir, e.unshare, e.dirfd, e.vars...)
			cells := []struct{ base, path string }{
				{"cwd", "f"}, {"cwd", "./f"}, {"cwd", "sub/../f"}, {"cwd", "link/f"}, {"cwd", "rel/f"},
				{"cwd", "link/./f"}, {"cwd", "link/../work/f"}, {"cwd", "rel/../work/f"}, {"cwd", "f/"},
				{"cwd", "sub/"}, {"cwd", "link"}, {"cwd", "link/"}, {"cwd", "link//f"},
				{"cwd", filepath.Join(work, "link", "f")}, {"cwd", filepath.Join(work, "rel") + "/f"},
				{"cwd", "/proc/self/cwd/f"}, {"cwd", "/proc/thread-self/cwd/link/f"},
				{"cwd", fmt.Sprintf("/dev/fd/%d/x", o.dirfd)}, {"cwd", fmt.Sprintf("/proc/self/fd/%d/../f", o.dirfd)},
				{"cwd", fmt.Sprintf("/proc/self/fd/%d/x", o.pipe)}, {"cwd", "/proc/self/root" + filepath.Join(work, "link", "f")},
				{"cwd", filepath.Join(d, "altproc", "self", "cwd", "f")}, {"cwd", filepath.Join(d, "newproc", "self", "cwd", "f")},
				{"cwd", "/proc/net/x"}, {"cwd", fmt.Sprintf("/proc/%d/root%s", other.pid, filepath.Join(work, "link", "f"))},
				{"cwd", fmt.Sprintf("/proc/%d/cwd/link/f", other.pid)}, {"cwd", fmt.Sprintf("/proc/%d/fd/%d/../link/f", other.pid, other.dirfd)},
				{"dirfd", "x"}, {"dirfd", "../f"}, {"dirfd", "../link/f"}, {"dirfd", "../rel/../work/f"}, {"dirfd", "../sub/./x"},
			}
			sharesRoot := e.name == "plain"
			type cell = struct{ base, path string }
			// The kernel refuses these in every environment (the parent is
			// a pipe); they show the resolver survives them, and judge nothing.
			refused := map[cell]bool{{"cwd", fmt.Sprintf("/proc/self/fd/%d/x", o.pipe)}: true}
			// Placing nothing passes every other cell, so these must be
			// placed where the tracee shares this test's root.
			floor := map[cell]bool{{"cwd", "f"}: true, {"cwd", "link/f"}: true, {"cwd", "rel/f"}: true, {"dirfd", "x"}: true, {"dirfd", "../link/f"}: true}
			var renames []oracleCell
			for _, c := range cells {
				truth := o.ask(t, c.base, c.path)
				dirfd := int32(unix.AT_FDCWD)
				if c.base == "dirfd" {
					dirfd = int32(o.dirfd) //nolint:gosec // a descriptor number
				}
				got, ok := resolveAtPath(o.pid, dirfd, c.path, false)
				must := sharesRoot && floor[c]
				renames = append(renames, oracleCell{fmt.Sprintf("rename %s %q", c.base, c.path), refused[c], truth, got, ok, func(got string, ok bool) string {
					if truth == "REFUSE" || !ok {
						if must {
							return fmt.Sprintf("unplaced or refused (oracle %q) in the floor", truth)
						}
						return "" // unplaced, or the kernel refuses the call
					}
					var dev, ino uint64
					var name string
					if _, err := fmt.Sscanf(truth, "OK %d %d %s", &dev, &ino, &name); err != nil {
						return fmt.Sprintf("oracle answer %q", truth)
					}
					var st unix.Stat_t
					err := unix.Stat(fmt.Sprintf("/proc/%d/root", o.pid)+filepath.Dir(got), &st)
					if err != nil || uint64(st.Dev) != dev || st.Ino != ino || filepath.Base(got) != name { //nolint:unconvert // Stat_t.Dev width differs across GOARCH
						return fmt.Sprintf("placed %q, but the kernel acts on %q in directory %d:%d (placed parent: %d:%d, err %v)",
							got, name, dev, ino, uint64(st.Dev), st.Ino, err) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
					}
					return ""
				}})
			}
			judgeOracleCells(t, renames, teeth, sharesRoot)
			judgeOracleCells(t, chmodCells(t, o, sharesRoot, cells, work), teeth, sharesRoot)
		})
	}
	// A cell no mutant fails in any environment checks nothing, as an oracle
	// that could not answer the cwd cell showed (#14120); one marked refused
	// must be refused everywhere, or the mark hides a cell that could check.
	for desc, tt := range teeth {
		switch {
		case tt.refused && tt.answered:
			t.Errorf("%s: marked refused, but the oracle answers it somewhere", desc)
		case !tt.refused && !tt.caught:
			t.Errorf("%s: no mutant fails it in any environment; it checks nothing", desc)
		}
	}
}

// oracleCell is one cell of an oracle table in one environment: the oracle's
// answer, the resolver's (got, ok), and judge, which says why an answer fails
// the cell, or "".
type oracleCell struct {
	desc    string
	refused bool
	truth   string
	got     string
	ok      bool
	judge   func(got string, ok bool) string
}

// cellTeeth is what the environments so far showed of one cell.
type cellTeeth struct{ refused, answered, caught bool }

// judgeOracleCells judges the resolver's answer to each cell, and each cell
// against two mutant resolvers: one that places a name reaching nothing, and
// one that places nothing. teeth records, per cell, whether either mutant
// failed it. With floor, each mutant must fail at least one cell here, or the
// table cannot tell it from a correct resolver.
func judgeOracleCells(t *testing.T, cells []oracleCell, teeth map[string]cellTeeth, floor bool) {
	t.Helper()
	var wrong, none bool
	for _, c := range cells {
		if msg := c.judge(c.got, c.ok); msg != "" {
			t.Errorf("%s: %s", c.desc, msg)
		}
		w, n := c.judge("/nonexistent-mutant/x", true) != "", c.judge("", false) != ""
		wrong, none = wrong || w, none || n
		tt := teeth[c.desc]
		tt.refused = c.refused
		tt.answered = tt.answered || c.truth != "REFUSE"
		tt.caught = tt.caught || w || n
		teeth[c.desc] = tt
	}
	if floor && !(wrong && none) {
		t.Errorf("no cell fails a resolver that places a wrong name (%v) or nothing (%v)", !wrong, !none)
	}
}

// chmodCells is TestPtracePathOpNameIsTheObjectOrUnplaced's
// follow-the-last-link dimension (#13608): for a chmod, fchmod, fchmodat or
// fchmodat2, the name chmodTarget places, looked up through
// /proc/<child>/root, must reach the (dev, ino) the oracle child opens the way
// chmod walks it (the last link followed, or not with AT_SYMLINK_NOFOLLOW),
// or nothing is placed. A cell the kernel refuses is not judged.
//
// Unplacing everything would pass that, so with sharesRoot (the tracee shares
// this test's root, which needs no privilege) the floor cells must be placed.
func chmodCells(t *testing.T, o *pathOracle, sharesRoot bool, cells []struct{ base, path string }, work string) []oracleCell {
	t.Helper()
	type chmodCell struct {
		base, path string
		nofollow   bool
	}
	all := make([]chmodCell, 0, len(cells)+32)
	for _, c := range cells {
		all = append(all, chmodCell{c.base, c.path, false})
	}
	for _, p := range []string{"link", "rel", "flink", "frel", "dangling", "link/", "flink/", filepath.Join(work, "flink")} {
		all = append(all, chmodCell{"cwd", p, false}, chmodCell{"cwd", p, true})
	}
	all = append(all, chmodCell{"dirfd", "../flink", false}, chmodCell{"dirfd", "../flink", true},
		chmodCell{"cwd", "", false}, chmodCell{"dirfd", "", false}, chmodCell{"pipe", "", false}, chmodCell{"deleted", "", false},
		chmodCell{"cwd", "/proc/self", false}, chmodCell{"cwd", "/proc/self/status", false},
		chmodCell{"cwd", fmt.Sprintf("/proc/self/fd/%d", o.deleted), false},
		chmodCell{"cwd", "/proc/self/fdinfo/f", false}, chmodCell{"cwd", "/proc/thread-self/../../fdinfo/f", false},
		chmodCell{"cwd", "/dev/fd/../fdinfo/f", false}, chmodCell{"cwd", "/proc/self/fdinfo/../fdinfo/f", false},
		chmodCell{"cwd", "/proc/net/dev", false},
		// the kernel ignores dirfd for an absolute path (review round 1 on #14120)
		chmodCell{"bad", filepath.Join(work, "f"), false}, chmodCell{"bad", filepath.Join(work, "flink"), false})
	floor := map[chmodCell]bool{
		{"cwd", "f", false}: true, {"cwd", "link", false}: true, {"cwd", "rel", false}: true,
		{"cwd", "flink", false}: true, {"cwd", "frel", false}: true, {"cwd", "flink", true}: true,
		{"cwd", "link/f", false}: true, {"dirfd", "../flink", false}: true, {"dirfd", "", false}: true,
		{"cwd", "", false}: true, {"bad", filepath.Join(work, "f"), false}: true, {"bad", filepath.Join(work, "flink"), false}: true,
	}
	// The kernel refuses these in every environment: a trailing slash after a
	// file, a link to nothing followed, a pipe as a directory, and a name
	// procfs does not have (/proc/net/dev below is the one it has).
	refused := map[chmodCell]bool{
		{"cwd", "f/", false}: true, {"cwd", "flink/", false}: true, {"cwd", "flink/", true}: true,
		{"cwd", "dangling", false}: true, {"cwd", fmt.Sprintf("/proc/self/fd/%d/x", o.pipe), false}: true,
		{"cwd", "/proc/net/x", false}: true,
	}
	out := make([]oracleCell, 0, len(all))
	for _, c := range all {
		op := "chmod/"
		if c.nofollow {
			op = "chmodnf/"
		}
		truth := o.ask(t, op+c.base, c.path)
		dirfd := int32(unix.AT_FDCWD)
		switch c.base {
		case "dirfd":
			dirfd = int32(o.dirfd) //nolint:gosec // a descriptor number
		case "pipe":
			dirfd = int32(o.pipe) //nolint:gosec // a descriptor number
		case "deleted":
			dirfd = int32(o.deleted) //nolint:gosec // a descriptor number
		case "bad":
			dirfd = -1
		}
		got, ok := chmodTarget(o.pid, dirfd, c.path, c.path == "", !c.nofollow)
		must := sharesRoot && floor[c]
		out = append(out, oracleCell{fmt.Sprintf("chmod %s %q (nofollow %v)", c.base, c.path, c.nofollow), refused[c], truth, got, ok, func(got string, ok bool) string {
			if truth == "REFUSE" || !ok {
				if must {
					return fmt.Sprintf("unplaced or refused (oracle %q) in the floor", truth)
				}
				return "" // unplaced, or the kernel refuses the chmod
			}
			var dev, ino uint64
			if _, err := fmt.Sscanf(truth, "OK %d %d", &dev, &ino); err != nil {
				return fmt.Sprintf("oracle answer %q", truth)
			}
			var st unix.Stat_t
			err := unix.Lstat(fmt.Sprintf("/proc/%d/root", o.pid)+got, &st)
			if err != nil || uint64(st.Dev) != dev || st.Ino != ino { //nolint:unconvert // Stat_t.Dev width differs across GOARCH
				return fmt.Sprintf("placed %q, but the kernel changes %d:%d (placed: %d:%d, err %v)",
					got, dev, ino, uint64(st.Dev), st.Ino, err) //nolint:unconvert // Stat_t.Dev width differs across GOARCH
			}
			return ""
		}})
	}
	return out
}

// A chmod name the kernel's walk moved off the lexical join is bound to the
// entry stop, as a walked rename's is, and counted (path-resolved-at-entry);
// a plain name is not (#13608).
func TestPtraceChmodNameFollowedAtEntryIsCounted(t *testing.T) {
	dir := realTempDir(t)
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	p := newDigestTestContext(t)
	for _, path := range []string{"alias", "f"} {
		if got, ok := p.chmodResolver(true)(os.Getpid(), 0, filepath.Join(dir, path), false); !ok || got != filepath.Join(dir, "f") {
			t.Fatalf("chmod %s placed %q (ok %v), want %q", path, got, ok, filepath.Join(dir, "f"))
		}
	}
	if p.pathsResolvedAtEntry != 1 {
		t.Fatalf("pathsResolvedAtEntry = %d, want 1: the name followed through alias is counted, the plain one not", p.pathsResolvedAtEntry)
	}
	// Review round 2 on #14120: a step whose file type cannot be read is not a
	// non-link; read as one, the link itself was placed for its target's chmod.
	defer func(f func(int, *unix.Stat_t) error) { fstatFD = f }(fstatFD)
	fstatFD = func(int, *unix.Stat_t) error { return unix.EIO }
	for _, path := range []string{"alias", "f"} {
		if got, ok := chmodTarget(os.Getpid(), 0, filepath.Join(dir, path), false, true); ok {
			t.Errorf("chmod %s placed %q with the file type unreadable; want it unplaced", path, got)
		}
	}
}

// Review round 10 on #13474: the parent walk happens at the entry stop, and
// any process (no shared address space needed) can swap alias -> safe for
// alias -> sensitive before the kernel walks the same path. The unlink then
// removes sensitive/f while the record says safe/f. ptrace cannot see the
// kernel's walk, so such a name is recorded as the entry stop resolved it and
// counted (path-resolved-at-entry): the trace says it holds names bound to
// the filesystem as it was then. A plain name, which the walk leaves where
// the lexical join puts it, is not counted.
func TestPtraceNameResolvedThroughALinkAtEntryIsCounted(t *testing.T) {
	dir := realTempDir(t)
	for _, d := range []string{"safe", "sensitive"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "f"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "plain"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(filepath.Join(dir, "safe"), alias); err != nil {
		t.Fatal(err)
	}
	// A dirfd, not AT_FDCWD: the path is read from this process, whose cwd
	// is the leader's, which t.Chdir may not move (#14020).
	dfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = unix.Close(dfd) })
	p := newDigestTestContext(t)
	self := os.Getpid()
	unlinkAt := func(path string) {
		t.Helper()
		b := append([]byte(path), 0)
		p.recordDelete(self, int32(dfd), uintptr(unsafe.Pointer(&b[0]))) //nolint:gosec // a test fd
		runtime.KeepAlive(b)
	}
	unlinkAt("alias/f") // entry stop: the walk reaches safe/f
	// Another process swaps the link before the kernel's walk.
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sensitive"), alias); err != nil {
		t.Fatal(err)
	}
	if err := unix.Unlinkat(dfd, "alias/f", 0); err != nil { // the kernel removes sensitive/f
		t.Fatal(err)
	}
	unlinkAt("plain")
	if p.pathsResolvedAtEntry != 1 {
		t.Fatalf("pathsResolvedAtEntry = %d, want 1: the name walked through alias must be counted, the plain one not", p.pathsResolvedAtEntry)
	}
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace,
		Diagnostics: TraceDiagnostics{PtracePathsResolvedAtEntry: p.pathsResolvedAtEntry}})
	found := false
	for _, g := range cov.Gaps {
		if g.Kind == GapPathResolvedAtEntry && g.Count == 1 {
			found = true
		}
	}
	if !found || cov.Complete {
		t.Errorf("coverage %+v: want a %s gap counting 1, and not complete", cov, GapPathResolvedAtEntry)
	}
}
