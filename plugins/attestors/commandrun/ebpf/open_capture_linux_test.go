// jade:ring merge-queue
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

package ebpf

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The helper re-executes this test binary; the env var names its job.
const (
	openCaptureHelperEnv  = "CILOCK_EBPF_OPEN_CAPTURE_HELPER"
	openCaptureHelperArgs = "CILOCK_EBPF_OPEN_CAPTURE_HELPER_ARGS"
	// x86_64 syscall numbers for open(2) and creat(2), which arm64 lacks, and
	// the x32 ABI's tag bit (__X32_SYSCALL_BIT): an x32 task calls openat as
	// 257 | 0x40000000 through the same x64 wrapper.
	sysOpenX86   = 2
	sysCreatX86  = 85
	sysOpenatX86 = 257
	x32Bit       = 0x40000000
	// The flags creat(2) implies.
	creatFlags    = unix.O_CREAT | unix.O_WRONLY | unix.O_TRUNC
	parkedOpeners = 64
	manyOpens     = 50
	// helperArgSep joins the helper's arguments in one env var (a NUL cannot).
	helperArgSep = "\x1f"
)

// openWithRank opens a consumer on the forced rank, bootstraps the root to
// this process and enables the filter, so the helpers below are watched.
func openWithRank(t *testing.T, rank string) *Consumer {
	t.Helper()
	c := openUnfiltered(t, rank)
	watchChildren(t, c)
	return c
}

func openUnfiltered(t *testing.T, rank string) *Consumer {
	t.Helper()
	hasCaps, capEff := requireBPF(t)
	if rank != "" {
		t.Setenv(openCaptureEnv, rank)
	}
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		if strings.Contains(err.Error(), "trampoline") {
			t.Skip(err.Error())
		}
		skipOrFailUnprivileged(t, reason)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func watchChildren(t *testing.T, c *Consumer) {
	t.Helper()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
}

// runHelper runs one helper job as a child of this process and waits for it.
func runHelper(t *testing.T, job string, args ...string) string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOpenCaptureHelperProcess$") //nolint:gosec // re-exec of this test binary
	cmd.Env = append(os.Environ(), openCaptureHelperEnv+"="+job, openCaptureHelperArgs+"="+strings.Join(args, helperArgSep))
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("helper %s %v: %v\n%s", job, args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// openEvents reads the ring for up to wait and returns the openat events
// whose path ends with one of the names, keyed by name (last one wins).
func openEvents(t *testing.T, c *Consumer, wait time.Duration, names ...string) map[string]*OpenatEvent {
	t.Helper()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	got := map[string]*OpenatEvent{}
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) && len(got) < len(want) {
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		ev, err := c.Read()
		if err != nil {
			continue
		}
		if ev.Openat == nil {
			continue
		}
		base := filepath.Base(ev.Openat.Path)
		if want[base] {
			got[base] = ev.Openat
		}
	}
	return got
}

func kernelIsPreemptible(t *testing.T) bool {
	t.Helper()
	if b, err := os.ReadFile("/sys/kernel/debug/sched/preempt"); err == nil {
		return strings.Contains(string(b), "(full)") || strings.Contains(string(b), "(lazy)")
	}
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return false
	}
	b, err := os.ReadFile("/boot/config-" + unix.ByteSliceToString(u.Release[:]))
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "CONFIG_PREEMPT=y") || strings.Contains(s, "CONFIG_PREEMPT_RT=y") || strings.Contains(s, "CONFIG_PREEMPT_LAZY=y")
}

func TestOpenCaptureForcedRank(t *testing.T) {
	if os.Getenv(openCaptureHelperEnv) != "" {
		t.Skip("helper process")
	}
	for _, rank := range []string{"1", "2", "3"} {
		t.Run("rank"+rank, func(t *testing.T) {
			c := openWithRank(t, rank)
			oc := c.OpenCapture()
			j, _ := json.Marshal(oc)
			t.Logf("capture.open = %s", j)
			if strconv.Itoa(oc.Rank) != rank || !oc.Forced {
				t.Fatalf("rank %d forced %v, want rank %s forced", oc.Rank, oc.Forced, rank)
			}
			if oc.Mechanism != openCaptureMechanism[oc.Rank] || len(oc.Symbols) == 0 {
				t.Errorf("mechanism %q symbols %v", oc.Mechanism, oc.Symbols)
			}
			wantSource := "prog-info"
			switch {
			case oc.Rank < 3 && !versionReportsRecursionMisses(c.kver):
				wantSource = "none"
			case oc.Rank == 3 && probeMissedFromLinkInfo():
				wantSource = "link-info"
			case oc.Rank == 3:
				wantSource = "tracefs"
			}
			if oc.MissSource != wantSource {
				t.Errorf("missSource %q, want %q on kernel %s", oc.MissSource, wantSource, versionString(c.kver))
			}

			dir := t.TempDir()
			name := "one-" + rank
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			runHelper(t, "open-one", filepath.Join(dir, name))
			ev := openEvents(t, c, 10*time.Second, name)[name]
			if ev == nil {
				t.Fatalf("no openat event for %s on rank %s", name, rank)
			}
			if ev.FD < 0 || ev.Dirfd != unix.AT_FDCWD || ev.Ino == 0 || ev.Flags&unix.O_NOFOLLOW == 0 {
				t.Errorf("event fd %d dirfd %d ino %d flags %#x: want fd>=0, AT_FDCWD, an inode, O_NOFOLLOW", ev.FD, ev.Dirfd, ev.Ino, ev.Flags)
			}
			m := c.ProbesMissed()
			t.Logf("probes missed: %+v (preemptible kernel: %v)", m, kernelIsPreemptible(t))
			if oc.Rank < 3 {
				cnt, err := c.OpenCaptureCounters()
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("counters: %+v", cnt)
				if cnt.Emitted < 1 || cnt.ScratchFail != 0 {
					t.Errorf("counters %+v: want at least one emission and no scratch failure", cnt)
				}
			} else if probeMissedFromLinkInfo() && m.ReturnsUnmeasured > 0 {
				t.Errorf("rank 3 on a kernel with link info left %d return probes unmeasured", m.ReturnsUnmeasured)
			}
		})
	}
}

// The fexit re-reads the syscall's arguments from the registers after the
// call returned: nothing in the open path writes them, and this is the test
// that says so on this kernel.
func TestOpenCaptureArgsIntactAtExit(t *testing.T) {
	if os.Getenv(openCaptureHelperEnv) != "" {
		t.Skip("helper process")
	}
	c := openWithRank(t, "1")
	dir := t.TempDir()
	names := []string{"p-openat", "p-openat2"}
	if runtime.GOARCH == "amd64" {
		names = append(names, "p-open", "p-creat")
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	runHelper(t, "args", dir)
	got := openEvents(t, c, 10*time.Second, names...)
	for _, n := range names {
		ev := got[n]
		if ev == nil {
			t.Errorf("no event for %s", n)
			continue
		}
		if ev.Dirfd != unix.AT_FDCWD || ev.FD < 0 {
			t.Errorf("%s: dirfd %d fd %d", n, ev.Dirfd, ev.FD)
		}
		switch n {
		case "p-openat":
			if ev.Flags&unix.O_NOFOLLOW == 0 || ev.Flags&unix.O_CLOEXEC == 0 || ev.Flags&unix.O_ACCMODE != unix.O_RDONLY {
				t.Errorf("openat flags %#x, want O_RDONLY|O_NOFOLLOW|O_CLOEXEC", ev.Flags)
			}
		case "p-openat2":
			// The kernel's flags reach the window from security_file_open;
			// without that an openat2 would read as O_RDWR.
			if ev.Flags&unix.O_ACCMODE != unix.O_RDONLY {
				t.Errorf("openat2 flags %#x, want O_RDONLY (O_RDWR forced means the window had no kernel flags)", ev.Flags)
			}
		case "p-open":
			if ev.Flags&unix.O_ACCMODE != unix.O_RDONLY || ev.Flags&unix.O_NOFOLLOW == 0 {
				t.Errorf("open flags %#x, want O_RDONLY|O_NOFOLLOW", ev.Flags)
			}
		case "p-creat":
			if ev.Flags&(creatFlags|unix.O_ACCMODE) != creatFlags {
				t.Errorf("creat flags %#x, want O_CREAT|O_WRONLY|O_TRUNC", ev.Flags)
			}
		}
	}
}

// T1 of the design: the kretprobe pool is shared by every openat in flight
// on the host, so parked openers starve the build's returns of instances.
// The fexit keeps its state on the caller's stack and has nothing to starve.
func TestOpenCapturePoolExhaustion(t *testing.T) {
	if os.Getenv(openCaptureHelperEnv) != "" {
		t.Skip("helper process")
	}
	orig := kretprobeMaxActive
	kretprobeMaxActive = 8
	t.Cleanup(func() { kretprobeMaxActive = orig })
	for _, rank := range []string{"3", "1"} {
		t.Run("rank"+rank, func(t *testing.T) {
			c := openUnfiltered(t, rank)
			dir := t.TempDir()
			fifo := filepath.Join(dir, "park")
			if err := unix.Mkfifo(fifo, 0o600); err != nil {
				t.Fatal(err)
			}
			// The parker is started before the root is bootstrapped, so its
			// threads are no one's descendants as far as the filter knows:
			// the pool is host-wide, and untraced openers are what exhaust
			// it on a real box. It is started after Open so each parked
			// open entered the wrapper with the probes attached.
			startParker(t, fifo)
			watchChildren(t, c)

			names := make([]string, manyOpens)
			for i := range names {
				names[i] = fmt.Sprintf("f%d", i)
				if err := os.WriteFile(filepath.Join(dir, names[i]), []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			runHelper(t, "open-many", dir, strconv.Itoa(manyOpens))
			got := openEvents(t, c, 10*time.Second, names...)
			m := c.ProbesMissed()
			oc := c.OpenCapture()
			t.Logf("rank %d: %d of %d events, misses %+v", oc.Rank, len(got), manyOpens, m)
			switch rank {
			case "3":
				// Every parked open past the 8 instances missed at entry, and
				// every open of the watched child missed its return: the
				// count is a lower bound (the released openers add more).
				if m.Missed < manyOpens {
					t.Errorf("kretprobe with %d instances and %d parked openers missed %d, want >= %d", kretprobeMaxActive, parkedOpeners, m.Missed, manyOpens)
				}
				if oc.MissSource == "link-info" && m.By["return:"+openatWrapper()] == 0 {
					t.Errorf("By %v names no %s miss", m.By, openatWrapper())
				}
				if len(got) >= manyOpens {
					t.Errorf("%d of %d opens were recorded with the pool exhausted", len(got), manyOpens)
				}
			case "1":
				if len(got) != manyOpens {
					t.Errorf("%d of %d opens recorded under fexit with %d parked openers", len(got), manyOpens, parkedOpeners)
				}
				cnt, err := c.OpenCaptureCounters()
				if err != nil {
					t.Fatal(err)
				}
				if cnt.Emitted < manyOpens || cnt.ExitNoEntry != 0 || cnt.ScratchFail != 0 {
					t.Errorf("counters %+v", cnt)
				}
				if m.Missed != 0 {
					if kernelIsPreemptible(t) {
						t.Logf("fexit reported %d misses on a preemptible kernel (R2: counted, possibly false)", m.Missed)
					} else {
						t.Errorf("fexit missed %d", m.Missed)
					}
				}
			}
		})
	}
}

// An x32 openat carries the x64 wrapper's work under a tagged number; rank 1
// sees the wrapper and rank 2 must drop the tag before it compares numbers.
// A kernel without CONFIG_X86_X32_ABI answers ENOSYS and the test skips.
func TestOpenCaptureSeesX32Opens(t *testing.T) {
	if os.Getenv(openCaptureHelperEnv) != "" {
		t.Skip("helper process")
	}
	if runtime.GOARCH != "amd64" {
		t.Skip("x32 is an x86_64 ABI")
	}
	probe := filepath.Join(t.TempDir(), "x32-probe")
	if err := os.WriteFile(probe, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	pp, _ := unix.BytePtrFromString(probe)
	cwd := unix.AT_FDCWD // a variable: the constant -100 does not convert to uintptr
	fd, _, errno := unix.Syscall(sysOpenatX86|x32Bit, uintptr(cwd), uintptr(unsafe.Pointer(pp)), unix.O_RDONLY)
	if errno == unix.ENOSYS {
		t.Skip("this kernel has no x32 ABI")
	}
	if errno != 0 {
		t.Fatalf("x32 openat: %v", errno)
	}
	_ = unix.Close(int(fd))
	for _, rank := range []string{"1", "2"} {
		t.Run("rank"+rank, func(t *testing.T) {
			c := openWithRank(t, rank)
			dir := t.TempDir()
			name := "x32-" + rank
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			runHelper(t, "open-x32", filepath.Join(dir, name))
			ev := openEvents(t, c, 10*time.Second, name)[name]
			if ev == nil {
				t.Fatalf("no openat event for an x32 openat on rank %s", rank)
			}
			if ev.FD < 0 || ev.Dirfd != unix.AT_FDCWD || ev.Flags&unix.O_ACCMODE != unix.O_RDONLY {
				t.Errorf("x32 event fd %d dirfd %d flags %#x", ev.FD, ev.Dirfd, ev.Flags)
			}
		})
	}
}

func TestOpenCaptureRecordsTriedAndFailed(t *testing.T) {
	if os.Getenv(openCaptureHelperEnv) != "" {
		t.Skip("helper process")
	}
	c := openUnfiltered(t, "")
	oc := c.OpenCapture()
	j, _ := json.Marshal(oc)
	t.Logf("capture.open = %s", j)
	if oc.Forced {
		t.Fatal("nothing forced the rank")
	}
	if c.preempt.Preemptible {
		// Rank 2 first, and the attestation says why rank 1 was not used.
		if oc.Rank != 2 || len(oc.TriedAndFailed) != 1 || oc.TriedAndFailed[0].Rank != 1 ||
			!strings.Contains(oc.TriedAndFailed[0].Reason, "can be preempted") {
			t.Errorf("preemptible kernel (%s): rank %d tried %v", c.preempt.Reason, oc.Rank, oc.TriedAndFailed)
		}
	} else if need, ok := trampolineMinVersion(runtime.GOARCH); ok && c.kver >= need {
		if oc.Rank != 1 || len(oc.TriedAndFailed) != 0 {
			t.Errorf("kernel %s has trampolines: rank %d tried %v", versionString(c.kver), oc.Rank, oc.TriedAndFailed)
		}
	} else if len(oc.TriedAndFailed) == 0 {
		t.Errorf("rank %d with nothing tried first", oc.Rank)
	}
}

func openatWrapper() string {
	if runtime.GOARCH == "arm64" {
		return "__arm64_sys_openat"
	}
	return "__x64_sys_openat"
}

// startParker starts the parker through a helper that exits at once, so the
// parker is reparented away from this process, and waits until all of its
// threads sleep inside their open.
func startParker(t *testing.T, fifo string) {
	t.Helper()
	// The test binary prints PASS after the helper's own line.
	out, _, _ := strings.Cut(runHelper(t, "park", fifo, strconv.Itoa(parkedOpeners)), "\n")
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("parker pid %q: %v", out, err)
	}
	// Registered before the wait: a parker left behind would hold its
	// instances for every later test on this box.
	t.Cleanup(func() {
		r, err := os.OpenFile(fifo, os.O_RDONLY, 0)
		if err == nil {
			_ = r.Close()
		}
		waitGone(pid, 10*time.Second)
	})
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if sleepingThreads(pid) >= parkedOpeners {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("parker %d: only %d of %d threads parked", pid, sleepingThreads(pid), parkedOpeners)
}

// sleepingThreads counts the threads of pid that sleep in a FIFO open: the
// writer waits for a reader in fifo_open's wait_for_partner (older kernels
// name the wait after the pipe).
func sleepingThreads(pid int) int {
	tasks, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return 0
	}
	n := 0
	for _, task := range tasks {
		w, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%s/wchan", pid, task.Name()))
		if err != nil {
			continue
		}
		if s := string(w); strings.Contains(s, "partner") || strings.Contains(s, "pipe") || strings.Contains(s, "fifo") {
			n++
		}
	}
	return n
}

func waitGone(pid int, wait time.Duration) {
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestOpenCaptureHelperProcess is the re-executed child. Each job makes
// exactly the syscalls the test wants to see, and nothing else that opens.
func TestOpenCaptureHelperProcess(t *testing.T) {
	job := os.Getenv(openCaptureHelperEnv)
	if job == "" {
		// Not a skip: the kernel matrix reports every unexpected skip as a
		// finding, and a helper with nothing to do has passed.
		return
	}
	args := strings.Split(os.Getenv(openCaptureHelperArgs), helperArgSep)
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	switch job {
	case "open-one":
		fd, err := unix.Open(args[0], unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		var b [1]byte
		_, _ = unix.Read(fd, b[:])
		_ = unix.Close(fd)
	case "unlink-one":
		if err := unix.Unlink(args[0]); err != nil {
			t.Fatal(err)
		}
	case "args":
		dir := args[0]
		fd, err := unix.Openat(unix.AT_FDCWD, filepath.Join(dir, "p-openat"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Close(fd)
		fd, err = unix.Openat2(unix.AT_FDCWD, filepath.Join(dir, "p-openat2"), &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_NO_SYMLINKS})
		if err != nil {
			t.Fatal(err)
		}
		_ = unix.Close(fd)
		if runtime.GOARCH == "amd64" {
			p, _ := unix.BytePtrFromString(filepath.Join(dir, "p-open"))
			r, _, errno := unix.Syscall(sysOpenX86, uintptr(unsafe.Pointer(p)), unix.O_RDONLY|unix.O_NOFOLLOW, 0)
			if errno != 0 {
				t.Fatalf("open(2): %v", errno)
			}
			_ = unix.Close(int(r))
			p, _ = unix.BytePtrFromString(filepath.Join(dir, "p-creat"))
			r, _, errno = unix.Syscall(sysCreatX86, uintptr(unsafe.Pointer(p)), 0o644, 0)
			if errno != 0 {
				t.Fatalf("creat(2): %v", errno)
			}
			_ = unix.Close(int(r))
		}
	case "open-x32":
		p, _ := unix.BytePtrFromString(args[0])
		cwd := unix.AT_FDCWD
		r, _, errno := unix.Syscall(sysOpenatX86|x32Bit, uintptr(cwd), uintptr(unsafe.Pointer(p)), unix.O_RDONLY)
		if errno != 0 {
			t.Fatalf("x32 openat: %v", errno)
		}
		_ = unix.Close(int(r))
	case "open-many":
		n, _ := strconv.Atoi(args[1])
		for i := 0; i < n; i++ {
			fd, err := unix.Open(filepath.Join(args[0], fmt.Sprintf("f%d", i)), unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				t.Fatal(err)
			}
			_ = unix.Close(fd)
		}
	case "park":
		// Exit as soon as the parker runs so it is reparented to init: a
		// child of this helper would be a descendant of the test process.
		cmd := exec.Command(os.Args[0], "-test.run=^TestOpenCaptureHelperProcess$") //nolint:gosec // re-exec of this test binary
		cmd.Env = append(os.Environ(), openCaptureHelperEnv+"=park-inner", openCaptureHelperArgs+"="+strings.Join(args, helperArgSep))
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(w, cmd.Process.Pid)
		_ = cmd.Process.Release()
		return
	case "park-inner":
		n, _ := strconv.Atoi(args[1])
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				// Each open sleeps in the kernel inside the openat syscall
				// until a reader opens the FIFO, holding its kretprobe
				// instance the whole time, as a fanotify permission wait does.
				runtime.LockOSThread()
				fd, err := unix.Open(args[0], unix.O_WRONLY, 0)
				if err == nil {
					_ = unix.Close(fd)
				}
			}()
		}
		wg.Wait()
		return
	default:
		t.Fatalf("unknown job %q", job)
	}
	fmt.Fprintln(w, "ok")
}
