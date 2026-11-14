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

package commandrun

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// vmAccessSource reads or writes another process's memory with
// process_vm_readv or process_vm_writev and prints what it read:
//
//	read <pid> <addr> <len>   process_vm_readv of pid's memory
//	write <pid> <addr> <len>  process_vm_writev of len bytes into pid
//	child                     the same read of a child it forked (in the tree)
//	hold <file>               maps file shared, lets any process of this uid
//	                          read it (PR_SET_PTRACER_ANY), prints
//	                          "<pid> <addr> <len>" and waits for stdin to close
//	none                      reads nothing
//
// It exits 77 when the kernel or the caller's privileges refuse the access.
const vmAccessSource = `#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#ifndef PR_SET_PTRACER
#define PR_SET_PTRACER 0x59616d61
#endif
#ifndef PR_SET_PTRACER_ANY
#define PR_SET_PTRACER_ANY ((unsigned long)-1)
#endif
static int refused(const char *what) {
    int e = errno;
    perror(what);
    return (e == EPERM || e == EACCES || e == ENOSYS) ? 77 : 1;
}
static char buf[4096];
int main(int argc, char **argv) {
    if (argc > 4 && (strcmp(argv[1], "read") == 0 || strcmp(argv[1], "write") == 0)) {
        pid_t pid = atoi(argv[2]);
        unsigned long addr = strtoul(argv[3], NULL, 0);
        size_t len = strtoul(argv[4], NULL, 0);
        if (len > sizeof buf) len = sizeof buf;
        struct iovec l = {buf, len}, r = {(void *)addr, len};
        if (argv[1][0] == 'r') {
            ssize_t n = process_vm_readv(pid, &l, 1, &r, 1, 0);
            if (n < 0) return refused("process_vm_readv");
            fwrite(buf, 1, (size_t)n, stdout);
        } else {
            memset(buf, 'W', len);
            if (process_vm_writev(pid, &l, 1, &r, 1, 0) < 0) return refused("process_vm_writev");
            printf("wrote");
        }
        return 0;
    }
    if (argc > 1 && strcmp(argv[1], "child") == 0) {
        static char mine[] = "IN-TREE-BYTES";
        int ready[2], hold[2];
        if (pipe(ready) || pipe(hold)) { perror("pipe"); return 1; }
        pid_t c = fork();
        if (c < 0) { perror("fork"); return 1; }
        if (c == 0) {
            char b;
            close(ready[0]); close(hold[1]);
            if (write(ready[1], "r", 1) != 1) _exit(1);
            (void)read(hold[0], &b, 1);
            _exit(0);
        }
        close(ready[1]); close(hold[0]);
        char b;
        if (read(ready[0], &b, 1) != 1) { perror("read"); return 1; }
        struct iovec l = {buf, sizeof mine - 1}, r = {mine, sizeof mine - 1};
        ssize_t n = process_vm_readv(c, &l, 1, &r, 1, 0);
        int rc = 0;
        if (n < 0) rc = refused("process_vm_readv");
        else fwrite(buf, 1, (size_t)n, stdout);
        close(hold[1]);
        waitpid(c, NULL, 0);
        return rc;
    }
    if (argc > 2 && strcmp(argv[1], "hold") == 0) {
        int fd = open(argv[2], O_RDONLY);
        if (fd < 0) { perror("open"); return 1; }
        struct stat st;
        if (fstat(fd, &st)) { perror("fstat"); return 1; }
        void *m = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        if (m == MAP_FAILED) { perror("mmap"); return 1; }
        prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
        printf("%d %p %lld\n", (int)getpid(), m, (long long)st.st_size);
        fflush(stdout);
        char b;
        while (read(0, &b, 1) > 0) {}
        return 0;
    }
    printf("none");
    return 0;
}
`

// A build process that reads or writes the memory of a process outside the
// trace (process_vm_readv, process_vm_writev) moves bytes with no open and no
// read of any file: nothing records them. The trace must never be silent
// about it: each backend counts the call, and coverage reports
// memory-cross-process, so a reader cannot take the build's inputs as
// complete. A build that reads its own child's memory, or reads nothing, has
// no such gap.
func TestMemoryOfAnOutsideProcessIsNeverSilent(t *testing.T) {
	keepBuildPrivileged(t) // as root the build keeps CAP_SYS_PTRACE; otherwise PR_SET_PTRACER_ANY lets it in
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "vmaccess", vmAccessSource)
	makeTraceeWorkspaceAccessible(bin)
	outside := filepath.Join(t.TempDir(), "outside.txt")
	const body = "OUTSIDE-BYTES-in-another-process"
	if err := os.WriteFile(outside, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	// A holder runs outside the trace: started here, not by the build. Each
	// case gets its own, so a write case cannot change what a read case of
	// the other backend reads.
	hold := func(t *testing.T) []string {
		t.Helper()
		holder := exec.Command(bin, "hold", outside)
		holdIn, err := holder.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		holdOut, err := holder.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := holder.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = holdIn.Close(); _ = holder.Wait() })
		line, err := bufio.NewReader(holdOut).ReadString('\n')
		if err != nil {
			t.Fatalf("holder: %v", err)
		}
		held := strings.Fields(line)
		if len(held) != 3 {
			t.Fatalf("holder said %q", line)
		}
		return held
	}
	// This process is outside the build too: it is the tracer.
	if err := unix.Prctl(unix.PR_SET_PTRACER, ^uintptr(0), 0, 0, 0); err != nil {
		t.Logf("PR_SET_PTRACER_ANY on the test process: %v", err)
	}
	self := []byte("OBSERVER-BYTES-in-the-tracer")
	selfArgs := []string{strconv.Itoa(os.Getpid()), fmt.Sprintf("%#x", uintptr(unsafe.Pointer(&self[0]))), strconv.Itoa(len(self))}

	counted := func(rc *CommandRun, backend string) uint64 {
		d := rc.Summary.Diagnostics
		if backend == "ptrace" {
			return d.PtraceMemoryCrossProcess
		}
		if d.Capture == nil || d.Capture.Writers == nil {
			return 0
		}
		return d.Capture.Writers.MemoryCrossProcess
	}
	gap := func(rc *CommandRun) (TraceGap, bool) {
		for _, g := range rc.Summary.Coverage.Gaps {
			if g.Kind == GapMemoryCrossProcess {
				return g, true
			}
		}
		return TraceGap{}, false
	}
	for _, backend := range []string{"ptrace", "ebpf"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, backend)
			t.Setenv(EnvVarFanotify, "off")
			if backend == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			run := func(t *testing.T, argv []string) *CommandRun {
				t.Helper()
				rc, err := runIOChannelTraced(t, t.TempDir(), append([]string{bin}, argv...))
				if err != nil {
					t.Fatalf("attest: %v", err)
				}
				if rc.ExitCode == 77 {
					t.Skipf("refused here: %s", firstLine(rc.Stderr))
				}
				if rc.ExitCode != 0 {
					t.Fatalf("vmaccess exit %d: %s", rc.ExitCode, rc.Stderr)
				}
				if rc.Summary == nil || rc.Summary.Coverage == nil {
					t.Fatal("no summary coverage")
				}
				return rc
			}
			expectGap := func(t *testing.T, rc *CommandRun, out string) {
				t.Helper()
				if rc.Stdout != out {
					t.Fatalf("vmaccess printed %q, want %q", rc.Stdout, out)
				}
				if n := counted(rc, backend); n == 0 {
					t.Errorf("an access to an outside process's memory was counted %d times, want at least 1", n)
				}
				if g, ok := gap(rc); !ok || g.Count == 0 {
					t.Errorf("coverage gaps %+v: want %s with a count", rc.Summary.Coverage.Gaps, GapMemoryCrossProcess)
				}
				if rc.Summary.Coverage.Complete {
					t.Error("coverage complete with an outside process's memory read")
				}
			}
			expectNone := func(t *testing.T, rc *CommandRun) {
				t.Helper()
				if n := counted(rc, backend); n != 0 {
					t.Errorf("counted %d cross-process accesses, want 0", n)
				}
				if g, ok := gap(rc); ok {
					t.Errorf("unexpected gap %+v", g)
				}
			}
			t.Run("read-outside-process", func(t *testing.T) {
				expectGap(t, run(t, append([]string{"read"}, hold(t)...)), body)
			})
			t.Run("write-outside-process", func(t *testing.T) {
				expectGap(t, run(t, append([]string{"write"}, hold(t)...)), "wrote")
			})
			t.Run("read-the-tracer", func(t *testing.T) {
				expectGap(t, run(t, append([]string{"read"}, selfArgs...)), string(self))
			})
			t.Run("read-own-child-no-gap", func(t *testing.T) {
				rc := run(t, []string{"child"})
				if rc.Stdout != "IN-TREE-BYTES" {
					t.Fatalf("vmaccess printed %q", rc.Stdout)
				}
				expectNone(t, rc)
			})
			t.Run("nothing-no-gap", func(t *testing.T) {
				expectNone(t, run(t, []string{"none"}))
			})
		})
	}
}

// The ptrace bookkeeping: a call that moved bytes counts unless its target
// was a task of the trace from entry to exit and never reaped in between.
func TestPtraceVMAccessCountsOutsideTargets(t *testing.T) {
	me := os.Getpid() // caller: shares this process's pid namespace
	const inTree, outside = 4242, 4343
	for _, c := range []struct {
		name   string
		enter  bool
		target int
		reap   bool
		ret    int64
		want   uint64
	}{
		{"in tree", true, inTree, false, 10, 0},
		{"outside", true, outside, false, 10, 1},
		{"outside, failed", true, outside, false, -int64(unix.EPERM), 0},
		{"outside, nothing copied", true, outside, false, 0, 0},
		{"in tree, reaped during the call", true, inTree, true, 10, 1},
		{"entry unseen", false, inTree, false, 10, 1},
		{"pid 0", true, 0, false, 10, 1},
	} {
		p := &ptraceContext{threadGroup: map[int]int{me: me, inTree: inTree}}
		if c.enter {
			p.vmAccessEntry(me, c.target)
		}
		if c.reap {
			p.markReaped(c.target)
		}
		p.vmAccessExit(me, c.ret)
		if p.memoryCrossProcess != c.want {
			t.Errorf("%s: counted %d, want %d", c.name, p.memoryCrossProcess, c.want)
		}
	}
}

// A call whose exit stop never comes still counts. A caller SIGKILLed after
// the kernel copied the bytes (into memory it shares with a process that
// lives on) and before its exit stop is reaped with the call in flight; so is
// one still inside it when the trace ends. Whether it moved bytes is unknown,
// and the bytes may be in the build, so it is the gap, whatever its target.
func TestPtraceVMAccessWithNoExitStopCounts(t *testing.T) {
	me := os.Getpid()
	const inTree, outside = 4242, 4343
	for _, c := range []struct {
		name   string
		target int
		end    func(p *ptraceContext)
	}{
		{"outside, caller reaped before its exit stop", outside, func(p *ptraceContext) { p.markReaped(me) }},
		{"in tree, caller reaped before its exit stop", inTree, func(p *ptraceContext) { p.markReaped(me) }},
		{"outside, caller still in the call at the trace's end", outside, func(p *ptraceContext) { p.drainVMAccessInFlight() }},
		{"in tree, caller still in the call at the trace's end", inTree, func(p *ptraceContext) { p.drainVMAccessInFlight() }},
	} {
		p := &ptraceContext{threadGroup: map[int]int{me: me, inTree: inTree}}
		p.vmAccessEntry(me, c.target)
		c.end(p)
		p.drainVMAccessInFlight() // the trace's end: must not count it twice
		if p.memoryCrossProcess != 1 {
			t.Errorf("%s: counted %d times, want 1: no memory-cross-process gap for bytes the build may hold", c.name, p.memoryCrossProcess)
		}
	}
}

// Coverage turns the counts into the memory-cross-process gap: on ptrace its
// count; on eBPF its count when accesses were observed, else one uncounted
// gap.
func TestMemoryCrossProcessGap(t *testing.T) {
	gaps := func(backend string, d TraceDiagnostics) []TraceGap {
		var out []TraceGap
		add := func(k string, n uint64, why string) { out = append(out, TraceGap{Kind: k, Count: n, Detail: why}) }
		addCount := func(k string, n uint64, why string) {
			if n > 0 {
				add(k, n, why)
			}
		}
		memoryCrossProcessGap(backend, d, add, addCount)
		return out
	}
	ebpf := func(n uint64, observed bool) TraceDiagnostics {
		return TraceDiagnostics{Capture: &CaptureDiagnostics{Writers: &WritersDiagnostics{MemoryCrossProcess: n, MemoryAccessObserved: observed}}}
	}
	for _, c := range []struct {
		name    string
		backend string
		d       TraceDiagnostics
		want    []uint64
	}{
		{"ptrace none", TraceBackendPtrace, TraceDiagnostics{}, nil},
		{"ptrace two", TraceBackendPtrace, TraceDiagnostics{PtraceMemoryCrossProcess: 2}, []uint64{2}},
		{"ebpf observed none", TraceBackendEBPF, ebpf(0, true), nil},
		{"ebpf observed one", TraceBackendEBPF, ebpf(1, true), []uint64{1}},
		{"ebpf unobserved", TraceBackendEBPF, ebpf(5, false), []uint64{0}},
		{"ebpf no writers section", TraceBackendEBPF, TraceDiagnostics{}, []uint64{0}},
	} {
		got := gaps(c.backend, c.d)
		if len(got) != len(c.want) {
			t.Errorf("%s: gaps %+v, want counts %v", c.name, got, c.want)
			continue
		}
		for i, g := range got {
			if g.Kind != GapMemoryCrossProcess || g.Count != c.want[i] {
				t.Errorf("%s: gap %+v, want %s count %d", c.name, g, GapMemoryCrossProcess, c.want[i])
			}
		}
	}
}

// process_vm_writev into an outside process's writable MAP_SHARED mapping of
// a file changes the file with no open, mapping or write the trace records,
// so the gap leaves products unproven as well as files.
func TestMemoryCrossProcessLeavesProductsIncomplete(t *testing.T) {
	d := coverageDimensions([]TraceGap{{Kind: GapMemoryCrossProcess, Count: 1}})
	if d.Files.Complete || !slices.Contains(d.Files.Gaps, GapMemoryCrossProcess) {
		t.Errorf("files = %+v, want incomplete with %s", d.Files, GapMemoryCrossProcess)
	}
	if d.Products.Complete || !slices.Contains(d.Products.Gaps, GapMemoryCrossProcess) {
		t.Errorf("products = %+v, want incomplete with %s: a process_vm_writev can change a file no write recorded", d.Products, GapMemoryCrossProcess)
	}
	if !d.Exec.Complete || !d.Network.Complete {
		t.Errorf("exec %+v network %+v: want both complete", d.Exec, d.Network)
	}
}
