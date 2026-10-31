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

package commandrun

// The open(2) witness. The amd64 eBPF object hooked only openat and openat2,
// so an open(2) or creat(2), the whole ia32 compat table and an io_uring open
// produced no event and moved no counter: musl issues SYS_open on x86_64
// (src/internal/syscall.h), so an Alpine-built tool's reads were missing from
// the trace with the coverage claiming files complete. fentry/security_file_open
// runs for every successful open on the host; it now classifies each hit of a
// traced task as inside a hooked open syscall, an exec image, an io_uring
// worker, or none of those. The last bucket is the opens-unrecorded gap.
//
// Every test here disables the open/creat capture programs (which a later
// change adds; skipping a program the object does not have is a no-op) so the
// witness itself is what is under test: the unhooked opens must be COUNTED,
// whatever else records them. These run the real tracer as root.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	openWitnessEnv     = "COMMANDRUN_TEST_OPEN_WITNESS_DIR"
	openWitnessOnlyEnv = "COMMANDRUN_TEST_OPEN_WITNESS_OPENAT_ONLY_DIR"

	// openCaptureSkip names the open-family capture programs the witness
	// tests run without, so the witness is exercised even once they exist.
	openCaptureSkip = "kprobe_open_x64,kretprobe_open_x64,kprobe_creat_x64,kretprobe_creat_x64," +
		"kprobe_open_ia32,kretprobe_open_ia32,kprobe_creat_ia32,kretprobe_creat_ia32," +
		"kprobe_openat_ia32,kretprobe_openat_ia32,kprobe_openat2_ia32,kretprobe_openat2_ia32"
)

func init() {
	if dir := os.Getenv(openWitnessEnv); dir != "" {
		os.Exit(openWitnessTracee(dir, true))
	}
	if dir := os.Getenv(openWitnessOnlyEnv); dir != "" {
		os.Exit(openWitnessTracee(dir, false))
	}
}

// openWitnessTracee opens dir/openat with openat(2) and, when raw is set,
// dir/open with the open(2) syscall and dir/creat with creat(2). Go's own
// os.Open is openat on every Linux arch, so the raw syscalls are the only way
// a Go tracee reaches the unhooked entries. Exit 10+i names the failed call.
func openWitnessTracee(dir string, raw bool) int {
	fd, err := unix.Openat(unix.AT_FDCWD, filepath.Join(dir, "openat"), unix.O_RDONLY, 0)
	if err != nil {
		return 10
	}
	_ = unix.Close(fd)
	if !raw || runtime.GOARCH != "amd64" {
		return 0
	}
	p, _ := syscall.BytePtrFromString(filepath.Join(dir, "open"))
	r, _, e := syscall.Syscall(sysOpenNr, uintptr(unsafe.Pointer(p)), unix.O_RDONLY, 0)
	if e != 0 {
		return 11
	}
	_ = unix.Close(int(r))
	p, _ = syscall.BytePtrFromString(filepath.Join(dir, "creat"))
	r, _, e = syscall.Syscall(sysCreatNr, uintptr(unsafe.Pointer(p)), 0o600, 0)
	if e != 0 {
		return 12
	}
	_ = unix.Close(int(r))
	return 0
}

// openWitnessRun traces the tracee in dir with the open-family capture
// programs disabled and returns the run.
func openWitnessRun(t *testing.T, envVar string) (dir string, rc *CommandRun) {
	t.Helper()
	return openTraceeRun(t, envVar, openCaptureSkip)
}

// openTraceeRun traces the Go tracee with CILOCK_DEV_BPF_SKIP_PROGRAMS set to
// skip ("" loads every program).
func openTraceeRun(t *testing.T, envVar, skip string) (dir string, rc *CommandRun) {
	t.Helper()
	dir = t.TempDir()
	for _, name := range []string{"openat", "open"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", skip)
	// The witness tests need open(2) and creat(2) unhooked. The fexit and raw
	// tracepoint ranks hook them, so force the kretprobe rank (CILOCK_OPEN_CAPTURE),
	// whose open and creat kprobes the skip list removes.
	t.Setenv("CILOCK_OPEN_CAPTURE", "3")
	rc = ebpfRace(t, envVar, dir)
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d: an open failed", rc.ExitCode)
	}
	dir, _ = filepath.EvalSymlinks(dir)
	return dir, rc
}

// recordedOpens returns every path the run recorded as an open: hashed,
// unhashed, or a write-open (creat).
func recordedOpens(rc *CommandRun) map[string]bool {
	got := map[string]bool{}
	for i := range rc.Processes {
		for p := range rc.Processes[i].OpenedFiles {
			got[p] = true
		}
		for _, u := range rc.Processes[i].UnhashedOpens {
			got[u.Path] = true
		}
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				got[w.Path] = true
			}
		}
	}
	return got
}

// assertWitness checks the witness counters and the opens-unrecorded gap
// against the number of opens the tracee made outside the hooked syscalls.
// hooked says whether the tracee made at least one open through a hooked
// syscall (an openat on the native table), which must show in-window.
func assertWitness(t *testing.T, rc *CommandRun, unrecorded uint64, hooked bool) {
	t.Helper()
	if rc.Summary == nil {
		t.Fatal("no summary")
	}
	d := rc.Summary.Diagnostics
	if !d.OpenWitnessAttached {
		t.Fatal("the open witness (fentry/security_file_open) did not attach; every unhooked open is uncounted")
	}
	if hooked && d.OpenWitnessInWindow == 0 {
		t.Errorf("openWitnessInWindow = 0: the openat the tracee made was not witnessed inside its syscall")
	}
	if d.OpenWitnessExec == 0 {
		t.Errorf("openWitnessExec = 0: the tracee's own exec image open was not classified as an exec")
	}
	if d.OpenWitnessUnrecorded != unrecorded {
		t.Errorf("openWitnessUnrecorded = %d, want %d (in window %d, exec %d, io worker %d)",
			d.OpenWitnessUnrecorded, unrecorded, d.OpenWitnessInWindow, d.OpenWitnessExec, d.OpenWitnessIOWorker)
	}
	g, ok := pnrCoverageHas(rc, GapOpensUnrecorded)
	switch {
	case unrecorded == 0 && ok:
		t.Errorf("gap %+v for a tracee whose every open went through a hooked syscall", g)
	case unrecorded != 0 && !ok:
		t.Errorf("no %s gap: %d opens outside the hooked syscalls were lost silently", GapOpensUnrecorded, unrecorded)
	case unrecorded != 0 && g.Count != unrecorded:
		t.Errorf("%s count = %d, want %d", GapOpensUnrecorded, g.Count, unrecorded)
	}
	if n := countGaps(rc, GapOpensUnrecorded); n > 1 {
		t.Errorf("%d %s gaps, want one", n, GapOpensUnrecorded)
	}
	if _, ok := pnrCoverageHas(rc, GapOpensUnwitnessed); ok {
		t.Errorf("%s recorded while the witness attached", GapOpensUnwitnessed)
	}
}

func countGaps(rc *CommandRun, kind string) int {
	n := 0
	if rc.Summary != nil && rc.Summary.Coverage != nil {
		for _, g := range rc.Summary.Coverage.Gaps {
			if g.Kind == kind {
				n++
			}
		}
	}
	return n
}

// A Go tracee's open(2) and creat(2) are not hooked on amd64; with the capture
// programs off the witness counts both as unrecorded, and the trace carries an
// opens-unrecorded gap of exactly that count. The openat beside them is
// recorded as before.
func TestEBPFOpenAndCreatAreWitnessed(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("open(2) and creat(2) exist on amd64 only; arm64 has openat alone")
	}
	dir, rc := openWitnessRun(t, openWitnessEnv)
	got := recordedOpens(rc)
	if !got[filepath.Join(dir, "openat")] {
		t.Errorf("the openat was not recorded; recorded: %v", keysOf(got))
	}
	assertWitness(t, rc, 2, true)
}

// A tracee whose every open is an openat (plus whatever the Go runtime does,
// which is openat on Linux) has nothing unrecorded: the exec image and the
// runtime's opens are classified, never counted as lost. This is the control
// that keeps the gap from firing on every build.
func TestEBPFOpenatOnlyIsNotWitnessedAsUnrecorded(t *testing.T) {
	dir, rc := openWitnessRun(t, openWitnessOnlyEnv)
	if got := recordedOpens(rc); !got[filepath.Join(dir, "openat")] {
		t.Errorf("the openat was not recorded; recorded: %v", keysOf(got))
	}
	assertWitness(t, rc, 0, true)
}

// ───── libc: musl versus glibc ─────────────────────────────────────

// witnessLibcC is the tracee: one open, one creat, one openat, one fopen.
// Under musl on x86_64 open, creat and fopen are all SYS_open
// (src/internal/syscall.h: __sys_open uses SYS_open when the arch has it).
// glibc routes open and fopen through openat but creat is creat(2) where the
// arch has it (sysdeps/unix/syscalls.list).
const witnessLibcC = `
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
int main(int c, char **v) {
  if (c < 5) return 2;
  int a = open(v[1], O_RDONLY); if (a < 0) return 10; close(a);
  int b = creat(v[2], 0644); if (b < 0) return 11; close(b);
  int d = openat(AT_FDCWD, v[3], O_RDONLY); if (d < 0) return 12; close(d);
  FILE *f = fopen(v[4], "r"); if (!f) return 13; fclose(f);
  return 0;
}
`

// witnessLibcBuild compiles witnessLibcC for one libc. musl: cc with a musl
// target (zig cc on the kernel matrix), else gcc inside alpine when docker
// exists. glibc: the host cc. Returns "" with the reason when no toolchain
// for that libc is present.
func witnessLibcBuild(t *testing.T, dir, libc string) (bin, reason string) {
	t.Helper()
	src := filepath.Join(dir, "t.c")
	if err := os.WriteFile(src, []byte(witnessLibcC), 0o600); err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, libc)
	arch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[runtime.GOARCH]
	var tried []string
	try := func(name string, args ...string) bool {
		if _, err := exec.LookPath(name); err != nil {
			tried = append(tried, name+": not installed")
			return false
		}
		out, err := exec.Command(name, args...).CombinedOutput() //nolint:gosec // the test's own source
		if err == nil {
			if _, serr := os.Stat(bin); serr == nil {
				return true
			}
			err = errors.New("no binary produced")
		}
		tried = append(tried, fmt.Sprintf("%s %v: %v: %s", name, args, err, bytes.TrimSpace(out)))
		return false
	}
	switch libc {
	case "musl":
		if try("cc", "-O0", "-static", "-target", arch+"-linux-musl", "-o", bin, src) {
			return bin, ""
		}
		if try("docker", "run", "--rm", "-v", dir+":/w", "alpine:3.21", "sh", "-c",
			"apk add --no-cache gcc musl-dev >/dev/null 2>&1 && gcc -O0 -static -o /w/musl /w/t.c") {
			return bin, ""
		}
	case "glibc":
		if try("cc", "-O0", "-o", bin, src) {
			return bin, ""
		}
	}
	return "", strings.Join(tried, "; ")
}

// witnessLibcRun traces the libc tracee with the capture programs off and
// returns the run and the four file paths (open, creat, openat, fopen).
func witnessLibcRun(t *testing.T, libc string) (rc *CommandRun, files []string) {
	t.Helper()
	return libcTraceeRun(t, libc, openCaptureSkip)
}

// libcTraceeRun is witnessLibcRun with CILOCK_DEV_BPF_SKIP_PROGRAMS set to
// skip ("" loads every program).
func libcTraceeRun(t *testing.T, libc, skip string) (rc *CommandRun, files []string) {
	t.Helper()
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(EnvVarFanotify, "off")
	dir := t.TempDir()
	bin, reason := witnessLibcBuild(t, dir, libc)
	if bin == "" {
		t.Skipf("no %s toolchain: %s", libc, reason)
	}
	for _, name := range []string{"open", "creat", "openat", "fopen"} {
		p := filepath.Join(dir, name)
		files = append(files, p)
		if name != "creat" {
			if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", skip)
	// The witness tests need open(2) and creat(2) unhooked. The fexit and raw
	// tracepoint ranks hook them, so force the kretprobe rank (CILOCK_OPEN_CAPTURE),
	// whose open and creat kprobes the skip list removes.
	t.Setenv("CILOCK_OPEN_CAPTURE", "3")
	rc, err := runAutoTraced(t, dir, append([]string{bin}, files...))
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != traceModeEBPF.String() {
		t.Fatalf("backend %q", rc.resolvedTraceBackend)
	}
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d", rc.ExitCode)
	}
	real, _ := filepath.EvalSymlinks(dir)
	for i, p := range files {
		files[i] = filepath.Join(real, filepath.Base(p))
	}
	return rc, files
}

// A musl-linked tool (every Alpine image) issues SYS_open for open, creat
// and fopen on x86_64: three opens the tracer never recorded, which the
// witness now counts. Its openat is recorded.
func TestEBPFMuslOpensAreWitnessed(t *testing.T) {
	rc, files := witnessLibcRun(t, "musl")
	got := recordedOpens(rc)
	if !got[files[2]] {
		t.Errorf("the openat was not recorded; recorded: %v", keysOf(got))
	}
	unrecorded := uint64(3)
	if runtime.GOARCH != "amd64" {
		unrecorded = 0 // no SYS_open on arm64: musl uses openat
	}
	assertWitness(t, rc, unrecorded, true)
}

// A glibc-linked tool routes open and fopen through openat, and the dynamic
// loader's own opens (ld.so.cache, libc.so.6) are openat too, so those are
// recorded. creat is not: glibc's creat is the creat(2) syscall where the
// arch has one (sysdeps/unix/syscalls.list), so on amd64 it is the one
// unrecorded open, which the witness counts. The exec image and ld.so are the
// two exec hits.
func TestEBPFGlibcOpensAreRecorded(t *testing.T) {
	rc, files := witnessLibcRun(t, "glibc")
	got := recordedOpens(rc)
	unrecorded := uint64(0)
	for i, p := range files {
		if i == 1 && runtime.GOARCH == "amd64" {
			unrecorded = 1 // creat(2)
			if got[p] {
				t.Errorf("creat was recorded with the open-family capture programs off; nothing records creat(2) today")
			}
			continue
		}
		if !got[p] {
			t.Errorf("%s was not recorded; recorded: %v", filepath.Base(p), keysOf(got))
		}
	}
	assertWitness(t, rc, unrecorded, true)
}

// ───── ia32: the compat syscall table ──────────────────────────────

// ia32OpenELF is a static i386 ELF, built here with no toolchain, that runs
// open(a, O_RDONLY), creat(b, 0644), openat(AT_FDCWD, c, O_RDONLY) and
// exit(0) through int 0x80, with absolute paths a, b, c. On an x86_64 kernel
// with CONFIG_IA32_EMULATION it dispatches through __ia32_sys_open,
// __ia32_sys_creat and __ia32_sys_openat: none of them is __x64_sys_openat.
//
//	b8 05 00 00 00    mov eax, 5          ; open
//	bb <a>            mov ebx, a
//	31 c9             xor ecx, ecx        ; O_RDONLY
//	cd 80             int 0x80
//	b8 08 00 00 00    mov eax, 8          ; creat
//	bb <b>            mov ebx, b
//	b9 a4 01 00 00    mov ecx, 0644
//	cd 80             int 0x80
//	b8 27 01 00 00    mov eax, 295        ; openat
//	bb 9c ff ff ff    mov ebx, -100       ; AT_FDCWD
//	b9 <c>            mov ecx, c
//	31 d2             xor edx, edx        ; O_RDONLY
//	31 f6             xor esi, esi        ; mode
//	cd 80             int 0x80
//	b8 01 00 00 00    mov eax, 1          ; exit
//	31 db             xor ebx, ebx
//	cd 80             int 0x80
func ia32OpenELF(a, b, c string) []byte {
	const base = 0x08048000
	const ehdr, phdr = 52, 32
	codeOff := uint32(ehdr + phdr)
	code := func(aAddr, bAddr, cAddr uint32) []byte {
		var w bytes.Buffer
		le := func(v uint32) { _ = binary.Write(&w, binary.LittleEndian, v) }
		w.Write([]byte{0xb8})
		le(5)
		w.Write([]byte{0xbb})
		le(aAddr)
		w.Write([]byte{0x31, 0xc9, 0xcd, 0x80})
		w.Write([]byte{0xb8})
		le(8)
		w.Write([]byte{0xbb})
		le(bAddr)
		w.Write([]byte{0xb9})
		le(0o644)
		w.Write([]byte{0xcd, 0x80})
		w.Write([]byte{0xb8})
		le(295)
		w.Write([]byte{0xbb})
		le(0xffffff9c)
		w.Write([]byte{0xb9})
		le(cAddr)
		w.Write([]byte{0x31, 0xd2, 0x31, 0xf6, 0xcd, 0x80})
		w.Write([]byte{0xb8})
		le(1)
		w.Write([]byte{0x31, 0xdb, 0xcd, 0x80})
		return w.Bytes()
	}
	codeLen := uint32(len(code(0, 0, 0)))
	strs := codeOff + codeLen
	aAddr := base + strs
	bAddr := aAddr + uint32(len(a)) + 1
	cAddr := bAddr + uint32(len(b)) + 1
	body := code(aAddr, bAddr, cAddr)
	body = append(body, a...)
	body = append(body, 0)
	body = append(body, b...)
	body = append(body, 0)
	body = append(body, c...)
	body = append(body, 0)
	total := codeOff + uint32(len(body))

	var out bytes.Buffer
	le16 := func(v uint16) { _ = binary.Write(&out, binary.LittleEndian, v) }
	le32 := func(v uint32) { _ = binary.Write(&out, binary.LittleEndian, v) }
	out.Write([]byte{0x7f, 'E', 'L', 'F', 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	le16(2)              // ET_EXEC
	le16(3)              // EM_386
	le32(1)              // EV_CURRENT
	le32(base + codeOff) // e_entry
	le32(ehdr)           // e_phoff
	le32(0)              // e_shoff
	le32(0)              // e_flags
	le16(ehdr)           // e_ehsize
	le16(phdr)           // e_phentsize
	le16(1)              // e_phnum
	le16(0)
	le16(0)
	le16(0)
	le32(1)      // PT_LOAD
	le32(0)      // p_offset
	le32(base)   // p_vaddr
	le32(base)   // p_paddr
	le32(total)  // p_filesz
	le32(total)  // p_memsz
	le32(5)      // PF_R|PF_X
	le32(0x1000) // p_align
	out.Write(body)
	return out.Bytes()
}

// An ia32 binary's open, creat and openat all dispatch through the compat
// table, which the amd64 object did not hook: three unrecorded opens, now
// counted by the witness.
func TestEBPFIA32OpensAreWitnessed(t *testing.T) {
	rc, _, _, _ := ia32TraceeRun(t, openCaptureSkip)
	assertWitness(t, rc, 3, false)
}

// ia32TraceeRun traces ia32OpenELF with CILOCK_DEV_BPF_SKIP_PROGRAMS set to
// skip ("" loads every program) and returns the run and the paths it opened
// with open, creat and openat. It skips off amd64 and on a kernel that does
// not run ia32 binaries.
func ia32TraceeRun(t *testing.T, skip string) (rc *CommandRun, a, b, c string) {
	t.Helper()
	if runtime.GOARCH != "amd64" {
		t.Skip("the ia32 compat table exists on amd64 only")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(EnvVarFanotify, "off")
	dir := t.TempDir()
	real, _ := filepath.EvalSymlinks(dir)
	a, b, c = filepath.Join(real, "a"), filepath.Join(real, "b"), filepath.Join(real, "c")
	for _, p := range []string{a, c} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := filepath.Join(dir, "ia32open")
	if err := os.WriteFile(bin, ia32OpenELF(a, b, c), 0o700); err != nil { //nolint:gosec // an executable the test built
		t.Fatal(err)
	}
	// The binary must run on its own first: a kernel without ia32 emulation
	// refuses the exec, and that is a skip, not a tracer finding.
	if out, err := exec.Command(bin).CombinedOutput(); err != nil { //nolint:gosec // the test's own binary
		var ee *exec.ExitError
		if errors.Is(err, syscall.ENOEXEC) || (errors.As(err, &ee) && ee.ExitCode() == -1 && strings.Contains(err.Error(), "exec format")) {
			t.Skipf("this kernel does not run ia32 binaries: %v", err)
		}
		t.Fatalf("the i386 ELF did not run: %v: %s", err, out)
	}
	if _, err := os.Stat(b); err != nil {
		t.Fatalf("the i386 ELF's creat left no file: %v", err)
	}
	if err := os.Remove(b); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", skip)
	// The witness tests need open(2) and creat(2) unhooked. The fexit and raw
	// tracepoint ranks hook them, so force the kretprobe rank (CILOCK_OPEN_CAPTURE),
	// whose open and creat kprobes the skip list removes.
	t.Setenv("CILOCK_OPEN_CAPTURE", "3")
	rc, err := runAutoTraced(t, dir, []string{bin})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if rc.resolvedTraceBackend != traceModeEBPF.String() {
		t.Fatalf("backend %q", rc.resolvedTraceBackend)
	}
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d", rc.ExitCode)
	}
	return rc, a, b, c
}
