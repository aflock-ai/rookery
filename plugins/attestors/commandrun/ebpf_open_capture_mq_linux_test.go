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

// The open(2), creat(2) and ia32 capture programs. The witness tests
// (ebpf_open_witness_mq_linux_test.go) run the same tracees with these
// programs skipped and count the opens as unrecorded; here every program
// loads, so the same opens must be RECORDED and the witness must count none
// of them as lost. A creat is a write: its kernel flags are
// O_WRONLY|O_CREAT|O_TRUNC, and the write record is the evidence a product
// needs. These run the real tracer as root.

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// recordedWrites returns the paths the run recorded as writes.
func recordedWrites(rc *CommandRun) map[string]bool {
	got := map[string]bool{}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				got[w.Path] = true
			}
		}
	}
	return got
}

// assertCaptured checks that every one of reads was recorded as an open and
// every one of writes as a write, that the witness saw at least
// len(reads)+len(writes) opens inside a hooked syscall and none outside, and
// that the trace says which open syscalls it hooked.
func assertCaptured(t *testing.T, rc *CommandRun, reads, writes []string, hooks ...string) {
	t.Helper()
	got, wrote := recordedOpens(rc), recordedWrites(rc)
	for _, p := range reads {
		if !got[p] {
			t.Errorf("%s was not recorded; recorded: %v", filepath.Base(p), keysOf(got))
		}
	}
	for _, p := range writes {
		if !wrote[p] {
			t.Errorf("%s (creat) was not recorded as a write; writes: %v", filepath.Base(p), keysOf(wrote))
		}
	}
	assertWitness(t, rc, 0, true)
	d := rc.Summary.Diagnostics
	t.Logf("openHooks %v; witness in window %d, exec %d, io worker %d, unrecorded %d",
		d.OpenHooks, d.OpenWitnessInWindow, d.OpenWitnessExec, d.OpenWitnessIOWorker, d.OpenWitnessUnrecorded)
	if want := uint64(len(reads) + len(writes)); d.OpenWitnessInWindow < want {
		t.Errorf("openWitnessInWindow = %d, want at least %d: the tracee's opens were not inside a hooked syscall",
			d.OpenWitnessInWindow, want)
	}
	for _, h := range hooks {
		if !slices.Contains(d.OpenHooks, h) {
			t.Errorf("openHooks %v does not name %s", d.OpenHooks, h)
		}
	}
}

// A Go tracee's raw open(2) and creat(2) are recorded beside its openat, the
// creat as a write, and nothing is left for the witness to count.
func TestEBPFOpenAndCreatAreCaptured(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("open(2) and creat(2) exist on amd64 only; arm64 has openat alone")
	}
	dir, rc := openTraceeRun(t, openWitnessEnv, "")
	assertCaptured(t, rc,
		[]string{filepath.Join(dir, "openat"), filepath.Join(dir, "open")},
		[]string{filepath.Join(dir, "creat")},
		"__x64_sys_open", "__x64_sys_creat", "__x64_sys_openat")
}

// A musl-linked tool's open, creat and fopen are SYS_open and SYS_creat on
// x86_64; all four of its opens are recorded and none is unrecorded.
func TestEBPFMuslOpensAreCaptured(t *testing.T) {
	rc, files := libcTraceeRun(t, "musl", "")
	assertCapturedLibc(t, rc, files)
}

// A glibc-linked tool's creat() is creat(2) on x86_64; with the creat
// program loaded it is recorded as a write like the rest.
func TestEBPFGlibcOpensAreCaptured(t *testing.T) {
	rc, files := libcTraceeRun(t, "glibc", "")
	assertCapturedLibc(t, rc, files)
}

// assertCapturedLibc: files are open, creat, openat, fopen (witnessLibcRun).
func assertCapturedLibc(t *testing.T, rc *CommandRun, files []string) {
	t.Helper()
	var hooks []string
	if runtime.GOARCH == "amd64" {
		hooks = []string{"__x64_sys_open", "__x64_sys_creat"}
	}
	assertCaptured(t, rc, []string{files[0], files[2], files[3]}, []string{files[1]}, hooks...)
}

// An ia32 binary's open, creat and openat go through the compat table; with
// the ia32 programs attached all three are recorded (the creat as a write).
// A kernel built without IA32_EMULATION has no __ia32_* symbols to hook and
// runs no ia32 binary, so the tracee helper skips there first; a kernel that
// ran the binary but lacks the symbol is a skip too. A kernel that has the
// symbol and a trace that did not hook it is a failure, never a skip.
func TestEBPFIA32OpensAreCaptured(t *testing.T) {
	rc, a, b, c := ia32TraceeRun(t, "")
	if d := rc.Summary.Diagnostics; !slices.Contains(d.OpenHooks, ia32OpenatSymbol) {
		ksyms, err := os.ReadFile("/proc/kallsyms")
		if err != nil {
			t.Fatalf("read kallsyms: %v", err)
		}
		if !bytes.Contains(ksyms, []byte(" "+ia32OpenatSymbol+"\n")) {
			t.Skipf("the ia32 openat hook did not attach (openHooks %v): this kernel has no %s", d.OpenHooks, ia32OpenatSymbol)
		}
	}
	assertCaptured(t, rc, []string{a, c}, []string{b}, ia32OpenSymbol, "__ia32_sys_creat", ia32OpenatSymbol)
}

// The ia32 table dispatches open and openat to their compat entry points
// (arch/x86/entry/syscalls/syscall_32.tbl: compat_sys_open,
// compat_sys_openat); __ia32_sys_open and __ia32_sys_openat exist in
// kallsyms but no ia32 syscall reaches them.
const (
	ia32OpenSymbol   = "__ia32_compat_sys_open"
	ia32OpenatSymbol = "__ia32_compat_sys_openat"
)
