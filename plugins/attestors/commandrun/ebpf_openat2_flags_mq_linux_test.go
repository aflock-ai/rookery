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

// #14190: the eBPF kprobes on openat2 stashed flags 0, so every openat2 was
// recorded as O_RDONLY. A create, a truncate or a write-only open whose bytes
// then went through mmap (gcc, ld) left no write record at all. The flags now
// come from the kernel's struct file at security_file_open, and an openat2
// whose flags nothing proved is recorded as O_RDWR, never as a read only.
// These run the real tracer, so they need eBPF (skipped without) and sit in
// the merge-queue ring with the other eBPF e2e tests.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

const openat2FlagsEnv = "COMMANDRUN_TEST_OPENAT2_FLAGS_DIR"

// openat2FlagCase is one openat2 the tracee makes. pre creates the file
// before the run; write is whether the run must record it as a write.
type openat2FlagCase struct {
	name  string
	flags uint64
	pre   bool
	write bool
}

func openat2FlagCases() []openat2FlagCase {
	return []openat2FlagCase{
		{name: "trunc", flags: unix.O_RDONLY | unix.O_TRUNC, pre: true, write: true},
		{name: "creat", flags: unix.O_RDONLY | unix.O_CREAT, write: true},
		{name: "creat_trunc", flags: unix.O_RDONLY | unix.O_CREAT | unix.O_TRUNC, pre: true, write: true},
		// No write(2) follows: the open is the only evidence of the write.
		{name: "wronly_creat_trunc", flags: unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC, write: true},
		{name: "rdwr", flags: unix.O_RDWR, pre: true, write: true},
		// Controls: a plain read and an O_PATH handle are not writes.
		{name: "read", flags: unix.O_RDONLY, pre: true},
		{name: "path", flags: unix.O_PATH, pre: true},
	}
}

func init() {
	if dir := os.Getenv(openat2FlagsEnv); dir != "" {
		os.Exit(openat2FlagsTracee(dir))
	}
}

// openat2FlagsTracee opens each case's file once with openat2 and closes it.
// A failed open exits 10 plus the case's index.
func openat2FlagsTracee(dir string) int {
	for i, c := range openat2FlagCases() {
		how := unix.OpenHow{Flags: c.flags}
		if c.flags&unix.O_CREAT != 0 {
			how.Mode = 0o600 // openat2 refuses a mode without O_CREAT
		}
		fd, err := unix.Openat2(unix.AT_FDCWD, filepath.Join(dir, c.name), &how)
		if err != nil {
			return 10 + i
		}
		_ = unix.Close(fd)
	}
	return 0
}

// openat2FlagsRun traces the tracee and returns which case files the run
// recorded as writes.
func openat2FlagsRun(t *testing.T) (dir string, writes map[string]bool) {
	t.Helper()
	dir = t.TempDir()
	for _, c := range openat2FlagCases() {
		if c.pre {
			if err := os.WriteFile(filepath.Join(dir, c.name), []byte(c.name), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	rc := ebpfRace(t, openat2FlagsEnv, dir)
	if rc.ExitCode != 0 {
		t.Fatalf("tracee exit %d: an openat2 failed", rc.ExitCode)
	}
	dir, _ = filepath.EvalSymlinks(dir)
	writes = map[string]bool{}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				writes[w.Path] = true
			}
		}
	}
	return dir, writes
}

func TestEBPFOpenat2IsRecordedWithTheKernelsFlags(t *testing.T) {
	dir, writes := openat2FlagsRun(t)
	for _, c := range openat2FlagCases() {
		if got := writes[filepath.Join(dir, c.name)]; got != c.write {
			t.Errorf("openat2(%s): recorded as a write = %v, want %v", c.name, got, c.write)
		}
	}
}

// Without fentry/security_file_open nothing proves an openat2's flags, so
// every one is taken as O_RDWR and recorded as a write. That includes O_PATH:
// the returned descriptor says O_PATH, but another thread can dup2 an O_PATH
// handle over it before the kretprobe reads it.
func TestEBPFOpenat2WithoutTheKernelsFlagsIsAWrite(t *testing.T) {
	// All three spellings of the hook: the fentry, and on a kernel that can
	// preempt it, the kprobe that carries the flags and the path-stash fentry.
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", "fentry_security_file_open,kprobe_security_file_open,fentry_security_file_open_dpath")
	dir, writes := openat2FlagsRun(t)
	for _, c := range openat2FlagCases() {
		if !writes[filepath.Join(dir, c.name)] {
			t.Errorf("openat2(%s) with no kernel flags is not recorded as a write", c.name)
		}
	}
}

const (
	openat2SwapEnv = "COMMANDRUN_TEST_OPENAT2_SWAP_DIR"
	openat2SwapN   = 3000
)

func init() {
	if dir := os.Getenv(openat2SwapEnv); dir != "" {
		os.Exit(openat2SwapTracee(dir))
	}
}

// openat2SwapTracee truncates s0000..sN with openat2(O_RDONLY|O_TRUNC) while
// another thread keeps dup2-ing an O_PATH handle onto the descriptor number
// openat2 returns, so the descriptor table can name an O_PATH file by the
// time the kretprobe reads it.
func openat2SwapTracee(dir string) int {
	pathfd, err := unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		return 2
	}
	probe, err := unix.Open(dir, unix.O_PATH, 0)
	if err != nil {
		return 3
	}
	next := probe // the lowest free descriptor: what each openat2 gets
	_ = unix.Close(probe)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		runtime.LockOSThread()
		for !stop.Load() {
			_ = unix.Dup2(pathfd, next)
			_ = unix.Close(next)
		}
		close(done)
	}()
	for i := 0; i < openat2SwapN; i++ {
		how := unix.OpenHow{Flags: unix.O_RDONLY | unix.O_TRUNC}
		if fd, err := unix.Openat2(unix.AT_FDCWD, filepath.Join(dir, fmt.Sprintf("s%04d", i)), &how); err == nil {
			_ = unix.Close(fd)
		}
	}
	stop.Store(true)
	<-done
	return 0
}

// Review of #14271: the kretprobe once trusted the returned descriptor's
// O_PATH, and a descriptor swapped in by another thread hid a truncation.
// Every file the tracee truncated must be recorded as a write.
func TestEBPFOpenat2TruncationSurvivesADescriptorSwap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < openat2SwapN; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%04d", i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rc := ebpfRace(t, openat2SwapEnv, dir)
	realDir, _ := filepath.EvalSymlinks(dir)
	writes := map[string]bool{}
	for i := range rc.Processes {
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				writes[w.Path] = true
			}
		}
	}
	truncated, missing := 0, 0
	for i := 0; i < openat2SwapN; i++ {
		p := filepath.Join(realDir, fmt.Sprintf("s%04d", i))
		if st, err := os.Stat(p); err != nil || st.Size() != 0 {
			continue
		}
		truncated++
		if !writes[p] {
			missing++
		}
	}
	if truncated == 0 {
		t.Fatal("the tracee truncated nothing")
	}
	if missing != 0 {
		t.Fatalf("%d of %d truncated files are not recorded as writes", missing, truncated)
	}
}
