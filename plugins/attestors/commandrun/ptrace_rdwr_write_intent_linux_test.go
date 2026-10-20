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

// #13336 follow-up: an existing file opened O_RDWR, with no O_CREAT, O_TRUNC
// or O_APPEND, can be changed through a shared mapping without any write
// syscall. The open is then the only trace of the change, so an O_RDWR open
// is write intent on both tracers.

package commandrun

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
	"golang.org/x/sys/unix"
)

// rdwrMapperEnv makes this test binary, run as a tracee, open the named
// EXISTING file O_RDWR and change it through a shared mapping, never calling
// a write syscall.
const rdwrMapperEnv = "COMMANDRUN_TEST_RDWR_MAPPER"

func init() {
	if path := os.Getenv(rdwrMapperEnv); path != "" {
		os.Exit(changeThroughSharedMapping(path))
	}
}

func changeThroughSharedMapping(path string) int {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return 2
	}
	defer func() { _ = unix.Close(fd) }()
	b, err := unix.Mmap(fd, 0, 1, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		return 3
	}
	b[0] = 'Z'
	if err := unix.Munmap(b); err != nil {
		return 4
	}
	return 0
}

func TestPtraceRecordsAnRdwrOpenAsAWrite(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	target := filepath.Join(dir, "Existing.java")
	if err := os.WriteFile(target, []byte("class A {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(rdwrMapperEnv, target)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := runAutoTraced(t, dir, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if b, _ := os.ReadFile(target); len(b) == 0 || b[0] != 'Z' {
		t.Fatalf("the tracee did not change %s through its mapping", target)
	}
	realTarget, err := filepath.EvalSymlinks(target)
	if err != nil {
		t.Fatal(err)
	}
	p := findProgram(rc, filepath.Base(self))
	if p == nil {
		t.Fatalf("no record for %s", self)
	}
	if p.FileOps != nil {
		for _, w := range p.FileOps.Writes {
			if w.Path == realTarget {
				return
			}
		}
	}
	t.Errorf("an O_RDWR open of %s that changed it through mmap left no write; fileOps = %+v", realTarget, p.FileOps)
}

// The eBPF backend applies the same rule to the flags its openat event carries.
func TestEBPFWriteIntentIncludesRdwr(t *testing.T) {
	for _, tc := range []struct {
		flags uint32
		want  bool
	}{
		{unix.O_RDONLY, false},
		{unix.O_WRONLY, true},
		{unix.O_RDWR, true},
		{unix.O_RDONLY | unix.O_CREAT, true},
		{unix.O_RDONLY | unix.O_TRUNC, true},
	} {
		if got := isWriteIntentFlags(tc.flags); got != tc.want {
			t.Errorf("isWriteIntentFlags(%#o) = %v, want %v", tc.flags, got, tc.want)
		}
	}
}

// #14190: a readable open goes to the hasher, not to recordEBPFOpenatNoHash,
// so the rule above has to be applied on that path too. An O_RDWR open, or an
// O_RDONLY one with O_CREAT or O_TRUNC, is a write; a plain read and an
// O_PATH handle are not.
func TestEBPFReadableOpenWithWriteIntentIsRecordedAsAWrite(t *testing.T) {
	for _, tc := range []struct {
		flags uint32
		want  bool
	}{
		{unix.O_RDONLY, false},
		{unix.O_PATH, false},
		{unix.O_PATH | unix.O_RDWR, false},
		{unix.O_RDWR, true},
		{unix.O_RDONLY | unix.O_CREAT, true},
		{unix.O_RDONLY | unix.O_TRUNC, true},
	} {
		p := newEBPFPctx()
		ev := ebpf.OpenatEvent{PID: 7, TGID: 7, Path: "/w/f", Flags: tc.flags}
		recordEBPFWriteIntent(p, &ev)
		rec := p.processes[7]
		got := rec != nil && rec.FileOps != nil && len(rec.FileOps.Writes) == 1 && rec.FileOps.Writes[0].Path == "/w/f"
		if got != tc.want {
			t.Errorf("flags %#o: recorded as a write = %v, want %v", tc.flags, got, tc.want)
		}
	}
}
