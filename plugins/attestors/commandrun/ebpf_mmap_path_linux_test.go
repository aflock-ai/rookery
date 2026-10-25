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
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// An mmap event names the file by the inode the kernel mapped (#15576).
// The fd table is only trusted when the open it remembers is that inode:
// a stale entry for a reused fd number (or a dup2 over it) names another
// file, and naming a read after the wrong file is worse than not naming it.
func TestMmapPathIsTheMappedInode(t *testing.T) {
	target := &ebpf.OpenatEvent{Path: "/w/target", Dev: 0x801, Ino: 42, Gen: 5}
	stale := &ebpf.OpenatEvent{Path: "/etc/ld.so.cache", Dev: 0x801, Ino: 7, Gen: 1}
	reused := &ebpf.OpenatEvent{Path: "/w/deleted", Dev: 0x801, Ino: 42, Gen: 4}
	byInode := map[ebpfInode]string{{dev: 0x801, ino: 42, gen: 5}: "/w/target"}
	mmap := func(fd, dev, ino uint64, gen uint32) *ebpf.SecurityEvent {
		return &ebpf.SecurityEvent{SyscallNr: 116, Dev: dev, Gen: gen, Args: [4]uint64{1, 2, fd, ino}}
	}
	unverified := mmap(3, 0x801, 42, 5)
	unverified.IdentityUnverified = true
	for _, c := range []struct {
		name  string
		ev    *ebpf.SecurityEvent
		atFD  *ebpf.OpenatEvent
		inode map[ebpfInode]string
		want  string
	}{
		{"the fd's open is the mapped inode", mmap(3, 0x801, 42, 5), target, nil, "/w/target"},
		{"a stale fd entry for another inode is not used", mmap(3, 0x801, 42, 5), stale, nil, ""},
		{"a stale fd entry yields to the inode's open", mmap(3, 0x801, 42, 5), stale, byInode, "/w/target"},
		{"a dup2'd fd is named by its inode", mmap(77, 0x801, 42, 5), nil, byInode, "/w/target"},
		{"same inode number on another device is not it", mmap(77, 0x802, 42, 5), nil, byInode, ""},
		{"a reused inode number is another lifetime (fd table)", mmap(3, 0x801, 42, 5), reused, nil, ""},
		{"a reused inode number is another lifetime (opens)", mmap(9, 0x801, 42, 6), nil, byInode, ""},
		{"a file never opened in the trace is unnamed", mmap(9, 0x801, 99, 1), nil, byInode, ""},
		{"an unverified identity is never named", unverified, target, byInode, ""},
		{"no identity from the kernel is never named", mmap(3, 0, 0, 0), target, nil, ""},
	} {
		got := mmapPath(c.ev, func(int32) *ebpf.OpenatEvent { return c.atFD }, c.inode)
		if got != c.want {
			t.Errorf("%s: path %q, want %q", c.name, got, c.want)
		}
	}
}

// End to end on the running kernel: the build's file is named whether it is
// mapped through the fd ld.so just used for a library (fd 3, reused) or
// through a dup2'd fd the tracer never saw opened, and the library mapped
// first through that fd number is surfaced too (#15576).
func TestEBPFMmapIsNamedThroughAReusedAndADup2dFd(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	for _, c := range []struct{ name, src string }{
		{"reused fd", mmapReadCSource},
		{"dup2'd fd", strings.Replace(mmapReadCSource, "int fd = open(argv[1], O_RDONLY);",
			"int fd0 = open(argv[1], O_RDONLY); int fd = dup2(fd0, 77); close(fd0);", 1)},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := compileC(t, dir, "mmap_read", c.src)
			target := filepath.Join(dir, "mapped.bin")
			if err := os.WriteFile(target, []byte(strings.Repeat("m", 8192)), 0o600); err != nil {
				t.Fatal(err)
			}
			var named []string
			for _, p := range runUnderEBPF(t, []string{bin, target}) {
				for _, ev := range p.SyscallEvents {
					if ev.Syscall == "mmap" {
						named = append(named, ev.Path)
					}
				}
			}
			if !slices.Contains(named, target) {
				t.Errorf("the mmap of %s is not named; mmap events: %q", target, named)
			}
			if len(named) < 2 {
				t.Errorf("only %q surfaced: the libraries ld.so mapped before it are missing", named)
			}
		})
	}
}

// mmapReuseCSource maps file A, deletes it, creates B (where the filesystem
// may hand it A's inode number) and maps it, printing both inode numbers.
const mmapReuseCSource = `
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>

static long map(const char *p) {
    int fd = open(p, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0 || write(fd, "reuse-me", 8) != 8) return -1;
    struct stat st;
    if (fstat(fd, &st) < 0) return -1;
    void *m = mmap(NULL, 8, PROT_READ, MAP_PRIVATE, fd, 0);
    if (m == MAP_FAILED) return -1;
    volatile char c = ((char *)m)[0]; (void)c;
    munmap(m, 8);
    close(fd);
    return (long)st.st_ino;
}

int main(int argc, char **argv) {
    long a = map(argv[1]);
    if (a < 0 || unlink(argv[1]) < 0) return 1;
    long b = map(argv[2]);
    if (b < 0) return 1;
    printf("%ld %ld\n", a, b);
    return 0;
}
`

// A filesystem that reuses a deleted file's inode number for a new file
// must not let the first file's mmap hide the second's (review of #15594):
// the dedup key carries the inode generation, which ext4, xfs and btrfs
// change on reuse. Whether this run reused the number is up to the
// filesystem; the test says which case it measured. (The struct file in
// the key does not separate a close and reopen of one file: the slab hands
// the next open the same object, and the same inode needs no second event.)
func TestEBPFMmapOfAFileOnAReusedInodeIsSurfaced(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "mmap_reuse", mmapReuseCSource)
	a, b := filepath.Join(dir, "a.bin"), filepath.Join(dir, "b.bin")
	rc := runUnderEBPFRun(t, []string{bin, a, b})
	var inoA, inoB uint64
	if _, err := fmt.Sscanf(rc.Stdout, "%d %d", &inoA, &inoB); err != nil {
		t.Fatalf("helper output %q: %v", rc.Stdout, err)
	}
	var named []string
	for _, p := range rc.Processes {
		for _, ev := range p.SyscallEvents {
			if ev.Syscall == "mmap" {
				named = append(named, ev.Path)
			}
		}
	}
	if !slices.Contains(named, a) || !slices.Contains(named, b) {
		t.Errorf("mmap events %q, want both %s and %s (inodes %d and %d)", named, a, b, inoA, inoB)
	}
	if inoA == inoB {
		t.Logf("the filesystem reused inode %d for the new file, and its mmap was surfaced", inoA)
	} else {
		t.Logf("the filesystem gave the new file inode %d, not the deleted one's %d: this run did not exercise reuse", inoB, inoA)
	}
}

// mmapThenExecCSource makes an mmap call that fails before mapping
// anything (a descriptor that is not open), then execs /bin/true, whose
// executable the kernel maps itself.
const mmapThenExecCSource = `
#include <sys/mman.h>
#include <unistd.h>

int main(void) {
    void *p = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, 999, 0);
    (void)p; // EBADF
    char *argv[] = {"/bin/true", 0};
    execv("/bin/true", argv);
    return 1;
}
`

// A failed mmap leaves no marker for the kernel's own mapping of the next
// executable to take: no mmap event may carry the failed call's fd (review
// of #15594).
func TestEBPFFailedMmapLeavesNothingForTheNextExec(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "mmap_then_exec", mmapThenExecCSource)
	for _, p := range runUnderEBPF(t, []string{bin}) {
		for _, ev := range p.SyscallEvents {
			if ev.Syscall == "mmap" && len(ev.Args) > 0 && ev.Args[0] == 999 {
				t.Errorf("an mmap event carries the failed call's fd 999: %+v (the exec's mapping took its marker)", ev)
			}
		}
	}
}
