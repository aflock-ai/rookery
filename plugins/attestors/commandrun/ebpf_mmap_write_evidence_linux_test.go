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
	"os"
	"path/filepath"
	"testing"
)

// mmapProtCSource maps argv[2] MAP_SHARED in the mode argv[1] names, stores
// through the mapping, and exits:
//
//	w       PROT_WRITE alone (legal; x86 grants read implicitly)
//	rw      PROT_READ|PROT_WRITE
//	none    PROT_NONE, then mprotect(PROT_READ|PROT_WRITE)
//	r       PROT_READ (a read-only shared mapping, the control)
//	private PROT_READ|PROT_WRITE, MAP_PRIVATE (stores never reach the file)
//	noneprivate PROT_NONE, MAP_PRIVATE (can read and write nothing)
const mmapProtCSource = `
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/mman.h>

int main(int argc, char **argv) {
    int rw = strcmp(argv[1], "r") != 0;
    int fd = open(argv[2], rw ? O_RDWR : O_RDONLY);
    if (fd < 0) return 1;
    int prot = PROT_READ, flags = MAP_SHARED;
    if (!strcmp(argv[1], "w")) prot = PROT_WRITE;
    else if (!strcmp(argv[1], "rw")) prot = PROT_READ | PROT_WRITE;
    else if (!strcmp(argv[1], "none")) prot = PROT_NONE;
    else if (!strcmp(argv[1], "noneprivate")) { prot = PROT_NONE; flags = MAP_PRIVATE; }
    else if (!strcmp(argv[1], "private")) { prot = PROT_READ | PROT_WRITE; flags = MAP_PRIVATE; }
    char *m = mmap(NULL, 8, prot, flags, fd, 0);
    if (m == MAP_FAILED) return 2;
    if (!strcmp(argv[1], "none") && mprotect(m, 8, PROT_READ | PROT_WRITE) < 0) return 3;
    if (rw && strcmp(argv[1], "noneprivate")) m[0] = 'x';
    munmap(m, 8);
    close(fd);
    return 0;
}
`

// A file mapped shared and written through the mapping is a product whose
// bytes no write(2) probe saw, so the tracer has to surface the mapping
// itself. The probe used to drop any mapping without PROT_READ, which hid
// the two ways a writer can avoid asking for it: PROT_WRITE alone, and
// PROT_NONE upgraded by mprotect (never PROT_EXEC, so no mprotect event).
func TestEBPFSharedMappingIsSurfacedWhateverItsProt(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "mmap_prot", mmapProtCSource)
	for _, c := range []struct {
		mode string
		want bool
	}{
		{"rw", true},
		{"w", true},
		{"none", true},
		{"r", true},
		{"private", true}, // PROT_READ is set, so the existing read rule surfaces it
		{"noneprivate", false},
	} {
		t.Run(c.mode, func(t *testing.T) {
			target := filepath.Join(dir, c.mode+".bin")
			if err := os.WriteFile(target, []byte("01234567"), 0o600); err != nil {
				t.Fatal(err)
			}
			rc := runUnderEBPFRun(t, []string{bin, c.mode, target})
			var got bool
			for _, p := range rc.Processes {
				for _, ev := range p.SyscallEvents {
					if ev.Syscall == "mmap" && ev.Path == target {
						got = true
					}
				}
			}
			if got != c.want {
				t.Errorf("mmap of %s (%s): surfaced=%v, want %v", target, c.mode, got, c.want)
			}
		})
	}
}
