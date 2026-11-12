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

//go:build linux && amd64

package commandrun

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// compatExecSource makes ia32 syscall 59 (olduname, given NULL so it only
// faults) through int $0x80 from a 64-bit task, with a native execve's
// arguments for newuidmap in RDI, RSI and RDX. CS stays 0x33 throughout, so a
// broker that reads the ABI from CS takes it for execve, runs the helper,
// and rewrites the number to 231, which the ia32 table runs as fgetxattr:
// the task carries on past a record that says it became the helper.
const compatExecSource = `#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(int argc, char **argv) {
	char pid[16], uid[16];
	if (argc != 3) return 2;
	snprintf(pid, sizeof pid, "%d", (int)getpid());
	snprintf(uid, sizeof uid, "%d", (int)getuid());
	char *hargv[] = {"newuidmap", pid, "0", uid, "1", NULL};
	long ret;
	__asm__ volatile("int $0x80"
		: "=a"(ret)
		: "a"(59L), "b"(0L), "D"(argv[1]), "S"(hargv), "d"(0L)
		: "rcx", "r8", "r9", "r10", "r11", "memory");
	(void)ret;
	int fd = open(argv[2], O_WRONLY | O_CREAT | O_APPEND, 0644);
	if (fd < 0) return 3;
	ssize_t w = write(fd, "continued\n", 10);
	(void)w;
	close(fd);
	return 0;
}
`

// A compat entry that carries execve's native number and a helper's
// arguments is not an execve, and the broker must leave it alone (#17286).
func TestSetIDBrokerRefusesCompatSyscallEntry(t *testing.T) {
	helper := trustedNewuidmap(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "compat-exec", compatExecSource)

	// Untraced first: a kernel built or booted without ia32 emulation
	// kills the task at int $0x80, which says nothing about the broker.
	untracedMarker := filepath.Join(dir, "untraced")
	if err := exec.Command(bin, helper, untracedMarker).Run(); err != nil { //nolint:gosec // test binary
		t.Skipf("int $0x80 does not return here untraced (no ia32 emulation?): %v", err)
	}

	marker := filepath.Join(dir, "marker")
	rc := runSetIDTraced(t, dir, []string{bin, helper, marker})

	if recs := assertBrokeredAreTheHelper(t, rc, helper); len(recs) != 0 {
		t.Fatalf("%d brokered records for a compat syscall; the broker must only act on a native execve", len(recs))
	}
	if _, err := os.Stat(marker); err != nil {
		t.Errorf("the task did not continue past its compat syscall as it does untraced: %v", err)
	}
}
