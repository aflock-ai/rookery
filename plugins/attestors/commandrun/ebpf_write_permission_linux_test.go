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
	"slices"
	"testing"
)

// writeChannelCSource writes argv[2] (created) through the channel argv[1]
// names, reading its bytes from argv[3]. Only "write" reaches a byte-counting
// kprobe; the rest are the channels #15678 lists as having no counted event.
const writeChannelCSource = `
#define _GNU_SOURCE
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/uio.h>
#include <sys/sendfile.h>

int main(int argc, char **argv) {
    const char *mode = argv[1];
    int in = open(argv[3], O_RDONLY);
    if (in < 0) return 1;
    char buf[64];
    if (!strcmp(mode, "readonly-rdwr")) {
        int fd = open(argv[2], O_RDWR);
        if (fd < 0 || read(fd, buf, sizeof buf) < 0) return 2;
        return 0;
    }
    if (!strcmp(mode, "pipe")) {
        int p[2];
        if (pipe(p) < 0 || write(p[1], "x", 1) != 1) return 2;
        int fd = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        return fd < 0;
    }
    int out = open(argv[2], O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (out < 0) return 3;
    if (!strcmp(mode, "write")) {
        ssize_t n = read(in, buf, sizeof buf);
        return write(out, buf, n) != n;
    }
    if (!strcmp(mode, "copy_file_range")) {
        return copy_file_range(in, 0, out, 0, 8, 0) != 8;
    }
    if (!strcmp(mode, "sendfile")) {
        return sendfile(out, in, 0, 8) != 8;
    }
    if (!strcmp(mode, "splice")) {
        int p[2];
        if (pipe(p) < 0) return 4;
        if (splice(in, 0, p[1], 0, 8, 0) != 8) return 5;
        return splice(p[0], 0, out, 0, 8, 0) != 8;
    }
    if (!strcmp(mode, "writev")) {
        ssize_t n = read(in, buf, 8);
        struct iovec v[2] = {{buf, 4}, {buf + 4, n - 4}};
        return writev(out, v, 2) != n;
    }
    return 9;
}
`

func permittedWritePaths(rc *CommandRun) []string {
	var out []string
	for i := range rc.Processes {
		out = append(out, rc.Processes[i].permittedWrites...)
	}
	return out
}

// Every channel that writes a regular file asks the kernel for write
// permission on it first, and the tracer keeps the file's name as evidence
// that the command wrote there. A file opened and only read, and a pipe, are
// not evidence.
func TestEBPFWritePermissionIsEvidenceForEveryWriteChannel(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileC(t, dir, "write_channel", writeChannelCSource)
	for _, c := range []struct {
		mode string
		want bool
	}{
		{"write", true},
		{"copy_file_range", true},
		{"sendfile", true},
		{"splice", true},
		{"writev", true},
		{"readonly-rdwr", false},
		{"pipe", false},
	} {
		t.Run(c.mode, func(t *testing.T) {
			in := filepath.Join(dir, c.mode+".in")
			out := filepath.Join(dir, c.mode+".out")
			if err := os.WriteFile(in, []byte("0123456789abcdef"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(out, []byte("stale"), 0o600); err != nil {
				t.Fatal(err)
			}
			rc := runUnderEBPFRun(t, []string{bin, c.mode, out, in})
			got := slices.Contains(permittedWritePaths(rc), out)
			if got != c.want {
				t.Errorf("%s: write-permission evidence for %s = %v, want %v (have %q)", c.mode, out, got, c.want, permittedWritePaths(rc))
			}
			if slices.Contains(permittedWritePaths(rc), in) {
				t.Errorf("%s: the file only read (%s) has write evidence", c.mode, in)
			}
		})
	}
}
