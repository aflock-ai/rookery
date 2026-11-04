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

// writeNameCSource writes 32 bytes to argv[2] (out) through the descriptor
// shape argv[1] names, with argv[3] (decoy) a readable file the shape may
// open first. Every shape is one way the (tid, fd) pair a write arrives on
// can name a file other than the one written: the number was reused after a
// close, dup'd over another file's, dup'd to a new number, opened by another
// thread (one that may be gone), inherited across fork or exec, or had no
// name yet (O_TMPFILE). rename-over is the control: the name at write time
// is the temporary file's and the rename record carries the final name.
const writeNameCSource = `
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char body[] = "0123456789abcdef0123456789abcdef";
static int g_fd = -1;
static const char *g_out;

static int open_out(const char *p) { return open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600); }
static int put(int fd) { return write(fd, body, sizeof body - 1) == (ssize_t)(sizeof body - 1) ? 0 : 20; }
static void *opener(void *arg) { (void)arg; g_fd = open_out(g_out); return NULL; }
static void *writer(void *arg) { (void)arg; int rc = put(g_fd); close(g_fd); return (void *)(long)rc; }

static int wait_child(pid_t c) {
    int st;
    if (waitpid(c, &st, 0) != c) return 4;
    return WIFEXITED(st) ? WEXITSTATUS(st) : 5;
}

int main(int argc, char **argv) {
    if (argc < 4) return 1;
    const char *mode = argv[1];
    g_out = argv[2];
    const char *decoy = argv[3];
    char buf[64];
    if (!strcmp(mode, "socket-reuses-number")) {
        // cosign's shape: the resolver reads a hosts file and closes it, a
        // UDP socket takes the number and a query goes out on it, then the
        // bundle is written through a third use of the number.
        int d = open(decoy, O_RDONLY);
        if (d < 0 || read(d, buf, sizeof buf) < 0) return 2;
        close(d);
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        if (s != d) return 3;
        struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(9) };
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (connect(s, (struct sockaddr *)&sa, sizeof sa) < 0) return 4;
        if (write(s, body, 31) != 31) return 6;
        close(s);
        int o = open_out(g_out);
        if (o != d) return 3;
        int rc = put(o);
        close(o);
        return rc;
    }
    if (!strcmp(mode, "dup2-over-reader")) {
        int d = open(decoy, O_RDONLY);
        int o = open_out(g_out);
        if (d < 0 || o < 0 || dup2(o, d) != d) return 2;
        close(o);
        int rc = put(d);
        close(d);
        return rc;
    }
    if (!strcmp(mode, "dup-to-new-number")) {
        int o = open_out(g_out);
        if (o < 0) return 2;
        int n = fcntl(o, F_DUPFD, 100);
        if (n < 100) return 3;
        close(o);
        int rc = put(n);
        close(n);
        return rc;
    }
    if (!strcmp(mode, "other-thread-writes")) {
        g_fd = open_out(g_out);
        if (g_fd < 0) return 2;
        pthread_t t;
        void *r;
        if (pthread_create(&t, NULL, writer, NULL) || pthread_join(t, &r)) return 3;
        return (int)(long)r;
    }
    if (!strcmp(mode, "opener-thread-exits")) {
        pthread_t t;
        if (pthread_create(&t, NULL, opener, NULL) || pthread_join(t, NULL)) return 2;
        if (g_fd < 0) return 3;
        int rc = put(g_fd);
        close(g_fd);
        return rc;
    }
    if (!strcmp(mode, "inherited-across-fork")) {
        int o = open_out(g_out);
        if (o < 0) return 2;
        pid_t c = fork();
        if (c < 0) return 3;
        if (c == 0) { int rc = put(o); close(o); _exit(rc); }
        close(o);
        return wait_child(c);
    }
    if (!strcmp(mode, "inherited-across-exec")) {
        int o = open_out(g_out);
        if (o < 0) return 2;
        pid_t c = fork();
        if (c < 0) return 3;
        if (c == 0) {
            char cmd[128];
            snprintf(cmd, sizeof cmd, "printf %%s %s >&%d", body, o);
            execl("/bin/sh", "sh", "-c", cmd, (char *)NULL);
            _exit(9);
        }
        close(o);
        return wait_child(c);
    }
    if (!strcmp(mode, "tmpfile-linkat")) {
        char dir[4096];
        strncpy(dir, g_out, sizeof dir - 1);
        dir[sizeof dir - 1] = 0;
        char *slash = strrchr(dir, '/');
        if (!slash) return 2;
        *slash = 0;
        int o = open(dir, O_TMPFILE | O_WRONLY, 0600);
        if (o < 0) return 7;
        if (put(o)) return 3;
        char proc[64];
        snprintf(proc, sizeof proc, "/proc/self/fd/%d", o);
        if (linkat(AT_FDCWD, proc, AT_FDCWD, g_out, AT_SYMLINK_FOLLOW) < 0) return 4;
        close(o);
        return 0;
    }
    if (!strcmp(mode, "rename-over")) {
        char tmp[4096];
        snprintf(tmp, sizeof tmp, "%s.tmp", g_out);
        int o = open_out(tmp);
        if (o < 0) return 2;
        if (put(o)) return 3;
        close(o);
        return rename(tmp, g_out) ? 4 : 0;
    }
    return 9;
}
`

// namedWriteBytes sums the bytes of every write record by the path it names,
// over every traced process.
func namedWriteBytes(rc *CommandRun) map[string]int {
	out := map[string]int{}
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, w := range fo.Writes {
			out[w.Path] += w.Bytes
		}
	}
	return out
}

// tracedWriteSet is the set of names a write-set consumer reads from the
// trace: every write record's path and every rename's new path (the product
// attestor's collectTracedFileSet, the trace-writes policy rule).
func tracedWriteSet(rc *CommandRun) []string {
	var out []string
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, w := range fo.Writes {
			out = append(out, w.Path)
		}
		for _, r := range fo.Renames {
			out = append(out, r.NewPath)
		}
	}
	return out
}

// provenWritten reports whether some traced process's write hooks saw bytes
// reach the file at path (the fexit identity set, independent of any name).
func provenWritten(t *testing.T, rc *CommandRun, path string) bool {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	id, ok := fileIDOf(info)
	if !ok {
		t.Fatalf("no identity for %s", path)
	}
	for i := range rc.Processes {
		for w := range rc.Processes[i].writtenInodes {
			if w.dev == id.dev && w.ino == id.ino {
				return true
			}
		}
	}
	return false
}

// A write record names the file the write went to, whatever descriptor it
// arrived on. The (tid, fd) that opened a file is not the (tid, fd) a write
// to it must arrive on: the number is reused after a close (cosign's
// resolver read /etc/hosts, then wrote DNS queries and its bundle through
// the same number, and the release sign step's trace, envelope 1907c7d5,
// signed seven writes to /etc/hosts), dup'd, or used by a thread or process
// that never opened it. Every shape names out with its 32 bytes and never
// names the decoy; the proven identity set agrees in every shape.
func TestEBPFWriteRecordNamesTheFileWrittenNotTheDescriptorsLastOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	dir := t.TempDir()
	bin := compileCWithFlags(t, dir, "write_name", writeNameCSource, []string{"-pthread"})
	for _, c := range []struct {
		mode string
		// namedBytes is the path a write record must name with the 32
		// bytes: out, or the temporary file for rename-over, or none for
		// O_TMPFILE, where the file has no name until linkat and the link
		// record names it.
		namedBytes string
	}{
		{"socket-reuses-number", "out"},
		{"dup2-over-reader", "out"},
		{"dup-to-new-number", "out"},
		{"other-thread-writes", "out"},
		{"opener-thread-exits", "out"},
		{"inherited-across-fork", "out"},
		{"inherited-across-exec", "out"},
		{"tmpfile-linkat", ""},
		{"rename-over", "out.tmp"},
	} {
		t.Run(c.mode, func(t *testing.T) {
			work := filepath.Join(dir, c.mode)
			if err := os.Mkdir(work, 0o755); err != nil {
				t.Fatal(err)
			}
			makeChainTraversable(work)
			out := filepath.Join(work, "out")
			decoy := filepath.Join(work, "decoy")
			if err := os.WriteFile(decoy, []byte("127.0.0.1 localhost\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			rc := runUnderEBPFRun(t, []string{bin, c.mode, out, decoy})
			if rc.ExitCode == 7 {
				t.Skipf("%s: the filesystem under %s refuses O_TMPFILE", c.mode, work)
			}
			if rc.ExitCode != 0 {
				t.Fatalf("%s: tracee exited %d (stderr %q)", c.mode, rc.ExitCode, rc.Stderr)
			}
			named := namedWriteBytes(rc)
			if c.namedBytes != "" {
				if got := named[filepath.Join(work, c.namedBytes)]; got != 32 {
					t.Errorf("%s: write records name %s with %d bytes, want 32 (records %v)", c.mode, c.namedBytes, got, named)
				}
			}
			if !slices.Contains(tracedWriteSet(rc), out) {
				t.Errorf("%s: out is not in the traced write set %v", c.mode, tracedWriteSet(rc))
			}
			if b, ok := named[decoy]; ok {
				t.Errorf("%s: a write record names the decoy, which was only read (%d bytes)", c.mode, b)
			}
			if b, ok := named[work]; ok {
				t.Errorf("%s: a write record names the directory (%d bytes)", c.mode, b)
			}
			if !provenWritten(t, rc, out) {
				t.Errorf("%s: the write hooks did not see bytes reach out", c.mode)
			}
		})
	}
}
