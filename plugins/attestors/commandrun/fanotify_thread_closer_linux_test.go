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
	"strings"
	"testing"
)

// fanotify's group is made with FAN_REPORT_TID, so a close-write names the
// closing THREAD. Once that thread's process has exited the handler cannot
// map the thread to its process, and a thread that queued no open permission
// event of its own was never seen, so the close is held under the thread's
// number (fanotify.Handler.threadGroup). The close record (fentry/__fput)
// must answer for that number. Keyed by the closer's tgid alone it found no
// entry: every close by a non-leader thread of an exited build process was
// counted in fanotify-closers-unattributed. Lane 0's baseline (#18055) lost
// 18 of the 20 targets the trace policy refused to that gap, and a traced
// rerun of two training repos showed all 30 such closes were a thread id
// with no record entry (go's telemetry counters, link's a.out: the go
// tools open on one thread and close on another).

// threadCloserSource is the helper both tests run.
//
//	build <file> <tids>: open <file> on the main thread and write it, close
//	  it on a second thread that opens nothing, then (main thread again)
//	  record "pid closer-tid" in <tids>.
//	foreign <want> <file> <ran-as>: open <file> to append and write, set the
//	  pid allocator so the next task takes <want>, close <file> on a new
//	  thread, then record the thread's id in <ran-as>.
const threadCloserSource = `
#define _GNU_SOURCE
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int fd;
static long closer;

static void *closefd(void *arg) {
    (void)arg;
    closer = syscall(SYS_gettid);
    return (void *)(long)close(fd);
}

static int record(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f || fputs(text, f) < 0 || fclose(f) != 0)
        return 1;
    return 0;
}

int main(int argc, char **argv) {
    int build = argc == 4 && strcmp(argv[1], "build") == 0;
    int foreign = argc == 5 && strcmp(argv[1], "foreign") == 0;
    if (!build && !foreign)
        return 64;
    const char *file = build ? argv[2] : argv[3];
    fd = open(file, build ? O_CREAT | O_WRONLY | O_TRUNC : O_WRONLY | O_APPEND, 0644);
    if (fd < 0 || write(fd, build ? "built\n" : "foreign\n", build ? 6 : 8) < 0)
        return 2;
    if (foreign) {
        long want = atol(argv[2]);
        FILE *f = fopen("/proc/sys/kernel/ns_last_pid", "w");
        if (!f || fprintf(f, "%ld", want - 1) < 0 || fclose(f) != 0)
            return 3;
    }
    pthread_t th;
    void *rc;
    if (pthread_create(&th, NULL, closefd, NULL) != 0 || pthread_join(th, &rc) != 0 || rc != 0)
        return 4;
    char text[64];
    if (build) {
        snprintf(text, sizeof(text), "%d %ld", getpid(), closer);
        return record(argv[3], text);
    }
    snprintf(text, sizeof(text), "%ld", closer);
    return record(argv[4], text);
}
`

func threadCloserHelper(t *testing.T) string {
	t.Helper()
	return compileCWithFlags(t, traversableTempDir(t), "thread_closer", threadCloserSource, []string{"-pthread"})
}

// The build's writer opens out.o, closes it on a second thread and exits
// before the handler reads the close: out.o must be the build's product.
func TestExitedThreadCloserOfTheBuildKeepsItsProduct(t *testing.T) {
	_ = exitedCloserModes(t)
	useTraceMode(t, "ebpf")
	helper := threadCloserHelper(t)
	ws := t.TempDir()
	out := filepath.Join(ws, "out.o")
	script := `echo $$ > pid; ` + shellQuote(helper) + ` build out.o tids || echo "helper exited $?" > helper.err; ` +
		`: > child-gone; while [ ! -e go ]; do sleep 0.05; done`
	rc := tracedBuild(t, ws, script, func(int) {})
	if b, err := os.ReadFile(filepath.Join(ws, "helper.err")); err == nil {
		t.Fatalf("%s", b)
	}
	tids, err := os.ReadFile(filepath.Join(ws, "tids"))
	if err != nil {
		t.Fatalf("the helper recorded no thread ids: %v", err)
	}
	if f := strings.Fields(string(tids)); len(f) != 2 || f[0] == f[1] {
		t.Fatalf("the close was not made by a second thread: %q", tids)
	}
	ex := rc.fanotifyExited
	if ex.off != "" && ex.off != closerRecordUnread {
		t.Fatalf("no usable close record: %s", ex.off)
	}
	if slices.Contains(ex.foreignPaths, out) || !rc.fanotifyUnresolvedProducts[out] {
		t.Fatalf("out.o, closed by the build's thread (pid closer: %s), not attributed (attributed %d, foreign %v, pids %v, off %q)",
			tids, ex.attributed, ex.foreignPaths, ex.foreignPids, ex.off)
	}
}

// The attacker: a process outside the build whose closing THREAD is handed
// the number the build's exited writer had as its process id appends to the
// build's out.o and exits. fanotify names that close by the thread, so the
// handler holds it under the build writer's number. Keyed by tgid alone, the
// record held only the build's close under that number (the outsider's went
// under its own tgid), so the outsider's close was taken as the build's and
// its bytes became the product. The thread key puts the outsider's close
// under the number too, and it must stay in the gap.
func TestExitedForeignThreadWithTheBuildWritersNumberIsForeign(t *testing.T) {
	_ = exitedCloserModes(t)
	useTraceMode(t, "ebpf")
	if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); err != nil {
		t.Skip("no ns_last_pid to hand out a chosen pid (CONFIG_CHECKPOINT_RESTORE off)")
	}
	helper := threadCloserHelper(t)
	ws, ctl := t.TempDir(), t.TempDir()
	out := filepath.Join(ws, "out.o")
	startForeign(t, ctl, "", shellQuote(helper)+` foreign "$want" `+out+` `+ctl+`/ran-as`)
	var cpid, ranAs int
	rc := tracedBuild(t, ws, exitedWriterScript, func(pid int) {
		if !waitFile(t, filepath.Join(ws, "child-gone")) {
			return
		}
		cpid = readInt(t, filepath.Join(ws, "cpid"))
		ranAs = triggerForeignWriter(t, ctl, cpid, pid)
	})
	if ranAs != cpid {
		t.Skipf("the foreign thread ran as %d, not the build writer's %d: another fork took the number", ranAs, cpid)
	}
	ex := rc.fanotifyExited
	if rc.fanotifyUnresolvedProducts[out] || !slices.Contains(ex.foreignPaths, out) {
		t.Fatalf("out.o attributed (foreign %v, pids %v): its last close was an outsider's thread holding %d", ex.foreignPaths, ex.foreignPids, cpid)
	}
	if ex.off != closerRecordUnread || ex.unread == 0 {
		t.Fatalf("off %q unread %d: the outsider's close must be in the gap", ex.off, ex.unread)
	}
}

// shellQuote quotes s for sh -c.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
