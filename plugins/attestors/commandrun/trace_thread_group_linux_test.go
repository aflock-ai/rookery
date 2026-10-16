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

// #13338 (Adobe F26): the ptrace tracer filed each thread as its own
// "process", keyed by thread id, with no program, no command line and parent
// pid 0. In a Maven build 124 of 135 records were JVM threads, and every file
// Maven wrote was filed under one of them, so the record could not say the
// java process wrote it.

package commandrun

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

// threadWriterEnv makes this test binary, run as a tracee, write the named
// file from a thread that is not its thread-group leader, then exit.
const threadWriterEnv = "COMMANDRUN_TEST_THREAD_WRITER"

func init() {
	if path := os.Getenv(threadWriterEnv); path != "" {
		os.Exit(writeFromNonLeaderThread(path))
	}
}

func writeFromNonLeaderThread(path string) int {
	done := make(chan int)
	var start func()
	start = func() {
		go func() {
			runtime.LockOSThread()
			if unix.Gettid() == unix.Getpid() {
				// The leader: stay locked on it so the next goroutine
				// lands on another thread.
				start()
				return
			}
			if err := os.WriteFile(path, []byte("from a thread\n"), 0o600); err != nil {
				done <- 2
				return
			}
			done <- 0
		}()
	}
	start()
	return <-done
}

func TestPtraceFilesThreadActivityUnderItsProcess(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")

	dir := t.TempDir()
	out := filepath.Join(dir, "out.txt")
	t.Setenv(threadWriterEnv, out)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := runAutoTraced(t, dir, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("the tracee did not write %s: %v", out, err)
	}
	realOut, err := filepath.EvalSymlinks(out)
	if err != nil {
		t.Fatal(err)
	}

	var writer *ProcessInfo
	for i := range rc.Processes {
		p := &rc.Processes[i]
		if p.Program == "" && p.Comm == "" {
			t.Errorf("record for pid %d (parent %d) has no program and no comm: a thread filed as a process", p.ProcessID, p.ParentPID)
		}
		if _, ok := p.OpenedFiles[realOut]; ok {
			writer = p
		}
	}
	if writer == nil {
		t.Fatalf("no record opened %s", realOut)
	}
	if filepath.Base(writer.Program) != filepath.Base(self) || writer.ParentPID == 0 {
		t.Errorf("%s was filed under pid %d program %q parent %d, want the test binary's process with its parent",
			realOut, writer.ProcessID, writer.Program, writer.ParentPID)
	}
}
