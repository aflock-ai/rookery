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
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// fifoFinalizeDeadline bounds a traced run whose build left a named pipe
// behind. The run itself takes well under a second; a finalize that opens the
// FIFO blocking for a writer never returns, and autoTracedDeadline's three
// minutes would hide that behind a slow suite.
const fifoFinalizeDeadline = 60 * time.Second

// A build that used a named pipe must not hang cilock at finalize (#15951).
// Measured on released cilock v4.6.2: ptrace mode opened every path the
// tracee opened to hash it, and open(O_RDONLY) of a FIFO waits for a writer
// that has exited, so `cilock run --trace` sat in wait_for_partner forever
// after the build had finished. The hash open is O_NONBLOCK and refuses a
// descriptor that is not a regular file (openForHashing); this holds the
// whole traced run to that.
func TestPtraceBuildThatUsedAFIFOFinishes(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skipf("skipping: no sh: %v", err)
	}
	for _, tc := range []struct{ name, script string }{
		// The control-pipe shape from the report: a writer and a reader meet
		// on the FIFO, both exit, the FIFO stays.
		{"a writer and a reader met on it", `mkfifo p && { echo stop > p & } && cat p >/dev/null && wait`},
		// Opened read-write, which Linux allows without a partner: the trace
		// records an open of the FIFO that nobody wrote to.
		{"opened read-write and closed", `mkfifo p && exec 3<>p && exec 3>&-`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := realDir(t)
			in := filepath.Join(work, "in.txt")
			if err := os.WriteFile(in, []byte("an input the build reads\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			rc, err, timedOut := runAutoTracedWithin(t, work, []string{sh, "-c", tc.script + ` && cat in.txt >/dev/null`}, fifoFinalizeDeadline)
			if timedOut {
				t.Fatalf("the traced run did not finish within %s after a build that used a FIFO: %v", fifoFinalizeDeadline, err)
			}
			if err != nil {
				t.Fatalf("traced run: %v", err)
			}
			fifo := filepath.Join(work, "p")
			if st, err := os.Lstat(fifo); err != nil || st.Mode()&os.ModeNamedPipe == 0 {
				t.Fatalf("fixture: %s is not a FIFO after the run (%v, %v)", fifo, st, err)
			}
			// Non-vacuity: the trace ran and hashed the regular file the
			// build read after the FIFO.
			if _, ok := rc.TraceInputs()[in]; !ok {
				t.Errorf("%s was read but is not a material; the trace did not run as this test needs", in)
			}
			if _, ok := rc.TraceOutputs()[fifo]; ok {
				t.Errorf("the FIFO %s is a product; a named pipe holds no bytes to bind", fifo)
			}
		})
	}
}
