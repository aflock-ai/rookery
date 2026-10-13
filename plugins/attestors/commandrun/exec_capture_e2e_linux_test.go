// jade:ring merge-queue
// Copyright 2026 TestifySec, Inc.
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

// End-to-end, under real eBPF (CAP_BPF + CAP_PERFMON; skipped otherwise).
// See tracing_ebpf_e2e_linux_test.go for how to run these as root.

package commandrun

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #12594: short-lived execs lost their command line, and an exec that
// replaced its own image kept the first line. Fifty sub-millisecond
// children, each named by a unique argument, and a shell that execs
// itself away: every line must be in the trace, and nothing counted
// as unread.
func TestEBPF_E2E_EveryShortLivedExecKeepsItsCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)

	script := `for i in $(seq 1 50); do /bin/true "short-lived-$i"; done; exec /bin/echo replaced-image`
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", script})

	lines := map[string]bool{}
	for _, p := range rc.Processes {
		lines[p.Cmdline] = true
	}
	var missing []string
	for i := 1; i <= 50; i++ {
		if want := fmt.Sprintf("/bin/true short-lived-%d", i); !lines[want] {
			missing = append(missing, want)
		}
	}
	if !lines["/bin/echo replaced-image"] {
		missing = append(missing, "/bin/echo replaced-image (the exec that replaced the shell)")
	}
	if !lines["/bin/sh -c "+script] {
		missing = append(missing, "the shell's own line, kept on the record its exec replaced")
	}
	if len(missing) > 0 {
		t.Fatalf("%d command lines missing from the trace: %s", len(missing), strings.Join(missing, "; "))
	}
	if rc.execCmdlinesUnread != 0 {
		t.Fatalf("execCmdlinesUnread = %d with the exec tracepoint attached", rc.execCmdlinesUnread)
	}
}

// cilock's own opens (its hasher reading the files it measures, its
// fs-verity probe) were emitted by the kernel as build events and then
// discarded in userspace: about ten thousand per go build, every one
// from cilock's own process. The kernel now drops them at the source.
// The tracee reads files so the hasher has work and the test is not
// vacuous: the files must still be captured.
func TestEBPF_E2E_CilocksOwnActivityIsNotEmitted(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)

	dir := t.TempDir()
	var files []string
	for i := 0; i < 20; i++ {
		f := filepath.Join(dir, fmt.Sprintf("input-%d.txt", i))
		if err := os.WriteFile(f, []byte(fmt.Sprintf("input %d\n", i)), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	makeTraceeWorkspaceAccessible(files[0])
	rc := runUnderEBPFRun(t, append([]string{"/bin/cat"}, files...))

	captured := 0
	for _, p := range rc.Processes {
		for _, f := range files {
			if _, ok := p.OpenedFiles[f]; ok {
				captured++
			}
		}
	}
	if captured < len(files) {
		t.Fatalf("captured %d of %d inputs; the tracee's opens must still be recorded", captured, len(files))
	}
	if rc.eventsRejected != 0 {
		t.Fatalf("%d events reached userspace from processes outside the build (cilock's own activity); the kernel should not emit them", rc.eventsRejected)
	}
}
