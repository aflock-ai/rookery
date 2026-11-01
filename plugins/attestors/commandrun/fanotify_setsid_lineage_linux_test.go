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
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runLineageTraced runs script under the tracer cilock picks, with fanotify
// required, in a fresh workspace holding the files in seed.
func runLineageTraced(t *testing.T, script string, seed map[string]string) (*CommandRun, string) {
	t.Helper()
	requireRootForIOChannel(t)
	t.Setenv(EnvVarTraceMode, "auto")
	t.Setenv(EnvVarFanotify, "1")
	ws := filepath.Join(t.TempDir(), "ws")
	if err := os.MkdirAll(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	for name, body := range seed {
		if err := os.WriteFile(filepath.Join(ws, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	makeChainTraversable(ws)
	rc, err := runIOChannelTraced(t, ws, []string{"/bin/sh", "-c", script})
	if err != nil {
		var fe *fanotifyUnavailableError
		if errors.As(err, &fe) {
			t.Skipf("fanotify unavailable here: %v", err)
		}
	}
	if err != nil || rc.ExitCode != 0 {
		t.Fatalf("exit %d: %v %s", rc.ExitCode, err, rc.Stderr)
	}
	return rc, ws
}

// fanotify scoped events to the build by process group. A build process
// that starts its own session (setsid: a daemon, a test harness,
// ssh-agent) leaves the group but not the build: its close-writes are the
// build's products and must carry fanotify's close-write digest like the
// rest, and its reads are the build's materials (trbugs M4: on rocky8,
// ubuntu2204 and ubuntu2604 the product fell back to trace-pathhash). The
// gate admits by the build's fork lineage now: TracerPid under ptrace, the
// kernel's task-storage lineage under eBPF. The setsid shell stays alive
// after its close, so the gate reads a live sender, not an exited one.
func TestFanotifyCloseWriteFromSetsidChildIsTheBuilds(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if _, err := exec.LookPath("setsid"); err != nil {
		t.Skip("no setsid binary")
	}
	rc, ws := runLineageTraced(t,
		`printf plain > out-plain; setsid -w /bin/sh -c 'cat in-setsid > /dev/null; printf session > out-setsid; sleep 0.3'`,
		map[string]string{"in-setsid": "read in its own session\n"})
	outputs := rc.TraceOutputs()
	plain := outputs[filepath.Join(ws, "out-plain")]
	if !strings.HasPrefix(plain.Source, "fanotify-close-write") {
		t.Fatalf("control: out-plain source %q, want fanotify's close-write (is fanotify scoping the build at all?)", plain.Source)
	}
	if got := outputs[filepath.Join(ws, "out-setsid")]; !strings.HasPrefix(got.Source, "fanotify-close-write") {
		t.Errorf("out-setsid source %q, want fanotify's close-write: the setsid child was taken as foreign", got.Source)
	}
	admitted, rejected, disputed, undecided := rc.fanotifyLineage[0], rc.fanotifyLineage[1], rc.fanotifyLineage[2], rc.fanotifyLineage[3]
	t.Logf("fanotify lineage: admitted %d rejected %d disputed %d undecided %d", admitted, rejected, disputed, undecided)
	if admitted == 0 {
		t.Errorf("no fanotify event was admitted by lineage: the gate has no lineage source on this tracer")
	}
	if disputed != 0 || undecided != 0 {
		t.Errorf("fanotify lineage disputed %d, undecided %d: build events not tied to the build", disputed, undecided)
	}
	if g, ok := gapKinds(rc.Summary.Coverage)[GapFanotifyLineageUndecided]; ok {
		t.Errorf("coverage gap %s: %+v", GapFanotifyLineageUndecided, g)
	}
}
