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

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

func runRecorded(t *testing.T, dir string, rec readset.Recorder, tracing bool, argv ...string) (*CommandRun, error) {
	t.Helper()
	actx, err := attestation.NewContext("readset-recorder", []attestation.Attestor{}, attestation.WithWorkingDir(dir))
	if err != nil {
		t.Fatal(err)
	}
	rc := New(WithCommand(argv), WithTracing(tracing), WithSilent(true), WithReadSetRecorder(rec))
	return rc, rc.Attest(actx)
}

// The recorder replaces Start and Wait: the command runs once, its read set is
// handed back, and the exit code is still the command's.
func TestReadSetRecorderRecordsAndKeepsTheVerdict(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(in, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ok, why := (&readset.SeccompNotify{}).Available(); !ok {
		t.Skipf("seccomp user notification unavailable: %s", why)
	}
	rc, err := runRecorded(t, dir, &readset.SeccompNotify{}, false, "sh", "-c", "cat "+in+" >/dev/null; test -e "+dir+"/nope; exit 0")
	if err != nil {
		t.Fatal(err)
	}
	rs := rc.ReadSet()
	if rs == nil || !slices.Contains(rs.Reads, in) || !slices.ContainsFunc(rs.Probes, func(p readset.Probe) bool { return p.Path == dir+"/nope" }) {
		t.Fatalf("read set %+v", rs)
	}
	if rc.ExitCode != 0 || rc.ReadSetWall() <= 0 {
		t.Fatalf("exit %d wall %v", rc.ExitCode, rc.ReadSetWall())
	}
	rc, err = runRecorded(t, dir, &readset.SeccompNotify{}, false, "sh", "-c", "exit 3")
	if err == nil || rc.ExitCode != 3 {
		t.Fatalf("a failing command passed under the recorder: err=%v exit=%d", err, rc.ExitCode)
	}
}

// A recorder that cannot run leaves the command to run plain, with no read set.
type unavailableRecorder struct{ readset.SeccompNotify }

func (*unavailableRecorder) Available() (bool, string) { return false, "test" }

func TestReadSetRecorderUnavailableRunsPlain(t *testing.T) {
	rc, err := runRecorded(t, t.TempDir(), &unavailableRecorder{}, false, "true")
	if err != nil || rc.ReadSet() != nil {
		t.Fatalf("err=%v readset=%v", err, rc.ReadSet())
	}
}

func TestReadSetRecorderRefusesATracer(t *testing.T) {
	_, err := runRecorded(t, t.TempDir(), &readset.SeccompNotify{}, true, "true")
	if err == nil {
		t.Fatal("a recorder and a tracer were combined")
	}
}
