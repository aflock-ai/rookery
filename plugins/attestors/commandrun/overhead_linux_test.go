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
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Every traced run carries its headline overhead: here a ptrace trace (no
// privileges) of a shell that execs a few children. The ptrace stops are
// counted, the total is attach + stops + detach, and it sits under the wall.
func TestPtraceTraceReportsItsOverhead(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	t.Setenv(EnvVarTraceOverheadStats, "")
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	tr, err := exec.LookPath("true")
	if err != nil {
		t.Skip("no true")
	}
	rc, err := runAutoTraced(t, t.TempDir(), []string{sh, "-c", tr + "; " + tr + "; " + tr})
	if err != nil {
		t.Fatalf("trace: %v", err)
	}
	if rc.Summary == nil || rc.Summary.Diagnostics.Overhead == nil {
		t.Fatal("no summary.diagnostics.overhead on a traced run")
	}
	o := rc.Summary.Diagnostics.Overhead
	if o.Total.Status != OverheadMeasured || o.Total.Seconds == nil || o.Total.WallSeconds == nil {
		t.Fatalf("total = %+v", o.Total)
	}
	if *o.Total.Seconds <= 0 || *o.Total.Seconds > *o.Total.WallSeconds {
		t.Fatalf("total %v s outside (0, wall %v s]", *o.Total.Seconds, *o.Total.WallSeconds)
	}
	if got := strings.Join(o.Total.Parts, ","); got != "attach,ptraceStop,detach" {
		t.Fatalf("parts = %s", got)
	}
	if o.PtraceStop.Status != OverheadMeasured || o.PtraceStop.Count == nil || *o.PtraceStop.Count < 3 {
		t.Fatalf("ptraceStop = %+v, want measured with the stops of three execs", o.PtraceStop)
	}
	if o.FanotifyWait.Status != OverheadNotMeasured {
		t.Fatalf("fanotifyWait = %+v with fanotify off", o.FanotifyWait)
	}
	if o.BPF != nil || o.FanotifyHash != nil || o.PtraceStop.ThreadSeconds != nil {
		t.Fatalf("opt-in detail present by default: %+v", o)
	}
	raw, err := json.Marshal(rc.Summary)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"overhead":{"total":{"status":"measured","seconds":`) {
		t.Fatalf("summary json lacks diagnostics.overhead.total: %.400s", raw)
	}
}

// On the eBPF backend with fanotify the in-run part is the permission wait,
// and the opt-in adds the BPF programs' run time read from the kernel.
// Privileged: skipped where eBPF cannot load.
func TestEBPFTraceReportsItsOverheadWithStats(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	t.Setenv(EnvVarTraceOverheadStats, "1")
	dir := t.TempDir()
	target := filepath.Join(dir, "in.txt")
	if err := os.WriteFile(target, []byte("overhead\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rc := runUnderEBPFRun(t, []string{"/bin/cat", target})
	if rc.Summary == nil || rc.Summary.Diagnostics.Overhead == nil {
		t.Fatal("no summary.diagnostics.overhead on an eBPF trace")
	}
	o := rc.Summary.Diagnostics.Overhead
	if o.Total.Status != OverheadMeasured || o.Total.Seconds == nil {
		t.Fatalf("total = %+v", o.Total)
	}
	if o.PtraceStop.Status != OverheadNotMeasured {
		t.Fatalf("ptraceStop = %+v on the eBPF backend", o.PtraceStop)
	}
	if rc.Summary.Diagnostics.FanotifyAvailable {
		if o.FanotifyWait.Status != OverheadMeasured || o.FanotifyWait.Count == nil || *o.FanotifyWait.Count == 0 {
			t.Fatalf("fanotifyWait = %+v with fanotify hashing", o.FanotifyWait)
		}
		if o.FanotifyHash == nil || o.FanotifyWait.ThreadSeconds == nil {
			t.Fatalf("opt-in fanotify detail missing: %+v", o)
		}
	}
	if o.BPF == nil {
		t.Fatal("bpf run time missing with the opt-in on")
	}
	if o.BPF.Status != OverheadMeasured {
		t.Fatalf("bpf = %+v", o.BPF)
	}
	if o.BPF.RunCount == nil || *o.BPF.RunCount == 0 || len(o.BPF.Programs) == 0 {
		t.Fatalf("bpf ran nothing: %+v", o.BPF)
	}
	// The stats are turned off again once read.
	if rc.bpfRunStats != nil {
		t.Fatal("BPF run stats left enabled after the trace")
	}
}
