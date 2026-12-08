// jade:ring local
//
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

package commandrun

import (
	"path"
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
)

// The eBPF backend reads argv from the exec event: an argument holding a
// space and a flag-like substring stays one element, a truncated copy gives
// no list, and an unread one clears the list a previous exec left.
func TestEBPFExecRecordsArgvAsAList(t *testing.T) {
	dead, dead2 := reapedPID(t), reapedPID(t)
	pctx := newDigestTestContext(t)
	recordEBPFExecve(pctx, execEvent(uint32(dead), "/bin/true", "true", "/bin/true\x00a b --severity HIGH\x00"))
	if got, want := []string(pctx.processes[dead].Argv), []string{"/bin/true", "a b --severity HIGH"}; !slices.Equal(got, want) {
		t.Fatalf("Argv = %q, want %q", got, want)
	}

	trunc := execEvent(uint32(dead2), "/usr/bin/gcc", "gcc", "gcc\x00-c\x00a.c\x00-I/very/long")
	trunc.ArgvTruncated = true
	recordEBPFExecve(pctx, trunc)
	if got := pctx.processes[dead2].Argv; got != nil {
		t.Fatalf("a truncated argv was listed: %q", got)
	}
	trunc = execEvent(uint32(dead2), "/usr/bin/gcc", "gcc", "gcc\x00-c\x00a.c\x00")
	trunc.ArgvTruncated = true
	recordEBPFExecve(pctx, trunc)
	if got := pctx.processes[dead2].Argv; got != nil {
		t.Fatalf("a truncated argv that ends at a NUL was listed: %q", got)
	}

	// A second exec on the pid whose argv the kernel did not deliver keeps
	// no list from the first.
	unread := execEvent(uint32(dead), "/bin/false", "false", "")
	unread.ArgvUnread = true
	recordEBPFExecve(pctx, unread)
	if got := pctx.processes[dead].Argv; got != nil {
		t.Fatalf("an unread argv kept the previous exec's list: %q", got)
	}
}

// The ptrace backend reads /proc/<pid>/cmdline at the exec stop, before the
// new image runs a single instruction, and records the list from it.
func TestPtraceExecRecordsArgvAsAList(t *testing.T) {
	t.Setenv(EnvVarTraceMode, "ptrace")
	actx, err := attestation.NewContext("argv-list-ptrace", []attestation.Attestor{}, attestation.WithWorkingDir(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	rc := New(WithCommand([]string{"/bin/sh", "-c", `exec /bin/true "a b --severity HIGH" ""`}), WithTracing(true), WithSilent(true))
	if err := rc.Attest(actx); err != nil {
		t.Fatalf("attest: %v", err)
	}
	want := []string{"/bin/true", "a b --severity HIGH", ""}
	for _, p := range rc.Processes {
		if path.Base(p.Program) != "true" {
			continue
		}
		got, err := p.ArgvList()
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("ArgvList = %q, %v; want %q (Cmdline %q)", got, err, want, p.Cmdline)
		}
		return
	}
	t.Fatalf("no traced /bin/true; processes: %+v", rc.Processes)
}
