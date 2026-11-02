// jade:ring local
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
	"os"
	"path/filepath"
	"testing"
)

// The eBPF dispatcher used to hash every exec'd program inline, with pctx.mu
// held. One goroutine then hashed cc1 once per compile while every open record
// waited on the lock: in tracebench's c-make (300 compiles) the build finished
// in 1.5 s and cilock spent 6 s more draining. The program is still hashed on
// every exec; the hash just runs off the dispatcher and outside the lock.

func execHashTestProgram(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEBPFExec_ProgramHashRunsOutsideTheRecordLock(t *testing.T) {
	dead := reapedPID(t)
	prog := execHashTestProgram(t, "#!/bin/sh\necho program\n")
	pctx := newDigestTestContext(t)
	hashed, lockFree := false, false
	pctx.testDuringHashedRead = func() {
		hashed = true
		if pctx.mu.TryLock() {
			lockFree = true
			pctx.mu.Unlock()
		}
	}
	recordEBPFExecve(pctx, execEvent(uint32(dead), prog, "prog", prog+"\x00"))
	if !hashed {
		t.Fatal("the exec'd program was not hashed")
	}
	if !lockFree {
		t.Fatal("pctx.mu was held while the program was hashed: every other record waits on one exec's read")
	}
	pi := pctx.processes[dead]
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte("#!/bin/sh\necho program\n")); got != want {
		t.Fatalf("ProgramDigest = %s, want %s", got, want)
	}
	if pi.ExeDigestSource != ExeDigestSourcePathHash || pi.ExeDigestDowngradeReason != ExeDigestDowngradeNotKernelBound {
		t.Fatalf("ExeDigest label = %q/%q, want the labelled path-hash downgrade", pi.ExeDigestSource, pi.ExeDigestDowngradeReason)
	}
}

func TestEBPFExec_RecordNamesTheProgramBeforeItsHash(t *testing.T) {
	dead := reapedPID(t)
	prog := execHashTestProgram(t, "image")
	pctx := newDigestTestContext(t)
	job := recordEBPFExecveRecord(pctx, execEvent(uint32(dead), prog, "prog", prog+"\x00"))
	if job == nil {
		t.Fatal("no program hash job for an exec that named a file")
	}
	pi := pctx.processes[dead]
	if pi.Program != prog || pi.ProgramDigest != nil || pi.ExeDigest != nil {
		t.Fatalf("before the hash: program=%q digest=%v exe=%v, want the path with no digest yet",
			pi.Program, pi.ProgramDigest, pi.ExeDigest)
	}
	job.run(pctx)
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte("image")); got != want {
		t.Fatalf("ProgramDigest = %s, want %s", got, want)
	}
}

func TestEBPFExec_NoJobWithoutAFilename(t *testing.T) {
	dead := reapedPID(t)
	pctx := newDigestTestContext(t)
	if job := recordEBPFExecveRecord(pctx, execEvent(uint32(dead), "", "x", "x\x00")); job != nil {
		t.Fatalf("job = %+v for an exec that named no file", job)
	}
}

// A late hash must never land on a record that no longer names the path it
// read: the record's Program and ProgramDigest describe the same bytes or the
// digest stays empty.
func TestEBPFExec_LateHashDoesNotLandOnAChangedRecord(t *testing.T) {
	dead := reapedPID(t)
	prog := execHashTestProgram(t, "first")
	other := execHashTestProgram(t, "second")
	pctx := newDigestTestContext(t)
	job := recordEBPFExecveRecord(pctx, execEvent(uint32(dead), prog, "prog", prog+"\x00"))
	pi := pctx.processes[dead]
	pi.setProgram(other, nil)
	job.run(pctx)
	if pi.Program != other || pi.ProgramDigest != nil || pi.ExeDigest != nil {
		t.Fatalf("program=%q digest=%v exe=%v: the hash of %s landed beside %s", pi.Program, pi.ProgramDigest, pi.ExeDigest, prog, other)
	}
}
