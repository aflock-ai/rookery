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

package commandrun

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A rename moves bytes whose digest is disputed onto its destination, so the
// destination's bytes are just as unknown: a digest the destination had from
// its own direct write describes bytes the rename replaced (#12497, review
// round 1). The dispute has to follow the rename, whichever process order the
// trace recorded and however long the rename chain is.

// assertUnresolvedSurvivor checks the product is present, carries no write-tap
// digest, and binds to the bytes on disk.
func assertUnresolvedSurvivor(t *testing.T, rc *CommandRun, product, survivorHex string) {
	t.Helper()
	got, ok := rc.TraceOutputs()[product]
	if !ok {
		t.Fatalf("product %q missing", product)
	}
	if got.Source == "trace-write-tap" {
		t.Fatalf("a write-tap digest stands for %q although its bytes came through a disputed rename source (digest=%v)", product, got.Digest)
	}
	if got.Digest == nil || got.Digest["sha256"] != survivorHex {
		t.Fatalf("product digest %v is not the surviving bytes %s", got.Digest, survivorHex)
	}
}

// permute3 returns every ordering of three processes.
func permute3(a, b, c ProcessInfo) [][]ProcessInfo {
	return [][]ProcessInfo{
		{a, b, c}, {a, c, b}, {b, a, c}, {b, c, a}, {c, a, b}, {c, b, a},
	}
}

func TestTraceOutputs_DisputedSourceRenamedOntoClaimedDestinationIsUnresolved(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	x := hexSHA256([]byte("first writer of tmp"))
	y := hexSHA256([]byte("second writer of tmp"))
	c := hexSHA256([]byte("direct writer of out, before the rename replaced it"))

	writerX := writeTapProcess(100, tmp, x)
	writerY := writeTapProcess(200, tmp, y)
	writerY.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product}}
	direct := writeTapProcess(300, product, c)

	for i, procs := range permute3(writerX, writerY, direct) {
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		t.Run("order-"+string(rune('a'+i)), func(t *testing.T) {
			assertUnresolvedSurvivor(t, rc, product, survivorHex)
		})
	}
}

func TestTraceOutputs_DisputeFollowsRenameChainInAnyOrder(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	a := filepath.Join(workdir, "stage-a")
	b := filepath.Join(workdir, "stage-b")
	x := hexSHA256([]byte("first writer of a"))
	y := hexSHA256([]byte("second writer of a"))

	writerX := writeTapProcess(100, a, x)
	writerY := writeTapProcess(200, a, y)
	writerY.FileOps.Renames = []FileRename{{OldPath: a, NewPath: b}}
	// The last hop appears in a process that can precede the disputed hop in
	// slice order; the dispute still has to reach the final product.
	mover := ProcessInfo{ProcessID: 300, Program: "/bin/mv", FileOps: &FileActivity{Renames: []FileRename{{OldPath: b, NewPath: product}}}}

	for i, procs := range permute3(writerX, writerY, mover) {
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		t.Run("order-"+string(rune('a'+i)), func(t *testing.T) {
			assertUnresolvedSurvivor(t, rc, product, survivorHex)
		})
	}
}

// A path that is both a rename destination and a rename source is ambiguous:
// the trace does not say whether it was moved away before or after it was
// moved onto, so the bytes its outgoing rename carried are unknown (#12497,
// review round 2). The end of such a chain binds to the surviving bytes, in
// any process order, even when no two digests disagree.
func TestTraceOutputs_RenameChainEndIsUnresolvedInAnyOrder(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	a := filepath.Join(workdir, "stage-a")
	b := filepath.Join(workdir, "stage-b")
	moved := hexSHA256([]byte("linker output moved twice"))

	writer := writeTapProcess(100, a, moved)
	hop1 := ProcessInfo{ProcessID: 200, Program: "/bin/mv", FileOps: &FileActivity{Renames: []FileRename{{OldPath: a, NewPath: b}}}}
	hop2 := ProcessInfo{ProcessID: 300, Program: "/bin/mv", FileOps: &FileActivity{Renames: []FileRename{{OldPath: b, NewPath: product}}}}

	for i, procs := range permute3(writer, hop1, hop2) {
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		t.Run("order-"+string(rune('a'+i)), func(t *testing.T) {
			assertUnresolvedSurvivor(t, rc, product, survivorHex)
		})
	}
}

// Codex round 2: one process writes temp (X), renames the pre-existing output
// (Y) to backup, then renames temp onto output. A replay that reads output's
// digest after temp landed carries X onto backup, which never held X. backup
// must bind to its surviving bytes. Shown with both renames in one process,
// in the recorded order, and split across two processes in either order.
func TestTraceOutputs_PathReusedAsRenameSourceAndDestinationCarriesNothingOut(t *testing.T) {
	workdir := t.TempDir()
	output := filepath.Join(workdir, "output")
	backup := filepath.Join(workdir, "output.bak")
	temp := filepath.Join(workdir, "output.tmp")
	xBytes := []byte("new output bytes X")
	yBytes := []byte("old output bytes Y")
	if err := os.WriteFile(output, xBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(backup, yBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	x := hexSHA256(xBytes)
	yHex := hexSHA256(yBytes)

	check := func(t *testing.T, procs []ProcessInfo) {
		t.Helper()
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		out := rc.TraceOutputs()
		got, ok := out[backup]
		if !ok {
			t.Fatalf("backup %q missing; keys=%v", backup, keys(out))
		}
		if got.Source == "trace-write-tap" || got.Digest["sha256"] == x {
			t.Fatalf("backup carries %v (source=%s): the bytes temp held, which backup never contained", got.Digest, got.Source)
		}
		if got.Digest == nil || got.Digest["sha256"] != yHex {
			t.Fatalf("backup digest %v is not its surviving bytes %s", got.Digest, yHex)
		}
	}

	t.Run("one process, recorded order", func(t *testing.T) {
		p := writeTapProcess(100, temp, x)
		p.FileOps.Renames = []FileRename{{OldPath: output, NewPath: backup}, {OldPath: temp, NewPath: output}}
		check(t, []ProcessInfo{p})
	})
	writer := writeTapProcess(100, temp, x)
	writer.FileOps.Renames = []FileRename{{OldPath: temp, NewPath: output}}
	rotator := ProcessInfo{ProcessID: 200, Program: "/bin/mv", FileOps: &FileActivity{Renames: []FileRename{{OldPath: output, NewPath: backup}}}}
	t.Run("rotator then writer", func(t *testing.T) { check(t, []ProcessInfo{rotator, writer}) })
	t.Run("writer then rotator", func(t *testing.T) { check(t, []ProcessInfo{writer, rotator}) })
}

// Two renames out of one written path: after the first the path is gone, so
// the second moved something the trace did not record. Neither destination
// may carry the digest.
func TestTraceOutputs_TwoRenamesFromOneSourceCarryNothing(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	other := filepath.Join(workdir, "other.o")
	otherBytes := []byte("whatever the second rename moved\n")
	if err := os.WriteFile(other, otherBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(workdir, "out.o.tmp")
	x := hexSHA256([]byte("written once to tmp"))
	p := writeTapProcess(100, tmp, x)
	p.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product}, {OldPath: tmp, NewPath: other}}
	rc := &CommandRun{Processes: []ProcessInfo{p}, traceeWorkdir: workdir}
	assertUnresolvedSurvivor(t, rc, product, survivorHex)
	assertUnresolvedSurvivor(t, rc, other, hexSHA256(otherBytes))
}

// A rename from a path the trace never saw written moves unknown bytes onto
// its destination, so a digest the destination claimed from its own write may
// describe bytes the rename replaced: it is disputed.
func TestTraceOutputs_RenameFromUnclaimedSourceDisputesDestinationClaim(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	stale := filepath.Join(workdir, "stale")
	z := hexSHA256([]byte("destination's own write"))
	writer := writeTapProcess(100, product, z)
	mover := ProcessInfo{ProcessID: 200, Program: "/bin/mv", FileOps: &FileActivity{Renames: []FileRename{{OldPath: stale, NewPath: product}}}}
	for _, procs := range [][]ProcessInfo{{writer, mover}, {mover, writer}} {
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		assertUnresolvedSurvivor(t, rc, product, survivorHex)
	}
}

// Round 3: a rename carries a digest only with evidence that the digest is of
// the bytes the rename moved. The dispatcher stamps every write and rename in
// the order it observed them, so the evidence is: every recorded write to the
// source precedes the rename, and the last of them belongs to a process whose
// digest resolved. A write after the rename recreated the source with bytes
// the rename never moved; a write without a stamp, or an unhashed write
// between the hashed one and the rename, leaves the moved bytes unknown.

// traceStamp returns the i-th dispatcher timestamp of a fixture trace.
func traceStamp(i int) string {
	return time.Date(2026, 10, 12, 1, 0, 0, 0, time.UTC).Add(time.Duration(i) * time.Millisecond).Format(time.RFC3339Nano)
}

// stampedWriter is writeTapProcess with its single write stamped at step i.
func stampedWriter(pid int, path, digestHex string, i int) ProcessInfo {
	p := writeTapProcess(pid, path, digestHex)
	p.FileOps.Writes[0].Timestamp = traceStamp(i)
	return p
}

func TestTraceOutputs_WriteAfterRenameDoesNotSupplyTheMovedBytes(t *testing.T) {
	workdir := t.TempDir()
	temp := filepath.Join(workdir, "temp")
	output := filepath.Join(workdir, "output")
	yBytes := []byte("pre-existing temp bytes Y, moved to output")
	if err := os.WriteFile(output, yBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	yHex := hexSHA256(yBytes)
	x := hexSHA256([]byte("temp recreated with X after the rename"))

	renamer := ProcessInfo{ProcessID: 100, Program: "/bin/mv", FileOps: &FileActivity{
		Renames: []FileRename{{OldPath: temp, NewPath: output, Timestamp: traceStamp(2)}},
	}}
	recreator := stampedWriter(200, temp, x, 3)

	for _, procs := range [][]ProcessInfo{{renamer, recreator}, {recreator, renamer}} {
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		got, ok := rc.TraceOutputs()[output]
		if !ok {
			t.Fatalf("output %q missing", output)
		}
		if got.Source == "trace-write-tap" || got.Digest["sha256"] == x {
			t.Fatalf("output carries %v (source=%s): bytes written to temp after the rename moved it", got.Digest, got.Source)
		}
		if got.Digest == nil || got.Digest["sha256"] != yHex {
			t.Fatalf("output digest %v is not its surviving bytes %s", got.Digest, yHex)
		}
	}
}

func TestTraceOutputs_RenameCarryNeedsStampedWritesBeforeTheRename(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	x := hexSHA256([]byte("written once to tmp"))

	t.Run("no stamps at all", func(t *testing.T) {
		p := writeTapProcess(100, tmp, x)
		p.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product}}
		assertUnresolvedSurvivor(t, &CommandRun{Processes: []ProcessInfo{p}, traceeWorkdir: workdir}, product, survivorHex)
	})
	t.Run("rename stamped, write not", func(t *testing.T) {
		p := writeTapProcess(100, tmp, x)
		p.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(2)}}
		assertUnresolvedSurvivor(t, &CommandRun{Processes: []ProcessInfo{p}, traceeWorkdir: workdir}, product, survivorHex)
	})
	t.Run("write and rename share a stamp", func(t *testing.T) {
		p := stampedWriter(100, tmp, x, 2)
		p.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(2)}}
		assertUnresolvedSurvivor(t, &CommandRun{Processes: []ProcessInfo{p}, traceeWorkdir: workdir}, product, survivorHex)
	})
	t.Run("digest claimed with no recorded write", func(t *testing.T) {
		p := writeTapProcess(100, tmp, x)
		p.FileOps.Writes = nil
		p.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(2)}}
		assertUnresolvedSurvivor(t, &CommandRun{Processes: []ProcessInfo{p}, traceeWorkdir: workdir}, product, survivorHex)
	})
}

func TestTraceOutputs_UnhashedWriteBetweenClaimAndRenameBlocksCarry(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	x := hexSHA256([]byte("hashed write to tmp"))

	claimant := stampedWriter(100, tmp, x, 1)
	claimant.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(3)}}
	// The write-tap missed this one: a write with no digest, after the hashed
	// write and before the rename.
	unhashed := ProcessInfo{ProcessID: 200, Program: "/usr/bin/strip", FileOps: &FileActivity{
		Writes: []FileWrite{{Path: tmp, Bytes: 10, Timestamp: traceStamp(2)}},
	}}
	for _, procs := range [][]ProcessInfo{{claimant, unhashed}, {unhashed, claimant}} {
		assertUnresolvedSurvivor(t, &CommandRun{Processes: procs, traceeWorkdir: workdir}, product, survivorHex)
	}
}

// Round 4: no digest is carried through a rename at all. Every rule that
// tried to prove which bytes a rename moved had an ordering hole (rounds 1-3;
// the last was tie handling that depended on process-slice order), so the
// rename destination is always unresolved and the path-hash fallback binds
// the product to the surviving bytes. This is fail-closed by construction;
// its one cost is losing the kernel-rooted digest on renamed outputs.

// Even the clean atomic-rename pattern, stamps in order, carries nothing.
func TestTraceOutputs_StampedWriteThenRenameIsUnresolved(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	moved := hexSHA256([]byte("linker output moved into place"))
	p := stampedWriter(100, tmp, moved, 1)
	p.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(2)}}
	assertUnresolvedSurvivor(t, &CommandRun{Processes: []ProcessInfo{p}, traceeWorkdir: workdir}, product, survivorHex)
}

// Codex round 4: agreeing claims written at A@t1, B@t1, C@t2, renamed at t3.
// A tie-aware rule that walked the writes in slice order answered differently
// for [A,B,C] and [C,A,B]. The answer must not depend on the order at all, and
// with carries gone it is the same in every permutation: unresolved.
func TestTraceOutputs_RenameDestinationIsUnresolvedInEveryWriterOrder(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	same := hexSHA256([]byte("identical bytes from every writer"))
	a := stampedWriter(100, tmp, same, 1)
	b := stampedWriter(200, tmp, same, 1)
	c := stampedWriter(300, tmp, same, 2)
	c.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(3)}}
	for i, procs := range permute3(a, b, c) {
		rc := &CommandRun{Processes: procs, traceeWorkdir: workdir}
		t.Run("order-"+string(rune('a'+i)), func(t *testing.T) {
			assertUnresolvedSurvivor(t, rc, product, survivorHex)
		})
	}
}
