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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// Two traced processes write one product path and the write-tap recorded a
// different digest for each (#12497). Nothing in WrittenDigests says which
// write finished last, so no digest from that map may be chosen for the path:
// the product has to bind to the bytes that survive, which the path-hash
// fallback measures. On origin/main the merge in TraceOutputs took whichever
// process came later in the slice.

func hexSHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func writeTapProcess(pid int, path, digestHex string) ProcessInfo {
	return ProcessInfo{
		ProcessID: pid,
		Program:   "/usr/bin/cc",
		WrittenDigests: map[string]cryptoutil.DigestSet{
			path: {cryptoutil.DigestValue{Hash: crypto.SHA256}: digestHex},
		},
		FileOps: &FileActivity{Writes: []FileWrite{{Path: path, Bytes: 1}}},
	}
}

// conflictFixture lays down the surviving product bytes and returns the
// workdir, the product path and the digest of what is on disk. Neither
// process's write-tap digest matches the survivor, so a correct answer can
// only come from hashing the file.
func conflictFixture(t *testing.T) (workdir, product, survivorHex string) {
	t.Helper()
	workdir = t.TempDir()
	product = filepath.Join(workdir, "out.o")
	survivor := []byte("final object bytes\n")
	if err := os.WriteFile(product, survivor, 0o644); err != nil {
		t.Fatalf("write product: %v", err)
	}
	return workdir, product, hexSHA256(survivor)
}

func TestTraceOutputs_WriteTapDisagreementIsNotPickedBySliceOrder(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	first := hexSHA256([]byte("first writer's bytes"))
	second := hexSHA256([]byte("second writer's bytes"))

	for _, order := range []struct {
		name  string
		procs []ProcessInfo
	}{
		{"first then second", []ProcessInfo{writeTapProcess(100, product, first), writeTapProcess(200, product, second)}},
		{"second then first", []ProcessInfo{writeTapProcess(200, product, second), writeTapProcess(100, product, first)}},
	} {
		t.Run(order.name, func(t *testing.T) {
			rc := &CommandRun{Processes: order.procs, traceeWorkdir: workdir}
			out := rc.TraceOutputs()
			got, ok := out[product]
			if !ok {
				t.Fatalf("product %q missing from TraceOutputs; keys=%v", product, keys(out))
			}
			if got.Source == "trace-write-tap" {
				t.Fatalf("a write-tap digest was chosen for a path two processes disagree on (source=%s digest=%v)", got.Source, got.Digest)
			}
			if got.Digest == nil || got.Digest["sha256"] != survivorHex {
				t.Fatalf("product digest %v is not the surviving bytes %s", got.Digest, survivorHex)
			}
			if got.Digest["sha256"] == first || got.Digest["sha256"] == second {
				t.Fatalf("product digest %v is one process's write-tap digest, chosen without evidence of which write was last", got.Digest)
			}
		})
	}
}

// Agreement is not a conflict: two processes that recorded the same bytes for
// the path keep the kernel-rooted digest.
func TestTraceOutputs_WriteTapAgreementKeepsTheDigest(t *testing.T) {
	workdir, product, _ := conflictFixture(t)
	same := hexSHA256([]byte("identical bytes from both writers"))
	rc := &CommandRun{
		Processes:     []ProcessInfo{writeTapProcess(100, product, same), writeTapProcess(200, product, same)},
		traceeWorkdir: workdir,
	}
	got, ok := rc.TraceOutputs()[product]
	if !ok {
		t.Fatalf("product %q missing", product)
	}
	if got.Source != "trace-write-tap" || got.Digest["sha256"] != same {
		t.Fatalf("agreeing write-tap digests were not kept: source=%s digest=%v want %s", got.Source, got.Digest, same)
	}
}

// A rename carries the old path's digest onto the new one. When another
// process wrote the new path directly with different bytes, the carry is a
// second opinion, not a tie-breaker: the path is unresolved either way.
func TestTraceOutputs_RenameCarryDisagreementIsUnresolved(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	viaRename := hexSHA256([]byte("linker output moved into place"))
	direct := hexSHA256([]byte("a second tool rewrote the target"))

	linker := writeTapProcess(100, tmp, viaRename)
	linker.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product}}
	rewriter := writeTapProcess(200, product, direct)

	for _, order := range []struct {
		name  string
		procs []ProcessInfo
	}{
		{"linker then rewriter", []ProcessInfo{linker, rewriter}},
		{"rewriter then linker", []ProcessInfo{rewriter, linker}},
	} {
		t.Run(order.name, func(t *testing.T) {
			rc := &CommandRun{Processes: order.procs, traceeWorkdir: workdir}
			got, ok := rc.TraceOutputs()[product]
			if !ok {
				t.Fatalf("product %q missing", product)
			}
			if got.Source == "trace-write-tap" {
				t.Fatalf("a write-tap digest was chosen although the rename carry and a direct write disagree (digest=%v)", got.Digest)
			}
			if got.Digest == nil || got.Digest["sha256"] != survivorHex {
				t.Fatalf("product digest %v is not the surviving bytes %s", got.Digest, survivorHex)
			}
		})
	}
}

// The ordinary atomic-rename case, one writer and one rename with nothing
// competing: no digest travels across the rename either (round 4), so the
// product binds to the surviving bytes through the path-hash fallback.
func TestTraceOutputs_RenameCarryIsUnresolved(t *testing.T) {
	workdir, product, survivorHex := conflictFixture(t)
	tmp := filepath.Join(workdir, "out.o.tmp")
	moved := hexSHA256([]byte("linker output moved into place"))
	linker := stampedWriter(100, tmp, moved, 1)
	linker.FileOps.Renames = []FileRename{{OldPath: tmp, NewPath: product, Timestamp: traceStamp(2)}}
	assertUnresolvedSurvivor(t, &CommandRun{Processes: []ProcessInfo{linker}, traceeWorkdir: workdir}, product, survivorHex)
}
