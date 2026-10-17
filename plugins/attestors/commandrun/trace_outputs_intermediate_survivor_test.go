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
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// TestTraceOutputs_ReadWrittenSurvivorIsProduct is the regression for #13386.
//
// `git clone` writes .git/config several times (lock file, then rename) and
// reads it in between. The step's material inventory holds a mid-clone read,
// and TraceOutputs used to drop every path the step also read ("intermediate"),
// so the checkout signed no record of the file it left behind. A later step that
// read the final .git/config then failed artifactsFrom with "mismatched digests"
// although nothing was tampered with. The survivor walk does not save it: it
// skips .git, and it never reaches paths outside the tracee's workdir.
//
// The invariant: a path the step wrote and that survives the step is a product
// carrying its FINAL bytes, whichever way the trace saw the write, wherever the
// path lives, and whether or not the step also read it.
func TestTraceOutputs_ReadWrittenSurvivorIsProduct(t *testing.T) {
	root := t.TempDir()
	workdir := filepath.Join(root, "app")
	outside := t.TempDir()

	midRead := hexSHA256([]byte("[core]\n"))
	final := []byte("[core]\n[remote \"origin\"]\n[branch \"main\"]\n")
	finalHex := hexSHA256(final)

	type writeKind struct {
		name string
		proc func(p string) ProcessInfo
	}
	kinds := []writeKind{
		{"write", func(p string) ProcessInfo {
			return ProcessInfo{FileOps: &FileActivity{Writes: []FileWrite{{Path: p}}}}
		}},
		{"rename", func(p string) ProcessInfo {
			return ProcessInfo{FileOps: &FileActivity{Renames: []FileRename{{OldPath: p + ".lock", NewPath: p}}}}
		}},
		{"write-tap", func(p string) ProcessInfo {
			return ProcessInfo{WrittenDigests: map[string]cryptoutil.DigestSet{
				p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: finalHex},
			}}
		}},
	}
	places := map[string]string{
		"under .git":      filepath.Join(workdir, ".git", "config"),
		"outside workdir": filepath.Join(outside, "state", "config"),
	}

	for _, k := range kinds {
		for where, p := range places {
			// The reader comes before and after the writer: process order must
			// not decide the outcome.
			for _, readerFirst := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/%s/readerFirst=%v", k.name, where, readerFirst), func(t *testing.T) {
					start := time.Now().Add(-time.Minute)
					if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(p, final, 0o644); err != nil {
						t.Fatal(err)
					}
					reader := ProcessInfo{OpenedFiles: map[string]cryptoutil.DigestSet{
						p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: midRead},
					}}
					procs := []ProcessInfo{reader, k.proc(p)}
					if !readerFirst {
						procs = []ProcessInfo{k.proc(p), reader}
					}
					rc := &CommandRun{traceeWorkdir: workdir, traceStartTime: start, Processes: procs}

					entry, ok := rc.TraceOutputs()[p]
					if !ok {
						t.Fatalf("%s: a file the step wrote, read and left behind is not a product", p)
					}
					if got := entry.Digest["sha256"]; got != finalHex {
						t.Fatalf("%s: product digest %q (source %s), want the final content %s, not the mid-step read %s",
							p, got, entry.Source, finalHex, midRead)
					}
				})
			}
		}
	}
}

// A path the step wrote and read but did not leave behind is a pure
// intermediate: no product, no witness-only entry.
func TestTraceOutputs_ReadWrittenGoneIsNotProduct(t *testing.T) {
	workdir := t.TempDir()
	p := filepath.Join(workdir, ".git", "config.lock")
	rc := &CommandRun{
		traceeWorkdir:  workdir,
		traceStartTime: time.Now().Add(-time.Minute),
		Processes: []ProcessInfo{{
			OpenedFiles: map[string]cryptoutil.DigestSet{
				p: {cryptoutil.DigestValue{Hash: crypto.SHA256}: hexSHA256([]byte("x"))},
			},
			FileOps: &FileActivity{Writes: []FileWrite{{Path: p}}},
		}},
	}
	if e, ok := rc.TraceOutputs()[p]; ok {
		t.Fatalf("a read+written file that is gone at exit must stay an intermediate; got %+v", e)
	}
}
