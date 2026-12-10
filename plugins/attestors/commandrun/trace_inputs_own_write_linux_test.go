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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"golang.org/x/sys/unix"
)

// #24999: real commands under the ptrace backend, read back through
// TraceInputConflicts. A build's own scratch files are conflicts the producer
// can explain; a source file rewritten between two reads is not.

// conflictEvidence prints what the trace holds about path: each read open
// and each open-time write record, with the process that made it.
func conflictEvidence(rc *CommandRun, path string) string {
	var b strings.Builder
	for i := range rc.Processes {
		p := &rc.Processes[i]
		for _, e := range p.ReadEvents {
			if e.Path == path {
				fmt.Fprintf(&b, "\n    read  seq=%d dev=%d ino=%d write=%v by %s", e.Seq, e.Dev, e.Ino, e.Write, p.Program)
			}
		}
		for _, e := range p.SyscallEvents {
			if strings.Contains(e.Detail, strconv.Quote(path)) {
				fmt.Fprintf(&b, "\n    event %s %q by %s", e.Syscall, e.Detail, p.Program)
			}
		}
		if p.FileOps == nil {
			continue
		}
		for _, w := range p.FileOps.Writes {
			if w.Path == path {
				fmt.Fprintf(&b, "\n    write seq=%d replaces=%v dev=%d ino=%d bytes=%d by %s", w.Seq, w.Replaces, w.Dev, w.Ino, w.Bytes, p.Program)
			}
		}
	}
	return b.String()
}

// churnLostOpenPrefix is how openNameRaw words an open it records nothing
// for: a task sharing the descriptor table replaced or freed a descriptor
// while the open ran, so nothing names the file the kernel opened.
const churnLostOpenPrefix = "unproven open: a task sharing the descriptor table replaced or freed a descriptor while the open of "

// traceLostOpenOf reports whether the trace itself says it lost an open of
// path: a proven process carries openNameRaw's event for it. The write that
// open made is then absent from the record by design, and a later read of the
// file cannot be shown to be of the step's own bytes. A non-empty program
// counts only processes of that executable name.
func traceLostOpenOf(rc *CommandRun, path, program string) bool {
	for i := range rc.Processes {
		p := &rc.Processes[i]
		if p.DescentUnproven || program != "" && filepath.Base(p.Program) != program {
			continue
		}
		for _, e := range p.SyscallEvents {
			if e.Syscall == "openat" && strings.HasPrefix(e.Detail, churnLostOpenPrefix+strconv.Quote(path)+" ran,") {
				return true
			}
		}
	}
	return false
}

// signedConflictSources maps each conflicted path to the one source its entries
// carry, failing on a path whose entries disagree.
func signedConflictSources(t *testing.T, rc *CommandRun) map[string]string {
	t.Helper()
	out := map[string]string{}
	for path, entries := range rc.TraceInputConflicts() {
		for _, e := range entries {
			if have, ok := out[path]; ok && have != e.Source {
				t.Fatalf("%s: conflict entries carry sources %q and %q", path, have, e.Source)
			}
			out[path] = e.Source
		}
	}
	return out
}

// A go build compiles two packages and links them: the compiler writes each
// package archive, the go command rewrites its build ID in place, and the
// linker reads it back, so the archive is read with more than one content.
// A package with assembly has the go command write an empty go_asm.h, which
// asm reads before compile -asmhdr rewrites it and asm reads it again. Every
// tool process updates the telemetry counters in place. None of those is a
// read of anything the build was given, and each must come out as a conflict
// the producer explains, unless the trace reports the open that wrote it as
// lost: the go command's threads close descriptors while another thread opens
// one, so under load ptrace cannot always name the go command's open of
// go_asm.h and records nothing for it (#25536). The trace then rightly leaves
// the conflict unexplained.
func TestGoBuildScratchConflictsAreExplained(t *testing.T) {
	// go test puts GOROOT/bin on the test's PATH, so a ring run always finds
	// go. The kernel matrix runs this package's prebuilt binary in an offline
	// image with no Go toolchain, and admits this skip by its text alone
	// (kernelmatrix.ExpectedSkips).
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go on PATH: the kernel matrix's offline image carries no Go toolchain, and a go test run always has one")
	}
	dir := realDir(t)
	sourcesWritten := map[string]string{
		"main.go":      "package main\n\nimport \"example.test/scratch/lib\"\n\nfunc main() { println(lib.Name()) }\n",
		"lib/lib.go":   "package lib\n\nimport \"example.test/scratch/lib/sub\"\n\nfunc Name() string { return sub.Name() }\n",
		"lib/sub/s.go": "package sub\n\nfunc Name() string { return \"scratch\" }\n",
		"lib/sub/s.s":  "#include \"go_asm.h\"\n",
	}
	files := map[string]string{"go.mod": "module example.test/scratch\n\ngo 1.21\n"}
	for name, body := range sourcesWritten {
		files[name] = body
	}
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // a test fixture the tracee reads
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // a test fixture the tracee reads
			t.Fatal(err)
		}
	}
	home := filepath.Join(dir, "home")
	script := fmt.Sprintf(`set -e
export HOME=%[1]s XDG_CONFIG_HOME= GOTELEMETRYDIR= GOCACHE=%[4]s GOFLAGS=-mod=mod GOTOOLCHAIN=local GOWORK=off
mkdir -p "$HOME"
cd %[2]s
%[3]s build -o %[2]s/out.bin .
`, home, dir, goBin, warmedGoCache(t, goBin))
	rc := traceScript(t, dir, script)
	if rc.ExitCode != 0 {
		t.Fatalf("go build exited %d: %s", rc.ExitCode, rc.Stderr)
	}
	sources := signedConflictSources(t, rc)
	paths := make([]string, 0, len(sources))
	for p := range sources {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var unexplained []string
	for _, p := range paths {
		t.Logf("conflict %s source=%s (%d contents)", p, sources[p], len(rc.TraceInputConflicts()[p]))
		if attestation.ExplainedMaterialConflictSource(sources[p]) {
			continue
		}
		// Only the go command's own open of go_asm.h, the write #25536 saw
		// lost: a lost open anywhere else still fails.
		if strings.HasSuffix(p, "/go_asm.h") && traceLostOpenOf(rc, p, "go") {
			t.Logf("conflict %s is unexplained because the trace lost the go command's open of it:%s", p, conflictEvidence(rc, p))
			continue
		}
		unexplained = append(unexplained, p+conflictEvidence(rc, p))
	}
	if len(unexplained) != 0 {
		t.Errorf("a go build left %d unexplained read conflict(s) on its own scratch files:\n  %s", len(unexplained), strings.Join(unexplained, "\n  "))
	}
	// Not vacuous: the build must have read back at least one package archive
	// of its own with several contents, and classed it trace-own-write.
	archives := 0
	for _, p := range paths {
		if strings.HasSuffix(p, "/_pkg_.a") && sources[p] == attestation.MaterialConflictSourceOwnWrite && len(rc.TraceInputConflicts()[p]) >= 2 {
			archives++
		}
	}
	if archives == 0 {
		t.Errorf("no package archive was a trace-own-write conflict; conflicts: %v", sources)
	}
	// And the assembly path ran: asm read go_asm.h, and with both contents
	// unless the trace lost one of asm's opens that would show the second.
	asmHeaders := map[string]bool{}
	for i := range rc.Processes {
		if filepath.Base(rc.Processes[i].Program) != "asm" {
			continue
		}
		for _, e := range rc.Processes[i].ReadEvents {
			if strings.HasSuffix(e.Path, "/go_asm.h") {
				asmHeaders[e.Path] = true
			}
		}
	}
	if len(asmHeaders) == 0 {
		t.Errorf("asm read no go_asm.h; conflicts: %v", sources)
	}
	for h := range asmHeaders {
		if len(rc.TraceInputConflicts()[h]) < 2 && !traceLostOpenOf(rc, h, "asm") {
			t.Errorf("%s was not read with two contents:%s", h, conflictEvidence(rc, h))
		}
	}
	// The sources the build was given are ordinary materials, with the
	// digest of the bytes the fixture wrote.
	for src, body := range sourcesWritten {
		e, ok := rc.TraceInputs()[filepath.Join(dir, src)]
		sum := sha256.Sum256([]byte(body))
		if !ok || e.Digest["sha256"] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s: material %+v (present %v), want sha256 %x", src, e, ok, sum)
		}
	}
}

// The F27 shapes, on a file that was there before the step. Each reads the
// file with two contents; what differs is where the step's own write falls.
func TestRewrittenInputConflicts(t *testing.T) {
	for _, tc := range []struct {
		name   string
		script string // $F is the file, holding "official" before the trace
		want   string // the conflict's source
	}{
		// A plugin rewrites the source between two compiler reads: the first
		// read is of bytes the step was given.
		{"rewritten between two reads", `cat "$F" >/dev/null; echo dirty > "$F"; cat "$F" >/dev/null`, "trace-readtap"},
		// The same, with the original put back and read a third time.
		{"swapped in and put back", `cat "$F" >/dev/null; echo dirty > "$F"; cat "$F" >/dev/null; echo official > "$F"; cat "$F" >/dev/null`, "trace-readtap"},
		// Appending leaves the given bytes in place: no read after it is of
		// the step's bytes alone.
		{"appended between two reads", `cat "$F" >/dev/null; echo more >> "$F"; cat "$F" >/dev/null`, "trace-readtap"},
		// A new file renamed over the name is a file no open of the step's is
		// shown to have emptied.
		{"renamed over between two reads", `echo a > "$F"; cat "$F" >/dev/null; echo b > "$F.tmp"; mv "$F.tmp" "$F"; cat "$F" >/dev/null`, "trace-readtap"},
		// Every read follows a write that emptied the file: the step read
		// only its own bytes.
		{"rewritten twice before each read", `echo a > "$F"; cat "$F" >/dev/null; echo b > "$F"; cat "$F" >/dev/null`, "trace-own-write"},
		// The step empties a file under another name and links it over $F:
		// a write the step made, matching the inode read, but at another
		// path. It explains nothing about $F.
		{"emptied at another path and linked over", `cat "$F" >/dev/null; echo b > "$F.w"; ln -f "$F.w" "$F"; cat "$F" >/dev/null`, "trace-readtap"},
		// Both reads come after a write to the inode $F holds, but every
		// such write was made through the other name.
		{"every write through another name", `echo a > "$F.w"; ln -f "$F.w" "$F"; cat "$F" >/dev/null; echo b > "$F.w"; cat "$F" >/dev/null`, "trace-readtap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := realDir(t)
			f := filepath.Join(dir, "HealthServlet.java")
			if err := os.WriteFile(f, []byte("official\n"), 0o644); err != nil { //nolint:gosec // a test fixture the tracee reads
				t.Fatal(err)
			}
			t.Setenv("F", f)
			rc := traceScript(t, dir, tc.script)
			got, ok := signedConflictSources(t, rc)[f]
			if !ok {
				t.Fatalf("%s is not a conflict%s", f, conflictEvidence(rc, f))
			}
			if got != tc.want {
				t.Errorf("conflict source = %q, want %q%s", got, tc.want, conflictEvidence(rc, f))
			}
		})
	}
}

// A process outside the step rewrites a file between the step's own write
// and its read back. The tracer sees order and identity, never the bytes a
// write left, so the conflict reads as the step's own writes (design 11.3,
// "Class O trusts the tracer's order"). This pins that stated cost. The source
// excuses nothing at a verifier: under a v0.3 pin every conflict refuses, and
// under a v0.4 pin a conflict on a path an upstream produced refuses whatever
// its source (11 Decided 2 and 3).
func TestOutsideRewriteAfterOwnWriteReadsAsOwnWrite(t *testing.T) {
	dir := realDir(t)
	f := filepath.Join(dir, "scratch.o")
	goFifo, doneFifo := filepath.Join(dir, "go"), filepath.Join(dir, "done")
	for _, p := range []string{goFifo, doneFifo} {
		if err := unix.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Started before the trace and never a descendant of it.
	outside := exec.Command("sh", "-c", `read x < "$1"; echo outside > "$2"; echo done > "$3"`, "sh", goFifo, f, doneFifo) //nolint:gosec // fixed script, test paths
	if err := outside.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = outside.Process.Kill(); _ = outside.Wait() })
	t.Setenv("F", f)
	t.Setenv("GO_FIFO", goFifo)
	t.Setenv("DONE_FIFO", doneFifo)
	rc := traceScript(t, dir, `echo a > "$F"; cat "$F" >/dev/null; echo go > "$GO_FIFO"; read x < "$DONE_FIFO"; cat "$F" >/dev/null`)
	if got := signedConflictSources(t, rc)[f]; got != attestation.MaterialConflictSourceOwnWrite {
		t.Errorf("conflict source = %q, want %q%s", got, attestation.MaterialConflictSourceOwnWrite, conflictEvidence(rc, f))
	}
}
