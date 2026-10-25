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

//go:build !windows

package commandrun

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// dynamicProgram returns a dynamically linked ELF on this host and the loader
// it names, or skips.
func dynamicProgram(t *testing.T) (prog string, body []byte, loader string) {
	t.Helper()
	for _, p := range []string{"/bin/cat", "/usr/bin/cat", "/bin/sh", "/usr/bin/env"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if l := elfInterpreter(b); l != "" {
			if r, ok := rootOnlyPath(l); ok {
				if lb, _ := readImage(r, true); lb != nil {
					return p, b, l
				}
			}
		}
	}
	t.Skip("no dynamically linked ELF with a system-owned loader on this host")
	return "", nil, ""
}

// #15596 review: a dynamic program with no DT_NEEDED makes no open syscall,
// while the kernel opens its ELF interpreter at exec and fanotify sees that
// open. The loader is an exec image, not a lost open.
func TestCountOpens_LoaderOfAVerifiedProgramIsAnImage(t *testing.T) {
	prog, body, loader := dynamicProgram(t)
	resolved, _ := rootOnlyPath(loader)
	lb, _ := readImage(resolved, true)
	procs := []ProcessInfo{{ProcessID: 1, Program: prog, ProgramDigest: sha256Set(imageSHA256Hex(body))}}
	only := map[string]string{prog: imageSHA256Hex(body), loader: imageSHA256Hex(lb)}
	r, u := countOpens(procs, only, execLoaderDigests)
	if r != 0 || u != 0 {
		t.Fatalf("%s opened nothing beside its image and loader %s: (%d recorded, %d unrecorded), want (0, 0)", prog, loader, r, u)
	}
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpensRecorded: r, FanotifyOnlyOpens: u},
	})
	if _, ok := gapKinds(c)[GapOpensUnrecorded]; ok {
		t.Fatalf("a loader-only trace reports %s: %+v", GapOpensUnrecorded, c.Gaps)
	}
}

// #15596 review: the program's path is read after the build, so the build can
// rename another file over it. A file that does not hash to the recorded
// program or image digest names no loader.
func TestExecLoaderDigests_ProgramReplacedAfterTheExecNamesNoLoader(t *testing.T) {
	_, body, _ := dynamicProgram(t)
	dir := t.TempDir()
	prog := filepath.Join(dir, "tool")
	if err := os.WriteFile(prog, body, 0o600); err != nil {
		t.Fatal(err)
	}
	procs := []ProcessInfo{{ProcessID: 1, Program: prog, ProgramDigest: sha256Set(imageSHA256Hex([]byte("the bytes exec'd")))}}
	if got := execLoaderDigests(procs); len(got) != 0 {
		t.Fatalf("a program whose bytes are not the recorded digest named loaders %v", got)
	}
	procs[0].ProgramDigest = sha256Set(imageSHA256Hex(body))
	if got := execLoaderDigests(procs); len(got) != 1 {
		t.Fatalf("the same bytes under their recorded digest named %v, want one loader", got)
	}
}

// #15596 review: a FIFO left at the program's path must not block the
// attestation; the lookup refuses it without waiting for a writer.
func TestExecLoaderDigests_FIFOAtTheProgramPathDoesNotBlock(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "tool")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("mkfifo:", err)
	}
	done := make(chan map[string]bool, 1)
	go func() {
		done <- execLoaderDigests([]ProcessInfo{{ProcessID: 1, Program: fifo, ProgramDigest: sha256Set("aa")}})
	}()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Fatalf("a FIFO named loaders %v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("execLoaderDigests blocked on a FIFO at the program path")
	}
}

// A loader the tracee could have written is no exclusion: it must be a regular
// file owned by root and writable by no one else.
func TestReadImage_SystemOwnedRefusesAWritableFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ld.so")
	if err := os.WriteFile(p, []byte("loader"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o666); err != nil {
		t.Fatal(err)
	}
	if b, _ := readImage(p, true); b != nil {
		t.Fatal("a world-writable file passed as a system loader")
	}
	if b, _ := readImage(p, false); string(b) != "loader" {
		t.Fatalf("readImage without the ownership rule = %q", b)
	}
}

// A #! script runs its interpreter, whose loader the kernel opens too. The
// script is verified by the program digest, the interpreter by the image
// digest (the process's exe is the interpreter).
func TestExecLoaderDigests_ScriptInterpreterLoader(t *testing.T) {
	interp, ibody, _ := dynamicProgram(t)
	script := filepath.Join(t.TempDir(), "build.sh")
	sbody := []byte("#!" + interp + " -e\necho hi\n")
	if err := os.WriteFile(script, sbody, 0o600); err != nil {
		t.Fatal(err)
	}
	procs := []ProcessInfo{{ProcessID: 1, Program: script,
		ProgramDigest: sha256Set(imageSHA256Hex(sbody)), ExeDigest: sha256Set(imageSHA256Hex(ibody))}}
	if got := execLoaderDigests(procs); len(got) != 1 {
		t.Fatalf("script interpreter %s named loaders %v, want one", interp, got)
	}
	procs[0].ExeDigest = nil
	if got := execLoaderDigests(procs); len(got) != 0 {
		t.Fatalf("an interpreter with no recorded image digest named loaders %v", got)
	}
}

// #15596 review, round 3: the program names its loader by path, read after
// the build. A path through a directory the tracee can write could be pointed
// at a root-owned input after the exec, so it names no loader, whatever it
// resolves to.
func TestRootOnlyPath_RefusesAPathThroughAWritableDirectory(t *testing.T) {
	_, _, loader := dynamicProgram(t)
	resolved, ok := rootOnlyPath(loader)
	if !ok {
		t.Fatalf("the system loader %s is not on a root-only path", loader)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "ld.so")
	if err := os.Symlink(resolved, link); err != nil {
		t.Fatal(err)
	}
	if r, ok := rootOnlyPath(link); ok {
		t.Fatalf("a link in a world-writable directory resolved as root-only to %s", r)
	}
	if _, ok := rootOnlyPath("relative/ld.so"); ok {
		t.Fatal("a relative path resolved as root-only")
	}
}

// #15596 review, round 4: a procfs magic link is root-owned and resolves per
// process: read here, /proc/self/exe names cilock's executable, not the file
// the kernel opened for the tracee. No path through /proc, /dev or /sys names
// a loader, directly or through a symlink.
func TestRootOnlyPath_RefusesProcessDependentPaths(t *testing.T) {
	for _, p := range []string{"/proc/self/exe", "/proc/1/root/bin/sh", "/dev/fd/0", "/sys/kernel"} {
		if r, ok := rootOnlyPath(p); ok {
			t.Errorf("%s resolved as root-only to %s", p, r)
		}
	}
	link := filepath.Join(t.TempDir(), "ld.so")
	if err := os.Symlink("/proc/self/exe", link); err != nil {
		t.Fatal(err)
	}
	if r, ok := rootOnlyPath(link); ok {
		t.Errorf("a link to /proc/self/exe resolved as root-only to %s", r)
	}
}
