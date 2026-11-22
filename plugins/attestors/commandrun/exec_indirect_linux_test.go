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
	"crypto"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// tracecheck exec-indirect (2026-10-30): an execveat on a descriptor has no
// pathname. The kernel names it "/dev/fd/N" or "/dev/fd/N/rel", and cilock
// recorded that string as the program and hashed "/dev/fd/N" in its OWN
// process: the memfd exec carried the digest of one of cilock's descriptors,
// and the dirfd exec carried a name that identifies nothing, while the exec
// dimension claimed complete. The event now carries the kernel's d_path and
// inode of the image the exec opened.

func indirectExecEvent(pid int, filename, kpath string, ino, dev uint64) *ebpf.ExecveEvent {
	ev := execEvent(uint32(pid), filename, "scen", "scen\x00")
	ev.KPath = kpath
	ev.ImageIno, ev.ImageDev, ev.ImageIDValid = ino, dev, ino != 0
	return ev
}

func runExec(pctx *ptraceContext, ev *ebpf.ExecveEvent) *ProcessInfo {
	recordEBPFExecve(pctx, ev)
	return pctx.processes[int(ev.PID)]
}

// execveat(dirfd, "scen-copy"): the program is the kernel's name of the image,
// hashed by that name only while it is the inode the kernel exec'd.
func TestEBPFExec_DirfdExecIsRecordedUnderTheKernelsName(t *testing.T) {
	dead := reapedPID(t)
	prog := execHashTestProgram(t, "dirfd image")
	var st syscall.Stat_t
	if err := syscall.Stat(prog, &st); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	pi := runExec(pctx, indirectExecEvent(dead, "/dev/fd/3/scen-copy", prog, st.Ino, st.Dev))
	if pi.Program != prog {
		t.Fatalf("Program = %q, want the kernel's name %q", pi.Program, prog)
	}
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte("dirfd image")); got != want {
		t.Fatalf("ProgramDigest = %s, want %s", got, want)
	}
	if pctx.execImagesUnnamed != 0 {
		t.Fatalf("a named exec was counted unnamed: %d", pctx.execImagesUnnamed)
	}

	// A file renamed over the kernel's name after the exec: another inode at
	// that path, so no digest (and the exec counts as undigested).
	other := execHashTestProgram(t, "replacement")
	if err := os.Rename(other, prog); err != nil {
		t.Fatal(err)
	}
	pctx = newDigestTestContext(t)
	pi = runExec(pctx, indirectExecEvent(dead, "/dev/fd/3/scen-copy", prog, st.Ino, st.Dev))
	if pi.Program != prog || pi.ProgramDigest != nil || pi.ExeDigest != nil {
		t.Fatalf("the file renamed over the image was hashed: program=%q digest=%v", pi.Program, pi.ProgramDigest)
	}
	if n := countExecsUndigested([]ProcessInfo{*pi}, pctx.execImagesUnnamed); n != 1 {
		t.Fatalf("countExecsUndigested = %d, want 1", n)
	}

	// A kernel name with no kernel identity is not hashed either.
	pctx = newDigestTestContext(t)
	if pi = runExec(pctx, indirectExecEvent(dead, "/dev/fd/3/scen-copy", prog, 0, 0)); pi.ProgramDigest != nil {
		t.Fatalf("a kernel name without an inode was hashed: %v", pi.ProgramDigest)
	}
}

// execveat(memfd, "", AT_EMPTY_PATH): the kernel's name is "/memfd:scen
// (deleted)", which no path reaches. The image is hashed through
// /proc/<pid>/exe, and only when that file is the inode the kernel exec'd.
func TestEBPFExec_MemfdExecIsHashedThroughTheProcessImage(t *testing.T) {
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Skipf("cannot read /proc/self/exe: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	pctx := newDigestTestContext(t)
	pi := runExec(pctx, indirectExecEvent(pid, "/dev/fd/3", "/memfd:scen (deleted)", st.Ino, st.Dev))
	if pi.Program != "/memfd:scen (deleted)" {
		t.Fatalf("Program = %q, want the kernel's name of the memfd", pi.Program)
	}
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, self); got != want {
		t.Fatalf("ProgramDigest = %s, want the exec'd image's %s", got, want)
	}

	// Another inode at /proc/<pid>/exe (the pid exec'd again, or was reused):
	// no digest rather than a digest of other bytes.
	pctx = newDigestTestContext(t)
	pi = runExec(pctx, indirectExecEvent(pid, "/dev/fd/3", "/memfd:scen (deleted)", st.Ino+1, st.Dev))
	if pi.Program != "/memfd:scen (deleted)" || pi.ProgramDigest != nil || pi.ExeDigest != nil {
		t.Fatalf("an image of another inode was hashed: program=%q digest=%v exe=%v", pi.Program, pi.ProgramDigest, pi.ExeDigest)
	}
}

// containers/storage's re-exec (pkg/unshare/unshare.c try_bindfd) bind-mounts
// /proc/self/exe on a temp file, opens it O_PATH, detaches the mount and
// fexecve()s the descriptor. The kernel's d_path of a file that is the root of
// a detached mount is "/", which in cilock's root is a directory: hashed by that
// name every buildah re-exec went execs-undigested (vhclimb smoke-arm-5, 9 per
// container trace). "/" is never a regular file there, so it names no file and
// the image is hashed through /proc/<pid>/exe, only while that file is the
// inode the kernel exec'd.
func TestEBPFExec_DetachedBindMountImageIsHashedThroughTheProcessImage(t *testing.T) {
	self, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		t.Skipf("cannot read /proc/self/exe: %v", err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat("/proc/self/exe", &st); err != nil {
		t.Fatal(err)
	}
	pid := os.Getpid()
	pctx := newDigestTestContext(t)
	ev := indirectExecEvent(pid, "/dev/fd/3", "/", st.Ino, st.Dev)
	ev.ImageNamed = true
	pi := runExec(pctx, ev)
	if pi.Program != "/" {
		t.Fatalf("Program = %q, want the kernel's name %q", pi.Program, "/")
	}
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, self); got != want {
		t.Fatalf("ProgramDigest = %s, want the exec'd image's %s", got, want)
	}
	if got, want := firstHex(pi.ExeDigest), sha256Hex(t, self); got != want {
		t.Fatalf("ExeDigest = %s, want the exec'd image's %s", got, want)
	}

	// Another inode at /proc/<pid>/exe: no digest rather than other bytes,
	// and the exec stays counted as undigested.
	pctx = newDigestTestContext(t)
	ev = indirectExecEvent(pid, "/dev/fd/3", "/", st.Ino+1, st.Dev)
	ev.ImageNamed = true
	pi = runExec(pctx, ev)
	if pi.Program != "/" || pi.ProgramDigest != nil || pi.ExeDigest != nil {
		t.Fatalf("an image of another inode was hashed: program=%q digest=%v exe=%v", pi.Program, pi.ProgramDigest, pi.ExeDigest)
	}
	if n := countExecsUndigested([]ProcessInfo{*pi}, 0); n != 1 {
		t.Fatalf("execs undigested = %d, want 1", n)
	}
}

// A file whose name ends " (deleted)" may exist and hold other bytes: a
// kernel name of an unlinked image is never hashed by path.
func TestEBPFExec_DeletedImageNameIsNeverHashedByPath(t *testing.T) {
	dead := reapedPID(t)
	decoy := filepath.Join(t.TempDir(), "img (deleted)")
	if err := os.WriteFile(decoy, []byte("decoy"), 0o755); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	pi := runExec(pctx, indirectExecEvent(dead, "/dev/fd/4", decoy, 0, 0))
	if pi.Program != decoy || pi.ProgramDigest != nil {
		t.Fatalf("program=%q digest=%v: the decoy at the deleted image's name was hashed", pi.Program, pi.ProgramDigest)
	}
}

// With no kernel name (security_file_open not attached, a d_path past 256
// bytes, a #! script exec'd by descriptor) the program is withheld and
// counted: "/dev/fd/N" is never recorded, and cilock never hashes its own
// descriptor N.
func TestEBPFExec_DescriptorExecWithoutAKernelNameIsWithheldAndCounted(t *testing.T) {
	dead := reapedPID(t)
	own, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = own.Close() }()
	fdName := "/dev/fd/" + strconv.Itoa(int(own.Fd())) // a descriptor cilock really has open: hashing it would succeed
	for _, name := range []string{fdName, fdName + "/scen-copy", "/proc/self/fd/" + strconv.Itoa(int(own.Fd()))} {
		pctx := newDigestTestContext(t)
		pi := runExec(pctx, indirectExecEvent(dead, name, "", 0, 0))
		if pi.Program != "" || pi.ProgramDigest != nil || pi.ExeDigest != nil {
			t.Fatalf("%s: program=%q digest=%v exe=%v, want withheld", name, pi.Program, pi.ProgramDigest, pi.ExeDigest)
		}
		if pctx.execImagesUnnamed != 1 {
			t.Fatalf("%s: execImagesUnnamed = %d, want 1", name, pctx.execImagesUnnamed)
		}
	}
	// A file under /dev or /proc that is no magic link keeps its name (a
	// binary in /dev/shm; the mint workers keep TMPDIR there).
	for _, name := range []string{"/dev/shm/tool", "/proc/sys/x", "/dev/fdx", "/procfoo/1/exe", "/proc/"} {
		if execMagicName(name) {
			t.Fatalf("%s read as a magic link", name)
		}
	}
	for _, name := range []string{"/dev/fd/3", "/dev/stdin", "/proc/self/exe", "/proc/thread-self/fd/4", "/proc/1234/fd/3",
		"/proc/./self/exe", "/dev//fd/3", "/dev/fd/../fd/3", "//proc/self/fd/3"} {
		if !execMagicName(name) {
			t.Fatalf("%s not read as a magic link", name)
		}
	}
	// An ordinary absolute name keeps its name. With no identity of the image
	// it is hashed only for the syscall-entry fallback (labelled not
	// kernel-bound); a tracepoint event without one (an interpreted exec whose
	// first open was not seen) records no digest.
	prog := execHashTestProgram(t, "plain")
	pctx := newDigestTestContext(t)
	if pi := runExec(pctx, indirectExecEvent(dead, prog, "", 0, 0)); pi.Program != prog || pi.ProgramDigest != nil {
		t.Fatalf("tracepoint exec without identity: program=%q digest=%v", pi.Program, pi.ProgramDigest)
	}
	entry := indirectExecEvent(dead, prog, "", 0, 0)
	entry.FromEntry = true
	pctx = newDigestTestContext(t)
	if pi := runExec(pctx, entry); pi.Program != prog || pi.ProgramDigest == nil {
		t.Fatalf("entry-fallback exec: program=%q digest=%v", pi.Program, pi.ProgramDigest)
	}
}

// #16847: which probe recorded an exec is a property of that record, not of
// the trace. A tracepoint exec whose argv the kernel did not deliver raises
// the trace-wide execCmdlinesUnread exactly as a fallback exec does, so only
// the record's own flag tells the two apart; and a later exec on the same pid
// carries its own event's flag, never the previous image's.
func TestEBPFExec_RecordKnowsWhetherTheFallbackRecordedIt(t *testing.T) {
	dead := reapedPID(t)
	prog := execHashTestProgram(t, "provenance")
	pctx := newDigestTestContext(t)
	entry := indirectExecEvent(dead, prog, "", 0, 0)
	entry.FromEntry = true
	if pi := runExec(pctx, entry); !pi.execFromEntry {
		t.Fatal("an exec recorded from the syscall-entry fallback is not marked as such")
	}
	unread := indirectExecEvent(dead, prog, "", 0, 0)
	unread.ArgvUnread = true
	if pi := runExec(pctx, unread); pi.execFromEntry {
		t.Fatal("a tracepoint exec on a pid the fallback recorded before keeps the fallback mark")
	}
	if pctx.execCmdlinesUnread != 1 {
		t.Fatalf("execCmdlinesUnread = %d, want 1: the tracepoint exec with unread argv is the mixed case", pctx.execCmdlinesUnread)
	}
}

// An exec the trace names but holds no image digest for makes the exec
// dimension incomplete (execs-undigested), and so does a withheld one.
func TestEBPFExec_UndigestedExecsAreAGap(t *testing.T) {
	procs := make([]ProcessInfo, 3)
	procs[0].setProgram("/bin/a", cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"})
	procs[1].setProgram("/bin/b", nil) // named, no image digest
	// procs[2] never exec'd under the trace: no program, not an exec
	if got := countExecsUndigested(procs, 1); got != 2 {
		t.Fatalf("countExecsUndigested = %d, want 2 (one named without a digest, one withheld)", got)
	}
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{ExecsUndigested: 2}})
	var found bool
	for _, g := range c.Gaps {
		if g.Kind == GapExecsUndigested && g.Count == 2 {
			found = true
		}
	}
	if !found || c.Dimensions.Exec.Complete {
		t.Fatalf("execs-undigested missing or exec dimension complete: %+v", c)
	}
	if !slices.Contains(c.Dimensions.Exec.Gaps, GapExecsUndigested) {
		t.Fatalf("exec dimension gaps = %v", c.Dimensions.Exec.Gaps)
	}
}

// Codex round 2: any name that resolves somewhere else in cilock's process (an
// alternate spelling of a magic link, a symlink to /proc/self/fd/N) must not
// carry the bytes it reaches here. With the kernel's identity of the image, the
// hashed file must be that inode, whatever the name.
func TestEBPFExec_ANameThatResolvesElsewhereInCilockIsNotHashed(t *testing.T) {
	dead := reapedPID(t)
	image := execHashTestProgram(t, "the image the kernel exec'd")
	var st syscall.Stat_t
	if err := syscall.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	own, err := os.Open("/proc/self/exe") // a descriptor cilock holds open: another inode
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = own.Close() }()
	link := filepath.Join(t.TempDir(), "tool")
	if err := os.Symlink("/proc/self/fd/"+strconv.Itoa(int(own.Fd())), link); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	pi := runExec(pctx, indirectExecEvent(dead, link, "", st.Ino, st.Dev))
	if pi.ProgramDigest != nil || pi.ExeDigest != nil {
		t.Fatalf("a symlink into cilock's descriptors was hashed: digest=%v", pi.ProgramDigest)
	}
	if n := countExecsUndigested([]ProcessInfo{*pi}, pctx.execImagesUnnamed); n != 1 {
		t.Fatalf("countExecsUndigested = %d, want 1", n)
	}
	// The same caller-named exec whose path is the inode the kernel exec'd is hashed.
	pctx = newDigestTestContext(t)
	pi = runExec(pctx, indirectExecEvent(dead, image, "", st.Ino, st.Dev))
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte("the image the kernel exec'd")); got != want {
		t.Fatalf("ProgramDigest = %s, want %s", got, want)
	}
}

// Codex #16258 round 6: an undigested exec followed, on the same pid, by a
// digested one must still be counted. A second exec gets a fresh record and
// the replaced one stays in the trace (recordForExec, procInfoArray), so the
// count over every record still sees it.
func TestEBPFExec_AnUndigestedExecIsCountedAfterALaterExecReplacesIt(t *testing.T) {
	dead := reapedPID(t)
	image := execHashTestProgram(t, "the second program")
	var st syscall.Stat_t
	if err := syscall.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	own, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = own.Close() }()
	link := filepath.Join(t.TempDir(), "tool")
	if err := os.Symlink("/proc/self/fd/"+strconv.Itoa(int(own.Fd())), link); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	if first := runExec(pctx, indirectExecEvent(dead, link, "", st.Ino, st.Dev)); first.ProgramDigest != nil {
		t.Fatalf("the first exec was hashed: %v", first.ProgramDigest)
	}
	if pi := runExec(pctx, indirectExecEvent(dead, image, "", st.Ino, st.Dev)); pi.ProgramDigest == nil {
		t.Fatal("the second exec was not hashed")
	}
	if n := countExecsUndigested(pctx.procInfoArray(), pctx.execImagesUnnamed); n != 1 {
		t.Fatalf("countExecsUndigested = %d, want 1 (the replaced undigested exec)", n)
	}
	// A digested exec replaced by another adds nothing.
	pctx = newDigestTestContext(t)
	runExec(pctx, indirectExecEvent(dead, image, "", st.Ino, st.Dev))
	runExec(pctx, indirectExecEvent(dead, image, "", st.Ino, st.Dev))
	if n := countExecsUndigested(pctx.procInfoArray(), pctx.execImagesUnnamed); n != 0 {
		t.Fatalf("countExecsUndigested = %d, want 0", n)
	}
}

// A caller's name that reaches another file in cilock's process (a symlink to
// /proc/self/fd/N names cilock's descriptor N, not the caller's) is not the
// image. When the kernel named the image (KPath) and that path is the inode it
// exec'd, the record names and hashes it; the caller's name is never recorded
// beside no digest as if it were the program (tracecheck exec-indirect x9).
func TestEBPFExec_ACallerNameThatMissesTheImageFallsBackToTheKernelsName(t *testing.T) {
	dead := reapedPID(t)
	image := execHashTestProgram(t, "the image behind a descriptor link")
	var st syscall.Stat_t
	if err := syscall.Stat(image, &st); err != nil {
		t.Fatal(err)
	}
	own, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = own.Close() }()
	link := filepath.Join(t.TempDir(), "fdlink")
	if err := os.Symlink("/proc/self/fd/"+strconv.Itoa(int(own.Fd())), link); err != nil {
		t.Fatal(err)
	}
	pctx := newDigestTestContext(t)
	pi := runExec(pctx, indirectExecEvent(dead, link, image, st.Ino, st.Dev))
	if pi.Program != image {
		t.Fatalf("Program = %q, want the kernel's name %q", pi.Program, image)
	}
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte("the image behind a descriptor link")); got != want {
		t.Fatalf("ProgramDigest = %s, want %s", got, want)
	}
	// A kernel name that is not that inode either is never hashed.
	other := execHashTestProgram(t, "some other file")
	pctx = newDigestTestContext(t)
	pi = runExec(pctx, indirectExecEvent(dead, link, other, st.Ino, st.Dev))
	if pi.ProgramDigest != nil {
		t.Fatalf("a kernel name of another inode was hashed: %v", pi.ProgramDigest)
	}
	if n := countExecsUndigested(pctx.procInfoArray(), pctx.execImagesUnnamed); n != 1 {
		t.Fatalf("countExecsUndigested = %d, want 1", n)
	}
}
