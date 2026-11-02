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

package fanotify

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A close-write read after its closer exited carries a pid getpgid can no
// longer resolve. The handler holds it and AttributeExitedClosers decides it
// with the caller's record of who closed the file (the eBPF tracer's
// fentry/__fput), never with the pid number alone. Measured on the forge
// (c-make, 6.8): 658 of 658 such closers were gcc processes in the traced
// tree.

// exitedClose stages a close-write of path, holding bytes, by a process that
// has exited by the time the handler reads it, and returns that pid.
func exitedClose(t *testing.T, h *Handler, path string, bytes []byte) int {
	t.Helper()
	w := exec.Command("/bin/sleep", "600")
	w.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(w); err != nil {
		t.Fatal(err)
	}
	mkdirAll(t, filepath.Dir(path))
	writeFile(t, path, bytes)
	pid := reap(t, w)
	deliverCloseWrite(t, h, path, pid)
	return pid
}

func exitedCloserHandler(t *testing.T) (*Handler, string) {
	t.Helper()
	root := t.TempDir()
	h := newCloseWriteHandler(t, filepath.Join(root, "ws"))
	h.fd = -1 // closed: the harvest may re-read
	startGroupLeader(t, h)
	return h, filepath.Join(root, "ws")
}

// The build's exited compiler keeps its product; an exited closer the record
// does not show to be the build's stays foreign and adds none.
func TestExitedCloserIsAttributedByTheCloseRecord(t *testing.T) {
	h, ws := exitedCloserHandler(t)
	out, other := filepath.Join(ws, "u0.o"), filepath.Join(ws, "foreign.o")
	cpid := exitedClose(t, h, out, finalDigestV1)
	exitedClose(t, h, other, finalDigestV2)

	build, foreign := h.AttributeExitedClosers(func(c ExitedClose) bool { return c.Pid == cpid && c.Path == out })
	if len(build) != 1 || build[0].Path != out {
		t.Fatalf("build closes %v: the record shows the exited compiler was the build's", build)
	}
	if len(foreign) != 1 || foreign[0].Path != other {
		t.Fatalf("foreign closes %v: a closer the record does not show is not the build's", foreign)
	}
	// The build's product is hashed at attestation, never from a read
	// after its close (Codex, #15845 round 4).
	confirmed, unresolved := h.FinalCloseWriteDigests()
	if !unresolved[out] {
		t.Fatalf("u0.o not unresolved (%v)", unresolved)
	}
	if _, ok := confirmed[out]; ok {
		t.Fatal("u0.o took a digest read after its close")
	}
	if _, ok := confirmed[other]; ok || unresolved[other] {
		t.Fatal("foreign.o became a product")
	}
}

// With no record (the ptrace tracer, a kernel where fentry/__fput would not
// attach) no exited closer is the build's: the fallback is the old behaviour.
func TestExitedCloserWithoutARecordIsForeign(t *testing.T) {
	h, ws := exitedCloserHandler(t)
	out := filepath.Join(ws, "u0.o")
	exitedClose(t, h, out, finalDigestV1)
	build, foreign := h.AttributeExitedClosers(nil)
	if len(build) != 0 || len(foreign) != 1 {
		t.Fatalf("build %v, foreign %v: with no record nothing is attributed", build, foreign)
	}
	if _, unresolved := h.FinalCloseWriteDigests(); unresolved[out] {
		t.Fatal("u0.o became a product with no record of its closer")
	}
}

// A later close-write of the path, by anyone, decides its bytes: an
// attributed earlier close adds nothing.
func TestAttributedExitedCloseOfAnOverwrittenPathAddsNoProduct(t *testing.T) {
	h, ws := exitedCloserHandler(t)
	out := filepath.Join(ws, "u0.o")
	cpid := exitedClose(t, h, out, finalDigestV1)
	exitedClose(t, h, out, finalDigestV2) // a later, foreign close
	build, _ := h.AttributeExitedClosers(func(c ExitedClose) bool { return c.Pid == cpid })
	if len(build) != 1 {
		t.Fatalf("build %v", build)
	}
	if _, unresolved := h.FinalCloseWriteDigests(); unresolved[out] {
		t.Fatal("u0.o took the earlier build close though a later close decides its bytes")
	}
}

// A close-write whose file would not stat names no file the record could
// hold: never the build's, whatever the predicate says.
func TestExitedCloseOfAnUnidentifiedFileIsForeign(t *testing.T) {
	h, ws := exitedCloserHandler(t)
	h.exited = append(h.exited, ExitedClose{Path: filepath.Join(ws, "x.o"), Pid: 4242})
	build, foreign := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
	if len(build) != 0 || len(foreign) != 1 {
		t.Fatalf("build %v, foreign %v", build, foreign)
	}
}

func mkdirAll(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
}

// Past MaxDigests an exited close cannot be held for attribution. It is
// counted, so the attestation can name it as a close nobody was shown to make
// (Codex, #15845 round 6), never left as if it had not happened.
func TestExitedCloseOverTheCapIsCountedUnrecorded(t *testing.T) {
	h, ws := exitedCloserHandler(t)
	h.MaxDigests = 1
	exitedClose(t, h, filepath.Join(ws, "u0.o"), finalDigestV1)
	exitedClose(t, h, filepath.Join(ws, "u1.o"), finalDigestV2)
	build, foreign := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
	if len(build)+len(foreign) != 1 {
		t.Fatalf("held %d exited closes with a cap of 1", len(build)+len(foreign))
	}
	if n := h.GetStats().ExitedClosesUnrecorded; n != 1 {
		t.Fatalf("ExitedClosesUnrecorded = %d, want 1", n)
	}
}

// Every close-write whose closer is not shown to be the build's at event time,
// over each way reading its file can fail and with the cap full or not: a
// closer that could not be read (ESRCH, or any getpgid error) is held or
// counted past the cap, exactly once, and a held close with no path or no
// identity is never attributed. A live closer outside the group is neither.
// Before, an ESRCH close whose fd would not resolve was dropped with no count
// (Codex, #15845 on 2e2a76f0d5).
func TestEveryExitedCloseLandsInExactlyOneCountedOutcome(t *testing.T) {
	id := fileID{dev: 8<<8 | 1, ino: 77, btimeSec: 1}
	for _, pidErr := range []error{nil, unix.ESRCH, unix.EPERM} {
		for _, resolved := range []bool{true, false} {
			for _, identified := range []bool{true, false} {
				for _, capFull := range []bool{false, true} {
					name := fmt.Sprintf("pidErr=%v resolved=%v identified=%v capFull=%v", pidErr, resolved, identified, capFull)
					h, ws := exitedCloserHandler(t)
					h.MaxDigests = 1
					if capFull {
						h.exited = append(h.exited, ExitedClose{Path: filepath.Join(ws, "held.o"), Pid: 1})
					}
					var f eventFile
					if resolved {
						f.path = filepath.Join(ws, "u0.o")
					}
					if identified {
						f.id, f.dev, f.ino = id, id.dev, id.ino
					}
					heldBefore, capBefore := len(h.exited), h.GetStats().ExitedClosesUnrecorded
					h.closeWriteNotShownBuild(f, 4321, pidErr, 7)
					held := uint64(len(h.exited) - heldBefore)
					capped := h.GetStats().ExitedClosesUnrecorded - capBefore
					want := uint64(0)
					if pidErr != nil {
						want = 1
					}
					if held+capped != want {
						t.Errorf("%s: held %d, past the cap %d; want %d outcome", name, held, capped, want)
					}
					if capFull && held != 0 {
						t.Errorf("%s: held past the cap", name)
					}
					build, _ := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
					for _, c := range build {
						if c.Path == "" || c.Dev == 0 {
							t.Errorf("%s: attributed a close with path %q dev %d", name, c.Path, c.Dev)
						}
					}
				}
			}
		}
	}
}

// A close-write of a file already unlinked is no product (#16383), and that
// holds when its closer exited before the event was read too: the handler
// holds the close for AttributeExitedClosers, and the link it read names
// "<path> (deleted)", a name no file has. Attributed to the build, it came
// back as an unresolved product under that name (a sh running
// `exec 3>scratch; rm scratch; ...; exec 3>&-` that exited before the event
// was read: TestFanotifyCloseWriteOfUnlinkedFileIsNoProduct on ubuntu2404).
func TestExitedCloseOfAnUnlinkedFileAddsNoProduct(t *testing.T) {
	h, ws := exitedCloserHandler(t)
	scratch := filepath.Join(ws, "scratch")
	w := exec.Command("/bin/sleep", "600")
	w.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := startArmed(w); err != nil {
		t.Fatal(err)
	}
	mkdirAll(t, ws)
	writeFile(t, scratch, []byte("scratch"))
	fd, err := unix.Open(scratch, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(scratch); err != nil {
		t.Fatal(err)
	}
	pid := reap(t, w)
	h.handleOne(&unix.FanotifyEventMetadata{Mask: unix.FAN_CLOSE_WRITE, Fd: int32(fd), Pid: int32(pid)})

	build, _ := h.AttributeExitedClosers(func(ExitedClose) bool { return true })
	if len(build) != 1 {
		t.Fatalf("build closes %v: the exited closer is the build's here", build)
	}
	confirmed, unresolved := h.FinalCloseWriteDigests()
	for p := range unresolved {
		t.Errorf("unresolved product %q from a close-write of an unlinked file", p)
	}
	for p := range confirmed {
		t.Errorf("product %q from a close-write of an unlinked file", p)
	}
}
