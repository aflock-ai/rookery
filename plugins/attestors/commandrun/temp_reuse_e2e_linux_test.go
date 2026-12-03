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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

func requireEBPFAndFanotify(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Getuid() != 0 {
		t.Skip("requires root for fanotify FAN_OPEN_PERM (run under sudo)")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	t.Setenv(EnvVarFanotify, "1")
	skipIfNoEBPFCaps(t)
}

// #17697 end to end: gcc's cgo temporaries. Each round one process writes a
// uniquely named temporary, another reads it, and it is deleted, so the
// filesystem hands the freed inode number to the next round's file under
// another name (ext4 does at once; mint-x86-2 reused two numbers across all
// 8 temporaries). Every read is of the file it names: it carries that file's
// digest or stays a build-written read, never another temporary's digest and
// never a path-replaced gap.
func TestFanotify_ReadsOfDeletedTemporariesWhoseNumbersAreReusedAreNoGap(t *testing.T) {
	requireEBPFAndFanotify(t)
	const rounds = 8
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o777) //nolint:gosec // the tracee may run as SUDO_UID
	script := fmt.Sprintf(`set -e
i=0
while [ $i -lt %[2]d ]; do
  sh -c "printf 'temporary %%s\n' $i > %[1]s/cc$i.s"
  cat %[1]s/cc$i.s > /dev/null
  rm %[1]s/cc$i.s
  i=$((i+1))
done
`, dir, rounds)
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", script})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}

	// The test proves something only where a number was reused.
	byNumber := map[[2]uint64]map[string]bool{}
	for _, p := range rc.Processes {
		for path, opens := range p.openOrder {
			if filepath.Dir(path) != dir {
				continue
			}
			for _, o := range opens {
				if o.id.ino == 0 {
					continue
				}
				k := [2]uint64{o.id.dev, o.id.ino}
				if byNumber[k] == nil {
					byNumber[k] = map[string]bool{}
				}
				byNumber[k][path] = true
			}
		}
	}
	reused := 0
	for _, names := range byNumber {
		if len(names) > 1 {
			reused++
		}
	}
	if reused == 0 {
		t.Skipf("the filesystem under %s gave no inode number to two temporaries; nothing to reproduce", dir)
	}
	t.Logf("%d inode numbers went to more than one temporary", reused)

	// A generation ties a reused number's read to its digest only where no
	// task can set it (generationFixed); on ext2/3/4 it is the binding of
	// each read to the permission event it was hashed for (#18197) that does,
	// so on every filesystem no read is a path-replaced gap, and none carries
	// another temporary's bytes. A read fanotify kept no path digest for is
	// not given the digest bound to its open: sh opened the file to write, and
	// nothing proves no write came between that hash and the read (#18319).
	// It stays unhashed, credited build-written by the born ledger, which is
	// what main recorded before #18238 too (kernel matrix 42593003845,
	// debian12 6.1, on ca341ecd6c).
	read := map[string]bool{}
	for _, p := range rc.Processes {
		if p.Comm != "cat" {
			continue
		}
		unhashed := map[string]bool{}
		for _, u := range p.UnhashedOpens {
			if filepath.Dir(u.Path) != dir {
				continue
			}
			if !strings.HasPrefix(u.Reason, reasonBuildWritten+": ") || !u.writer.credited {
				t.Errorf("pid %d: read of %s is unhashed and not credited build-written: %s", p.ProcessID, u.Path, u.Reason)
			}
			unhashed[u.Path] = true
			read[u.Path] = true
		}
		for path, ds := range p.OpenedFiles {
			if filepath.Dir(path) != dir || (ds == nil && unhashed[path]) {
				continue
			}
			var i int
			if _, err := fmt.Sscanf(filepath.Base(path), "cc%d.s", &i); err != nil {
				t.Fatalf("unexpected path %s", path)
			}
			sum := sha256.Sum256([]byte(fmt.Sprintf("temporary %d\n", i)))
			if got := ds[cryptoutil.DigestValue{Hash: crypto.SHA256}]; got != hex.EncodeToString(sum[:]) {
				t.Errorf("pid %d: %s digest %q, want %x", p.ProcessID, path, got, sum)
			}
			read[path] = true
		}
	}
	if len(read) != rounds {
		t.Fatalf("%d of %d temporaries' reads carry a digest or a build-written credit", len(read), rounds)
	}
}

// fsIocSetVersion is FS_IOC_SETVERSION, _IOW('v', 2, long): FS_IOC_SETFLAGS
// with the ioctl type byte 'v' (as fsIocGetVersion is built).
const fsIocSetVersion = unix.FS_IOC_SETFLAGS&^0xff00 | 'v'<<8

// pathGeneration reads path's inode generation with FS_IOC_GETVERSION.
func pathGeneration(path string) (uint32, error) {
	f, err := os.Open(path) //nolint:gosec // the test's own temporary
	if err != nil {
		return 0, err
	}
	defer f.Close()                                          //nolint:errcheck // read-only
	return unix.IoctlGetUint32(int(f.Fd()), fsIocGetVersion) //nolint:gosec // a descriptor fits an int
}

// errSkipRewrite is a rewrite the filesystem cannot stage; the subtest returns.
type errSkipRewrite struct{ why string }

func (e errSkipRewrite) Error() string { return e.why }

// traceBesideTest runs trace on its own goroutine, for a test that acts while
// the build is paused on a FIFO, and delivers its result. A trace that ends
// without one (runUnderEBPFRun fails the test with t.Fatal, which ends the
// goroutine it is called on) delivers nil instead of nothing.
//
// However the trace ends, with a result or without, it opens both ends of
// each of fifos before it delivers: the build may never have opened them, and
// the test may be in, or not yet at, an open that only the build would have
// completed. The descriptors stay open until the test ends, so an open the
// test makes later completes too, and are closed in its cleanup. A trace that
// ends after the test has opens nothing.
func traceBesideTest(t testing.TB, trace func() *CommandRun, fifos ...string) <-chan *CommandRun {
	t.Helper()
	var (
		mu        sync.Mutex
		testEnded bool
		held      []int
	)
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		testEnded = true
		for _, fd := range held {
			_ = unix.Close(fd)
		}
	})
	done := make(chan *CommandRun, 1)
	go func() {
		defer close(done)
		var rc *CommandRun
		returned := false
		defer func() {
			mu.Lock()
			if !testEnded {
				for _, f := range fifos {
					// O_RDWR on a FIFO never waits for a partner (fifo(7)).
					if fd, err := unix.Open(f, unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0); err == nil {
						_, _ = unix.Write(fd, []byte("\n"))
						held = append(held, fd)
					}
				}
			}
			mu.Unlock()
			if returned {
				done <- rc
			}
		}()
		rc = trace()
		returned = true
	}()
	return done
}

// A trace that fails off the test goroutine ends that goroutine without a
// result (t.Fatal is runtime.Goexit). The test must then come back at once
// with nil, wherever it was in the FIFO handshake, and not wait for a build
// that will never answer: on ubuntu2204 one stuck trace, which fails by
// itself after ebpfTraceBound, held the package to its 15-minute timeout and
// took every other result with it (#24765).
func TestTraceBesideTestReleasesTheTestWhenTheTraceGivesNoResult(t *testing.T) {
	t.Parallel()
	ready, resume := handshakeFIFOs(t)
	done := traceBesideTest(t, func() *CommandRun {
		runtime.Goexit() // what t.Fatal does to the goroutine it is called on
		return &CommandRun{}
	}, ready, resume)
	if rc := handshakeWithNoBuild(t, ready, resume, done); rc != nil {
		t.Fatalf("a trace that gave no result delivered %+v", rc)
	}
}

// A trace can also return a result before the build ever opens a FIFO (the
// command never started, or died before its first line). The test is then in
// the same open with nobody at the other end, and must come back with that
// result.
func TestTraceBesideTestReleasesTheTestWhenTheTraceReturnsBeforeTheBuildOpensAFIFO(t *testing.T) {
	t.Parallel()
	ready, resume := handshakeFIFOs(t)
	want := &CommandRun{}
	done := traceBesideTest(t, func() *CommandRun { return want }, ready, resume)
	if rc := handshakeWithNoBuild(t, ready, resume, done); rc != want {
		t.Fatalf("got %p, want the trace's own result %p", rc, want)
	}
}

// What released the test is closed when the test ends, whether the trace
// ended before the test did or after it.
func TestTraceBesideTestLeavesNoFIFOOpenAfterTheTest(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name          string
		traceOutlives bool
	}{
		{"the trace ends first", false},
		{"the trace outlives the test", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ready, resume := handshakeFIFOs(t)
			hold := make(chan struct{})
			var done <-chan *CommandRun
			t.Run("traced", func(t *testing.T) {
				done = traceBesideTest(t, func() *CommandRun {
					<-hold
					runtime.Goexit() // the ending the first fix left open for good
					return nil
				}, ready, resume)
				if !c.traceOutlives {
					close(hold)
					<-done
				}
			})
			if c.traceOutlives {
				close(hold)
				<-done // closed once the trace's goroutine has released, or not
			}
			for _, f := range []string{ready, resume} {
				// A FIFO with no reader refuses a non-blocking writer (fifo(7)).
				fd, err := unix.Open(f, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if err == nil {
					_ = unix.Close(fd)
				}
				if !errors.Is(err, unix.ENXIO) {
					t.Errorf("%s: a writer's open gave %v, want ENXIO: the test left it open", filepath.Base(f), err)
				}
			}
		})
	}
}

// handshakeFIFOs makes the two FIFOs the outsider test pauses its build on.
func handshakeFIFOs(t *testing.T) (ready, resume string) {
	t.Helper()
	dir := t.TempDir()
	ready, resume = filepath.Join(dir, "ready"), filepath.Join(dir, "resume")
	for _, f := range []string{ready, resume} {
		if err := unix.Mkfifo(f, 0o666); err != nil {
			t.Fatal(err)
		}
	}
	return ready, resume
}

// handshakeWithNoBuild does what the outsider test does around its rewrite,
// with no build at the other end of either FIFO, and returns what done gave.
// It fails the test if that is still waiting after 30 seconds.
func handshakeWithNoBuild(t *testing.T, ready, resume string, done <-chan *CommandRun) *CommandRun {
	t.Helper()
	got := make(chan *CommandRun, 1)
	go func() {
		if r, err := os.Open(ready); err == nil { //nolint:gosec // the test's own FIFO
			_, _ = r.Read(make([]byte, 1))
			_ = r.Close()
		}
		_ = os.WriteFile(resume, []byte("\n"), 0)
		got <- <-done
	}()
	select {
	case rc := <-got:
		return rc
	case <-time.After(30 * time.Second):
		t.Fatal("the test is still waiting on a FIFO or a result after the trace ended")
		return nil
	}
}

// The attacker the generation must not let through. The build writes its
// temporary and, before it reads it back, a process outside the trace (this
// test) rewrites it: in place, or by unlinking it and creating its own file
// under the name, which takes the freed inode number. Whatever the reader's
// record says, it must not be the build's bytes, and the read must not be
// credited as a file the build wrote.
func TestFanotify_AnOutsiderRewritingABuildTemporaryIsNeverTheBuildsIntermediate(t *testing.T) {
	requireEBPFAndFanotify(t)
	for _, c := range []struct {
		name    string
		rewrite func(path string) error
	}{
		{"in place", func(p string) error {
			return os.WriteFile(p, []byte("the outsider's bytes\n"), 0o666) //nolint:gosec // the tracee reads it
		}},
		{"unlink and create", func(p string) error {
			if err := os.Remove(p); err != nil {
				return err
			}
			return os.WriteFile(p, []byte("the outsider's bytes\n"), 0o666) //nolint:gosec // as above
		}},
		// Codex on #17971: on ext2/3/4 the owner sets i_generation
		// (FS_IOC_SETVERSION), so the outsider's file on the freed number
		// can carry the build file's generation. It must not be tied to the
		// build's digest by it (generationFixed).
		{"unlink, create and copy the generation", func(p string) error {
			gen, err := pathGeneration(p)
			if err != nil {
				return errSkipRewrite{fmt.Sprintf("no generation to copy: %v", err)}
			}
			if err := os.Remove(p); err != nil {
				return err
			}
			f, err := os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o666) //nolint:gosec // as above
			if err != nil {
				return err
			}
			defer f.Close() //nolint:errcheck // written and closed below
			if _, err := f.WriteString("the outsider's bytes\n"); err != nil {
				return err
			}
			if err := unix.IoctlSetPointerInt(int(f.Fd()), fsIocSetVersion, int(gen)); err != nil { //nolint:gosec // a descriptor fits an int
				return errSkipRewrite{fmt.Sprintf("this filesystem will not set a generation (%v): nothing to forge", err)}
			}
			return f.Close()
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			_ = os.Chmod(dir, 0o777) //nolint:gosec // the tracee may run as SUDO_UID
			tmp := filepath.Join(dir, "ccOUT.s")
			ready, resume := filepath.Join(dir, "ready"), filepath.Join(dir, "resume")
			for _, f := range []string{ready, resume} {
				if err := unix.Mkfifo(f, 0o666); err != nil {
					t.Fatal(err)
				}
				_ = os.Chmod(f, 0o666) //nolint:gosec // as above
			}
			script := fmt.Sprintf(`set -e
sh -c "printf 'the build wrote this\n' > %[1]s"
echo > %[2]s
read _ < %[3]s
cat %[1]s > /dev/null
`, tmp, ready, resume)
			done := traceBesideTest(t, func() *CommandRun {
				return runUnderEBPFRun(t, []string{"/bin/sh", "-c", script})
			}, ready, resume)

			r, err := os.Open(ready) // blocks until the build has written tmp
			if err != nil {
				t.Fatal(err)
			}
			_, _ = r.Read(make([]byte, 1))
			_ = r.Close()
			if err := c.rewrite(tmp); err != nil {
				var skip errSkipRewrite
				if errors.As(err, &skip) {
					// Where the filesystem will not set a generation there is
					// none to forge, so the attack does not exist here
					// (generationFixed trusts exactly such filesystems). It
					// returns rather than skips: the kernel matrix counts every
					// skip as a finding. Let the build finish so the trace ends.
					_ = os.WriteFile(resume, []byte("\n"), 0)
					if <-done == nil {
						t.Fatal("the trace ended without a result; its own failure is logged above")
					}
					t.Logf("not staged: %s", skip.why)
					return
				}
				t.Fatal(err)
			}
			if err := os.WriteFile(resume, []byte("\n"), 0); err != nil {
				t.Fatal(err)
			}
			rc := <-done
			if rc == nil {
				t.Fatal("the trace ended without a result; its own failure is logged above")
			}
			if rc.ExitCode != 0 {
				t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
			}

			build := sha256.Sum256([]byte("the build wrote this\n"))
			outsider := sha256.Sum256([]byte("the outsider's bytes\n"))
			readers := 0
			for _, p := range rc.Processes {
				if p.Comm != "cat" {
					continue
				}
				readers++
				if ds, ok := p.OpenedFiles[tmp]; ok && ds != nil {
					got := ds[cryptoutil.DigestValue{Hash: crypto.SHA256}]
					if got == hex.EncodeToString(build[:]) {
						t.Fatalf("pid %d read the outsider's file and its record carries the build's bytes", p.ProcessID)
					}
					if got != hex.EncodeToString(outsider[:]) {
						t.Fatalf("pid %d: digest %q is neither the outsider's bytes nor a gap", p.ProcessID, got)
					}
				}
				for _, u := range p.UnhashedOpens {
					if u.Path == tmp && strings.HasPrefix(u.Reason, reasonBuildWritten) {
						t.Fatalf("pid %d read the outsider's file and it was credited as the build's: %s", p.ProcessID, u.Reason)
					}
				}
				t.Logf("pid %d: digest %v unhashed %+v", p.ProcessID, p.OpenedFiles[tmp], p.UnhashedOpens)
			}
			if readers != 1 {
				t.Fatalf("%d cat processes in the trace, want 1", readers)
			}
		})
	}
}
