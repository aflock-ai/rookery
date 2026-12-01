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
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
	"golang.org/x/sys/unix"
)

// The ptrace tracer records the names a build asks about without opening them
// and the directories it reads (docs/design/planned/tracer-probes-listings.md,
// #18688 section 4.1). Each syscall class is issued by number from a C helper,
// so libc cannot answer with another call, and the record is compared with
// what the kernel was asked and answered.

func lookupProbeBin(t *testing.T, dir string) string {
	t.Helper()
	src, err := os.ReadFile("testdata/lookup_probe.c")
	if err != nil {
		t.Fatal(err)
	}
	return compileCWithFlags(t, dir, "lookup_probe", string(src), []string{"-pthread"})
}

// lookupWorld is a directory with one regular file, one symlink and one
// subdirectory, and the names a probe can miss.
type lookupWorld struct {
	dir, bin          string
	file, link, sub   string
	absent, underFile string
	empty             string
}

func newLookupWorld(t *testing.T) lookupWorld {
	t.Helper()
	if !lookupSyscallsSupported {
		t.Skip("no ptrace lookup handlers on this architecture: coverage.lookups is absent")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	w := lookupWorld{dir: dir, bin: lookupProbeBin(t, dir)}
	w.file, w.link, w.sub = filepath.Join(dir, "a.txt"), filepath.Join(dir, "ln"), filepath.Join(dir, "sub")
	w.absent, w.underFile, w.empty = filepath.Join(dir, "gen.h"), filepath.Join(dir, "a.txt", "x"), filepath.Join(dir, "empty")
	for _, mk := range []func() error{
		func() error { return os.WriteFile(w.file, []byte("x"), 0o644) },
		func() error { return os.Symlink("a.txt", w.link) },
		func() error { return os.Mkdir(w.sub, 0o755) },
		func() error { return os.Mkdir(w.empty, 0o755) },
	} {
		if err := mk(); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

func (w lookupWorld) run(t *testing.T, mode string, args ...string) *CommandRun {
	t.Helper()
	rc := runPtraceOnly(t, w.dir, append([]string{w.bin, mode}, args...))
	// The helper exits 0 whatever the kernel answered; a failure to set up the
	// scenario (a clone that failed, a child that faulted) is 3 or 4 and would
	// let a test pass on a call that never happened.
	if rc.ExitCode != 0 {
		t.Fatalf("%s %v exited %d: the scenario did not run", mode, args, rc.ExitCode)
	}
	return rc
}

func allProbes(rc *CommandRun) []PathProbe {
	var out []PathProbe
	for i := range rc.Processes {
		out = append(out, rc.Processes[i].Probes...)
	}
	return out
}

func allListings(rc *CommandRun) []DirListing {
	var out []DirListing
	for i := range rc.Processes {
		out = append(out, rc.Processes[i].Listings...)
	}
	return out
}

func lookupsOf(t *testing.T, rc *CommandRun) *LookupCoverage {
	t.Helper()
	if rc.Summary == nil || rc.Summary.Coverage == nil || rc.Summary.Coverage.Lookups == nil {
		t.Fatal("the trace carries no coverage.lookups")
	}
	return rc.Summary.Coverage.Lookups
}

// listingDigestOf is the digest of dir's entries in the order the kernel
// returns them, computed by other code than the tracer's: sha256 of name, NUL,
// d_type, LF. (*os.File).ReadDir is directory order; os.ReadDir sorts.
func listingDigestOf(t *testing.T, dir string) (string, int) {
	t.Helper()
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	ents, err := f.ReadDir(-1)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	for _, e := range ents {
		typ := byte(unix.DT_REG)
		switch {
		case e.IsDir():
			typ = unix.DT_DIR
		case e.Type()&os.ModeSymlink != 0:
			typ = unix.DT_LNK
		}
		h.Write([]byte(e.Name() + "\x00" + string([]byte{typ}) + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil)), len(ents)
}

// Every probe class, against a name that is absent, one that is present and one
// that is under a regular file, records the name and the kernel's answer.
func TestPtraceRecordsEveryProbeClass(t *testing.T) {
	w := newLookupWorld(t)
	classes := []struct{ mode, class string }{
		{"stat", "stat"}, {"lstat", "lstat"}, {"statx", "stat"}, {"statx-nofollow", "lstat"},
		{"faccessat", "access"}, {"faccessat2", "access"}, {"readlinkat", "readlink"},
	}
	if runtime.GOARCH == "amd64" {
		classes = append(classes, []struct{ mode, class string }{
			{"stat-legacy", "stat"}, {"lstat-legacy", "lstat"}, {"access-legacy", "access"}, {"readlink-legacy", "readlink"},
		}...)
	}
	for _, c := range classes {
		for _, name := range []struct{ path, result string }{
			{w.absent, "ENOENT"}, {w.file, ProbeOK}, {w.underFile, "ENOTDIR"},
		} {
			// readlink of a name that is no symlink answers EINVAL; a stat that
			// succeeded says what it found (a one-byte regular file here).
			result := name.result
			switch {
			case c.class == "readlink" && result == ProbeOK:
				result = "EINVAL"
			case (c.class == "stat" || c.class == "lstat") && result == ProbeOK:
				result = "ok:file"
			}
			t.Run(c.mode+"/"+result, func(t *testing.T) {
				rc := w.run(t, c.mode, name.path)
				want := PathProbe{Path: name.path, Syscall: c.class, Result: result}
				if got := allProbes(rc); !slices.Contains(got, want) {
					t.Errorf("probes = %+v, want one %+v", got, want)
				}
				if lc := lookupsOf(t, rc); !lc.Credits(LookupKindProbe) {
					t.Errorf("coverage.lookups = %+v, want probes credited", lc)
				}
			})
		}
	}
}

// A successful readlink carries the digest of the bytes it returned, so a
// symlink retargeted between two runs does not share a record (the review of
// the reader on 2026-11-29: result "ok" alone binds nothing).
func TestPtraceReadlinkBindsTheTargetBytes(t *testing.T) {
	w := newLookupWorld(t)
	digest := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	find := func(rc *CommandRun) PathProbe {
		for _, p := range allProbes(rc) {
			if p.Path == w.link && p.Syscall == "readlink" {
				return p
			}
		}
		t.Fatalf("no readlink of %s in %+v", w.link, allProbes(rc))
		return PathProbe{}
	}
	for _, mode := range []string{"readlinkat", "readlink-legacy"} {
		if mode == "readlink-legacy" && runtime.GOARCH != "amd64" {
			continue
		}
		t.Run(mode, func(t *testing.T) {
			if err := os.Remove(w.link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("a.txt", w.link); err != nil {
				t.Fatal(err)
			}
			first := find(w.run(t, mode, w.link))
			if first.Result != ProbeOK || first.Target != digest("a.txt") {
				t.Errorf("probe = %+v, want ok with target %s", first, digest("a.txt"))
			}
			if err := os.Remove(w.link); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("sub", w.link); err != nil {
				t.Fatal(err)
			}
			second := find(w.run(t, mode, w.link))
			if second.Target != digest("sub") || second.Target == first.Target {
				t.Errorf("retargeted symlink: probe = %+v, want target %s (not the first run's)", second, digest("sub"))
			}
		})
	}
	t.Run("a failed or non-readlink probe carries none", func(t *testing.T) {
		for _, p := range allProbes(w.run(t, "stat", w.file)) {
			if p.Target != "" {
				t.Errorf("target on %+v", p)
			}
		}
	})
}

// A stat that succeeded says what it found, and a regular file's emptiness is
// part of it: `test -s f` changes when an empty file gains a byte (review of the
// reader, 2026-11-29).
func TestPtraceStatSaysWhatItFound(t *testing.T) {
	w := newLookupWorld(t)
	empty := filepath.Join(w.dir, "zero")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"stat", "lstat", "statx", "statx-nofollow"} {
		for _, c := range []struct{ path, kind string }{
			{w.file, "ok:file"}, {empty, "ok:empty"}, {w.sub, "ok:dir"}, {w.link, "ok:symlink"},
		} {
			if c.kind == "ok:symlink" && (mode == "stat" || mode == "statx") {
				continue // a stat follows the link and answers for a.txt
			}
			t.Run(mode+"/"+c.kind, func(t *testing.T) {
				want := PathProbe{Path: c.path, Syscall: map[string]string{"stat": "stat", "lstat": "lstat", "statx": "stat", "statx-nofollow": "lstat"}[mode], Result: c.kind}
				if got := allProbes(w.run(t, mode, c.path)); !slices.Contains(got, want) {
					t.Errorf("probes = %+v, want one %+v", got, want)
				}
			})
		}
	}
	t.Run("a followed symlink answers for its target", func(t *testing.T) {
		want := PathProbe{Path: w.link, Syscall: "stat", Result: "ok:file"}
		if got := allProbes(w.run(t, "stat", w.link)); !slices.Contains(got, want) {
			t.Errorf("probes = %+v, want one %+v", got, want)
		}
	})
}

// An access probe carries the mode it asked about: F_OK and X_OK of the same
// file are two different questions (review of the reader, 2026-11-29).
func TestPtraceAccessRecordsItsMode(t *testing.T) {
	w := newLookupWorld(t)
	for _, c := range []struct {
		mode string
		want uint8
	}{{"faccessat", 0}, {"access-x", 1}, {"access-rw", 6}} {
		t.Run(c.mode, func(t *testing.T) {
			want := PathProbe{Path: w.file, Syscall: "access", Mode: c.want}
			if c.mode == "access-x" {
				want.Result = "EACCES" // the world's file is 0644
			} else {
				want.Result = ProbeOK
			}
			if got := allProbes(w.run(t, c.mode, w.file)); !slices.Contains(got, want) {
				t.Errorf("probes = %+v, want one %+v", got, want)
			}
		})
	}
	t.Run("faccessat2 with flags the record cannot carry is lost, not recorded plain", func(t *testing.T) {
		rc := w.run(t, "faccessat2-nofollow", w.link)
		for _, p := range allProbes(rc) {
			if p.Path == w.link {
				t.Errorf("recorded as a plain access: %+v", p)
			}
		}
		if lc := lookupsOf(t, rc); lc.Lost == 0 {
			t.Errorf("coverage.lookups = %+v: the call was neither recorded nor counted", lc)
		}
	})
	var bad []PathProbe
	if err := json.Unmarshal([]byte(`[{"path":"/a","syscall":"access","result":"ok"}]`), &bad); err == nil {
		t.Error("an access probe with no mode decoded as F_OK")
	}
	b, err := json.Marshal([]PathProbe{{Path: "/a", Syscall: "access", Result: ProbeOK}, {Path: "/b", Syscall: "stat", Result: "ENOENT"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"path":"/a","syscall":"access","result":"ok","mode":0},{"path":"/b","syscall":"stat","result":"ENOENT"}]`; string(b) != want {
		t.Errorf("wire = %s, want %s", b, want)
	}
	var back []PathProbe
	if err := json.Unmarshal([]byte(`[{"path":"/a","syscall":"access","result":"ok","mode":5}]`), &back); err != nil || back[0].Mode != 5 {
		t.Errorf("round trip: %+v %v", back, err)
	}
}

// A name that did not open, and a program a PATH search did not find, are
// lookups of the name as a stat is (the brief of this change: openat returning
// ENOENT or ENOTDIR), and an open that failed about its flags is not one.
func TestPtraceRecordsAFailedOpenAndAFailedExec(t *testing.T) {
	w := newLookupWorld(t)
	for _, c := range []struct {
		mode, path, result string
	}{
		{"open-absent", w.absent, "ENOENT"},
		{"open-absent", w.underFile, "ENOTDIR"},
	} {
		class := strings.TrimSuffix(c.mode, "-absent")
		t.Run(class+"/"+c.result, func(t *testing.T) {
			rc := w.run(t, c.mode, c.path)
			want := PathProbe{Path: c.path, Syscall: class, Result: c.result}
			if got := allProbes(rc); !slices.Contains(got, want) {
				t.Errorf("probes = %+v, want one %+v", got, want)
			}
			if lc := lookupsOf(t, rc); !lc.Credits(LookupKindProbe) {
				t.Errorf("coverage.lookups = %+v, want probes credited", lc)
			}
		})
	}
	// The kernel does not say which file an exec failed on, so none is recorded:
	// each is counted lost (ENOENT: the name, a script's interpreter or an ELF's
	// loader; EACCES: the file's bit, the interpreter's or a directory's).
	script := filepath.Join(w.dir, "s.sh")
	if err := os.WriteFile(script, []byte("#!/no/such/interpreter\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, path string }{
		{"ENOENT of the name", w.absent}, {"EACCES of the file", w.file}, {"ENOTDIR", w.underFile}, {"ENOENT of the interpreter", script},
	} {
		t.Run("a failed exec is lost: "+c.name, func(t *testing.T) {
			rc := w.run(t, "exec-absent", c.path)
			for _, p := range allProbes(rc) {
				if p.Syscall == "exec" {
					t.Errorf("a failed exec was recorded: %+v", p)
				}
			}
			if lc := lookupsOf(t, rc); lc.Lost == 0 {
				t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
			}
		})
	}
	t.Run("an open that fails about its flags is lost, not recorded", func(t *testing.T) {
		ro := filepath.Join(w.dir, "ro.txt")
		if err := os.WriteFile(ro, []byte("x"), 0o444); err != nil {
			t.Fatal(err)
		}
		// Probe the operation, not the uid: a caller that can write a 0444 file
		// (root, CAP_DAC_OVERRIDE) opens it read-write and gets no EACCES.
		if unix.Access(ro, unix.W_OK) == nil {
			t.Skip("this caller can write a 0444 file: no EACCES to observe")
		}
		rc := w.run(t, "open-denied-mode", ro)
		for _, p := range allProbes(rc) {
			if p.Path == ro && p.Syscall == "open" {
				t.Errorf("an EACCES open was recorded as a lookup of its name: %+v", p)
			}
		}
		if lc := lookupsOf(t, rc); lc.Lost == 0 {
			t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
		}
	})
}

// What an exec or an open answers about its flags, not its name, is not a
// lookup of the name; and a relative name whose directory moved under the call is
// not the path it was placed at (review, 2026-11-29).
func TestPtraceFailedNamesAreNotRecordedWhenTheAnswerIsAboutSomethingElse(t *testing.T) {
	w := newLookupWorld(t)
	t.Run("an open with O_NOFOLLOW is lost: a plain one finds the name absent where it would not", func(t *testing.T) {
		missing := filepath.Join(w.dir, "nofollow-missing")
		rc := w.run(t, "open-nofollow", missing)
		for _, p := range allProbes(rc) {
			if p.Syscall == "open" && p.Path == missing {
				t.Errorf("an O_NOFOLLOW open's ENOENT was recorded: %+v", p)
			}
		}
		if lc := lookupsOf(t, rc); lc.Lost == 0 {
			t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
		}
	})
	t.Run("an open that may create is lost: it carries no flags to repeat the check with", func(t *testing.T) {
		missing := filepath.Join(w.dir, "no-such-dir", "result.o")
		rc := w.run(t, "open-creat", missing)
		for _, p := range allProbes(rc) {
			if p.Syscall == "open" && p.Path == missing {
				t.Errorf("an O_CREAT open's ENOENT was recorded as a lookup of its name: %+v", p)
			}
		}
		if lc := lookupsOf(t, rc); lc.Lost == 0 {
			t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
		}
	})
	t.Run("open with O_DIRECTORY of a regular file is about the flag", func(t *testing.T) {
		rc := w.run(t, "open-dir-flag", w.file)
		for _, p := range allProbes(rc) {
			if p.Syscall == "open" && p.Path == w.file {
				t.Errorf("an ENOTDIR from O_DIRECTORY was recorded as a lookup of the name: %+v", p)
			}
		}
		if lc := lookupsOf(t, rc); lc.Lost == 0 {
			t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
		}
	})
	t.Run("a relative open whose directory moved under the call", func(t *testing.T) {
		moved := w.sub + ".moved"
		done := false
		probeBeforeReread = func(pid int, addr uintptr) {
			cur := make([]byte, 6)
			iov := []unix.Iovec{{Base: &cur[0]}}
			iov[0].SetLen(len(cur))
			if n, err := unix.ProcessVMReadv(pid, iov, []unix.RemoteIovec{{Base: addr, Len: len(cur)}}, 0); err != nil || n != len(cur) || string(cur[:5]) != "gen.h" || done {
				return
			}
			done = true
			if err := os.Rename(w.sub, moved); err != nil {
				t.Errorf("rename: %v", err)
			}
		}
		t.Cleanup(func() { probeBeforeReread = nil })
		rc := w.run(t, "dirfd-open", w.sub, "gen.h")
		if !done {
			t.Fatal("the hook never saw the failed open of gen.h")
		}
		for _, p := range allProbes(rc) {
			if strings.HasSuffix(p.Path, "/gen.h") {
				t.Errorf("an open relative to a directory that moved was recorded: %+v", p)
			}
		}
		if lc := lookupsOf(t, rc); lc.Lost == 0 {
			t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
		}
	})
}

// A descriptor sent over a socket is held by the receiver too; its reads move the
// position the sender samples (review, 2026-11-29).
func TestPtraceListingOfADescriptorSentOverASocketIsLost(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rc := w.run(t, "list-sent-fd", w.sub)
	for _, l := range allListings(rc) {
		if l.Path == w.sub {
			t.Errorf("a listing of a descriptor sent over a socket was recorded: %+v", l)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// A lookup made by a descendant outside the trace never reaches a handler, so
// the loss count must carry it.
func TestPtraceLookupsLostCarriesWhatRanOutsideTheTrace(t *testing.T) {
	for name, r := range map[string]CommandRun{
		"a CLONE_UNTRACED child":              {ptraceClonesUntraced: 1},
		"a descendant unconfirmed at the end": {ptraceDescendantsUnconfirmed: 1},
		"an io_uring ring":                    {ptraceIOUringUntraced: 1},
		"an unread syscall stop":              {ptraceSyscallStopsLost: 1},
		"a handler's own count":               {ptraceLookupsLost: 1},
	} {
		if got := r.ptraceLookupsLostTotal(); got == 0 {
			t.Errorf("%s: the loss count is 0, and coverage.lookups would be signed complete", name)
		}
	}
	if (&CommandRun{}).ptraceLookupsLostTotal() != 0 {
		t.Error("a clean run counts a loss")
	}
}

// A thread can fill an empty name in before the kernel reads it, for an open as
// for a stat (review, 2026-11-29).
func TestPtraceOpenNameFilledInAfterAnEmptyReadIsLost(t *testing.T) {
	w := newLookupWorld(t)
	probeBeforeReread = func(pid int, addr uintptr) {
		buf := append([]byte(w.absent), 0)
		local := []unix.Iovec{{Base: &buf[0]}}
		local[0].SetLen(len(buf))
		_, _ = unix.ProcessVMWritev(pid, local, []unix.RemoteIovec{{Base: addr, Len: len(buf)}}, 0)
	}
	t.Cleanup(func() { probeBeforeReread = nil })
	rc := w.run(t, "open-empty", "")
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: a failed open whose name was filled in after the empty read was not counted", lc)
	}
}

// A rename keeps a directory descriptor's position and changes its name; the EOF
// of a read that began under the old name does not list the new one.
func TestPtraceListingAcrossARenameIsLost(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 40; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("file-%03d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rc := w.run(t, "list-rename-then-eof", w.sub)
	for _, l := range allListings(rc) {
		if l.Path == w.sub || l.Path == w.sub+".moved" {
			t.Errorf("a listing that spans a rename of its directory was recorded: %+v", l)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// A directory descriptor the launcher passed to the traced root is not one the
// tracee opened: the launcher shares its position (review, 2026-11-29).
func TestPtraceListingThroughADescriptorTheLauncherPassedIsLost(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fd, err := unix.Open(w.sub, unix.O_RDONLY|unix.O_DIRECTORY, 0) // no CLOEXEC: the child inherits it
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	rc := w.run(t, "list-inherited", w.sub, strconv.Itoa(fd))
	for _, l := range allListings(rc) {
		if l.Path == w.sub {
			t.Errorf("a listing through a descriptor the launcher passed was recorded: %+v", l)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// A relative probe against a directory that was renamed under the call answers
// about another directory than the entry-time name says.
func TestPtraceRelativeProbeAfterTheDirectoryMovedIsLost(t *testing.T) {
	w := newLookupWorld(t)
	moved := w.sub + ".moved"
	done := false
	probeBeforeReread = func(pid int, addr uintptr) {
		cur := make([]byte, 6)
		iov := []unix.Iovec{{Base: &cur[0]}}
		iov[0].SetLen(len(cur))
		if n, err := unix.ProcessVMReadv(pid, iov, []unix.RemoteIovec{{Base: addr, Len: len(cur)}}, 0); err != nil || n != len(cur) || string(cur[:5]) != "gen.h" || done {
			return
		}
		done = true
		if err := os.Rename(w.sub, moved); err != nil {
			t.Errorf("rename: %v", err)
		}
	}
	t.Cleanup(func() { probeBeforeReread = nil })
	rc := w.run(t, "dirfd", w.sub, "gen.h")
	if !done {
		t.Fatal("the hook never saw the probe of gen.h")
	}
	for _, p := range allProbes(rc) {
		if strings.HasSuffix(p.Path, "/gen.h") {
			t.Errorf("a probe relative to a directory that moved was recorded: %+v", p)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// The probes the handlers do not cover are named in the gap the read set carries,
// so a build that branches on one is not read as having asked nothing.
func TestPtraceUntracedGapNamesTheLookupsItDoesNotRecord(t *testing.T) {
	cov := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace})
	g, ok := gapKinds(cov)[GapSyscallsUntraced]
	if !ok {
		t.Fatal("no syscalls-untraced gap")
	}
	for _, name := range []string{"getxattr", "statfs", "chdir", "inotify_add_watch"} {
		if !strings.Contains(g.Detail, name) {
			t.Errorf("the gap does not name %s: %q", name, g.Detail)
		}
	}
	rs := ProjectReadSet(nil, &TraceCoverage{Tracer: "ptrace+seccomp", Complete: true, Gaps: cov.Gaps,
		Lookups: deriveLookupCoverage([]string{LookupKindProbe, LookupKindListing}, 0)})
	if rs.Complete() {
		t.Error("a ptrace read set is Complete with syscalls-untraced carried: it must not be, while a getxattr is unrecorded")
	}
}

// A name relative to a descriptor is recorded under the directory the
// descriptor names, and an fstat by descriptor is no name.
func TestPtraceProbeRelativeToADescriptor(t *testing.T) {
	w := newLookupWorld(t)
	rc := w.run(t, "dirfd", w.dir, "gen.h")
	want := PathProbe{Path: filepath.Join(w.dir, "gen.h"), Syscall: "stat", Result: "ENOENT"}
	if got := allProbes(rc); !slices.Contains(got, want) {
		t.Errorf("probes = %+v, want one %+v", got, want)
	}
	rc = w.run(t, "emptyname", w.file)
	for _, p := range allProbes(rc) {
		if p.Path == "" || p.Path == w.file {
			t.Errorf("an fstat by descriptor was recorded as a probe: %+v", p)
		}
	}
}

// A listing is the digest of the entries the process was handed, from its own
// buffers: read in many small calls, and unaffected by a file the process adds
// to the directory after it finished reading (EVIDENCE_UNBOUND).
func TestPtraceListingBindsToWhatTheProcessReceived(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 40; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("file-%03d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, n := listingDigestOf(t, w.sub)
	modes := []struct{ name, mode string }{{"getdents64", "list"}}
	if runtime.GOARCH == "amd64" {
		modes = append(modes, struct{ name, mode string }{"getdents", "list-legacy"})
	}
	for _, m := range modes {
		t.Run(m.name+" in 128-byte calls", func(t *testing.T) {
			rc := w.run(t, m.mode, w.sub, "128")
			got := allListings(rc)
			if !slices.Contains(got, DirListing{Path: w.sub, Digest: want, Entries: n}) {
				t.Errorf("listings = %+v, want %s %s (%d entries)", got, w.sub, want, n)
			}
			if lc := lookupsOf(t, rc); !lc.Credits(LookupKindListing) {
				t.Errorf("coverage.lookups = %+v, want listings credited", lc)
			}
		})
	}
	t.Run("a file added after the read is not in the digest", func(t *testing.T) {
		added := filepath.Join(w.sub, "added-after.txt")
		rc := w.run(t, "list-then-create", w.sub, "4096", added)
		if _, err := os.Stat(added); err != nil {
			t.Fatalf("the helper did not add its file: %v", err)
		}
		after, _ := listingDigestOf(t, w.sub)
		if after == want {
			t.Fatal("the directory did not change")
		}
		got := allListings(rc)
		if !slices.Contains(got, DirListing{Path: w.sub, Digest: want, Entries: n}) {
			t.Errorf("listings = %+v: the digest must be of what the process received (%s), not of the directory afterwards (%s)", got, want, after)
		}
	})
	t.Run("an empty directory is a listing of nothing", func(t *testing.T) {
		want, n := listingDigestOf(t, w.empty)
		rc := w.run(t, "list", w.empty)
		if got := allListings(rc); !slices.Contains(got, DirListing{Path: w.empty, Digest: want, Entries: n}) {
			t.Errorf("listings = %+v, want the empty digest %s", got, want)
		}
	})
}

// What the tracer cannot decode is a counted loss and a named gap, never a
// silent hole.
func TestPtraceLookupsItCannotDecodeAreNamedGaps(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 40; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%03d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		rc   func(t *testing.T) *CommandRun
		kind string
	}{
		{"a name at an unreadable address", func(t *testing.T) *CommandRun { return w.run(t, "badptr", w.dir) }, readset.GapProbesUnobserved},
		{"a directory read that stops before its end", func(t *testing.T) *CommandRun { return w.run(t, "list-partial", w.sub) }, readset.GapListingsUnobserved},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rc := c.rc(t)
			if lc := lookupsOf(t, rc); lc.Lost == 0 || lc.Complete {
				t.Fatalf("coverage.lookups = %+v: a lookup the tracer could not record must be counted lost", lc)
			}
			rs := ProjectReadSet(rc.Processes, rc.Summary.Coverage)
			if !slices.Contains(projectedGapKinds(rs), c.kind) {
				t.Errorf("gaps = %v, want %s", projectedGapKinds(rs), c.kind)
			}
			if rs.Complete() {
				t.Error("a read set that lost a lookup must not be Complete")
			}
		})
	}
	t.Run("the partial read is not recorded as a listing", func(t *testing.T) {
		for _, l := range allListings(w.run(t, "list-partial", w.sub)) {
			if l.Path == w.sub {
				t.Errorf("a read that never reached its end was recorded: %+v", l)
			}
		}
	})
}

// A directory description shared by a dup'd descriptor is read by both: neither
// saw the whole directory, and the tracer must not sign either half as the
// listing, nor an end-of-file seen by a descriptor that read nothing as an
// empty directory (review of the ptrace change, 2026-11-29).
func TestPtraceListingOfASharedDescriptionIsNeverAHalf(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 40; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("file-%03d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	whole, n := listingDigestOf(t, w.sub)
	emptyDigest, _ := listingDigest(nil)
	for _, mode := range []string{"list-dup-split", "list-dup-eof"} {
		t.Run(mode, func(t *testing.T) {
			rc := w.run(t, mode, w.sub)
			for _, l := range allListings(rc) {
				if l.Path != w.sub {
					continue
				}
				if l.Digest == emptyDigest {
					t.Errorf("an end-of-file with no read behind it was signed as an empty directory: %+v", l)
				}
				if l.Digest != whole || l.Entries != n {
					t.Errorf("a listing that is not the directory the process was handed: %+v, want %s (%d entries)", l, whole, n)
				}
			}
			if mode == "list-dup-split" {
				if lc := lookupsOf(t, rc); lc.Lost == 0 {
					t.Errorf("coverage.lookups = %+v: a read split across descriptors lost nothing", lc)
				}
			}
		})
	}
}

// A directory descriptor a fork left in two processes is one open file
// description whose position either can move; a read through it is lost even
// when every position the tracer samples is continuous (review, 2026-11-29).
func TestPtraceListingThroughAForkedDescriptorIsLost(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rc := w.run(t, "list-after-fork", w.sub)
	for _, l := range allListings(rc) {
		if l.Path == w.sub {
			t.Errorf("a listing through a descriptor a fork shared was recorded: %+v", l)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// An alias of an inherited directory descriptor (a dup after the fork) is the
// same description under a new number; only a descriptor opened after the fork
// is this process's alone (review, 2026-11-29).
func TestPtraceInheritedDirectoryDescriptorsAreSharedUnderAnyNumber(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	whole, n := listingDigestOf(t, w.sub)
	for _, l := range allListings(w.run(t, "list-dup-after-fork", w.sub)) {
		if l.Path == w.sub {
			t.Errorf("a listing through an alias of an inherited descriptor was recorded: %+v", l)
		}
	}
	own := allListings(w.run(t, "list-own-after-fork", w.sub))
	if !slices.Contains(own, DirListing{Path: w.sub, Digest: whole, Entries: n}) {
		t.Errorf("a descriptor opened after the fork is held by this process alone and must be recorded: %+v", own)
	}
}

// A native vfork from a multi-threaded caller suspends only the calling thread.
func TestPtraceVforkFromAThreadedCallerEndsTrustInBuffers(t *testing.T) {
	w := newLookupWorld(t)
	rc := w.run(t, "vfork-threaded", w.file)
	for _, p := range allProbes(rc) {
		if p.Path == w.file && p.Syscall == "stat" {
			t.Errorf("a stat result the vfork child read in memory shared with its parent's running thread was recorded: %+v", p)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: the child's stat was neither recorded nor counted", lc)
	}
}

// A thread can fill an empty name in between the entry stop and the kernel's
// read, which turns it into a real lookup; the hook stands for that thread.
func TestPtraceNameFilledInAfterAnEmptyReadIsLost(t *testing.T) {
	w := newLookupWorld(t)
	probeBeforeReread = func(pid int, addr uintptr) {
		buf := append([]byte(w.absent), 0)
		local := []unix.Iovec{{Base: &buf[0]}}
		local[0].SetLen(len(buf))
		_, _ = unix.ProcessVMWritev(pid, local, []unix.RemoteIovec{{Base: addr, Len: len(buf)}}, 0)
	}
	t.Cleanup(func() { probeBeforeReread = nil })
	// An empty name is a stat the kernel answers ENOENT to whatever it holds.
	rc := w.run(t, "stat-empty", "")
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: a name filled in after the tracer read it empty was not counted", lc)
	}
}

// A separate process that shares the cwd can change what a relative name means.
func TestPtraceRelativeNameBesideAClonedFSIsLost(t *testing.T) {
	w := newLookupWorld(t)
	rc := w.run(t, "rel-after-clone-fs", w.dir, "gen.h")
	for _, p := range allProbes(rc) {
		if p.Path == w.absent {
			t.Errorf("a relative name beside a CLONE_FS process was recorded: %+v", p)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// What a process left half-read is released and counted when it is reaped.
func TestPtraceReapingAProcessReleasesItsUnfinishedReads(t *testing.T) {
	p := &ptraceContext{processes: map[int]*ProcessInfo{}}
	rec := p.getProcInfo(9)
	other := p.getProcInfo(10)
	p.lookups.accums = map[dirKey]*dirAccum{
		{proc: rec, fd: 3}:   {path: "/a", entries: make([]dirEntry, 5)},
		{proc: other, fd: 3}: {path: "/b"},
	}
	p.releaseProcessLookups(9)
	if len(p.lookups.accums) != 1 || p.lookups.lost != 1 {
		t.Errorf("accums=%d lost=%d, want the exiting process's one released and counted, the other's kept", len(p.lookups.accums), p.lookups.lost)
	}
}

// A process with a second thread has no result buffer the tracer can trust: a
// sibling runs while the caller sits in its exit stop. What came from a buffer
// is counted lost; a failed lookup, which is an errno register, is still recorded.
func TestPtraceMultiThreadedBuffersAreLostButErrnosAreNot(t *testing.T) {
	if runtime.NumCPU() < 2 {
		t.Skip("one CPU")
	}
	w := newLookupWorld(t)
	if err := os.WriteFile(filepath.Join(w.sub, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	rc := w.run(t, "threaded-stat", w.file, w.absent, w.sub)
	for _, p := range allProbes(rc) {
		if p.Path == w.file && p.Syscall == "stat" {
			t.Errorf("a stat result read from a multi-threaded process's buffer was recorded: %+v", p)
		}
	}
	for _, l := range allListings(rc) {
		if l.Path == w.sub {
			t.Errorf("a listing read from a multi-threaded process's buffer was recorded: %+v", l)
		}
	}
	if want := (PathProbe{Path: w.absent, Syscall: "stat", Result: "ENOENT"}); !slices.Contains(allProbes(rc), want) {
		t.Errorf("a failed lookup, which has no buffer, was not recorded: %+v", allProbes(rc))
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 || lc.Complete {
		t.Errorf("coverage.lookups = %+v: the buffer-derived lookups were neither recorded nor counted", lc)
	}
}

// The one-thread rule is not enough alone: a result buffer in a shared mapping
// another process writes, a relative name a sibling thread can chdir under, and
// readlinkat(fd, "") on a symlink held by an O_PATH descriptor each sign
// something the call did not return, or skip an answer, unless counted lost.
func TestPtraceUnprovableLookupsAreCountedLost(t *testing.T) {
	w := newLookupWorld(t)
	cases := []struct {
		name string
		args []string
		none func(PathProbe) bool // a probe that must not be recorded
	}{
		{"result after a thread that has exited", []string{"stat-after-thread", w.file}, func(p PathProbe) bool { return p.Path == w.file && p.Syscall == "stat" }},
		{"an access with a mode the kernel rejects", []string{"access-badmode", w.file}, func(p PathProbe) bool { return p.Path == w.file && p.Syscall == "access" }},
		{"a readlink with a zero buffer", []string{"readlink-zero", w.file}, func(p PathProbe) bool { return p.Path == w.file && p.Syscall == "readlink" }},
		{"a stat with flags the kernel rejects", []string{"stat-badflags", w.file}, func(p PathProbe) bool { return p.Path == w.file }},
		{"a stat answered by the tracee's own seccomp filter", []string{"seccomp-fake-stat", w.absent}, func(p PathProbe) bool { return p.Path == w.absent }},
		{"a getdents answered zero by the tracee's own seccomp filter", []string{"seccomp-fake-getdents", w.sub}, func(p PathProbe) bool { return false }},
		{"result in a shared mapping", []string{"stat-shared", w.file}, func(p PathProbe) bool { return p.Path == w.file && p.Syscall == "stat" }},
		{"relative name beside a sibling thread", []string{"threaded-rel", w.dir, "gen.h"}, func(p PathProbe) bool { return p.Path == w.absent }},
		{"readlinkat of an empty name", []string{"readlink-empty", w.link}, func(p PathProbe) bool { return p.Syscall == "readlink" && p.Path == "" }},
		{"an access check of the cwd by an empty name", []string{"access-cwd", w.dir}, func(p PathProbe) bool { return p.Syscall == "access" && p.Path == "" }},
		{"a getdents that fails", []string{"getdents-file", w.file}, func(PathProbe) bool { return false }},
	}
	if err := os.WriteFile(filepath.Join(w.sub, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyDigest, _ := listingDigest(nil)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.name != "result in a shared mapping" && runtime.NumCPU() < 2 && c.args[0] == "threaded-rel" {
				t.Skip("one CPU")
			}
			rc := w.run(t, c.args[0], c.args[1:]...)
			for _, p := range allProbes(rc) {
				if c.none(p) {
					t.Errorf("recorded: %+v", p)
				}
			}
			for _, l := range allListings(rc) {
				if l.Path == w.sub && l.Digest == emptyDigest {
					t.Errorf("an empty listing was signed for a directory with an entry: %+v", l)
				}
			}
			if lc := lookupsOf(t, rc); lc.Lost == 0 || lc.Complete {
				t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
			}
		})
	}
}

// A child that shares the address space without being a thread can write the
// result buffers beside the caller; no thread count shows it. The clone that
// does not suspend its parent ends the trust in every buffer of the trace.
func TestPtraceACloneSharingTheAddressSpaceEndsTrustInBuffers(t *testing.T) {
	w := newLookupWorld(t)
	rc := w.run(t, "clone-vm", w.file)
	for _, p := range allProbes(rc) {
		if p.Path == w.file && p.Syscall == "stat" {
			t.Errorf("a stat result read beside a CLONE_VM child was recorded: %+v", p)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: the buffer was neither recorded nor counted", lc)
	}
}

// An end-of-file seen through a descriptor a call may have replaced is lost
// (review, 2026-11-29): a replacement already at its end would sign an empty
// listing for a directory the original had not read.
func TestPtraceEndOfFileThroughAReplacedDescriptorIsNeverAnEmptyListing(t *testing.T) {
	w := newLookupWorld(t)
	if err := os.WriteFile(filepath.Join(w.sub, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	emptyDigest, _ := listingDigest(nil)
	rc := w.run(t, "list-churn-eof", w.sub)
	for _, l := range allListings(rc) {
		if l.Path == w.sub && l.Digest == emptyDigest {
			t.Errorf("an empty listing was signed for a directory with an entry: %+v", l)
		}
	}
}

// Each file type is its own answer: a shell branches on test -p, -S, -c and -b.
func TestPtraceStatNamesEveryFileType(t *testing.T) {
	w := newLookupWorld(t)
	fifo := filepath.Join(w.dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(w.dir, "sock")
	if err := unix.Bind(func() int { fd, _ := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM, 0); return fd }(), &unix.SockaddrUnix{Name: sock}); err != nil {
		t.Skipf("no unix socket here: %v", err)
	}
	for _, c := range []struct{ path, kind string }{{fifo, "ok:fifo"}, {sock, "ok:sock"}, {"/dev/null", "ok:chr"}} {
		t.Run(c.kind, func(t *testing.T) {
			want := PathProbe{Path: c.path, Syscall: "stat", Result: c.kind}
			if got := allProbes(w.run(t, "stat", c.path)); !slices.Contains(got, want) {
				t.Errorf("probes = %+v, want one %+v", got, want)
			}
		})
	}
}

func TestListingWithANameTwiceIsNotASet(t *testing.T) {
	if !hasDuplicateEntry([]dirEntry{{"a", 8}, {"a", 4}}) {
		t.Error("one name as a file and then as a directory (replaced between batches) passed as a set")
	}
	if hasDuplicateEntry([]dirEntry{{"a", 8}, {"b", 8}}) {
		t.Error("two names are a set")
	}
}

// The name is read twice: once at the entry stop and once at the exit stop. A
// rewrite between the two reads is deterministic here (the hook stands for the
// sibling thread), so the assertion is the race itself and not a scheduling hope.
func TestPtraceProbeNameRewrittenBetweenReadsIsLostNotRecorded(t *testing.T) {
	w := newLookupWorld(t)
	other := filepath.Join(w.dir, "swapped.h") // the same length as w.absent ("gen.h" is 5, "swapped.h" is not): pad below
	if len(other) != len(w.absent) {
		other = w.absent[:len(w.absent)-len("gen.h")] + "gem.h"
	}
	probeBeforeReread = func(pid int, addr uintptr) {
		// Only the probe of the name under test: the loader's own probes name
		// read-only memory.
		cur := make([]byte, len(w.absent)+1)
		curIov := []unix.Iovec{{Base: &cur[0]}}
		curIov[0].SetLen(len(cur))
		if n, err := unix.ProcessVMReadv(pid, curIov, []unix.RemoteIovec{{Base: addr, Len: len(cur)}}, 0); err != nil || n != len(cur) || string(cur[:len(w.absent)]) != w.absent {
			return
		}
		buf := append([]byte(other), 0)
		local := []unix.Iovec{{Base: &buf[0]}}
		local[0].SetLen(len(buf))
		remote := []unix.RemoteIovec{{Base: addr, Len: len(buf)}}
		if n, err := unix.ProcessVMWritev(pid, local, remote, 0); err != nil || n != len(buf) {
			t.Errorf("rewrite the tracee's name at %#x (%d bytes): wrote %d: %v", addr, len(buf), n, err)
		}
	}
	t.Cleanup(func() { probeBeforeReread = nil })
	rc := w.run(t, "stat", w.absent)
	for _, p := range allProbes(rc) {
		if p.Path == w.absent || p.Path == other {
			t.Errorf("a probe whose name changed between the tracer's reads was recorded: %+v", p)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: the rewrite was not counted", lc)
	}
}

// A listing recorded on a descriptor number does not vouch for the directory the
// number names after it is closed (review, 2026-11-29).
func TestPtraceClosingADescriptorForgetsItsDirectoryRead(t *testing.T) {
	p := &ptraceContext{processes: map[int]*ProcessInfo{}}
	rec := p.getProcInfo(7)
	key := dirKey{proc: rec, fd: 5}
	p.lookups.listed = map[dirKey]listedEnd{key: {path: "/d"}}
	p.lookups.accums = map[dirKey]*dirAccum{{proc: rec, fd: 6}: {path: "/e"}}
	p.noteFDMutation(7, fdRange{lo: 5, hi: 6})
	p.forgetDirReads(7, fdRange{lo: 5, hi: 6}) // at the exit stop, once the call succeeded
	if len(p.lookups.listed) != 0 {
		t.Error("a finished read survived the close of its descriptor")
	}
	if len(p.lookups.accums) != 0 || p.lookups.lost != 1 {
		t.Errorf("a read in progress survived the close of its descriptor: accums=%d lost=%d", len(p.lookups.accums), p.lookups.lost)
	}
}

// close releases the descriptor before it reports a deferred write error:
// after EIO, EDQUOT, ENOSPC or EINTR the number is free and the next open may
// take it, so a listing held under it must go. Only EBADF means there was
// nothing to release. dup2, dup3 and close_range replace or close nothing when
// they fail.
func TestFdMutationTookEffect(t *testing.T) {
	for _, tc := range []struct {
		name    string
		isClose bool
		ret     int64
		want    bool
	}{
		{"close ok", true, 0, true},
		{"close EIO", true, -int64(unix.EIO), true},
		{"close EDQUOT", true, -int64(unix.EDQUOT), true},
		{"close ENOSPC", true, -int64(unix.ENOSPC), true},
		{"close EINTR", true, -int64(unix.EINTR), true},
		{"close EBADF", true, -int64(unix.EBADF), false},
		{"dup2 ok", false, 5, true},
		{"close_range ok", false, 0, true},
		{"dup2 EBADF", false, -int64(unix.EBADF), false},
		{"dup3 EINVAL", false, -int64(unix.EINVAL), false},
		{"dup2 EIO is not a close", false, -int64(unix.EIO), false},
		{"close_range EINVAL", false, -int64(unix.EINVAL), false},
	} {
		if got := fdMutationTookEffect(tc.isClose, tc.ret); got != tc.want {
			t.Errorf("%s: fdMutationTookEffect(%v, %d) = %v, want %v", tc.name, tc.isClose, tc.ret, got, tc.want)
		}
	}
}

// A clean run's read set carries the probe and drops the gaps; what is left is
// what the coverage itself names, logged so a reader sees the remainder.
func TestPtraceReadSetCarriesProbesAndListings(t *testing.T) {
	w := newLookupWorld(t)
	rc := w.run(t, "stat", w.absent)
	rs := ProjectReadSet(rc.Processes, rc.Summary.Coverage)
	want := readset.Probe{Path: w.absent, Syscall: "stat", Result: "ENOENT"}
	if !slices.Contains(rs.Probes, want) {
		t.Errorf("probes = %+v, want %+v", rs.Probes, want)
	}
	for _, g := range projectedGapKinds(rs) {
		if g == readset.GapProbesUnobserved || g == readset.GapListingsUnobserved {
			t.Errorf("a clean ptrace run still carries %s: %v", g, projectedGapKinds(rs))
		}
	}
	t.Logf("read set gaps after the lookup gaps are gone: %v (Complete=%v)", projectedGapKinds(rs), rs.Complete())
}

// A filesystem can fill a statx with no type, or a type and no size; a zero in
// an unfilled slot must never become "empty" or a type (review, 2026-11-29).
func TestStatxKindHonoursTheMask(t *testing.T) {
	buf := func(mask uint32, mode uint16, size uint64) []byte {
		b := make([]byte, 48)
		binary.LittleEndian.PutUint32(b[0:], mask)
		binary.LittleEndian.PutUint16(b[28:], mode)
		binary.LittleEndian.PutUint64(b[40:], size)
		return b
	}
	const typ, size = 0x1, 0x200
	for _, c := range []struct {
		name string
		b    []byte
		want string
		ok   bool
	}{
		{"type and size, empty", buf(typ|size, unix.S_IFREG, 0), "ok:empty", true},
		{"type and size, one byte", buf(typ|size, unix.S_IFREG, 1), "ok:file", true},
		{"type, no size, a regular file", buf(typ, unix.S_IFREG, 0), "", false},
		{"no type", buf(size, unix.S_IFREG, 7), "", false},
		{"type, no size, a directory", buf(typ, unix.S_IFDIR, 0), "ok:dir", true},
	} {
		if got, ok := statxKind(c.b); got != c.want || ok != c.ok {
			t.Errorf("%s: %q %v, want %q %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

// A thread reaped inside a lookup leaves no exit stop to say what the call
// answered: each in-flight call is counted lost (review, 2026-11-29).
func TestPtraceReapingAThreadInsideALookupCountsItLost(t *testing.T) {
	p := &ptraceContext{}
	p.lookups.probes = map[int]pendingProbe{7: {}}
	p.lookups.dirReads = map[int]pendingDirRead{7: {}}
	p.dropPendingLookups(7)
	if p.lookups.lost != 2 {
		t.Errorf("lost = %d, want one per call in flight", p.lookups.lost)
	}
	p.dropPendingLookups(8)
	if p.lookups.lost != 2 {
		t.Errorf("a thread with nothing in flight counted a loss: %d", p.lookups.lost)
	}
}

// A name read from /proc in a chroot is a path in the chroot's root, which the
// record's reader would resolve in another: such a lookup is lost (review,
// 2026-11-29). Needs root for chroot(2).
func TestPtraceLookupsInAChrootAreLost(t *testing.T) {
	eff, err := threadEffectiveCaps()
	if err != nil {
		t.Fatalf("read this thread's capabilities: %v", err)
	}
	if eff&(1<<unix.CAP_SYS_CHROOT) == 0 {
		t.Skip("chroot needs CAP_SYS_CHROOT, which this test process lacks; the matrix runs it as root")
	}
	w := newLookupWorld(t)
	src, err := os.ReadFile("testdata/lookup_probe.c")
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(w.dir, "croot")
	if err := os.MkdirAll(filepath.Join(root, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(root, "d", fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := redteamStaticC(t, root, "lookup_probe_static", string(src), "-pthread")
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	// The probe calls chroot, which needs CAP_SYS_CHROOT: a traced build under
	// a root tracer keeps it only when the operator says so (#17639). Root
	// otherwise execs the build with no capabilities (or as SUDO_UID), so the
	// chroot was refused and the test skipped on every matrix cell.
	t.Setenv(traceeUserEnv, traceeUserInherit)
	rc, err := runAutoTraced(t, w.dir, []string{bin, "chroot-list", root, "/d"})
	if rc == nil || rc.Summary == nil || rc.Summary.Coverage == nil {
		t.Fatalf("the traced run recorded no coverage: %v", err)
	}
	if rc.ExitCode == 5 {
		t.Fatal("the tracee's chroot was refused though the tracer holds CAP_SYS_CHROOT and the build keeps it")
	}
	for _, l := range allListings(rc) {
		if strings.HasSuffix(l.Path, "/d") || l.Path == "/d" {
			t.Errorf("a listing named in a chroot's root was recorded: %+v", l)
		}
	}
	for _, p := range allProbes(rc) {
		if strings.HasSuffix(p.Path, "/gen.h") {
			t.Errorf("a probe named in a chroot's root was recorded: %+v", p)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// A rename between the kernel's batch and the tracer's read of the descriptor's
// name would sign the listing under a path the build never enumerated; the name is
// captured at entry (review, 2026-11-29).
func TestPtraceListingRenamedInTheWindowBeforeTheExitStopIsLost(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	moved := w.sub + ".moved"
	done := false
	dirReadBeforeExit = func(int) {
		if done {
			return
		}
		done = true
		if err := os.Rename(w.sub, moved); err != nil {
			t.Errorf("rename: %v", err)
		}
	}
	t.Cleanup(func() { dirReadBeforeExit = nil })
	rc := w.run(t, "list", w.sub)
	if !done {
		t.Fatal("the hook never ran: the helper made no getdents")
	}
	for _, l := range allListings(rc) {
		if l.Path == w.sub || l.Path == moved {
			t.Errorf("a listing renamed under the call was recorded: %+v", l)
		}
	}
	if lc := lookupsOf(t, rc); lc.Lost == 0 {
		t.Errorf("coverage.lookups = %+v: neither recorded nor counted", lc)
	}
}

// fdopendir(dup(fd)) is the ordinary way to scan a directory by descriptor: a copy
// of a descriptor the process opened is held by it alone, and the scan is recorded
// (review, 2026-11-29). A copy of an inherited descriptor is not (the fork test).
func TestPtraceAScanThroughACopyOfAnOwnDescriptorIsRecorded(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	whole, n := listingDigestOf(t, w.sub)
	for arg, name := range map[string]string{"0": "dup", "1": "fcntl F_DUPFD", "2": "dup3"} {
		t.Run(name, func(t *testing.T) {
			rc := w.run(t, "list-own-dup", w.sub, arg)
			if got := allListings(rc); !slices.Contains(got, DirListing{Path: w.sub, Digest: whole, Entries: n}) {
				t.Errorf("listings = %+v, want the scan through the copy (%s, %d entries)", got, whole, n)
			}
		})
	}
}

// dup2(fd, fd) changes nothing, and the scan that follows is still the process's own.
func TestPtraceDup2OntoItselfKeepsTheScanRecorded(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 10; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	whole, n := listingDigestOf(t, w.sub)
	rc := w.run(t, "list-dup2-self", w.sub)
	if got := allListings(rc); !slices.Contains(got, DirListing{Path: w.sub, Digest: whole, Entries: n}) {
		t.Errorf("listings = %+v, want the scan after dup2(fd, fd)", got)
	}
	if lc := lookupsOf(t, rc); lc.Lost != 0 {
		t.Errorf("coverage.lookups = %+v: a no-op dup2 counted a loss", lc)
	}
}

// A walker that asks for the end of a directory again must not turn a fully
// observed run into a lost one (review, 2026-11-29).
func TestPtraceRepeatedEndOfFileIsNotALoss(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rc := w.run(t, "list-eof-twice", w.sub)
	if lc := lookupsOf(t, rc); lc.Lost != 0 {
		t.Errorf("coverage.lookups = %+v: a second end-of-file at the same place counted a loss", lc)
	}
	n := 0
	for _, l := range allListings(rc) {
		if l.Path == w.sub {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d listings recorded for one scan asked for its end twice", n)
	}
}

// A second scan after a rewinddir is a scan of its own: it returned what it
// returned, and the earlier listing does not stand in for it (review, 2026-11-29).
func TestPtraceASecondScanAfterRewindIsNotTheFirst(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 5; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("f%d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	rc := w.run(t, "list-rewind", w.sub)
	n := 0
	for _, l := range allListings(rc) {
		if l.Path == w.sub {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d listings of the directory recorded for two scans of it", n)
	}
}

// A root and a mount namespace belong to one task: a sibling's answer is not
// this thread's, in either order (review, 2026-11-29).
func TestPtraceSameRootIsPerTaskNotPerThreadGroup(t *testing.T) {
	p := &ptraceContext{threadGroup: map[int]int{101: 100, 102: 100}}
	p.lookups.rootCache = map[int]bool{101: true, 102: false}
	if !p.sameRoot(101) || p.sameRoot(102) {
		t.Error("the answer for one thread was given for its sibling")
	}
	p.lookups.rootCache = map[int]bool{101: false, 102: true}
	if p.sameRoot(101) || !p.sameRoot(102) {
		t.Error("the answer for one thread was given for its sibling (the other order)")
	}
}

// The entries held across every read in flight are bounded, and a read past the
// bound is lost and gives back what it held.
func TestPtraceBufferedEntriesAreBoundedAcrossReads(t *testing.T) {
	p := &ptraceContext{}
	a := &dirAccum{entries: make([]dirEntry, 10)}
	p.lookups.buffered = 10
	p.releaseAccum(a)
	if p.lookups.buffered != 0 || a.entries != nil {
		t.Errorf("buffered=%d entries=%v after release", p.lookups.buffered, a.entries)
	}
}

// A 32-bit task numbers its syscalls by another table: the first call it makes is
// a lost lookup, once per task, and the trace's lookups are not credited. (The
// ABI test itself is nativeSyscallABI's, tested with the setid broker.)
func TestPtraceACompatTaskLosesItsLookupsOncePerTask(t *testing.T) {
	var s lookupState
	s.loseCompat(7)
	s.loseCompat(7)
	s.loseCompat(8)
	if s.lost != 2 {
		t.Errorf("lost = %d, want one per task", s.lost)
	}
}

// An io_uring read in flight can write a stat or readlink buffer while the only
// thread is stopped: no buffer is trusted once a ring ran (review, 2026-11-29).
func TestPtraceNoBufferIsTrustedOnceARingRan(t *testing.T) {
	p := &ptraceContext{}
	p.ioUringUntraced = 1
	if p.bufferStable(os.Getpid(), 0, 0) {
		t.Error("a buffer was trusted after an io_uring ran")
	}
}

// A filter installed between a probe's entry and exit stops (by another thread,
// with its sync flag) can have answered that very call (review, 2026-11-29).
func TestPtraceAFilterInstalledBetweenTheStopsLosesThePendingProbe(t *testing.T) {
	p := &ptraceContext{processes: map[int]*ProcessInfo{}}
	p.lookups.probes = map[int]pendingProbe{7: {syscall: "access", raw: "/x", abs: "/x", addr: 1}}
	p.lookups.seccompOn = true
	p.handleProbeExit(7, unix.PtraceRegs{})
	if p.lookups.lost != 1 || len(p.processes) != 0 {
		t.Errorf("lost=%d processes=%d: the pending probe was recorded or not counted", p.lookups.lost, len(p.processes))
	}
}

// Every trace-wide way a buffer can be written from outside the stopped thread
// ends the trust in it, one at a time, from a clean baseline (reviews of
// 2026-11-29: a ring, native AIO, a CLONE_VM child, an untraced child, cross-process
// memory writes, a received descriptor).
func TestPtraceEachWayABufferCanBeWrittenEndsTheTrustInIt(t *testing.T) {
	if !(&ptraceContext{}).buffersTrusted(1) {
		t.Fatal("a clean trace does not trust its buffers: the guards below prove nothing")
	}
	for name, set := range map[string]func(*ptraceContext){
		"an io_uring ring":      func(p *ptraceContext) { p.ioUringUntraced = 1 },
		"native AIO":            func(p *ptraceContext) { p.lookups.aio = true },
		"a CLONE_VM child":      func(p *ptraceContext) { p.lookups.vmPeers = map[int]map[int]bool{1: {2: true}, 2: {1: true}} },
		"an untraced child":     func(p *ptraceContext) { p.clonesUntraced = 1 },
		"cross-process memory":  func(p *ptraceContext) { p.memoryCrossProcess = 1 },
		"a received descriptor": func(p *ptraceContext) { p.filesReceived = 1 },
	} {
		p := &ptraceContext{}
		set(p)
		if p.buffersTrusted(1) {
			t.Errorf("%s: the buffers are still trusted", name)
		}
	}
}

// The command's own seccomp state is read from the kernel; a filter inherited from
// the runtime is named in coverage.lookups and does not stop the lookups
// (review, 2026-11-29: a filter answers from the call, never from the filesystem).
func TestSeccompModeReadsTheKernelsFieldAndTakesAnUnreadableOneAsAFilter(t *testing.T) {
	if got := seccompMode(os.Getpid()); got < 0 || got > 2 {
		t.Errorf("seccompMode = %d", got)
	}
	if got := seccompMode(1 << 30); got != 2 {
		t.Errorf("an unreadable status is taken as %d, want a filter (2)", got)
	}
}

func TestLookupCoverageCarriesTheInheritedFilterAndStillCredits(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendPtrace,
		Diagnostics: TraceDiagnostics{LookupsObserved: []string{LookupKindProbe, LookupKindListing}, LookupsInheritedSeccomp: true}})
	if c.Lookups == nil || !c.Lookups.InheritedSeccomp || !c.Lookups.Credits(LookupKindProbe) {
		t.Errorf("lookups = %+v: want the filter named and the probes still credited", c.Lookups)
	}
}

// A failed filter installation (a feature probe with a null filter) installed
// nothing and must not end the credit for the rest of the trace; a call in flight
// is taken as installing, and one that returned 0 did (review, 2026-11-29).
func TestPtraceSeccompInstallIsJudgedByItsExit(t *testing.T) {
	p := &ptraceContext{}
	p.noteSeccompInstall(7, false)
	if !p.seccompLive() {
		t.Error("a filter install in flight is not taken as installing")
	}
	p.noteSeccompInstallExit(7, -int64(unix.EFAULT))
	if p.seccompLive() {
		t.Error("a failed installation ended the credit for the rest of the trace")
	}
	p.noteSeccompInstall(7, false)
	p.noteSeccompInstallExit(7, 0)
	if !p.seccompLive() {
		t.Error("a successful installation did not end the credit")
	}
	q := &ptraceContext{}
	q.noteSeccompInstall(8, true)
	q.noteSeccompInstallExit(8, 42) // TSYNC: the id of the thread that failed to sync
	if q.seccompLive() {
		t.Error("a TSYNC that failed (a thread id returned) was taken as installed")
	}
	l := &ptraceContext{}
	l.noteSeccompInstall(9, false)
	l.noteSeccompInstallExit(9, 5) // NEW_LISTENER: the listener's descriptor, a filter installed
	if !l.seccompLive() {
		t.Error("a filter installed with a listener (a positive descriptor) was taken as failed")
	}
}

// A filter the tracee installed can answer a lookup with no stop at all once
// the tracer's own seccomp filter traps the call: SECCOMP_RET_ERRNO outranks
// SECCOMP_RET_TRACE, so no handler sees the call to count it. The trace's end
// counts the filter itself, so coverage.lookups is never signed complete beside it
// (review, 2026-11-30).
func TestPtraceAnInstalledFilterIsALossAtTheTracesEnd(t *testing.T) {
	for name, set := range map[string]func(*ptraceContext){
		"an installed filter":  func(p *ptraceContext) { p.lookups.seccompOn = true },
		"an install in flight": func(p *ptraceContext) { p.noteSeccompInstall(7, false) },
	} {
		p := &ptraceContext{}
		set(p)
		p.finishLookups()
		if p.lookups.lost == 0 {
			t.Errorf("%s: no loss counted, and coverage.lookups would be signed complete", name)
		}
	}
	q := &ptraceContext{}
	q.finishLookups()
	if q.lookups.lost != 0 {
		t.Error("a trace with no filter counts a loss")
	}
}

// opendir() of an absent directory carries O_DIRECTORY, whose bit O_TMPFILE
// includes: it is a lookup, not a creation (review, 2026-11-29).
func TestPtraceOpendirOfAnAbsentDirectoryIsAProbe(t *testing.T) {
	w := newLookupWorld(t)
	missing := filepath.Join(w.dir, "no-such-dir")
	want := PathProbe{Path: missing, Syscall: "open", Result: "ENOENT"}
	rc := w.run(t, "open-dir-flag", missing)
	if got := allProbes(rc); !slices.Contains(got, want) {
		t.Errorf("probes = %+v, want one %+v", got, want)
	}
	if lc := lookupsOf(t, rc); lc.Lost != 0 {
		t.Errorf("coverage.lookups = %+v: an opendir of an absent directory counted a loss", lc)
	}
}

// The kernel is asked whether two tasks share an address space: a task shares
// one with itself, and not with its parent after a plain fork.
func TestSameAddressSpaceAsksTheKernel(t *testing.T) {
	same, err := sameAddressSpace(os.Getpid(), os.Getpid())
	if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EPERM) {
		t.Skipf("kcmp unavailable here: %v", err)
	}
	if err != nil || !same {
		t.Fatalf("a task and itself: %v %v", same, err)
	}
	if os.Getppid() > 1 {
		if other, err := sameAddressSpace(os.Getpid(), os.Getppid()); err == nil && other {
			t.Error("a task shares an address space with its parent process")
		}
	}
}

// A shell's vfork (posix_spawn) from a single-threaded parent shares memory with a
// child while the parent is suspended: no one runs beside it, and the parent's
// next stat is a stat nobody could have written (review, 2026-11-29: the trace-wide
// flag lost every probe of a build that ran one external command).
func TestPtraceAVforkFromASingleThreadedParentDoesNotEndTrustInBuffers(t *testing.T) {
	w := newLookupWorld(t)
	rc := w.run(t, "vfork-then-stat", w.file)
	want := PathProbe{Path: w.file, Syscall: "stat", Result: "ok:file"}
	if got := allProbes(rc); !slices.Contains(got, want) {
		t.Errorf("probes = %+v, want one %+v", got, want)
	}
}

// Memory sharing is a set of groups that leave it at their exec or end: a vfork child
// and its suspended parent are peers until the child execs, a grandchild sharing with
// the child shares with the parent too, and a parent is trusted again when the last
// of them has gone (review, 2026-11-29: a shell that spawns a command must get its
// next stat back, and a CLONE_VM grandchild must not escape the parent's mark).
func TestPtraceVMPeersAreASetThatEachMemberLeaves(t *testing.T) {
	p := &ptraceContext{}
	p.joinVMPeers(10, 11) // A vforks B
	p.joinVMPeers(11, 12) // B clones C sharing A's memory
	for _, g := range []int{10, 11, 12} {
		if p.buffersTrusted(g) {
			t.Errorf("group %d trusts its buffers beside peers", g)
		}
	}
	p.leaveVMPeers(11) // B execs
	if p.buffersTrusted(10) {
		t.Error("A is trusted while C still shares its memory")
	}
	p.leaveVMPeers(12) // C ends
	if !p.buffersTrusted(10) || !p.buffersTrusted(11) || !p.buffersTrusted(12) {
		t.Error("no peers are left and a group is still distrusted")
	}
}

// An exec leaves the group with one thread and a memory of its own: what it was
// marked before is not carried over (review, 2026-11-29).
func TestPtraceAnExecClearsTheGroupsSharingAndThreadMarks(t *testing.T) {
	p := &ptraceContext{threadGroup: map[int]int{5: 5}}
	p.joinVMPeers(5, 6)
	p.lookups.multiThreaded = map[int]bool{5: true, 6: true}
	p.noteExecLookups(5)
	if len(p.lookups.vmPeers[5]) != 0 || p.lookups.multiThreaded[5] {
		t.Error("the exec'd group kept its marks")
	}
	if p.lookups.vmPeers[6][5] || !p.lookups.multiThreaded[6] {
		t.Error("another group lost its marks, or still lists the group that left")
	}
}

// A clone3 feature probe that created no child sets no sharing: the flags of a
// clone apply when a child exists, not when the call is entered (review, 2026-11-29).
func TestPtraceACloneThatMadeNoChildSharesNothing(t *testing.T) {
	p := &ptraceContext{}
	args := []uintptr{0 /* a null struct */, 0}
	p.noteCloneSharing(os.Getpid(), unix.SYS_CLONE3, args)
	if p.lookups.fsShared || p.lookups.filesShared {
		t.Error("an unreadable clone3 argument set the shared-cwd and shared-table flags before any child existed")
	}
	if got := p.lookups.cloneFlags[os.Getpid()]; got != ^uint64(0) {
		t.Errorf("the unreadable flags were kept as %#x, want every bit, for the child's creation to judge", got)
	}
}

func TestSharesResourceAsksTheKernelAndFallsBackToTheFlags(t *testing.T) {
	self := os.Getpid()
	if got := sharesResource(self, self, kcmpFS, 0, true, unix.CLONE_FS); !got {
		if _, err := sameAddressSpace(self, self); err == nil {
			t.Error("a task shares its cwd with itself")
		}
	}
	// A task that does not exist cannot be asked about: the flags stand.
	if !sharesResource(self, 1<<30, kcmpFS, unix.CLONE_FS, true, unix.CLONE_FS) {
		t.Error("the flags said the cwd is shared and the kernel could not say otherwise")
	}
	if sharesResource(self, 1<<30, kcmpFS, 0, true, unix.CLONE_FS) {
		t.Error("the flags said the cwd is not shared and the kernel could not say otherwise")
	}
	if !sharesResource(self, 1<<30, kcmpFS, 0, false, unix.CLONE_FS) { // haveFlags false is also how a mutable clone3's flags arrive
		t.Error("unknown flags must be taken as sharing")
	}
}

// A clone call's flags do not outlive it: a failed clone3 leaves none for the next fork.
func TestPtraceCloneFlagsDoNotOutliveTheirCall(t *testing.T) {
	p := &ptraceContext{}
	p.keepCloneFlags(7, unix.CLONE_VM)
	p.lookups.mutableFlags = map[int]bool{7: true}
	p.dropCloneFlags(7)
	if _, ok := p.lookups.cloneFlags[7]; ok || p.lookups.mutableFlags[7] {
		t.Error("the flags of a finished clone call were kept")
	}
}

// A memory-sharing child made while a buffer call ran is a peer the exit stop may
// find gone: the epoch of sharing is compared, so a call that overlapped one is lost
// (review, 2026-11-29).
func TestPtraceASharingChildMadeDuringACallLosesItsBuffer(t *testing.T) {
	p := &ptraceContext{}
	before := p.lookups.vmEpoch[1]
	p.joinVMPeers(1, 2) // a child sharing the memory is made while the call runs
	p.leaveVMPeers(2)   // and is gone before the exit stop
	if !p.buffersTrusted(1) {
		t.Fatal("no peers are left: the baseline must trust")
	}
	if p.lookups.vmEpoch[1] == before {
		t.Error("the epoch did not move: a call that overlapped the child could not tell")
	}
}

// A peer that already shared the memory at a call's entry and is gone at its exit
// could have written the buffer in between: leaving moves the epoch too.
func TestPtraceAPeerThatLeftDuringACallLosesItsBuffer(t *testing.T) {
	p := &ptraceContext{}
	p.joinVMPeers(1, 2)
	atEntry := p.lookups.vmEpoch[1]
	p.leaveVMPeers(2)
	if p.lookups.vmEpoch[1] == atEntry {
		t.Error("a peer left and the epoch did not move: a call that began beside it could not tell")
	}
	atEntry = p.lookups.vmEpoch[1]
	p.joinVMPeers(7, 8) // unrelated workers share memory and part
	p.leaveVMPeers(8)
	if p.lookups.vmEpoch[1] != atEntry {
		t.Error("two unrelated workers' vfork moved this group's epoch: a valid stat would be lost on stop ordering")
	}
}

// A dup2 or dup3 that fails (EBADF for a bad source) leaves the descriptor and its
// scan as they were: the scan is forgotten only when the replacement succeeds
// (review, 2026-11-29).
func TestPtraceAFailedDupLeavesTheScanRecorded(t *testing.T) {
	w := newLookupWorld(t)
	for i := 0; i < 40; i++ {
		if err := os.WriteFile(filepath.Join(w.sub, fmt.Sprintf("file-%03d.txt", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	whole, n := listingDigestOf(t, w.sub)
	rc := w.run(t, "list-dup2-fails", w.sub)
	if got := allListings(rc); !slices.Contains(got, DirListing{Path: w.sub, Digest: whole, Entries: n}) {
		t.Errorf("listings = %+v, want the whole scan across a failed dup3", got)
	}
}
