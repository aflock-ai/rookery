// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"archive/tar"
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A copy that keeps its source's times leaves a file the build wrote with an
// mtime from before the build. MSBuild's Copy task (dotnet build putting its
// NuGet dependencies in bin/), cp -p, tar x and shutil.copy2 all do it, and
// the products used to be judged by mtime, so every such file was dropped:
// 1,599 of 2,002 bin/ files in 79 of 80 traced dotnet builds. mtime is the
// build's to set (utimensat); what the tracer saw the kernel write is not.

// mtimeKeepEnv makes this test binary, run as a tracee, act out one of the
// copy patterns below. mtimeKeepArgs holds its paths, separated by "|".
const (
	mtimeKeepEnv  = "COMMANDRUN_TEST_MTIME_KEEP"
	mtimeKeepArgs = "COMMANDRUN_TEST_MTIME_KEEP_ARGS"
)

func init() {
	if mode := os.Getenv(mtimeKeepEnv); mode != "" {
		os.Exit(mtimeKeepTracee(mode, strings.Split(os.Getenv(mtimeKeepArgs), "|")))
	}
}

// reuseTries bounds the tracee's tries to have an inode number handed back
// in the same birth tick.
const reuseTries = 4096

// old is a time well before any trace: a NuGet package's dll from 2021.
var mtimeKeepOld = time.Date(2021, 6, 7, 17, 47, 56, 0, time.UTC)

func mtimeKeepTracee(mode string, args []string) int {
	switch mode {
	case "msbuild-copy":
		// args: src1, dst1, src2, dst2, ... copied by one thread each, at once,
		// the way MSBuild's Copy task does it: open the destination O_RDWR|
		// O_CREAT, try a reflink, fall back to copy_file_range, then give it
		// the source's times and mode.
		var wg sync.WaitGroup
		fail := make(chan int, len(args))
		for i := 0; i+1 < len(args); i += 2 {
			wg.Add(1)
			go func(src, dst string) {
				defer wg.Done()
				runtime.LockOSThread()
				if rc := msbuildCopy(src, dst); rc != 0 {
					fail <- rc
				}
			}(args[i], args[i+1])
		}
		wg.Wait()
		close(fail)
		for rc := range fail {
			return rc
		}
		return 0
	case "replace-then-chmod":
		// args: out, input, how ("excl" or "write"). Make out (create it
		// O_EXCL, or write bytes to it), then rename input over it and chmod
		// it: out now holds the input, with the input's old mtime and a
		// ctime in the trace.
		flags := unix.O_WRONLY | unix.O_CREAT | unix.O_CLOEXEC
		if args[2] == "excl" {
			flags |= unix.O_EXCL
		}
		fd, err := unix.Open(args[0], flags, 0o644)
		if err != nil {
			return 2
		}
		if args[2] == "write" {
			if _, err := unix.Write(fd, []byte("the command's own output\n")); err != nil {
				return 3
			}
		}
		_ = unix.Close(fd)
		if err := unix.Rename(args[1], args[0]); err != nil {
			return 4
		}
		if err := unix.Chmod(args[0], 0o755); err != nil {
			return 5
		}
		return 0
	case "write-rename-chmod":
		// args: tmp, out. The build's own pattern (go build, cargo, gcc -o):
		// write a temporary, rename it into place, then set its mode and
		// times.
		if err := os.WriteFile(args[0], []byte("built output\n"), 0o644); err != nil {
			return 2
		}
		if err := unix.Rename(args[0], args[1]); err != nil {
			return 3
		}
		if err := unix.Chmod(args[1], 0o755); err != nil {
			return 4
		}
		ts := []unix.Timespec{unix.NsecToTimespec(mtimeKeepOld.UnixNano()), unix.NsecToTimespec(mtimeKeepOld.UnixNano())}
		if err := unix.UtimesNanoAt(unix.AT_FDCWD, args[1], ts, 0); err != nil {
			return 5
		}
		return 0
	case "write-unlink-recreate":
		// args: out. Write out, unlink it and make a file at the name
		// again at once, until the filesystem hands back the same inode
		// number (in the same tick of the clock that stamps birth times),
		// then give the new, unwritten file an old mtime. A kernel that
		// never reuses the number in one tick leaves the last file made
		// there instead: unwritten all the same, so the claim is the same.
		var a, b unix.Statx_t
		const mask = unix.STATX_INO | unix.STATX_BTIME
		for i := 0; i < reuseTries; i++ {
			if err := os.WriteFile(args[0], []byte("written\n"), 0o644); err != nil {
				return 2
			}
			if err := unix.Statx(unix.AT_FDCWD, args[0], 0, mask, &a); err != nil {
				return 3
			}
			if err := unix.Unlink(args[0]); err != nil {
				return 4
			}
			fd, err := unix.Open(args[0], unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
			if err != nil {
				return 5
			}
			_ = unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &b)
			_ = unix.Close(fd)
			if a.Ino == b.Ino && a.Btime == b.Btime || i == reuseTries-1 {
				ts := []unix.Timespec{unix.NsecToTimespec(mtimeKeepOld.UnixNano()), unix.NsecToTimespec(mtimeKeepOld.UnixNano())}
				if err := unix.UtimesNanoAt(unix.AT_FDCWD, args[0], ts, 0); err != nil {
					return 6
				}
				return 0
			}
			_ = unix.Unlink(args[0])
		}
		return 7 // unreachable: the last try returns
	case "unlink-during-write":
		// args: out. One thread holds out open and writes to it while
		// another unlinks it; the descriptor is then closed (the file is
		// freed only now) and a file is made at the name until it gets the
		// same inode number and birth tick (or the last try, as in
		// write-unlink-recreate), then given an old mtime.
		var a, b unix.Statx_t
		const mask = unix.STATX_INO | unix.STATX_BTIME
		for i := 0; i < reuseTries; i++ {
			fd, err := unix.Open(args[0], unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
			if err != nil {
				return 2
			}
			if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH, mask, &a); err != nil {
				return 3
			}
			done := make(chan struct{})
			go func() {
				runtime.LockOSThread()
				_ = unix.Unlink(args[0])
				close(done)
			}()
			<-done
			if _, err := unix.Write(fd, []byte("written\n")); err != nil {
				return 4
			}
			_ = unix.Close(fd)
			nfd, err := unix.Open(args[0], unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o644)
			if err != nil {
				return 5
			}
			_ = unix.Statx(nfd, "", unix.AT_EMPTY_PATH, mask, &b)
			_ = unix.Close(nfd)
			if a.Ino == b.Ino && a.Btime == b.Btime || i == reuseTries-1 {
				ts := []unix.Timespec{unix.NsecToTimespec(mtimeKeepOld.UnixNano()), unix.NsecToTimespec(mtimeKeepOld.UnixNano())}
				if err := unix.UtimesNanoAt(unix.AT_FDCWD, args[0], ts, 0); err != nil {
					return 6
				}
				return 0
			}
			_ = unix.Unlink(args[0])
		}
		return 7
	case "await-then-open":
		// args: path. Wait until something outside the trace has made the
		// file, then open it the way `touch` does (O_CREAT, no O_EXCL) and
		// write nothing.
		for i := 0; ; i++ {
			if _, err := os.Lstat(args[0]); err == nil {
				break
			}
			if i > 1000 {
				return 2
			}
			time.Sleep(10 * time.Millisecond)
		}
		fd, err := unix.Open(args[0], unix.O_WRONLY|unix.O_CREAT|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return 3
		}
		_ = unix.Close(fd)
		return 0
	case "write-then-backdate":
		// args: dst. A plain write, then utimensat to the past.
		fd, err := unix.Open(args[0], unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return 2
		}
		if _, err := unix.Write(fd, []byte("built during the trace\n")); err != nil {
			return 3
		}
		_ = unix.Close(fd)
		ts := []unix.Timespec{unix.NsecToTimespec(mtimeKeepOld.UnixNano()), unix.NsecToTimespec(mtimeKeepOld.UnixNano())}
		if err := unix.UtimesNanoAt(unix.AT_FDCWD, args[0], ts, 0); err != nil {
			return 4
		}
		return 0
	}
	return 1
}

func msbuildCopy(src, dst string) int {
	in, err := unix.Open(src, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 10
	}
	defer func() { _ = unix.Close(in) }()
	var st unix.Stat_t
	if err := unix.Fstat(in, &st); err != nil {
		return 11
	}
	out, err := unix.Open(dst, unix.O_RDWR|unix.O_CREAT|unix.O_CLOEXEC, 0o744)
	if err != nil {
		return 12
	}
	defer func() { _ = unix.Close(out) }()
	if err := unix.Ftruncate(out, 0); err != nil {
		return 13
	}
	_ = unix.IoctlFileClone(out, in) // EOPNOTSUPP on ext4 and overlayfs, as on the hosts that showed this
	for left := st.Size; left > 0; {
		n, err := unix.CopyFileRange(in, nil, out, nil, int(left), 0)
		if err != nil || n == 0 {
			return 14
		}
		left -= int64(n)
	}
	if err := futimens(out, []unix.Timespec{st.Atim, st.Mtim}); err != nil {
		return 15
	}
	if err := unix.Fchmod(out, 0o744); err != nil {
		return 16
	}
	return 0
}

// futimens is utimensat(fd, NULL, times, 0), what .NET's File.Copy calls.
func futimens(fd int, ts []unix.Timespec) error {
	_, _, e := unix.Syscall6(unix.SYS_UTIMENSAT, uintptr(fd), 0, uintptr(unsafe.Pointer(&ts[0])), 0, 0, 0)
	if e != 0 {
		return e
	}
	return nil
}

// oldInput writes a file outside the workspace with an old mtime, as a
// package cache holds it.
func oldInput(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mtimeKeepOld, mtimeKeepOld); err != nil {
		t.Fatal(err)
	}
	return p
}

// requireBirthTime skips where the filesystem under dir reports no birth
// time: there a file created without a write cannot be told from one only
// opened.
func requireBirthTime(t *testing.T, dir string) {
	t.Helper()
	var stx unix.Statx_t
	if err := unix.Statx(unix.AT_FDCWD, dir, 0, unix.STATX_BTIME, &stx); err != nil || stx.Mask&unix.STATX_BTIME == 0 {
		t.Skip("no birth time on this filesystem")
	}
}

// checkWrittenStanding holds a product the trace saw written to the standing
// its filesystem allows: proven where the filesystem keeps inode generations,
// and otherwise unproven and bound by birth time (GapProductsBirthBound).
func checkWrittenStanding(t *testing.T, rc *CommandRun, p string) {
	t.Helper()
	unproven := slices.Contains(rc.productsUnproven, p)
	if _, err := inodeGeneration(p); err == nil {
		if unproven {
			// The reason names which binding failed, so a flake under ring
			// load (#20501) carries its cause instead of needing a repro.
			t.Errorf("%s, which the trace saw written on a filesystem with generations, is named unproven (%s)", p, rc.productsUnprovenReason[p])
		}
		return
	}
	if !unproven || len(rc.productsBirthBound) == 0 {
		t.Errorf("%s was written on a filesystem without generations: want it unproven and birth-bound (unproven %v, reason %q, birth-bound %v)", p, unproven, rc.productsUnprovenReason[p], rc.productsBirthBound)
	}
}

// requireIncarnation skips where the filesystem under dir reports neither an
// inode generation nor a birth time: there no write can be bound to the file
// it reached, and an output with an old mtime is not a product.
func requireIncarnation(t *testing.T, dir string) {
	t.Helper()
	probe := filepath.Join(dir, ".incarnation-probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(probe) }()
	if _, err := inodeGeneration(probe); err == nil {
		return
	}
	if _, ok := fileBirth(probe); ok {
		return
	}
	t.Skip("the filesystem reports neither an inode generation nor a birth time")
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// Every file a traced command wrote is a product, whatever mtime it was left
// with, and each pattern here ends with the copy's mtime before the trace.
func TestPtraceWrittenFileWithBackdatedMtimeIsAProduct(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		// run sets up the workspace and returns the command and the files it
		// must leave as products.
		run func(t *testing.T, pkgs, work string) (argv []string, want []string)
	}{
		{"msbuild copy: O_RDWR|O_CREAT, copy_file_range, futimens, 8 threads", func(t *testing.T, pkgs, work string) ([]string, []string) {
			var args, want []string
			for i := 0; i < 8; i++ {
				src := oldInput(t, pkgs, "Dep"+string(rune('A'+i))+".dll", strings.Repeat("MZ dependency ", 2000+i))
				dst := filepath.Join(work, filepath.Base(src))
				args = append(args, src, dst)
				want = append(want, dst)
			}
			t.Setenv(mtimeKeepEnv, "msbuild-copy")
			t.Setenv(mtimeKeepArgs, strings.Join(args, "|"))
			return []string{self}, want
		}},
		{"plain write then utimensat to the past", func(t *testing.T, _, work string) ([]string, []string) {
			dst := filepath.Join(work, "stamped.bin")
			t.Setenv(mtimeKeepEnv, "write-then-backdate")
			t.Setenv(mtimeKeepArgs, dst)
			return []string{self}, []string{dst}
		}},
		// The creator is /bin/sh, not this Go test binary. The binary is
		// linked with cgo, and each thread the runtime starts makes glibc
		// open and close /sys/devices/system/cpu/online (get_nprocs). If
		// that close is in flight when the O_EXCL open is handed the number
		// it freed, the tracer cannot tell whose file the number names and
		// rightly names the product unproven; with no write to name it
		// again, the case failed on loaded rings (#18820). A held lingering
		// close on a sibling thread reproduces it every time. A
		// single-threaded shell shares its descriptor table with no one.
		// noclobber (set -C) makes > an O_WRONLY|O_CREAT|O_EXCL open in dash
		// and bash, and it fails if the file is already there.
		{"an empty file created with O_EXCL and never written", func(t *testing.T, _, work string) ([]string, []string) {
			dst := filepath.Join(work, "app.csproj.Up2Date")
			return []string{"/bin/sh", "-c", `set -C && : > "$1"`, "sh", dst}, []string{dst}
		}},
		{"cp -p", func(t *testing.T, pkgs, work string) ([]string, []string) {
			cp, err := exec.LookPath("cp")
			if err != nil {
				t.Skip("no cp")
			}
			src := oldInput(t, pkgs, "lib.so", strings.Repeat("ELF ", 5000))
			dst := filepath.Join(work, "lib.so")
			return []string{cp, "-p", src, dst}, []string{dst}
		}},
		{"tar x of members with old mtimes", func(t *testing.T, pkgs, work string) ([]string, []string) {
			tarBin, err := exec.LookPath("tar")
			if err != nil {
				t.Skip("no tar")
			}
			var buf bytes.Buffer
			tw := tar.NewWriter(&buf)
			var want []string
			for _, n := range []string{"a.jar", "b.jar"} {
				body := []byte(strings.Repeat(n, 3000))
				if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(body)), ModTime: mtimeKeepOld, Typeflag: tar.TypeReg}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write(body); err != nil {
					t.Fatal(err)
				}
				want = append(want, filepath.Join(work, n))
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			archive := filepath.Join(pkgs, "deps.tar")
			if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			return []string{tarBin, "-xf", archive, "-C", work}, want
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pkgs, work := realDir(t), realDir(t)
			requireIncarnation(t, work)
			argv, want := tc.run(t, pkgs, work)
			rc, err := runAutoTraced(t, work, argv)
			if err != nil {
				t.Fatalf("traced run: %v", err)
			}
			out := rc.TraceOutputs()
			for _, p := range want {
				info, err := os.Stat(p)
				if err != nil {
					t.Fatalf("the command did not leave %s: %v", p, err)
				}
				if info.Size() > 0 && !info.ModTime().Before(rc.traceStartTime) {
					t.Fatalf("%s has mtime %v, not before the trace start %v: the case does not test a kept mtime", p, info.ModTime(), rc.traceStartTime)
				}
				if _, ok := out[p]; !ok {
					t.Errorf("%s was written during the trace (mtime kept at %v) but is not a product", p, info.ModTime())
					dumpNameEvents(t, rc)
				}
			}
			// The copies were created by the command: what it found there was
			// nothing, so none of them is a material.
			in := rc.TraceInputs()
			for _, p := range want {
				if e, ok := in[p]; ok {
					t.Errorf("%s, which the command created, is a material (%v)", p, e)
				}
				checkWrittenStanding(t, rc, p)
			}
		})
	}
}

// The other direction: a file the command only read is never a product,
// whatever its mtime says and however it was opened, and stays a material.
//
// The reader is /bin/sh and coreutils, not this Go test binary. The binary is
// linked with cgo, and each thread the runtime starts makes glibc set up a
// malloc arena, which opens and closes /sys/devices/system/cpu/online on that
// thread (get_nprocs). Its close frees the descriptor number the read's open
// is handed next; while that close is in flight the tracer cannot tell whose
// file the number names, so it records no name for the open (openName, a
// churned descriptor) and the file is no material. That is the tracer being
// right about a race the test made: it failed the "not a material" check
// once on a loaded ring (2026-11-21), and every time with a sibling held in a
// lingering close. A single-threaded shell has no sibling sharing its
// descriptor table, so its opens are never churned.
func TestPtraceReadOnlyFileIsNotAProductWhateverItsMtime(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	// 2030-01-01T00:00:00Z, a time after any trace.
	const ahead = "@1893456000"
	future := time.Now().Add(time.Hour)
	for _, tc := range []struct {
		name   string
		script string // run as sh -c script sh path; none writes a byte
		mtime  time.Time
		meta   bool // it changes the file's metadata during the build
	}{
		{"O_RDONLY, mtime set into the future before the build", `read -r l < "$1"`, future, false},
		// <> opens O_RDWR|O_CREAT; the file exists and holds bytes, so the
		// O_CREAT makes nothing and the open is an O_RDWR one that only reads.
		{"O_RDWR opened and only read, old mtime", `read -r l <> "$1"`, mtimeKeepOld, false},
		{"O_RDWR opened and only read, mtime set into the future before the build", `read -r l <> "$1"`, future, false},
		// The build changes only metadata, so ctime moves into the trace:
		// ctime says the inode changed, not that a byte did.
		{"read, then touch -d 2030 during the build (open for write, futimens)", `read -r l < "$1" && touch -d ` + ahead + ` "$1"`, mtimeKeepOld, true},
		{"read, then chmod and utimensat to 2030 during the build", `read -r l < "$1" && chmod 755 "$1" && touch -h -d ` + ahead + ` "$1"`, mtimeKeepOld, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			work := realDir(t)
			p := filepath.Join(work, "settings.db")
			if err := os.WriteFile(p, []byte("input the build reads\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, tc.mtime, tc.mtime); err != nil {
				t.Fatal(err)
			}
			rc, err := runAutoTraced(t, work, []string{"/bin/sh", "-c", tc.script, "sh", p})
			if err != nil {
				t.Fatalf("traced run: %v", err)
			}
			if tc.meta {
				info, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if info.ModTime().UTC().Year() != 2030 {
					t.Fatalf("the build left %s's mtime at %v, not in 2030: the case does not test a metadata change", p, info.ModTime())
				}
			}
			e, ok := rc.TraceOutputs()[p]
			switch {
			case ok && !tc.meta:
				t.Errorf("%s was only read but is a product (%v)", p, e)
			case ok && !slices.Contains(rc.productsUnproven, p):
				// Its ctime and mtime are in the trace, as a write's would
				// be; only the missing write tells it apart, so it may
				// stand only as a product named unproven.
				t.Errorf("%s was only read and touched, but is a product not named unproven (%v)", p, e)
			}
			if _, ok := rc.TraceInputs()[p]; !ok {
				t.Errorf("%s was read but is not a material", p)
				dumpNameEvents(t, rc)
			}
		})
	}
}

// An open with O_CREAT and no O_EXCL does not show that it made the file: a
// process outside the trace (a build server, a daemon) can have made it a
// moment before, during the trace, so its birth time is in the trace too.
// The traced open that only opened it and wrote nothing proves nothing, and
// the file may be a product only if it is named unproven.
func TestPtraceCreatOpenOfAFileMadeOutsideTheTraceIsNotProven(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	work := realDir(t)
	requireBirthTime(t, work)
	p := filepath.Join(work, "external.out")
	t.Setenv(mtimeKeepEnv, "await-then-open")
	t.Setenv(mtimeKeepArgs, p)
	done := make(chan struct{})
	go func() {
		defer close(done)
		// This process is the tracer, so this write is outside the trace.
		time.Sleep(300 * time.Millisecond)
		_ = os.WriteFile(p, nil, 0o644)
	}()
	rc, err := runAutoTraced(t, work, []string{self})
	<-done
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if _, ok := rc.TraceOutputs()[p]; ok && !slices.Contains(rc.productsUnproven, p) {
		t.Fatalf("a file made outside the trace and only opened O_CREAT inside it is a proven product")
	}
}

// Evidence about a name is not evidence about the file that holds the name at
// exit. The command makes out (O_EXCL, or bytes written), then renames an
// input it never wrote over it and chmods it: out now holds the input, with
// its old mtime and a ctime in the trace. The write was to a file that is
// gone; only the identity of the written file can say so.
func TestPtraceNameOfAWrittenFileDoesNotVouchForTheFileRenamedOverIt(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, how := range []string{"excl", "write"} {
		t.Run(how, func(t *testing.T) {
			work := realDir(t)
			input := oldInput(t, work, "vendored.so", "an input the command never wrote")
			out := filepath.Join(work, "out.so")
			t.Setenv(mtimeKeepEnv, "replace-then-chmod")
			t.Setenv(mtimeKeepArgs, out+"|"+input+"|"+how)
			rc, err := runAutoTraced(t, work, []string{self})
			if err != nil {
				t.Fatalf("traced run: %v", err)
			}
			if _, ok := rc.TraceOutputs()[out]; ok && !slices.Contains(rc.productsUnproven, out) {
				t.Fatalf("the input renamed over a written name is a proven product")
			}
		})
	}
}

// The other side: the file written under a temporary name and renamed into
// place is the same file at the end, so it is proven, whatever mode and
// times it was given after.
func TestPtraceWrittenFileRenamedIntoPlaceIsProven(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	work := realDir(t)
	requireIncarnation(t, work)
	tmp, out := filepath.Join(work, "out.so.tmp"), filepath.Join(work, "out.so")
	t.Setenv(mtimeKeepEnv, "write-rename-chmod")
	t.Setenv(mtimeKeepArgs, tmp+"|"+out)
	rc, err := runAutoTraced(t, work, []string{self})
	if err != nil {
		t.Fatalf("traced run: %v", err)
	}
	if _, ok := rc.TraceOutputs()[out]; !ok {
		t.Fatalf("the written file renamed into place is not a product")
	}
	checkWrittenStanding(t, rc, out)
}

// A file written, unlinked and made again at once can come back with the same
// inode number and, within one tick of the coarse clock, the same birth time.
// Where the filesystem keeps no generation, that is all the identity there
// is, so a file whose slot the trace saw freed (unlinked, or replaced by a
// rename) is no longer proven by a write before the free.
func TestPtraceWrittenSlotFreedAndReusedIsNotProven(t *testing.T) {
	forceEBPFUnavailable(t)
	t.Setenv(EnvVarTraceMode, "")
	t.Setenv(EnvVarFanotify, "off")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// write-unlink-recreate frees the slot after the write; in
	// unlink-during-write the unlink comes first and the free takes effect
	// at the close, after the write.
	for _, mode := range []string{"write-unlink-recreate", "unlink-during-write"} {
		t.Run(mode, func(t *testing.T) {
			work := realDir(t)
			out := filepath.Join(work, "out.so")
			t.Setenv(mtimeKeepEnv, mode)
			t.Setenv(mtimeKeepArgs, out)
			rc, err := runAutoTraced(t, work, []string{self})
			if err != nil {
				t.Fatalf("traced run: %v", err)
			}
			if _, ok := rc.TraceOutputs()[out]; ok && !slices.Contains(rc.productsUnproven, out) {
				t.Fatalf("a file made at the name after the written file was freed is a proven product")
			}
		})
	}
}

// dumpNameEvents logs the tracer's name events and counters, which say why
// a write the command made reached no record.
func dumpNameEvents(t *testing.T, rc *CommandRun) {
	t.Helper()
	t.Logf("name races %d, names unproven %d", rc.ptraceNameRaces, rc.ptraceNamesUnproven)
	for i := range rc.Processes {
		for _, ev := range rc.Processes[i].SyscallEvents {
			if ev.Detail != "" {
				t.Logf("pid %d %s: %s", rc.Processes[i].ProcessID, ev.Syscall, ev.Detail)
			}
		}
		if fo := rc.Processes[i].FileOps; fo != nil {
			for _, w := range fo.Writes {
				t.Logf("pid %d write %s %d bytes", rc.Processes[i].ProcessID, w.Path, w.Bytes)
			}
		}
	}
}
