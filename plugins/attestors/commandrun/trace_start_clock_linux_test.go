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
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// orderingKernel is the running kernel's release, for the log line that tells a
// matrix reader which kernel produced the numbers.
func orderingKernel() string {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "unknown"
	}
	return unix.ByteSliceToString(u.Release[:])
}

// The whole fix rests on one ordering: a CLOCK_REALTIME_COARSE reading taken
// before the command starts is not later than the mtime of any file the
// command writes afterwards, whichever clock the filesystem stamps from. Before
// Linux 6.13 that is the coarse clock itself, which only moves forward. From
// 6.13 a file somebody has queried since its last change is stamped from the
// fine clock (multigrain timestamps), which is never behind the coarse one.
// The test asserts it on every kernel the matrix boots, on the root filesystem
// and, where there is one, a tmpfs.

func orderingDirs(t *testing.T) map[string]string {
	t.Helper()
	dirs := map[string]string{"tempdir": t.TempDir()}
	if st, err := os.Stat("/dev/shm"); err == nil && st.IsDir() {
		if d, err := os.MkdirTemp("/dev/shm", "coarse-order-"); err == nil {
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			dirs["tmpfs"] = d
		}
	}
	return dirs
}

func TestCoarseReadingIsNotLaterThanTheFineClock(t *testing.T) {
	for i := 0; i < 5000; i++ {
		c := coarseNow()
		if c.IsZero() {
			t.Fatal("CLOCK_REALTIME_COARSE could not be read on a Linux host")
		}
		if now := time.Now(); c.After(now) {
			t.Fatalf("a coarse reading (%s) is later than the fine clock read after it (%s)", c.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
		}
	}
}

func TestCoarseReadingBeforeAWriteIsNotLaterThanTheFilesMtime(t *testing.T) {
	const n = 3000
	for name, dir := range orderingDirs(t) {
		t.Run(name, func(t *testing.T) {
			var fineBehind int // how often time.Now() read just before a write was LATER than the mtime
			for i := 0; i < n; i++ {
				// A new file.
				p := filepath.Join(dir, "new"+strconv.Itoa(i))
				c, fine := coarseNow(), time.Now()
				if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
					t.Fatal(err)
				}
				st, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if st.ModTime().Before(c) {
					t.Fatalf("new file: mtime %s is before the coarse reading %s taken before the write", st.ModTime().Format(time.RFC3339Nano), c.Format(time.RFC3339Nano))
				}
				if st.ModTime().Before(fine) {
					fineBehind++
				}

				// A rewrite of a file somebody has just stat'ed: on 6.13 and later
				// this is the case that takes a fine-grained stamp.
				if _, err := os.Stat(p); err != nil {
					t.Fatal(err)
				}
				c = coarseNow()
				if err := os.WriteFile(p, []byte("yy"), 0o644); err != nil {
					t.Fatal(err)
				}
				st, err = os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if st.ModTime().Before(c) {
					t.Fatalf("rewrite after a stat: mtime %s is before the coarse reading %s taken before the write", st.ModTime().Format(time.RFC3339Nano), c.Format(time.RFC3339Nano))
				}
			}
			// The reason the fine clock cannot be the floor, logged per kernel.
			t.Logf("ORDERDIAG kernel=%s dir=%s writes=%d fine-reading-later-than-mtime=%d (%.1f%%)", orderingKernel(), name, n, fineBehind, 100*float64(fineBehind)/float64(n))
		})
	}
}

// The same through a real child, since that is what the command is: a reading
// taken before the fork is not later than the mtime of what the child writes.
func TestCoarseReadingBeforeAChildWritesIsNotLaterThanTheFilesMtime(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for name, dir := range orderingDirs(t) {
		t.Run(name, func(t *testing.T) {
			for i := 0; i < 150; i++ {
				p := filepath.Join(dir, "child"+strconv.Itoa(i))
				c := coarseNow()
				if out, err := exec.Command(sh, "-c", `echo built > "$1"`, "sh", p).CombinedOutput(); err != nil {
					t.Fatalf("child: %v: %s", err, out)
				}
				st, err := os.Stat(p)
				if err != nil {
					t.Fatal(err)
				}
				if st.ModTime().Before(c) {
					t.Fatalf("child write %d: mtime %s is before the coarse reading %s taken before the fork", i, st.ModTime().Format(time.RFC3339Nano), c.Format(time.RFC3339Nano))
				}
			}
		})
	}
}
