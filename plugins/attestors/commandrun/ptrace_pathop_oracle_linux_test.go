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

// #13423, the name contract for a ptrace rename or unlink
// (docs/design/planned/trace-file-op-name-contract.md), checked against the
// kernel's own account: an inotify watch on the directory reports every
// rename (IN_MOVED_FROM/IN_MOVED_TO, paired by cookie) and delete the kernel
// performed there. Every call the kernel performed is recorded, and every
// record is counted in path-name-unproven: ptrace cannot prove a rename's or
// unlink's name, so a record that is not one of the kernel's operations is
// always covered by the count.

package commandrun

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// kernelPathOps is what an inotify watch on one directory saw.
type kernelPathOps struct {
	renames map[[2]string]int // (from, to) base names
	deletes map[string]int
}

// watchPathOps starts an inotify watch on dir; read collects what it saw.
func watchPathOps(t *testing.T, dir string) (read func() kernelPathOps) {
	t.Helper()
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Skipf("no inotify here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Close(fd) })
	if _, err := unix.InotifyAddWatch(fd, dir, unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_DELETE|unix.IN_Q_OVERFLOW); err != nil {
		t.Fatal(err)
	}
	return func() kernelPathOps {
		k := kernelPathOps{renames: map[[2]string]int{}, deletes: map[string]int{}}
		from := map[uint32]string{}
		buf := make([]byte, 1<<20)
		for {
			n, err := unix.Read(fd, buf)
			if n <= 0 || err != nil {
				break
			}
			for off := 0; off+unix.SizeofInotifyEvent <= n; {
				ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off])) //nolint:gosec // the kernel's inotify record layout
				name := string(bytes.TrimRight(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+int(ev.Len)], "\x00"))
				off += unix.SizeofInotifyEvent + int(ev.Len)
				switch {
				case ev.Mask&unix.IN_Q_OVERFLOW != 0:
					t.Fatal("the inotify queue overflowed: the oracle is incomplete")
				case ev.Mask&unix.IN_MOVED_FROM != 0:
					from[ev.Cookie] = name
				case ev.Mask&unix.IN_MOVED_TO != 0:
					k.renames[[2]string{from[ev.Cookie], name}]++
				case ev.Mask&unix.IN_DELETE != 0:
					k.deletes[name]++
				}
			}
		}
		return k
	}
}

// recordedPathOps is what the trace recorded inside dir.
func recordedPathOps(rc *CommandRun, dir string) kernelPathOps {
	real, _ := filepath.EvalSymlinks(dir)
	in := func(p string) (string, bool) {
		for _, d := range []string{dir, real} {
			if filepath.Dir(p) == d {
				return filepath.Base(p), true
			}
		}
		return "", false
	}
	r := kernelPathOps{renames: map[[2]string]int{}, deletes: map[string]int{}}
	for i := range rc.Processes {
		fo := rc.Processes[i].FileOps
		if fo == nil {
			continue
		}
		for _, x := range fo.Renames {
			a, ok1 := in(x.OldPath)
			b, ok2 := in(x.NewPath)
			if ok1 && ok2 {
				r.renames[[2]string{a, b}]++
			}
		}
		for _, x := range fo.Deletes {
			if a, ok := in(x.Path); ok {
				r.deletes[a]++
			}
		}
	}
	return r
}

// tracee names the tracees here create, rename and delete; anything else in
// the directory (cilock runs the command there and may keep its own scratch
// files in it) is not the tracee's and is left out of both sides.
var traceeNames = regexp.MustCompile(`^(src_\d{4}|dst_\d{4}_[AB]|u\d{4}_[AB]|[sdt]\d\d)$`)

func onlyTracees(k kernelPathOps) kernelPathOps {
	out := kernelPathOps{renames: map[[2]string]int{}, deletes: map[string]int{}}
	for r, c := range k.renames {
		if traceeNames.MatchString(r[0]) && traceeNames.MatchString(r[1]) {
			out.renames[r] = c
		}
	}
	for d, c := range k.deletes {
		if traceeNames.MatchString(d) {
			out.deletes[d] = c
		}
	}
	return out
}

// judgePathOps applies the contract: nothing performed goes unrecorded, and
// every record is counted in path-name-unproven. solo: nothing raced the
// tracee, so every record must also be the kernel's.
func judgePathOps(t *testing.T, rc *CommandRun, kernel, rec kernelPathOps, solo bool) {
	t.Helper()
	kernel, rec = onlyTracees(kernel), onlyTracees(rec)
	count := func(m map[[2]string]int) (n int) {
		for _, c := range m {
			n += c
		}
		return n
	}
	countD := func(m map[string]int) (n int) {
		for _, c := range m {
			n += c
		}
		return n
	}
	if got, want := count(rec.renames), count(kernel.renames); got != want {
		t.Errorf("%d renames recorded, the kernel performed %d: a performed rename went unrecorded or one was invented", got, want)
	}
	if got, want := countD(rec.deletes), countD(kernel.deletes); got != want {
		t.Errorf("%d deletes recorded, the kernel performed %d", got, want)
	}
	wrongR, wrongD := 0, 0
	for k, c := range rec.renames {
		if kc := kernel.renames[k]; c > kc {
			wrongR += c - kc
		}
	}
	for k, c := range rec.deletes {
		if kc := kernel.deletes[k]; c > kc {
			wrongD += c - kc
		}
	}
	wrong := wrongR + wrongD
	gap, has := pnrCoverageHas(rc, GapPathNameUnproven)
	if records := uint64(count(rec.renames) + countD(rec.deletes)); !has || gap.Count < records { //nolint:gosec // small counts
		t.Errorf("%d rename/unlink records, but path-name-unproven counts %+v (present=%v): every one is unproven", records, gap, has)
	}
	if solo && wrong != 0 {
		t.Errorf("a single-threaded tracee nothing raced: %d records are not the kernel's", wrong)
	}
	if rc.Summary.Coverage.Complete {
		t.Error("rename/unlink names signed under complete coverage")
	}
	t.Logf("%d of %d renames and %d of %d deletes recorded under a name that is not the kernel's, all counted unproven",
		wrongR, count(rec.renames), wrongD, countD(rec.deletes))
}

func TestPtracePathOpsNeverSignAnOpTheKernelDidNotDo(t *testing.T) {
	t.Run("threads racing the rename argument", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < pnrN; i++ {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("src_%04d", i)), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		read := watchPathOps(t, dir)
		rc := pnrSetup(t, pnrRenameEnv, dir)
		judgePathOps(t, rc, read(), recordedPathOps(rc, dir), false)
	})
	t.Run("threads racing the unlink argument", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i < pnrN; i++ {
			for _, s := range []string{"A", "B"} {
				if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("u%04d_%s", i, s)), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		read := watchPathOps(t, dir)
		rc := pnrSetup(t, pnrUnlinkEnv, dir)
		judgePathOps(t, rc, read(), recordedPathOps(rc, dir), false)
	})
	t.Run("a single-threaded mv and rm", func(t *testing.T) {
		dir := t.TempDir()
		var script strings.Builder
		for i := 0; i < 50; i++ {
			for _, f := range []string{fmt.Sprintf("s%02d", i), fmt.Sprintf("d%02d", i)} {
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			fmt.Fprintf(&script, "mv s%02d t%02d && rm d%02d && ", i, i, i)
		}
		script.WriteString("true")
		read := watchPathOps(t, dir)
		forceEBPFUnavailable(t)
		t.Setenv(EnvVarTraceMode, traceModeNamePtrace)
		t.Setenv(EnvVarFanotify, "off")
		rc, err := runAutoTraced(t, dir, []string{"/bin/sh", "-c", script.String()})
		if err != nil {
			t.Fatalf("traced run: %v", err)
		}
		judgePathOps(t, rc, read(), recordedPathOps(rc, dir), true)
	})
}
