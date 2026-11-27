// jade:ring merge-queue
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

package ebpf

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// The creation race, classified by who raced it. The harness lands a racer's
// open for write inside a creation's window in two ways (born_race_helper_linux_test.go):
// in parallel, a racer spinning on the name from another CPU, and pinned, the
// racer asleep on the directory's inotify at a higher real-time priority on
// the creator's own CPU, which the create wakes and runs before the creator's
// open goes on. The pinned way needs one CPU only and no luck; the parallel way
// needs two. Neither is a timing assumption of the tracer: the tracer reads no
// clock, and a run that raced nothing proved nothing and fails.
//
// What the ledger answers is read after the tree is dead, exactly as a trace
// reads it, and every raced birth is checked against what the racers held at
// the end of its birth (a racer that holds a descriptor after the creator's
// open has returned noted itself, before or after the birth, whichever the
// schedule was).

// raceNames is the births one run makes.
const raceNames = 1500

type raceMode int

const (
	raceParallel raceMode = iota
	racePinned
)

func (m raceMode) String() string {
	if m == racePinned {
		return "pinned"
	}
	return "parallel"
}

// raceBirth is one created name and whether each racer held a descriptor of it
// once the creator's open had returned.
type raceBirth struct {
	path string
	held []bool
}

func (h *bornReuseHelper) send(t *testing.T, args ...string) {
	t.Helper()
	if _, err := fmt.Fprintln(h.in, strings.Join(args, " ")); err != nil {
		t.Fatal(err)
	}
}

func (h *bornReuseHelper) recv(t *testing.T) string {
	t.Helper()
	line, err := h.out.ReadString('\n')
	if err != nil {
		t.Fatalf("helper: %v", err)
	}
	return strings.TrimSpace(line)
}

// raceCPU is a CPU this process may run on.
func raceCPU(t *testing.T) int {
	t.Helper()
	var set unix.CPUSet
	if err := unix.SchedGetaffinity(0, &set); err != nil {
		t.Fatalf("sched_getaffinity: %v", err)
	}
	for i := 0; i < 1024; i++ {
		if set.IsSet(i) {
			return i
		}
	}
	t.Fatal("no CPU in the affinity set")
	return 0
}

// raceBirths creates n names in a fresh directory of dir with the racers
// racing each creation, in mode. A racer's priority is its index: each runs
// ahead of the creator.
func raceBirths(t *testing.T, dir, tag string, mode raceMode, creator *bornReuseHelper, racers []*bornReuseHelper, n int) []raceBirth {
	t.Helper()
	d := filepath.Join(dir, tag)
	if err := os.Mkdir(d, 0o777); err != nil && !errors.Is(err, fs.ErrExist) {
		t.Fatal(err)
	}
	births := make([]raceBirth, 0, n)
	cpu := strconv.Itoa(raceCPU(t))
	switch mode {
	case raceParallel:
		var set unix.CPUSet
		if err := unix.SchedGetaffinity(0, &set); err != nil {
			t.Fatalf("sched_getaffinity: %v", err)
		}
		if set.Count() < 2 {
			t.Skip("the parallel way needs two CPUs to race on; the pinned way covers one")
		}
	case racePinned:
		// Without real-time priority the racer is woken but not run first, and the
		// run would race less: a limit of this host, not a tracer regression.
		if got := creator.ask(t, "rtcheck"); got != "ok" {
			t.Skipf("no SCHED_FIFO on this host (%s): the pinned way needs the racer to run ahead of the creator", got)
		}
	}
	if mode == racePinned {
		for _, r := range racers {
			r.do(t, "watch", d)
		}
		// The test's own thread shares the CPU: the racers' wakeups preempt it,
		// so each is asleep on the watch before the creator is asked.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		var orig, set unix.CPUSet
		if err := unix.SchedGetaffinity(0, &orig); err != nil {
			t.Fatalf("sched_getaffinity: %v", err)
		}
		defer func() { _ = unix.SchedSetaffinity(0, &orig) }()
		set.Set(raceCPU(t))
		if err := unix.SchedSetaffinity(0, &set); err != nil {
			t.Fatalf("pinning the test thread: %v", err)
		}
	}
	for i := 0; i < n; i++ {
		name := strconv.Itoa(i)
		p := filepath.Join(d, name)
		b := raceBirth{path: p, held: make([]bool, len(racers))}
		switch mode {
		case raceParallel:
			for _, r := range racers {
				r.do(t, "holdspin", p)
			}
			creator.do(t, "createempty", p)
			for j, r := range racers {
				b.held[j] = r.ask(t, "stophold") == "ok held"
			}
		case racePinned:
			for j, r := range racers {
				r.send(t, "on", cpu, strconv.Itoa(10+j), "armwait", name)
				if got := r.recv(t); got != "armed" {
					t.Fatalf("racer %d: %q, want armed", j, got)
				}
			}
			if got := creator.ask(t, "on", cpu, "0", "createempty", p); got != "ok" {
				t.Fatalf("creating %s: %s", p, got)
			}
			for j, r := range racers {
				if got := r.recv(t); got != "ok" {
					t.Fatalf("racer %d never opened %s: %s", j, p, got)
				}
				b.held[j] = r.ask(t, "release") == "ok held"
			}
		}
		births = append(births, b)
	}
	return births
}

// raceVerdicts reads the ledger's events and returns each birth's verdict ("" when
// it did not race), after checking the ledger was healthy and every race has
// its event.
func raceVerdicts(t *testing.T, c *Consumer, births []raceBirth) (verdicts []string, raced int) {
	t.Helper()
	verdicts, raced, _ = raceVerdictsAt(t, c, births)
	return verdicts, raced
}

// raceVerdictsAt is raceVerdicts with the WritersCapture the events were read
// under: a touch hook that missed a run during the births turns every verdict
// unknown, so what a test expects comes from this capture, not an earlier one.
func raceVerdictsAt(t *testing.T, c *Consumer, births []raceBirth) (verdicts []string, raced int, w WritersCapture) {
	t.Helper()
	w = c.WritersCapture()
	if w.Mode != WritersModeBornLedger {
		t.Fatalf("the born ledger switched off during the test: %s", w.Reason)
	}
	if !w.PreCounted || !w.StackedCounted {
		t.Fatal("the loaded object does not count refused notes and stacked opens")
	}
	ev, ok := c.RaceEvents(w)
	if !ok {
		t.Fatalf("the race events were not observed (%d raceTaints)", w.RaceTaint)
	}
	if uint64(len(ev)) != w.RaceTaint {
		t.Fatalf("%d race events for %d raceTaints: an event is missing", len(ev), w.RaceTaint)
	}
	byInode := map[[2]uint64]string{}
	for _, e := range ev {
		byInode[[2]uint64{e.Dev, e.Ino}] = e.Racers
	}
	verdicts = make([]string, len(births))
	for i, b := range births {
		var st unix.Stat_t
		if err := unix.Stat(b.path, &st); err != nil {
			t.Fatal(err)
		}
		verdicts[i] = byInode[[2]uint64{uint64(st.Dev), st.Ino}]
		if verdicts[i] != "" {
			raced++
		}
	}
	if raced != len(ev) {
		t.Fatalf("%d births matched an event, the ledger has %d: a raced birth is not one of the test's names", raced, len(ev))
	}
	return verdicts, raced, w
}

// touchHookKernels are the kernel releases (prefixes of uname -r, the matrix
// cells' Kernel field) on which the touch hooks are known to attach. There the
// race tests ASSERT the hooks are observed, and so produce build verdicts: red
// if missing, so a matrix that is all fail-closed cannot look green while the
// feature never runs. Every other kernel takes the fail-closed pass. Add a
// release here only once a matrix run shows it attaching.
var touchHookKernels = []string{"6.8."}

func kernelMustObserveTouchHooks(t *testing.T) bool {
	t.Helper()
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		t.Fatalf("uname: %v", err)
	}
	rel := unix.ByteSliceToString(u.Release[:])
	for _, p := range touchHookKernels {
		if strings.HasPrefix(rel, p) {
			return true
		}
	}
	return false
}

// touchObserved says whether the touch hooks run on every call on this kernel.
// When they cannot (a kernel whose do_dentry_open cannot be hooked), a race is
// unknown by design: fail closed, not a failure. The tests that need the hooks
// then check the fail-closed claim instead (no race is called build) and say so
// in their log, so the matrix shows a green cell that names the reason, and a
// kernel that should hook and does not is told apart by that line.
func touchObserved(t *testing.T, c *Consumer) bool {
	t.Helper()
	w := c.WritersCapture()
	if !w.TouchObserved && kernelMustObserveTouchHooks(t) {
		t.Fatalf("the touch hooks are not observed on this kernel, where they are known to attach (touchHookKernels): %s", w.TouchWhy)
	}
	if !w.TouchObserved {
		t.Logf("FAIL-CLOSED: the touch hooks are not observed on this kernel (%s): every race is unknown, and this test checks that none is called build", w.TouchWhy)
	}
	return w.TouchObserved
}

// A creation raced by another build task is classified build, in whichever
// way the racer is landed.
func TestBornLedger_ARaceWithABuildTaskIsClassifiedBuild(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	for _, mode := range []raceMode{racePinned, raceParallel} {
		t.Run(mode.String(), func(t *testing.T) {
			dir, c, _, build, _ := startBornReuse(t)
			racer := startBornReuseHelper(t, "build")
			touchObserved(t, c)
			births := raceBirths(t, dir, "build", mode, build, []*bornReuseHelper{racer}, raceNames)
			verdicts, raced, w := raceVerdictsAt(t, c, births)
			if raced == 0 {
				t.Fatalf("no creation raced in %d births: the run proved nothing", raceNames)
			}
			for i, v := range verdicts {
				want := RacersBuild
				if raceNotesLost(w) {
					want = RacersUnknown
				}
				if v != "" && v != want {
					t.Errorf("%s raced by a build task only was classified %q, want %s", births[i].path, v, want)
				}
			}
			if raceNotesLost(w) {
				t.Logf("FAIL-CLOSED %s: %d of %d births raced, every verdict unknown (the notes were lost: touch observed %v, stacked %d)", mode, raced, raceNames, w.TouchObserved, w.StackedTouch)
			} else {
				t.Logf("%s: %d of %d births raced, all classified build", mode, raced, raceNames)
			}
		})
	}
}

// The attacker-shaped case: a process outside the build races the creation.
// Every raced birth is the outsider's, so none may be classified build.
func TestBornLedger_ARaceWithAnOutsiderIsClassifiedOutside(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	for _, mode := range []raceMode{racePinned, raceParallel} {
		t.Run(mode.String(), func(t *testing.T) {
			dir, c, _, build, outsider := startBornReuse(t)
			touchObserved(t, c)
			births := raceBirths(t, dir, "out", mode, build, []*bornReuseHelper{outsider}, raceNames)
			verdicts, raced, w := raceVerdictsAt(t, c, births)
			if raced == 0 {
				t.Fatalf("no creation raced in %d births: the run proved nothing", raceNames)
			}
			for i, v := range verdicts {
				if v != "" && v != RacersOutside && (!raceNotesLost(w) || v == RacersBuild) {
					t.Errorf("%s raced by an outsider only was classified %q, want outside", births[i].path, v)
				}
			}
			t.Logf("%s: %d of %d births raced, all classified outside", mode, raced, raceNames)
		})
	}
}

// Touch hooks that are not attached leave every race unknown: the ledger stays
// healthy and the events are all there, and none claims the build.
func TestBornLedger_RacesAreUnknownWithoutTheTouchHooks(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	t.Setenv("CILOCK_DEV_BPF_SKIP_PROGRAMS", "fentry_do_dentry_open,kprobe_do_dentry_open,fentry_vfs_truncate,kprobe_vfs_truncate")
	dir, c, _, build, _ := startBornReuse(t)
	racer := startBornReuseHelper(t, "build")
	w := c.WritersCapture()
	if w.TouchObserved || w.TouchWhy == "" {
		t.Fatalf("the touch hooks were skipped yet reported observed (%v, %q)", w.TouchObserved, w.TouchWhy)
	}
	births := raceBirths(t, dir, "nohook", racePinned, build, []*bornReuseHelper{racer}, raceNames)
	verdicts, raced := raceVerdicts(t, c, births)
	if raced == 0 {
		t.Fatalf("no creation raced in %d births: the run proved nothing", raceNames)
	}
	for i, v := range verdicts {
		if v == RacersBuild {
			t.Errorf("%s was classified build with no touch hook to note its racers", births[i].path)
		}
	}
	t.Logf("%d births raced, none classified build (touch hooks: %s)", raced, w.TouchWhy)
}

// The attack. An outsider takes the write count and is stopped before its
// security_file_open runs, which is how a task preempted between
// get_write_access and the hook looks to the ledger (born_test_stall_map in the
// test-only object: the hook returns at once for the stalled task, for good).
// A build task races the same creations. Nothing the outsider ran after it
// took the count can have noted it, so the only note is the one made before.
// With the touch note the outsider is outside; with that note skipped as well
// (the control: the ledger as it was before) the same run does not call it
// outside, which shows the stall hides it and the harness can tell.
func TestBornLedger_AnOutsiderStalledBeforeFileOpenIsStillOutside(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	if runtime.GOARCH != "amd64" {
		t.Skip("the hold object is built for x86 only, the kernel matrix's arch")
	}
	t.Setenv("CILOCK_DEV_BPF_OBJECT_PATH", "bpf/openat_kprobe_x86_born_hold.bpf.o")
	for _, s := range []struct {
		name                   string
		control, withBuildRace bool
	}{
		{"touch note, a build racer too", false, true},
		{"touch note, the outsider alone", false, false},
		{"control, touch note skipped, a build racer too", true, true},
		{"control, touch note skipped, the outsider alone", true, false},
	} {
		control, withBuild := s.control, s.withBuildRace
		for _, m := range []raceMode{racePinned, raceParallel} {
			t.Run(s.name+", "+m.String(), func(t *testing.T) {
				for attempt := 1; attempt <= 3; attempt++ {
					if stalledOutsiderRun(t, m, control, withBuild, attempt) {
						return
					}
				}
				t.Fatal("the ledger switched itself off in 3 attempts (the hold object's spin is preempted on a trampoline hook)")
			})
		}
	}
}

// stalledOutsiderRun is one run on a fresh tracer; it reports false when the
// ledger switched off, which proves nothing and is repeated.
func stalledOutsiderRun(t *testing.T, m raceMode, control, withBuildRacer bool, attempt int) bool {
	t.Helper()
	dir, c, _, build, outsider := startBornReuse(t)
	racers := []*bornReuseHelper{outsider}
	if withBuildRacer {
		racers = append(racers, startBornReuseHelper(t, "build"))
	}
	observed := touchObserved(t, c)
	stall, ok := c.coll.Maps["born_test_stall_map"]
	if !ok {
		t.Fatal("the loaded object is not the hold object: no born_test_stall_map")
	}
	mode := uint32(1) // BORN_STALL_OPEN
	if control {
		mode |= 2 // BORN_STALL_TOUCH
	}
	if err := stall.Put(uint32(0), struct{ Tgid, Mode uint32 }{uint32(outsider.pid), mode}); err != nil {
		t.Fatal(err)
	}
	births := raceBirths(t, dir, fmt.Sprintf("stall%d%s", attempt, m), m, build, racers, raceNames)
	if w := c.WritersCapture(); w.Mode != WritersModeBornLedger {
		t.Logf("attempt %d: the ledger switched off (%s)", attempt, w.Reason)
		return false
	}
	verdicts, raced := raceVerdicts(t, c, births)
	if raced == 0 {
		t.Fatalf("no creation raced in %d births: the run proved nothing", len(births))
	}
	held, outside, nBuild, unknown := 0, 0, 0, 0
	for i, v := range verdicts {
		if v == "" || !births[i].held[0] {
			continue // not raced, or the outsider holds nothing of this name
		}
		held++
		switch v {
		case RacersOutside:
			outside++
		case RacersBuild:
			nBuild++
		default:
			unknown++
		}
	}
	if held == 0 {
		t.Fatalf("%d births raced and the outsider held none of them: the run proved nothing", raced)
	}
	t.Logf("%d births raced, the stalled outsider held %d of them: outside %d, build %d, unknown %d", raced, held, outside, nBuild, unknown)
	if !observed {
		if nBuild != 0 {
			t.Errorf("%d raced births were called build with no touch hooks", nBuild)
		}
		return true
	}
	if control {
		if outside != 0 {
			t.Errorf("control: %d raced births the stalled outsider held were called outside with its touch note skipped; the stall hides nothing, so the test cannot tell the designs apart", outside)
		}
		// With the build racer the old ledger calls the births build: the
		// misclassification this change closes, reproduced. Alone, the outsider
		// leaves no note at all, and the creating open is no toucher: unknown.
		if withBuildRacer && nBuild == 0 {
			t.Errorf("control: no raced birth was called build, so the harness did not reproduce the misclassification")
		}
		if !withBuildRacer && nBuild != 0 {
			t.Errorf("control: %d births with no build toucher were called build: the creating open counted as a toucher", nBuild)
		}
		return true
	}
	if outside != held {
		t.Errorf("%d of %d raced births held by a stalled outsider were not classified outside (build %d, unknown %d)", held-outside, held, nBuild, unknown)
	}
	return true
}

// preNote is what pre_open holds for the inode at path (an inode with no
// ledger entry), found false when it holds nothing.
func preNote(t *testing.T, c *Consumer, path string) (lin, out byte, found bool) {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	lin, out, _, found = preNoteOf(t, c, st)
	return lin, out, found
}

// preNoteOf reads pre_open for an inode already stat'ed (its name may be gone),
// with the note's dead mark.
func preNoteOf(t *testing.T, c *Consumer, st unix.Stat_t) (lin, out, dead byte, found bool) {
	t.Helper()
	pre, ok := c.coll.Maps["pre_open"]
	if !ok {
		t.Fatal("the loaded object has no pre_open map")
	}
	var v struct{ Lin, Out, Dead, Pad byte }
	if err := pre.Lookup(bornKey(uint64(st.Dev), st.Ino, 0), &v); err != nil {
		return 0, 0, 0, false
	}
	return v.Lin, v.Out, v.Dead, true
}

// Every way to take write access is noted before the count goes up, by who
// took it. The files are made with mknod, which opens nothing, so the inode
// has no ledger entry and the note lands in pre_open (a note on an entry goes
// on the entry). A read-only open takes no write count and is not noted; an
// O_RDONLY|O_TRUNC open does take it (handle_truncate, after the open) and is.
func TestBornLedger_TouchersAreNotedBeforeTheyTakeWriteAccess(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, build, outsider := startBornReuse(t)
	if !touchObserved(t, c) {
		return
	}
	d := mkSub(t, dir, "touch")
	for _, tc := range []struct {
		name     string
		who      *bornReuseHelper
		cmd      string
		lin, out byte
		noted    bool
	}{
		{"an outsider opens for write", outsider, "openwrite", 0, 1, true},
		{"an outsider truncates by path", outsider, "truncate", 0, 1, true},
		{"an outsider opens O_RDONLY|O_TRUNC", outsider, "opentrunc", 0, 1, true},
		{"a build task opens for write", build, "openwrite", 1, 0, true},
		{"a build task truncates by path", build, "truncate", 1, 0, true},
		{"a build task opens O_RDONLY|O_TRUNC", build, "opentrunc", 1, 0, true},
		{"an outsider opens read-only", outsider, "openread", 0, 0, false},
		{"a build task opens read-only", build, "openread", 0, 0, false},
	} {
		p := filepath.Join(d, strings.NewReplacer(" ", "_", "|", "_").Replace(tc.name))
		if err := unix.Mknod(p, unix.S_IFREG|0o666, 0); err != nil {
			t.Fatal(err)
		}
		tc.who.do(t, tc.cmd, p)
		lin, out, found := preNote(t, c, p)
		if found != tc.noted || lin != tc.lin || out != tc.out {
			t.Errorf("%s: pre_open has found=%v lin=%d out=%d, want found=%v lin=%d out=%d", tc.name, found, lin, out, tc.noted, tc.lin, tc.out)
		}
	}
}

// A build task opens a file for write and hands the descriptor to a task
// outside the build before the file has a ledger entry. The open file
// description is shared, the write count is the build task's, and the outsider
// runs no open: only its receipt names it. Both are noted, so a race over the
// file cannot be called the build's for the build task's note alone.
func TestBornLedger_AnOutsiderHandedAWritableDescriptorIsNoted(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, build, outsider := startBornReuse(t)
	if !touchObserved(t, c) {
		return
	}
	d := mkSub(t, dir, "scm")
	p, sock := filepath.Join(d, "f"), filepath.Join(d, "sock")
	if err := unix.Mknod(p, unix.S_IFREG|0o666, 0); err != nil {
		t.Fatal(err)
	}
	outsider.send(t, "recvfd", sock)
	if got := outsider.recv(t); got != "armed" {
		t.Fatalf("the outsider: %q, want armed", got)
	}
	build.do(t, "sendfd", p, sock)
	if got := outsider.recv(t); got != "ok" {
		t.Fatalf("the outsider did not receive the descriptor: %s", got)
	}
	if lin, out, found := preNote(t, c, p); !found || lin != 1 || out != 1 {
		t.Errorf("pre_open has found=%v lin=%d out=%d, want the build task's open (lin) and the outsider's receipt (out)", found, lin, out)
	}
}

// A build task opens a file for write and registers it with an io_uring, then
// the outsider takes the ring (never the file) and writes through it. The write's
// permission check runs in the outsider; it opened nothing and received no
// regular file. With no ledger entry yet only that check names it, so it is
// noted, and the build task's own note cannot make a race over the file the
// build's.
func TestBornLedger_AnOutsiderWritingThroughAnIoUringIsNoted(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, build, outsider := startBornReuse(t)
	if !touchObserved(t, c) {
		return
	}
	d := mkSub(t, dir, "uring")
	p := filepath.Join(d, "f")
	if err := unix.Mknod(p, unix.S_IFREG|0o666, 0); err != nil {
		t.Fatal(err)
	}
	reply := build.ask(t, "uringreg", p)
	if strings.HasPrefix(reply, "unsupported") {
		t.Skipf("no io_uring here: %s", reply)
	}
	f := strings.Fields(reply)
	if len(f) != 4 || f[0] != "ok" {
		t.Fatalf("the build task could not register the file: %s", reply)
	}
	if got := outsider.ask(t, "uringwrite", f[1], f[2], f[3]); got != "ok" {
		t.Fatalf("the outsider's write through the ring: %s", got)
	}
	if lin, out, found := preNote(t, c, p); !found || lin != 1 || out != 1 {
		t.Errorf("pre_open has found=%v lin=%d out=%d, want the build task's open (lin) and the outsider's write (out)", found, lin, out)
	}
}

// ext2/3/4 key an inode by its number alone, and a freed number comes back as
// another file. A raced creation the build made, then unlinked, leaves its
// entry (dead) behind; an outsider that then brings the number back and opens
// the new file for write must not leave its touch on the old entry, where it
// would turn the build's race into an outside one. The number died when the
// build unlinked it, so the earlier race is unknown for good (never outside,
// and no longer build: the key may carry the next inode's history).
func TestBornLedger_ANumberReusedByAnOutsiderLeavesAnEarlierRaceUnknown(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, build, outsider := startBornReuse(t)
	racer := startBornReuseHelper(t, "build")
	if !touchObserved(t, c) {
		return
	}
	births := raceBirths(t, dir, "reuserace", racePinned, build, []*bornReuseHelper{racer}, 60)
	verdicts, _ := raceVerdicts(t, c, births)
	pick := -1
	for i, v := range verdicts {
		if v == RacersBuild {
			pick = i
			break
		}
	}
	if pick < 0 {
		t.Fatalf("no creation raced with a build task in %d births: the run proved nothing", len(births))
	}
	p := births[pick].path
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	build.do(t, "unlink", p)
	reply := outsider.ask(t, "reusemknod", filepath.Dir(p), strconv.FormatUint(st.Ino, 10))
	if !strings.HasPrefix(reply, "ok ") {
		t.Fatalf("the outsider could not bring inode %d back: %s", st.Ino, reply)
	}
	outsider.do(t, "openwrite", strings.TrimPrefix(reply, "ok "))
	w := c.WritersCapture()
	if w.Mode != WritersModeBornLedger {
		t.Fatalf("the born ledger switched off during the test: %s", w.Reason)
	}
	ev, ok := c.RaceEvents(w)
	if !ok {
		t.Fatalf("the race events were not observed (%d raceTaints)", w.RaceTaint)
	}
	for _, e := range ev {
		if e.Dev == uint64(st.Dev) && e.Ino == st.Ino {
			if e.Racers != RacersUnknown {
				t.Fatalf("the earlier build-only race on inode %d is %q after its number died and an outsider reused it, want unknown", st.Ino, e.Racers)
			}
			return
		}
	}
	t.Fatalf("the earlier race on inode %d has no event", st.Ino)
}

// A death marks and never deletes. An outsider holds a note on an inode with
// no entry (it opened it for write), the last name goes, and the note must
// still be there, dead, with the outsider's bit: the old rule deleted it, so
// a toucher storing a bit at that moment lost it, and the number's next birth
// read nothing. The note also keeps taking bits after the death.
func TestBornLedger_ADeathMarksANoteAndNeverDeletesIt(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, build, outsider := startBornReuse(t)
	if !touchObserved(t, c) {
		return
	}
	d := mkSub(t, dir, "death")
	p := filepath.Join(d, "f")
	if err := unix.Mknod(p, unix.S_IFREG|0o666, 0); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	outsider.do(t, "holdopen", p)
	if _, out, dead, found := preNoteOf(t, c, st); !found || out != 1 || dead != 0 {
		t.Fatalf("before the death pre_open has found=%v out=%d dead=%d, want the outsider's note, alive", found, out, dead)
	}
	build.do(t, "unlink", p)
	if _, out, dead, found := preNoteOf(t, c, st); !found || out != 1 || dead != 1 {
		t.Fatalf("after the death pre_open has found=%v out=%d dead=%d, want the outsider's note, marked dead", found, out, dead)
	}
	outsider.do(t, "writeheld")
	if _, out, dead, found := preNoteOf(t, c, st); !found || out != 1 || dead != 1 {
		t.Errorf("after a write through the kept descriptor pre_open has found=%v out=%d dead=%d, want the note still dead with its bit", found, out, dead)
	}
	outsider.ask(t, "release")
}

// An open file description outlives the last name. An outsider that opened the
// file BEFORE the trace (so no note exists when the name goes: the death finds
// nothing to mark) and writes through that descriptor afterwards stores a note
// nothing will spend; it must be marked dead by the writer itself, which reads
// the link count, or the number's next birth inherits "outside".
func TestBornLedger_AWriteThroughAKeptDescriptorAfterTheUnlinkLeavesADeadNote(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	var st unix.Stat_t
	var p string
	_, c, _, build, outsider := startBornReuseWith(t, func(dir string, outsider *bornReuseHelper) {
		p = filepath.Join(dir, "kept")
		if err := unix.Mknod(p, unix.S_IFREG|0o666, 0); err != nil {
			t.Fatal(err)
		}
		if err := unix.Stat(p, &st); err != nil {
			t.Fatal(err)
		}
		outsider.do(t, "holdopen", p)
	})
	if !touchObserved(t, c) {
		return
	}
	build.do(t, "unlink", p)
	if _, _, _, found := preNoteOf(t, c, st); found {
		t.Fatal("the death left a note on an inode nobody touched in the trace")
	}
	outsider.do(t, "writeheld")
	if _, out, dead, found := preNoteOf(t, c, st); !found || out != 1 || dead != 1 {
		t.Errorf("after the write pre_open has found=%v out=%d dead=%d, want the outsider's note, marked dead", found, out, dead)
	}
	outsider.ask(t, "release")
}

// deadNumberRounds bounds the poison-and-race rounds the dead-number test runs
// before it concludes the filesystem never handed a dead number back.
const deadNumberRounds = 4

// End to end: numbers an outsider touched and then let die (opened for write,
// unlinked, written through the kept descriptor) come back as the build's own
// creations, raced by a build task only. A bit the dead inode left must not be
// read as the new one's: such a race is unknown, never outside, and never
// build; a race on a number nobody touched is still build.
func TestBornLedger_ABuildRaceOnAnOutsidersDeadNumberIsUnknown(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, build, outsider := startBornReuse(t)
	racer := startBornReuseHelper(t, "build")
	if !touchObserved(t, c) {
		return
	}
	// Whether a birth reuses a dead number is the filesystem's choice: Debian
	// 12's 6.1 kernel reused none in 150 births on one night (#23742) and some
	// on others. So poison and race again, in a fresh directory, until a birth
	// lands on a dead number, at most deadNumberRounds times. The ledger's
	// events cover every round, so each round reads the verdicts of all the
	// births so far (raceVerdicts matches every event to a birth) and checks
	// only the round's own.
	poisoned := map[uint64]bool{}
	var births []raceBirth
	onDead, onFresh := 0, 0
	for round := 0; round < deadNumberRounds && onDead == 0; round++ {
		tag := "poisoned" + strconv.Itoa(round)
		reply := outsider.ask(t, "poison", mkSub(t, dir, tag), "48")
		if !strings.HasPrefix(reply, "ok ") {
			t.Fatalf("poisoning: %s", reply)
		}
		for _, f := range strings.Split(strings.TrimPrefix(reply, "ok "), ",") {
			n, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			poisoned[n] = true
		}
		from := len(births)
		births = append(births, raceBirths(t, dir, tag, racePinned, build, []*bornReuseHelper{racer}, 150)...)
		verdicts, _ := raceVerdicts(t, c, births)
		for i := from; i < len(births); i++ {
			b := births[i]
			if verdicts[i] == "" {
				continue
			}
			var st unix.Stat_t
			if err := unix.Stat(b.path, &st); err != nil {
				t.Fatal(err)
			}
			// A race on a dead number ends the rounds whatever its verdict: a
			// wrong one is the regression, already reported, not a missing reuse.
			switch {
			case poisoned[st.Ino]:
				onDead++
				if verdicts[i] != RacersUnknown {
					t.Errorf("%s: raced on inode %d, an outsider's dead number, and is %q, want unknown", b.path, st.Ino, verdicts[i])
				}
			case verdicts[i] != RacersBuild:
				t.Errorf("%s: raced on inode %d, a number nobody touched, and is %q, want build", b.path, st.Ino, verdicts[i])
			default:
				onFresh++
			}
		}
	}
	if onDead == 0 {
		t.Fatalf("no creation raced on a number the outsider had killed in %d births over %d rounds: the run proved nothing", len(births), deadNumberRounds)
	}
	t.Logf("raced on a dead number: %d (unknown); raced on a fresh one: %d (build)", onDead, onFresh)
}

// On a kernel whose do_dentry_open takes the inode as an argument (before 6.8)
// a stacked filesystem's backing-file open names an inode the touch hook does
// not read, so a write open of an overlayfs file is counted and every race is
// unknown. The test forces the old ABI on, since the matrix kernel that must
// observe the touch hooks has the new one.
func TestBornLedger_AWriteOpenOnOverlayfsOnTheOldAbiVoidsTheRaceNotes(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, _, _, outsider := startBornReuse(t)
	cfgMap, ok := c.coll.Maps["born_cfg_map"]
	if !ok {
		t.Fatal("the loaded object has no born_cfg_map")
	}
	var cfg struct{ PFIOWorker, StackedABI uint32 }
	if err := cfgMap.Lookup(uint32(0), &cfg); err != nil {
		t.Fatal(err)
	}
	lower, upper, work, merged := filepath.Join(dir, "lower"), filepath.Join(dir, "upper"), filepath.Join(dir, "work"), filepath.Join(dir, "merged")
	for _, d := range []string{lower, upper, work, merged} {
		if err := os.Mkdir(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(lower, "f"), []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("overlay", merged, "overlay", 0, "lowerdir="+lower+",upperdir="+upper+",workdir="+work); err != nil {
		t.Skipf("no overlayfs here: %v", err)
	}
	t.Cleanup(func() { _ = unix.Unmount(merged, 0) })
	outsider.do(t, "openwrite", filepath.Join(merged, "f"))
	if w := c.WritersCapture(); cfg.StackedABI == 0 && w.StackedTouch != 0 {
		t.Errorf("a write open of an overlayfs file was counted on a kernel with the new do_dentry_open: %d", w.StackedTouch)
	}
	cfg.StackedABI = 1
	if err := cfgMap.Put(uint32(0), cfg); err != nil {
		t.Fatal(err)
	}
	outsider.do(t, "openwrite", filepath.Join(merged, "f"))
	w := c.WritersCapture()
	if !raceNotesLost(w) {
		t.Error("a write open of an overlayfs file on the old ABI left the race notes marked intact")
	}
	// Only do_dentry_open's touch hook counts; where it did not attach the
	// notes are lost anyway, which the check above holds.
	if w.TouchObserved && w.StackedTouch == 0 {
		t.Fatal("a write open of an overlayfs file on the old ABI was not counted")
	}
}
