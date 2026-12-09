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

package ebpf

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The born ledger against an outsider who can write to the filesystem, delete
// and create inodes, and set an inode's generation (FS_IOC_SETVERSION, which
// ext2 and ext4 without metadata_csum allow the owner through a read-only
// descriptor). The verdict under test is the one userspace takes: the open's
// snapshot (CREATED_NOW or CLEAN_AT_OPEN) and the ledger's final entry under
// the key the open names (BornClean(ev.Dev, ev.Ino, ev.BornGen)).
//
// Needs root (BPF, a loop mount) and an mke2fs (e2fsprogs or busybox); skips
// without, or fails under CILOCK_EBPF_REQUIRE_PRIVILEGED where BPF is the
// missing piece. The kernel matrix runs it.

const bornReuseHelperEnv = "CILOCK_EBPF_BORN_REUSE_HELPER"

// fsIocSetVersion is FS_IOC_SETVERSION, _IOW('v', 2, long), on 64-bit Linux.
const fsIocSetVersion = 0x40087602

// TestBornLedger_OutsiderCannotInheritACleanEntry: the build creates a file
// (a clean entry) and deletes it. An outsider creates files until one reuses
// the inode number, writes into it and sets its generation to the deleted
// file's. Before the fix the ledger key was (ino, dev, generation), so every
// taint the outsider caused landed on its own generation's key and the
// deleted file's clean entry answered for the outsider's bytes.
func TestBornLedger_OutsiderCannotInheritACleanEntry(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, opens, build, outsider := startBornReuse(t)
	var verdicts []bornVerdict

	// The attack.
	{
		d := mkSub(t, dir, "attack")
		a := filepath.Join(d, "a")
		build.do(t, "create", a)
		ino, gen := build.stat(t, a)
		build.do(t, "unlink", a)
		reply := outsider.ask(t, "reuse", d, strconv.FormatUint(ino, 10), strconv.FormatUint(uint64(gen), 10))
		// The filesystem is the test's own ext2, which allows both: a refusal
		// is a broken setup, never a reason to pass without the attack.
		if !strings.HasPrefix(reply, "ok ") {
			t.Fatalf("attack not set up: the outsider reusing inode %d: %s", ino, reply)
		}
		x := strings.TrimPrefix(reply, "ok ")
		// The attack's preconditions, from the build's own view.
		if xi, xg := build.stat(t, x); xi != ino || xg != gen {
			t.Fatalf("attack not set up: %s is inode %d generation %#x, the deleted file was %d %#x", x, xi, xg, ino, gen)
		}
		if got := build.ask(t, "read", x); got != "ok evil" {
			t.Fatalf("attack not set up: the build read %q from %s, want the outsider's bytes", got, x)
		}
		verdicts = append(verdicts, bornVerdict{"inode reuse + SETVERSION to the deleted file's generation", x, false})
	}

	// A plain outside write to a born file, the case every key must still
	// catch.
	{
		d := mkSub(t, dir, "write")
		p := filepath.Join(d, "c")
		build.do(t, "create", p)
		outsider.do(t, "write", p)
		build.ask(t, "read", p)
		verdicts = append(verdicts, bornVerdict{"outside write after birth", p, false})
	}

	// The build reusing its own deleted file's inode number for a new file
	// it alone writes: still credited (precision, not safety).
	{
		d := mkSub(t, dir, "rebirth")
		b := filepath.Join(d, "b")
		build.do(t, "create", b)
		ino, _ := build.stat(t, b)
		build.do(t, "unlink", b)
		reply := build.ask(t, "createreuse", d, strconv.FormatUint(ino, 10))
		if strings.HasPrefix(reply, "ok ") {
			y := strings.TrimPrefix(reply, "ok ")
			build.ask(t, "read", y)
			verdicts = append(verdicts, bornVerdict{"the build's own new file on a reused inode number", y, true})
		} else {
			t.Logf("rebirth case not run: %s", reply)
		}
	}

	checkBornVerdicts(t, c, opens, build, verdicts)
}

// TestBornLedger_ATaintedNumberStaysTaintedForTheNextFileOfTheNumber: on an
// ext2/3/4 key (device and inode number, no generation) one entry answers for
// every file that ever bore the number, so what an outside writer did to the
// first file of a number must still be on the entry when the number comes back
// for a new file the build alone writes. The ledger cannot tell the two
// lifetimes apart by its key, so it must credit neither: a reader of the
// second file taking the first one's verdict as its own would credit bytes an
// outsider may have written. The open's own i_generation does tell the files
// apart, but it is not the key and must not make the entry forget. The control
// is the same sequence with no outside write, which stays credited (precision,
// not safety): a number that died clean and came back for the build's own file.
func TestBornLedger_ATaintedNumberStaysTaintedForTheNextFileOfTheNumber(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, opens, build, outsider := startBornReuse(t)
	var verdicts []bornVerdict

	// reborn makes a file, lets taint run on it (outside writes it, or not),
	// reads it, deletes it, and has the build make its own file under the same
	// inode number. The first file is judged too.
	reborn := func(name string, outsideWrites bool) {
		d := mkSub(t, dir, name)
		a := filepath.Join(d, "a")
		build.do(t, "create", a)
		ino, gen := build.stat(t, a)
		if outsideWrites {
			outsider.do(t, "write", a)
		}
		build.ask(t, "read", a)
		build.do(t, "unlink", a)
		reply := build.ask(t, "createreuse", d, strconv.FormatUint(ino, 10))
		if !strings.HasPrefix(reply, "ok ") {
			t.Fatalf("%s: the inode number %d did not come back: %s", name, ino, reply)
		}
		y := strings.TrimPrefix(reply, "ok ")
		if yi, yg := build.stat(t, y); yi != ino {
			t.Fatalf("%s: %s is inode %d, want the reused %d", name, y, yi, ino)
		} else if yg == gen {
			t.Logf("%s: the second file has the first one's generation %#x", name, gen)
		}
		build.ask(t, "read", y)
		verdicts = append(verdicts,
			bornVerdict{name + ": the first file, written by an outsider: " + strconv.FormatBool(outsideWrites), a, !outsideWrites},
			bornVerdict{name + ": the build's new file on the number", y, !outsideWrites},
		)
	}
	reborn("tainted", true)
	reborn("clean", false)

	checkBornVerdicts(t, c, opens, build, verdicts)
}

// TestBornLedger_InodeDeathRetiresTheEntry: a (dev, ino) entry outlives the
// inode it was made for, so once the build's file is gone an outsider can
// bring the inode number back without opening anything for writing (an empty
// O_CREAT|O_EXCL|O_RDONLY file, or mknod) and nothing taints the entry. The
// build then opens the outsider's file and the ledger answers for it with the
// deleted file's clean history. Each way an inode's last name goes (unlink,
// rename over it) and an O_TMPFILE inode that never had a name are tried; the
// build's own files after a hard link goes, or on its own reused inode
// number, stay credited.
func TestBornLedger_InodeDeathRetiresTheEntry(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, opens, build, outsider := startBornReuse(t)
	var verdicts []bornVerdict

	// reuse has the outsider bring ino back with no write open, by how, and
	// checks the build sees the outsider's empty file under that number.
	reuse := func(name, d string, ino uint64, how string) {
		reply := outsider.ask(t, how, d, strconv.FormatUint(ino, 10))
		if !strings.HasPrefix(reply, "ok ") {
			t.Fatalf("%s: attack not set up: the outsider reusing inode %d: %s", name, ino, reply)
		}
		x := strings.TrimPrefix(reply, "ok ")
		if xi, _ := build.stat(t, x); xi != ino {
			t.Fatalf("%s: attack not set up: %s is inode %d, want %d", name, x, xi, ino)
		}
		if got := build.ask(t, "read", x); got != "ok" {
			t.Fatalf("%s: attack not set up: the build read %q from %s, want the outsider's empty file", name, got, x)
		}
		verdicts = append(verdicts, bornVerdict{name, x, false})
	}

	{
		d := mkSub(t, dir, "unlink-open")
		a := filepath.Join(d, "a")
		build.do(t, "create", a)
		ino, _ := build.stat(t, a)
		build.do(t, "unlink", a)
		reuse("unlink, then an outsider's O_CREAT|O_EXCL|O_RDONLY", d, ino, "reuseempty")
	}
	{
		d := mkSub(t, dir, "unlink-mknod")
		a := filepath.Join(d, "a")
		build.do(t, "create", a)
		ino, _ := build.stat(t, a)
		build.do(t, "unlink", a)
		reuse("unlink, then an outsider's mknod(S_IFREG)", d, ino, "reusemknod")
	}
	{
		d := mkSub(t, dir, "rename-over")
		a, b := filepath.Join(d, "a"), filepath.Join(d, "b")
		build.do(t, "create", a)
		ino, _ := build.stat(t, a)
		build.do(t, "create", b)
		build.do(t, "rename", b, a)
		reuse("rename over the build's file, then an outsider's empty create", d, ino, "reuseempty")
	}
	{
		d := mkSub(t, dir, "tmpfile")
		f := strings.Fields(build.ask(t, "tmpfile", d))
		if len(f) != 2 || f[0] != "ok" {
			t.Fatalf("tmpfile: %v", f)
		}
		ino, err := strconv.ParseUint(f[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		reuse("an O_TMPFILE never linked, then an outsider's empty create", d, ino, "reuseempty")
	}

	// Precision: the inode is alive, or the build itself brought it back.
	{
		d := mkSub(t, dir, "hardlink")
		p, q := filepath.Join(d, "p"), filepath.Join(d, "q")
		build.do(t, "create", p)
		build.do(t, "link", p, q)
		build.do(t, "unlink", p)
		build.ask(t, "read", q)
		verdicts = append(verdicts, bornVerdict{"the build's file after one of its two names goes", q, true})
	}
	{
		d := mkSub(t, dir, "rebirth")
		b := filepath.Join(d, "b")
		build.do(t, "create", b)
		ino, _ := build.stat(t, b)
		build.do(t, "unlink", b)
		reply := build.ask(t, "createreuse", d, strconv.FormatUint(ino, 10))
		if !strings.HasPrefix(reply, "ok ") {
			t.Fatalf("rebirth not set up: %s", reply)
		}
		y := strings.TrimPrefix(reply, "ok ")
		build.ask(t, "read", y)
		verdicts = append(verdicts, bornVerdict{"the build's own new file on its deleted file's inode number", y, true})
	}

	checkBornVerdicts(t, c, opens, build, verdicts)
}

// TestBornLedger_RenameKeepsTheProofOfTheInode: the ledger's key is the
// inode, so a file the build wrote under one name and renamed to another
// (what go build does with _pkg_.a.tmp) is still the build's when it is read
// under the new name, and a taint survives the rename. The reverse: an
// outsider's file renamed over a name the build wrote (or over one that
// predates the trace) is another inode, and the name's history proves
// nothing about it.
func TestBornLedger_RenameKeepsTheProofOfTheInode(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, opens, build, outsider := startBornReuse(t)
	var verdicts []bornVerdict
	{
		d := mkSub(t, dir, "tmp-then-rename")
		tmp, dst := filepath.Join(d, "x.tmp"), filepath.Join(d, "x")
		build.do(t, "create", tmp)
		build.do(t, "rename", tmp, dst)
		build.ask(t, "read", dst)
		verdicts = append(verdicts, bornVerdict{"the build writes x.tmp, renames it to x, reads x", dst, true})
	}
	{
		d := mkSub(t, dir, "taint-then-rename")
		tmp, dst := filepath.Join(d, "x.tmp"), filepath.Join(d, "x")
		build.do(t, "create", tmp)
		outsider.do(t, "write", tmp)
		build.do(t, "rename", tmp, dst)
		build.ask(t, "read", dst)
		verdicts = append(verdicts, bornVerdict{"an outsider writes x.tmp, then the build renames it to x", dst, false})
	}
	{
		d := mkSub(t, dir, "outsider-over-build")
		x, y := filepath.Join(d, "x"), filepath.Join(d, "y")
		build.do(t, "create", x)
		outsider.do(t, "create", y)
		outsider.do(t, "rename", y, x)
		build.ask(t, "read", x)
		verdicts = append(verdicts, bornVerdict{"the build wrote x, an outsider renamed its own y over it", x, false})
	}
	{
		d := mkSub(t, dir, "outsider-over-old")
		x, y := filepath.Join(d, "x"), filepath.Join(d, "y")
		outsider.do(t, "create", x)
		outsider.do(t, "create", y)
		outsider.do(t, "rename", y, x)
		build.ask(t, "read", x)
		verdicts = append(verdicts, bornVerdict{"x predates the trace, an outsider renamed its own y over it", x, false})
	}
	checkBornVerdicts(t, c, opens, build, verdicts)
}

// TestBornLedger_DeathRacingABirthIsNotLost: an outsider unlinks the build's
// new file while the build's open of it is still in the birth hook. Whichever
// runs first, the entry must end dead: the death hook may run before the
// entry exists (or before a rebirth on the number revives it), and then the
// birth must see the link count the death left. A lost mark leaves a live
// clean entry over an inode with no name, and once the creator closes it the
// number is anyone's (TestBornLedger_InodeDeathRetiresTheEntry). The build
// reopens each unlinked inode through /proc/self/fd, an open of an existing
// inode, whose snapshot shows whether the entry is dead. Each round reuses
// one name, so most births land on the dead entry of the round before: the
// revive races the death too. The window is a few instructions wide, so this
// hammers it; a run that never hits it passes either way.
func TestBornLedger_DeathRacingABirthIsNotLost(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	dir, c, opens, build, outsider := startBornReuse(t)
	p := filepath.Join(mkSub(t, dir, "race"), "x")
	outsider.do(t, "unlinkspin", p)
	const rounds = 20000
	reply := build.ask(t, "racebirth", p, strconv.Itoa(rounds))
	outsider.do(t, "stopspin")
	f := strings.Fields(reply)
	if len(f) < 2 || f[0] != "ok" {
		t.Fatalf("racebirth: %.200s", reply)
	}
	inos := map[uint64]bool{}
	for _, s := range strings.Split(f[1], ",") {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			t.Fatalf("racebirth inode %q: %v", s, err)
		}
		inos[n] = true
	}
	if w := c.WritersCapture(); w.Mode != WritersModeBornLedger {
		t.Fatalf("the born ledger switched off during the test: %s", w.Reason)
	}
	evs := opens.readsOf(t, build.pid, inos, rounds)
	if len(evs) < rounds/2 {
		t.Fatalf("only %d of %d reopens reached the ring", len(evs), rounds)
	}
	credited := 0
	for _, ev := range evs {
		if ev.WriterState == WriterStateCleanAtOpen || ev.WriterState == WriterStateCreatedNow {
			credited++
		}
	}
	if credited > 0 {
		t.Errorf("%d of %d reopens of an unlinked inode answered clean: a death mark was lost", credited, len(evs))
	}
	t.Logf("%d reopens, %d credited", len(evs), credited)
}

// TestBornLedger_PendingBirthVouchesForNothing: between a birth's insert and
// the end of its birth test the entry must not vouch for the file. An outsider
// that opened the new name before the insert can write, truncate back to 0
// and close before the test, which then passes, and a lineage open in between
// would be credited the outsider's bytes. That window is a few instructions
// wide, so the test loads the test-only object (CILOCK_BORN_TEST_HOLD: the
// Makefile's _born_hold object), which spins inside it and records its bounds,
// while a second build process opens the new name in a tight loop. The
// reader notes when each successful open returned (CLOCK_MONOTONIC, the clock
// of bpf_ktime_get_ns); an open that returned before the window's t1 ran its
// security_file_open before the entry could vouch, so none of those may be
// credited, and at least one must have returned inside the window, or the run
// proved nothing. Reads are matched to their events by order per name (one
// reader, sequential opens); a name whose counts differ is not judged.
func TestBornLedger_PendingBirthVouchesForNothing(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) != "" {
		t.Skip("helper process")
	}
	if runtime.GOARCH != "amd64" {
		t.Skip("the hold object is built for x86 only, the kernel matrix's arch")
	}
	t.Setenv("CILOCK_DEV_BPF_OBJECT_PATH", "bpf/openat_kprobe_x86_born_hold.bpf.o")
	// The held window keeps security_file_open's program on the CPU for
	// ~0.4ms per birth; on a preemptible kernel another open preempting it
	// is a recursion miss, and the ledger switches itself off. Then nothing
	// may be credited (heldBirths checks that), but the pending property was
	// not exercised, so the run is repeated on a fresh tracer.
	// A run in which no reader open returned inside any held window is
	// vacuous, not a pass: on a loaded host the reader can be scheduled away
	// for every window (ubuntu2404 run 41270769060, 0 of 4). It too is
	// repeated on a fresh tracer.
	var why []string
	for attempt := 1; attempt <= 3; attempt++ {
		off, vacuous := heldBirths(t)
		switch {
		case off != "":
			why = append(why, "the ledger switched off ("+off+"); every lookup was refused")
		case vacuous != "":
			why = append(why, vacuous)
		default:
			return
		}
		t.Logf("attempt %d: %s", attempt, why[len(why)-1])
	}
	t.Fatalf("the pending window was never judged in 3 attempts: %s", strings.Join(why, "; "))
}

// heldBirths is one run of TestBornLedger_PendingBirthVouchesForNothing on a
// fresh tracer. It returns the reason when the ledger switched itself off,
// after checking that the off ledger refused every lookup.
func heldBirths(t *testing.T) (off, vacuous string) {
	t.Helper()
	dir, c, opens, build, _ := startBornReuse(t)
	win, ok := c.coll.Maps["born_test_window_map"]
	if !ok {
		t.Fatal("the loaded object is not the hold object: no born_test_window_map")
	}
	reader := startBornReuseHelper(t, "build")
	d := mkSub(t, dir, "pending")
	// A few births, each its own name and window: a reader scheduled away
	// for one whole window lands in the next.
	type birth struct {
		path   string
		t0, t1 uint64
		rets   []uint64
	}
	var births []birth
	for i := 0; i < heldBirthCount; i++ {
		p := filepath.Join(d, strconv.Itoa(i))
		reader.do(t, "readspin", p)
		build.do(t, "createempty", p)
		f := strings.Fields(reader.ask(t, "stopread"))
		if len(f) < 1 || f[0] != "ok" {
			t.Fatalf("stopread: %v", f)
		}
		var rets []uint64
		if len(f) > 1 {
			for _, x := range strings.Split(f[1], ",") {
				n, err := strconv.ParseUint(x, 10, 64)
				if err != nil {
					t.Fatalf("stopread %q: %v", x, err)
				}
				rets = append(rets, n)
			}
		}
		var w struct{ T0, T1, Holds uint64 }
		if err := win.Lookup(uint32(0), &w); err != nil {
			t.Fatal(err)
		}
		if w.T0 == 0 || w.T1 <= w.T0 {
			t.Fatalf("the hold window was not recorded: %+v", w)
		}
		births = append(births, birth{p, w.T0, w.T1, rets})
	}
	drain := time.After(5 * time.Second)
	for done := false; !done; {
		select {
		case ev, ok := <-opens.ch:
			if !ok {
				done = true
				break
			}
			opens.seen = append(opens.seen, ev)
		case <-drain:
			done = true
		}
	}
	if wc := c.WritersCapture(); wc.Mode != WritersModeBornLedger {
		for _, ev := range opens.seen {
			if int(ev.TGID) != reader.pid || ev.FD < 0 {
				continue
			}
			if _, clean, err := c.BornClean(ev.Dev, ev.Ino, ev.BornGen); err == nil || clean {
				t.Fatalf("the ledger is off (%s) but BornClean answered %v, %v for %s", wc.Reason, clean, err, ev.Path)
			}
		}
		return wc.Reason, ""
	}
	inside, credited, judged := 0, 0, 0
	for _, b := range births {
		var evs []*OpenatEvent
		for _, ev := range opens.seen {
			if int(ev.TGID) == reader.pid && ev.Path == b.path && ev.FD >= 0 && ev.Flags&(O_WRONLY|O_RDWR|O_CREAT) == 0 {
				evs = append(evs, ev)
			}
		}
		if len(evs) != len(b.rets) {
			t.Logf("%s: %d opens, %d events: not judged", b.path, len(b.rets), len(evs))
			continue
		}
		judged++
		for i, ev := range evs {
			if b.rets[i] > b.t1 {
				continue
			}
			if b.rets[i] >= b.t0 {
				inside++
			}
			if got, why := bornCredited(t, c, ev); got {
				credited++
				t.Errorf("an open of %s that returned before its birth test passed was credited: %s (returned %d, window %d-%d)", b.path, why, b.rets[i], b.t0, b.t1)
			}
		}
	}
	if inside == 0 {
		return "", fmt.Sprintf("no reader open returned inside any of %d judged birth windows (of %d): the run proved nothing", judged, len(births))
	}
	t.Logf("%d births (%d judged), %d reader opens returned inside their windows, %d credited", len(births), judged, inside, credited)
	return "", ""
}

// heldBirthCount is the births one heldBirths run judges, each its own name
// and window: a reader scheduled away for one whole window lands in a later
// one. 4 left every window missed on a loaded ubuntu2404 cell.
const heldBirthCount = 16

// readsOf waits up to 20s for want read-only opens by pid of the inodes in
// inos and returns what arrived.
func (l *openLog) readsOf(t *testing.T, pid int, inos map[uint64]bool, want int) []*OpenatEvent {
	t.Helper()
	var got []*OpenatEvent
	match := func(ev *OpenatEvent) bool {
		return int(ev.TGID) == pid && inos[ev.Ino] && ev.FD >= 0 && ev.Flags&(O_WRONLY|O_RDWR|O_CREAT) == 0
	}
	for _, ev := range l.seen {
		if match(ev) {
			got = append(got, ev)
		}
	}
	deadline := time.After(20 * time.Second)
	for len(got) < want {
		select {
		case ev, ok := <-l.ch:
			if !ok {
				return got
			}
			l.seen = append(l.seen, ev)
			if match(ev) {
				got = append(got, ev)
			}
		case <-deadline:
			return got
		}
	}
	return got
}

type bornVerdict struct {
	name, path string
	want       bool
}

// startBornReuse mounts a fresh ext2, starts the outsider (before the trace:
// no lineage, however it is asked), loads and enables the tracer, and forks
// the build after the bootstrap (a lineage task). It skips when the ledger is
// off on this kernel.
func startBornReuse(t *testing.T) (dir string, c *Consumer, opens *openLog, build, outsider *bornReuseHelper) {
	t.Helper()
	return startBornReuseWith(t, nil)
}

// startBornReuseWith is startBornReuse with a step between the mount and the
// trace: before runs on the new filesystem with the outsider helper, with no
// filter enabled, so what it does leaves no note.
func startBornReuseWith(t *testing.T, before func(dir string, outsider *bornReuseHelper)) (dir string, c *Consumer, opens *openLog, build, outsider *bornReuseHelper) {
	t.Helper()
	dir = mountExt2(t)
	outsider = startBornReuseHelper(t, "outsider")
	if before != nil {
		before(dir, outsider)
	}

	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	if w := c.WritersCapture(); w.Mode != WritersModeBornLedger {
		if kernelMustObserveTouchHooks(t) {
			// A verifier or attach regression must not skip every live check.
			t.Fatalf("the born ledger is off on this kernel, where it and the touch hooks are known to run (touchHookKernels): %s", w.Reason)
		}
		t.Skipf("the born ledger is off on this kernel: %s", w.Reason)
	}
	opens = collectOpens(t, c)
	build = startBornReuseHelper(t, "build")
	return dir, c, opens, build, outsider
}

// checkBornVerdicts reads every verdict after the ledger's own health check,
// so a credit-free result can never come from a ledger that switched off.
func checkBornVerdicts(t *testing.T, c *Consumer, opens *openLog, build *bornReuseHelper, verdicts []bornVerdict) {
	t.Helper()
	if w := c.WritersCapture(); w.Mode != WritersModeBornLedger {
		t.Fatalf("the born ledger switched off during the test: %s", w.Reason)
	}
	for _, v := range verdicts {
		ev := opens.lastRead(t, build.pid, v.path)
		got, why := bornCredited(t, c, ev)
		if got != v.want {
			t.Errorf("%s: credited=%v (%s), want %v", v.name, got, why, v.want)
		}
	}
}

// bornCredited is userspace's verdict on one read: the snapshot at the open
// and the final entry under the open's ledger key.
func bornCredited(t *testing.T, c *Consumer, ev *OpenatEvent) (bool, string) {
	t.Helper()
	if ev.WriterState != WriterStateCreatedNow && ev.WriterState != WriterStateCleanAtOpen {
		return false, fmt.Sprintf("snapshot %d", ev.WriterState)
	}
	present, clean, err := c.BornClean(ev.Dev, ev.Ino, ev.BornGen)
	if err != nil {
		t.Fatalf("BornClean: %v", err)
	}
	return present && clean, fmt.Sprintf("snapshot %d, final present=%v clean=%v (ino %d gen %#x key gen %#x)",
		ev.WriterState, present, clean, ev.Ino, ev.Gen, ev.BornGen)
}

// mountExt2 is a fresh ext2 on a loop device, a filesystem the ledger
// credits (s_magic 0xEF53) that lets an inode's owner set its generation.
func mountExt2(t *testing.T) string {
	t.Helper()
	if os.Geteuid() != 0 {
		skipOrFailUnprivileged(t, "needs root for a loop mount")
	}
	tmp := t.TempDir()
	img := filepath.Join(tmp, "fs.img")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 32<<20); err != nil {
		t.Fatal(err)
	}
	var mk []string
	for _, name := range []string{"mke2fs", "mkfs.ext2"} {
		if p, err := exec.LookPath(name); err == nil {
			mk = []string{p, "-q", "-F"}
			break
		}
	}
	if mk == nil {
		if p, err := exec.LookPath("busybox"); err == nil {
			mk = []string{p, "mke2fs"}
		}
	}
	if mk == nil {
		t.Skip("no mke2fs (e2fsprogs or busybox) on PATH")
	}
	// busybox mke2fs refuses a regular file ("not a block device"), so the
	// image goes on a loop device first, for mke2fs and the mount alike.
	dev := attachLoop(t, img)
	mkfs := exec.Command(mk[0], append(mk[1:], dev)...) //nolint:gosec // test tool on PATH
	if out, err := mkfs.CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", mkfs.Args, err, out)
	}
	mnt := filepath.Join(tmp, "mnt")
	if err := os.Mkdir(mnt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount(dev, mnt, "ext2", 0, ""); err != nil {
		t.Fatalf("mounting %s (ext2) on %s: %v", dev, mnt, err)
	}
	// Registered after attachLoop's cleanup, so it runs first: unmount, then
	// detach the loop device.
	t.Cleanup(func() { _ = unix.Unmount(mnt, unix.MNT_DETACH) })
	var st unix.Statfs_t
	if err := unix.Statfs(mnt, &st); err != nil {
		t.Fatal(err)
	}
	if st.Type != unix.EXT4_SUPER_MAGIC {
		t.Fatalf("the ext2 mount has s_magic %#x, want %#x", st.Type, unix.EXT4_SUPER_MAGIC)
	}
	return mnt
}

// attachLoop binds img to a free loop device (what losetup --find does) and
// detaches it at cleanup. Done with the loop ioctls rather than losetup so the
// test needs no util-linux in the guest.
func attachLoop(t *testing.T, img string) string {
	t.Helper()
	ctl, err := unix.Open("/dev/loop-control", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/loop-control: %v", err)
	}
	defer unix.Close(ctl)
	backing, err := unix.Open(img, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(backing)
	// LOOP_CTL_GET_FREE can hand the same device to a racing caller; LOOP_SET_FD
	// then fails EBUSY for the loser, which asks again.
	for try := 0; try < 16; try++ {
		n, err := unix.IoctlRetInt(ctl, unix.LOOP_CTL_GET_FREE)
		if err != nil {
			t.Fatalf("LOOP_CTL_GET_FREE: %v", err)
		}
		dev := fmt.Sprintf("/dev/loop%d", n)
		fd, err := unix.Open(dev, unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatalf("open %s: %v", dev, err)
		}
		err = unix.IoctlSetInt(fd, unix.LOOP_SET_FD, backing)
		// Not held open: a kernel without CONFIG_BLK_DEV_WRITE_MOUNTED (6.8+)
		// refuses to mount a block device someone has open for writing.
		unix.Close(fd)
		if errors.Is(err, unix.EBUSY) {
			continue
		}
		if err != nil {
			t.Fatalf("LOOP_SET_FD %s: %v", dev, err)
		}
		t.Cleanup(func() {
			if fd, err := unix.Open(dev, unix.O_RDONLY|unix.O_CLOEXEC, 0); err == nil {
				_ = unix.IoctlSetInt(fd, unix.LOOP_CLR_FD, 0)
				unix.Close(fd)
			}
		})
		return dev
	}
	t.Fatal("no free loop device after 16 tries")
	return ""
}

func mkSub(t *testing.T, dir, name string) string {
	t.Helper()
	d := filepath.Join(dir, name)
	if err := os.Mkdir(d, 0o777); err != nil {
		t.Fatal(err)
	}
	return d
}

// openLog keeps every openat event the consumer reads.
type openLog struct {
	ch   chan *OpenatEvent
	seen []*OpenatEvent
}

func collectOpens(t *testing.T, c *Consumer) *openLog {
	t.Helper()
	l := &openLog{ch: make(chan *OpenatEvent, 1<<16)}
	go func() {
		for {
			ev, err := c.Read()
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					continue
				}
				close(l.ch)
				return
			}
			if ev.Type == EVT_OPENAT && ev.Openat != nil {
				o := *ev.Openat
				l.ch <- &o
			}
		}
	}()
	return l
}

// lastRead is the last read-only open of path by pid, waiting up to 10s for
// the ring to deliver it.
func (l *openLog) lastRead(t *testing.T, pid int, path string) *OpenatEvent {
	t.Helper()
	find := func() *OpenatEvent {
		var last *OpenatEvent
		for _, ev := range l.seen {
			if int(ev.TGID) == pid && ev.Path == path && ev.FD >= 0 && ev.Flags&(O_WRONLY|O_RDWR|O_CREAT) == 0 {
				last = ev
			}
		}
		return last
	}
	deadline := time.After(10 * time.Second)
	for {
		if ev := find(); ev != nil {
			return ev
		}
		select {
		case ev, ok := <-l.ch:
			if !ok {
				t.Fatalf("the ring closed before a read of %s by %d arrived", path, pid)
			}
			l.seen = append(l.seen, ev)
		case <-deadline:
			t.Fatalf("no read-only open of %s by pid %d among %d open events", path, pid, len(l.seen))
		}
	}
}

type bornReuseHelper struct {
	pid int
	in  io.Writer
	out *bufio.Reader
}

func startBornReuseHelper(t *testing.T, role string) *bornReuseHelper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestBornReuseHelperProcess$") //nolint:gosec // re-exec of this test binary
	cmd.Env = append(os.Environ(), bornReuseHelperEnv+"="+role)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close(); _ = cmd.Wait() })
	h := &bornReuseHelper{pid: cmd.Process.Pid, in: in, out: bufio.NewReader(out)}
	h.do(t, "ready")
	return h
}

func (h *bornReuseHelper) ask(t *testing.T, args ...string) string {
	t.Helper()
	if _, err := fmt.Fprintln(h.in, strings.Join(args, " ")); err != nil {
		t.Fatal(err)
	}
	line, err := h.out.ReadString('\n')
	if err != nil {
		t.Fatalf("helper %v: %v", args, err)
	}
	return strings.TrimSpace(line)
}

func (h *bornReuseHelper) do(t *testing.T, args ...string) {
	t.Helper()
	if r := h.ask(t, args...); r != "ok" {
		t.Fatalf("helper %v: %s", args, r)
	}
}

func (h *bornReuseHelper) stat(t *testing.T, path string) (uint64, uint32) {
	t.Helper()
	f := strings.Fields(h.ask(t, "stat", path))
	if len(f) != 3 || f[0] != "ok" {
		t.Fatalf("helper stat %s: %v", path, f)
	}
	ino, err1 := strconv.ParseUint(f[1], 10, 64)
	gen, err2 := strconv.ParseUint(f[2], 10, 32)
	if err1 != nil || err2 != nil {
		t.Fatalf("helper stat %s: %v", path, f)
	}
	return ino, uint32(gen)
}

// TestBornReuseHelperProcess is the build or the outsider, by its
// environment; it does exactly what it is told, one line at a time.
func TestBornReuseHelperProcess(t *testing.T) {
	if os.Getenv(bornReuseHelperEnv) == "" {
		// Not a skip: the kernel matrix fails every skip it has no
		// allowlist entry for, and run directly this has nothing to do.
		return
	}
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) == 0 {
			continue
		}
		fmt.Println(bornReuseStep(f))
	}
	if err := in.Err(); err != nil {
		t.Fatal(err)
	}
	os.Exit(0)
}

// The outsider's unlinkspin goroutine (TestBornLedger_DeathRacingABirthIsNotLost).
var (
	bornSpinStop atomic.Bool
	bornSpinDone chan struct{}
	bornReadRets []string // readspin's open return times, read after stopread joins it
)

func bornReuseStep(f []string) string {
	fail := func(err error) string { return "err " + strings.ReplaceAll(err.Error(), "\n", " ") }
	switch f[0] {
	case "ready":
		return "ok"
	case "create": // a brand-new file holding the build's bytes
		if err := writeNew(f[1], "build\n", unix.O_RDWR); err != nil {
			return fail(err)
		}
		return "ok"
	case "unlink":
		if err := unix.Unlink(f[1]); err != nil {
			return fail(err)
		}
		return "ok"
	case "stat":
		ino, gen, err := inoGen(f[1])
		if err != nil {
			return fail(err)
		}
		return fmt.Sprintf("ok %d %d", ino, gen)
	case "read":
		b, err := os.ReadFile(f[1])
		if err != nil {
			return fail(err)
		}
		// One reply line per command: a file of several lines reads back
		// space-joined.
		return "ok " + strings.Join(strings.Fields(string(b)), " ")
	case "write": // the outsider appends to an existing file
		fd, err := unix.Open(f[1], unix.O_WRONLY|unix.O_APPEND|unix.O_CLOEXEC, 0)
		if err != nil {
			return fail(err)
		}
		defer unix.Close(fd)
		if _, err := unix.Write(fd, []byte("evil\n")); err != nil {
			return fail(err)
		}
		return "ok"
	case "rename":
		if err := unix.Rename(f[1], f[2]); err != nil {
			return fail(err)
		}
		return "ok"
	case "link":
		if err := unix.Link(f[1], f[2]); err != nil {
			return fail(err)
		}
		return "ok"
	case "tmpfile": // an unnamed file of the build's bytes, closed: the inode dies
		fd, err := unix.Open(f[1], unix.O_TMPFILE|unix.O_RDWR|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return fail(err)
		}
		defer unix.Close(fd)
		if _, err := unix.Write(fd, []byte("build\n")); err != nil {
			return fail(err)
		}
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fail(err)
		}
		return fmt.Sprintf("ok %d", st.Ino)
	case "unlinkspin": // unlink f[1] in a tight loop until stopspin
		bornSpinStop.Store(false)
		bornSpinDone = make(chan struct{})
		go func(p string, done chan struct{}) {
			defer close(done)
			for !bornSpinStop.Load() {
				_ = unix.Unlink(p)
			}
		}(f[1], bornSpinDone)
		return "ok"
	case "readspin": // open and read f[1] in a tight loop until stopread
		bornSpinStop.Store(false)
		bornSpinDone = make(chan struct{})
		bornReadRets = nil
		go func(p string, done chan struct{}) {
			defer close(done)
			buf := make([]byte, 64)
			var ts unix.Timespec
			for !bornSpinStop.Load() {
				fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
				if err != nil {
					continue
				}
				_ = unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts)
				bornReadRets = append(bornReadRets, strconv.FormatInt(ts.Nano(), 10))
				_, _ = unix.Read(fd, buf)
				unix.Close(fd)
			}
		}(f[1], bornSpinDone)
		return "ok"
	case "stopread": // stop readspin; reply with each open's return time
		if bornSpinDone == nil {
			return "err no spin running"
		}
		bornSpinStop.Store(true)
		<-bornSpinDone
		bornSpinDone = nil
		return strings.TrimSpace("ok " + strings.Join(bornReadRets, ","))
	case "createempty": // a brand-new empty file, nothing written
		fd, err := unix.Open(f[1], unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return fail(err)
		}
		unix.Close(fd)
		return "ok"
	case "stopspin":
		if bornSpinDone == nil {
			return "err no spin running"
		}
		bornSpinStop.Store(true)
		<-bornSpinDone
		bornSpinDone = nil
		return "ok"
	case "racebirth": // create f[1] f[2] times, each time reopening the unlinked inode
		n, err := strconv.Atoi(f[2])
		if err != nil {
			return fail(err)
		}
		inos := make([]string, 0, n)
		for i := 0; i < n; i++ {
			fd, err := unix.Open(f[1], unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
			if errors.Is(err, unix.EEXIST) {
				i--
				continue
			}
			if err != nil {
				return fail(err)
			}
			var st unix.Stat_t
			gone := false
			for try := 0; try < 1<<22; try++ {
				if err := unix.Stat(f[1], &st); errors.Is(err, unix.ENOENT) {
					gone = true
					break
				}
			}
			if !gone {
				unix.Close(fd)
				return "err the outsider never unlinked " + f[1]
			}
			rfd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
			if err != nil {
				unix.Close(fd)
				return fail(err)
			}
			err = unix.Fstat(rfd, &st)
			unix.Close(rfd)
			unix.Close(fd)
			if err != nil {
				return fail(err)
			}
			inos = append(inos, strconv.FormatUint(st.Ino, 10))
		}
		return "ok " + strings.Join(inos, ",")
	case "reuseempty", "reusemknod": // bring an inode number back with no write open
		target, _ := strconv.ParseUint(f[2], 10, 64)
		for i := 0; i < 4096; i++ {
			p := filepath.Join(f[1], fmt.Sprintf("%s%d", f[0], i))
			if f[0] == "reusemknod" {
				if err := unix.Mknod(p, unix.S_IFREG|0o644, 0); err != nil {
					return fail(err)
				}
			} else {
				fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
				if err != nil {
					return fail(err)
				}
				unix.Close(fd)
			}
			ino, _, err := inoGen(p)
			if err != nil {
				return fail(err)
			}
			if ino == target {
				return "ok " + p
			}
		}
		return "noreuse after 4096 creates"
	case "createreuse", "reuse":
		target, _ := strconv.ParseUint(f[2], 10, 64)
		for i := 0; i < 4096; i++ {
			p := filepath.Join(f[1], fmt.Sprintf("%s%d", f[0], i))
			content, mode := "build\n", unix.O_RDWR
			if f[0] == "reuse" {
				content, mode = "evil\n", unix.O_WRONLY
			}
			if err := writeNew(p, content, mode); err != nil {
				return fail(err)
			}
			ino, _, err := inoGen(p)
			if err != nil {
				return fail(err)
			}
			if ino != target {
				continue
			}
			if f[0] == "reuse" {
				gen, _ := strconv.ParseUint(f[3], 10, 32)
				if err := setGen(p, uint32(gen)); err != nil {
					return "nosetversion " + err.Error()
				}
			}
			return "ok " + p
		}
		return "noreuse after 4096 creates"
	}
	if reply, ok := bornRaceStep(f); ok {
		return reply
	}
	return "err unknown command " + f[0]
}

func writeNew(p, content string, mode int) error {
	fd, err := unix.Open(p, mode|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	_, err = unix.Write(fd, []byte(content))
	return err
}

func inoGen(p string) (uint64, uint32, error) {
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		return 0, 0, err
	}
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, 0, err
	}
	defer unix.Close(fd)
	gen, err := unix.IoctlGetUint32(fd, fsIocGetVersion)
	return st.Ino, gen, err
}

// setGen sets p's generation through a READ-ONLY descriptor, as the attack
// does, and checks it took.
func setGen(p string, gen uint32) error {
	fd, err := unix.Open(p, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.IoctlSetPointerInt(fd, fsIocSetVersion, int(gen)); err != nil {
		return err
	}
	got, err := unix.IoctlGetUint32(fd, fsIocGetVersion)
	if err != nil {
		return err
	}
	if got != gen {
		return fmt.Errorf("generation is %#x after setting %#x", got, gen)
	}
	return nil
}
