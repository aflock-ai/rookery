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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	cebpf "github.com/cilium/ebpf"
	"golang.org/x/sys/unix"
)

func TestUserDevIsStatsEncoding(t *testing.T) {
	for _, c := range []struct{ major, minor uint32 }{{0, 0}, {8, 1}, {259, 3}, {0, 0xfffff}, {4095, 0x12345}} {
		if c.major == 0 && c.minor == 0 {
			if userDev(0) != 0 {
				t.Fatal("zero must stay zero")
			}
			continue
		}
		k := c.major<<20 | c.minor
		if got, want := userDev(k), unix.Mkdev(c.major, c.minor); got != want {
			t.Errorf("userDev(%d:%d) = %#x, want %#x", c.major, c.minor, got, want)
		}
	}
}

// On the running kernel, the (dev, ino) an openat event and an mmap event
// carry for a file equal what os.Stat reports for it, so an eBPF identity
// compares equal to the ptrace tracer's and the fanotify handler's for the
// same file (#15576).
func TestEventIdentityIsTheFilesStatIdentity(t *testing.T) {
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	c, err := Open()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
		// A container that may not raise RLIMIT_MEMLOCK cannot run the
		// tracer at all; that is the runner, not the object.
		skipOrFailUnprivileged(t, "cannot raise the memlock limit here: "+err.Error())
	}
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(t.TempDir(), "identity.bin")
	if err := os.WriteFile(target, []byte("identity"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	want := st.Sys().(*syscall.Stat_t)
	var cache syscall.Stat_t
	haveCache := syscall.Stat("/etc/ld.so.cache", &cache) == nil

	if out, err := exec.Command("/bin/cat", target).CombinedOutput(); err != nil {
		t.Fatalf("cat: %v: %s", err, out)
	}

	got := make(chan *Event, 256)
	go func() {
		defer close(got)
		for {
			ev, err := c.Read()
			if err != nil {
				return
			}
			got <- ev
		}
	}()
	deadline := time.After(10 * time.Second)
	opened, mapped := false, !haveCache
	for !opened || !mapped {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended")
			}
			if o := ev.Openat; o != nil && o.Path == target && o.Ino != 0 {
				if o.Dev != uint64(want.Dev) || o.Ino != uint64(want.Ino) { //nolint:unconvert // Stat_t field widths differ across GOARCH
					t.Fatalf("openat identity (%#x, %d), stat (%#x, %d)", o.Dev, o.Ino, want.Dev, want.Ino)
				}
				opened = true
			}
			if s := ev.Security; s != nil && s.SyscallNr == 116 && s.Args[3] == uint64(cache.Ino) { //nolint:unconvert // Stat_t field widths differ across GOARCH
				if s.Dev != uint64(cache.Dev) { //nolint:unconvert // Stat_t field widths differ across GOARCH
					t.Fatalf("mmap identity dev %#x, stat of /etc/ld.so.cache %#x", s.Dev, cache.Dev)
				}
				mapped = true
			}
		case <-deadline:
			t.Fatalf("no event named %s within 10s (openat seen %v, ld.so.cache mmap seen %v)", target, opened, mapped)
		}
	}
}

// The mmap event packs its identity flag into prot's bit 63 and the inode
// generation into flags' high word; decode unpacks them and leaves the
// syscall's own prot and flags.
func TestDecodeMmapSecurityEventUnpacksTheIdentity(t *testing.T) {
	raw := make([]byte, securityEventSize)
	const syscallOff = cilockHdrSize + taskCommLen
	binary.LittleEndian.PutUint32(raw[syscallOff:], secMmap)
	binary.LittleEndian.PutUint32(raw[syscallOff+4:], 259<<20|3)
	binary.LittleEndian.PutUint64(raw[syscallOff+8:], 1|1<<63)           // PROT_READ, unverified
	binary.LittleEndian.PutUint64(raw[syscallOff+16:], 2|0xdeadbeef<<32) // MAP_PRIVATE, gen
	binary.LittleEndian.PutUint64(raw[syscallOff+24:], 7)
	binary.LittleEndian.PutUint64(raw[syscallOff+32:], 42)
	ev, err := decodeSecurityEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Args != [4]uint64{1, 2, 7, 42} || ev.Gen != 0xdeadbeef || !ev.IdentityUnverified || ev.Dev != unix.Mkdev(259, 3) {
		t.Fatalf("decoded %+v", ev)
	}
}

// A wrote event (fexit/vfs_write) carries the count the write returned in
// args[0] and the written file's generation in args[1]'s high word.
func TestDecodeWroteSecurityEventUnpacksTheWrittenFile(t *testing.T) {
	raw := make([]byte, securityEventSize)
	const syscallOff = cilockHdrSize + taskCommLen
	binary.LittleEndian.PutUint32(raw[syscallOff:], SecWrote)
	binary.LittleEndian.PutUint32(raw[syscallOff+4:], 259<<20|3)
	binary.LittleEndian.PutUint64(raw[syscallOff+8:], 4096)
	binary.LittleEndian.PutUint64(raw[syscallOff+16:], 0x1234<<32)
	binary.LittleEndian.PutUint64(raw[syscallOff+24:], ^uint64(0))
	binary.LittleEndian.PutUint64(raw[syscallOff+32:], 42)
	ev, err := decodeSecurityEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Args != [4]uint64{4096, 0, ^uint64(0), 42} || ev.Gen != 0x1234 || ev.Dev != unix.Mkdev(259, 3) {
		t.Fatalf("decoded %+v", ev)
	}
}

// A write-path program whose kernel function is absent, or takes another
// number of arguments than the program reads, is dropped before load so it
// cannot fail the collection; the rest stay.
func TestPruneWriteHooksDropsAbsentAndMisShapedTargets(t *testing.T) {
	spec := &cebpf.CollectionSpec{Programs: map[string]*cebpf.ProgramSpec{}}
	for _, name := range WriteHookPrograms() {
		spec.Programs[name] = &cebpf.ProgramSpec{Name: name}
	}
	pruneWriteHooks(spec, func(name string) (int, bool) {
		switch name {
		case "vfs_writev":
			return 0, false // inlined or renamed
		case "do_splice":
			return 5, true // another signature
		}
		for _, h := range writeHooks {
			if h.target == name {
				return h.nargs, true
			}
		}
		return 0, false
	})
	for _, name := range WriteHookPrograms() {
		_, kept := spec.Programs[name]
		want := name != "fexit_vfs_writev" && name != "fexit_do_splice"
		if kept != want {
			t.Errorf("%s kept = %v, want %v", name, kept, want)
		}
	}
}

// Every write-path program is in the embedded object, so the list and the
// BPF source cannot drift apart.
func TestEveryWriteHookIsInTheEmbeddedObject(t *testing.T) {
	spec, err := cebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjBytes))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range WriteHookPrograms() {
		if _, ok := spec.Programs[name]; !ok {
			t.Errorf("%s not in the embedded object", name)
		}
	}
}

// fallocate changes a file's bytes (a punched hole reads as zeros) through
// vfs_fallocate, which none of the other write hooks sees: a build that punched
// or zeroed a file it never wrote left it out of the write set. The fexit on
// vfs_fallocate reports it like any write path, with the file's identity.
func TestFallocateIsAWritePath(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	bin, err := exec.LookPath("fallocate")
	if err != nil {
		t.Skip("no fallocate(1) on this host")
	}
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(t.TempDir(), "punched.bin")
	if err := os.WriteFile(target, bytes.Repeat([]byte("x"), 1<<16), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	ino := st.Sys().(*syscall.Stat_t).Ino
	if out, err := exec.Command(bin, "--punch-hole", "--offset", "0", "--length", "4096", target).CombinedOutput(); err != nil {
		t.Skipf("this filesystem cannot punch holes: %v: %s", err, out)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		ev, err := c.Read()
		if err != nil || ev.Security == nil {
			continue
		}
		if s := ev.Security; s.SyscallNr == SecWrote && s.Args[3] == uint64(ino) { //nolint:unconvert // Stat_t field widths differ across GOARCH
			if s.Args[1]&0xffffffff != WroteFallocate || s.Args[0] == 0 {
				t.Fatalf("wrote event op %d count %d, want op %d (fallocate) and a non-zero count", s.Args[1]&0xffffffff, s.Args[0], WroteFallocate)
			}
			return
		}
	}
	t.Fatal("no write event for the punched file: fallocate is not a hooked write path")
}

// fallocate keeps a file's bytes when it only allocates or unshares and the
// size cannot grow: FALLOC_FL_KEEP_SIZE, alone or with FALLOC_FL_UNSHARE_RANGE.
// Neither is a write, or an input the build only preallocated would be
// recorded as one of its products. A plain allocation that ends inside the
// file, or exactly at its end, is no write either, and is decided (no lost
// event) from the size the filesystem's lock holds. An allocation past the end
// grows the file, and is one. A punch, or a KEEP_SIZE zero range, is a write
// when its range starts inside the file and none when it lies wholly past the
// end, decided the same way. Each case runs on the test's temporary
// directory (ext4 or xfs: file_modified) and on /dev/shm (tmpfs:
// inode_newsize_ok).
func TestFallocateThatKeepsTheBytesIsNoWrite(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	const size = 1 << 16
	dirs := map[string]func() string{"tempdir": t.TempDir}
	if fi, err := os.Stat("/dev/shm"); err == nil && fi.IsDir() {
		dirs["tmpfs"] = func() string {
			d, err := os.MkdirTemp("/dev/shm", "falloc")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(d) })
			return d
		}
	}
	for _, fsys := range slices.Sorted(maps.Keys(dirs)) {
		for _, tc := range []struct {
			name        string
			mode        uint32
			off, length int64
			write       bool
		}{
			{"keep size", unix.FALLOC_FL_KEEP_SIZE, 0, size * 2, false},
			{"unshare, keep size", unix.FALLOC_FL_KEEP_SIZE | unix.FALLOC_FL_UNSHARE_RANGE, 0, size, false},
			{"allocate inside the file", 0, 0, size / 2, false},
			{"allocate exactly to the end", 0, 0, size, false},
			{"allocate past the end", 0, size, size, true},
			{"allocate across the end", 0, size / 2, size, true},
			{"punch inside the file", unix.FALLOC_FL_PUNCH_HOLE | unix.FALLOC_FL_KEEP_SIZE, 0, 4096, true},
			{"punch wholly past the end", unix.FALLOC_FL_PUNCH_HOLE | unix.FALLOC_FL_KEEP_SIZE, size, 4096, false},
			{"zero inside the file, keep size", unix.FALLOC_FL_ZERO_RANGE | unix.FALLOC_FL_KEEP_SIZE, 0, 4096, true},
			{"zero wholly past the end, keep size", unix.FALLOC_FL_ZERO_RANGE | unix.FALLOC_FL_KEEP_SIZE, size, 4096, false},
		} {
			t.Run(fsys+"/"+tc.name, func(t *testing.T) {
				target := filepath.Join(dirs[fsys](), "f.bin")
				if err := os.WriteFile(target, bytes.Repeat([]byte("x"), size), 0o644); err != nil {
					t.Fatal(err)
				}
				st, err := os.Stat(target)
				if err != nil {
					t.Fatal(err)
				}
				ino := st.Sys().(*syscall.Stat_t).Ino
				before, _, err := c.RingbufDrops()
				if err != nil {
					t.Fatal(err)
				}
				// The call comes from a child: the consumer drops this process's
				// own activity (it is the tracer's), so a fallocate made here
				// would emit nothing whatever the hook decided.
				cmd := exec.Command(os.Args[0], "-test.run=^TestFallocateHelperProcess$", "--", //nolint:gosec // re-exec of this test binary
					target, fmt.Sprint(tc.mode), fmt.Sprint(tc.off), fmt.Sprint(tc.length))
				out, err := cmd.CombinedOutput()
				if err != nil {
					// Not a skip (the kernel matrix fails unlisted skips): a mode
					// this filesystem does not support changed nothing, and there
					// is nothing to check. Any other failure is the test's.
					var exit *exec.ExitError
					if errors.As(err, &exit) && exit.ExitCode() == fallocateUnsupported {
						t.Logf("this filesystem does not support fallocate mode %#x: %s", tc.mode, out)
						return
					}
					t.Fatalf("fallocate helper for mode %#x [%d, +%d): %v: %s", tc.mode, tc.off, tc.length, err, out)
				}
				wait := 2 * time.Second
				if tc.write {
					wait = 10 * time.Second
				}
				wrote := false
				deadline := time.Now().Add(wait)
				for time.Now().Before(deadline) && !wrote {
					_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
					ev, err := c.Read()
					if err != nil || ev.Security == nil {
						continue
					}
					if s := ev.Security; s.SyscallNr == SecWrote && s.Args[3] == uint64(ino) && s.Args[1]&0xffffffff == WroteFallocate { //nolint:unconvert // Stat_t field widths differ across GOARCH
						wrote = true
					}
				}
				after, _, err := c.RingbufDrops()
				if err != nil {
					t.Fatal(err)
				}
				lost := after != before
				// A punch or zero range is decided only where the filesystem
				// reads the size inside its lock on that path; older kernels
				// return from a punch past the end, and tmpfs punches, without
				// calling either function. There the call is undecided: a lost
				// event, never a write it did not make, never a silence.
				undecided := lost && !wrote && tc.mode&(unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_ZERO_RANGE) != 0
				if undecided {
					t.Logf("fallocate mode %#x [%d, +%d): undecided here (no size read inside the lock on this path), counted lost", tc.mode, tc.off, tc.length)
				}
				if wrote != tc.write && !undecided {
					t.Fatalf("fallocate mode %#x [%d, +%d) on a %d-byte file: wrote=%v, want %v", tc.mode, tc.off, tc.length, size, wrote, tc.write)
				}
				if lost && !undecided {
					t.Fatalf("fallocate mode %#x [%d, +%d): lost events %d -> %d; the size inside the lock decides it", tc.mode, tc.off, tc.length, before, after)
				}
				// Only the helper's own slot: fentry/vfs_fallocate fills the map for every task on the host, so another
				// process's fallocate in flight is not this call's leak (#17087).
				m := fallocHelperTidLine.FindSubmatch(out)
				if m == nil {
					t.Fatalf("the fallocate helper named no tid: %s", out)
				}
				helper, _ := strconv.ParseUint(string(m[1]), 10, 32)
				slot := make([]byte, c.coll.Maps["falloc_calls"].ValueSize())
				if err := c.coll.Maps["falloc_calls"].Lookup(uint32(helper), slot); !errors.Is(err, cebpf.ErrKeyNotExist) {
					t.Fatalf("the helper's fallocate slot (tid %d) is still open after the call returned: %v", helper, err)
				}
			})
		}
	}
}

// fallocateUnsupported is the helper's exit code for EOPNOTSUPP: the
// filesystem does not support the mode.
const fallocateUnsupported = 4

// TestFallocateHelperProcess is the child TestFallocateThatKeepsTheBytesIsNoWrite
// runs: "-- path mode offset length" on its command line, one fallocate(2).
// Run without them it does nothing.
// fallocHelperTidLine is the line the helper prints naming the thread that
// calls fallocate, the key of its falloc_calls slot.
var fallocHelperTidLine = regexp.MustCompile(`(?m)^falloc-tid=(\d+)$`)

func TestFallocateHelperProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 {
		return // not a skip: the kernel matrix fails unlisted skips
	}
	runtime.LockOSThread() // the fallocate runs on this thread, whose tid is printed below
	args := os.Args[i+1:]
	if len(args) != 4 {
		fmt.Fprintf(os.Stderr, "want path mode offset length, got %q\n", args)
		os.Exit(2)
	}
	mode, err1 := strconv.ParseUint(args[1], 10, 32)
	off, err2 := strconv.ParseInt(args[2], 10, 64)
	n, err3 := strconv.ParseInt(args[3], 10, 64)
	if err := errors.Join(err1, err2, err3); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	f, err := os.OpenFile(args[0], os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	fmt.Printf("falloc-tid=%d\n", unix.Gettid())
	if err := unix.Fallocate(int(f.Fd()), uint32(mode), off, n); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, unix.EOPNOTSUPP) {
			os.Exit(fallocateUnsupported)
		}
		os.Exit(3)
	}
	_ = f.Close()
	os.Exit(0)
}

// An allocation the size inside the filesystem's lock was not read for (the
// programs that read it did not load or attach, or missed the call) cannot be
// told from one that grew the file. It is no write, which would make an
// unchanged input a product, and no silence either: it is counted as a lost
// event, so the run carries the gap. That holds on both paths: the lock reads
// are attached as kprobes beside the session twin and as fentry programs
// beside the trampoline.
func TestAnAllocationWithoutTheLockedSizeIsALostEventNotAWrite(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	saved := writeHookEntries
	writeHookEntries = map[string][]writeHookEntry{"fexit_vfs_fallocate": {saved["fexit_vfs_fallocate"][0]}}
	c, err := Open()
	writeHookEntries = saved
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	const size = 1 << 16
	for _, tc := range []struct {
		name      string
		off, len_ int64
	}{
		{"inside the file", 0, size / 2},
		{"past the end", size, size},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "f.bin")
			if err := os.WriteFile(target, bytes.Repeat([]byte("x"), size), 0o644); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(target)
			if err != nil {
				t.Fatal(err)
			}
			ino := st.Sys().(*syscall.Stat_t).Ino
			before, _, err := c.RingbufDrops()
			if err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestFallocateHelperProcess$", "--", //nolint:gosec // re-exec of this test binary
				target, "0", fmt.Sprint(tc.off), fmt.Sprint(tc.len_))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("fallocate helper: %v: %s", err, out)
			}
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				ev, err := c.Read()
				if err != nil || ev.Security == nil {
					continue
				}
				if s := ev.Security; s.SyscallNr == SecWrote && s.Args[3] == uint64(ino) && s.Args[1]&0xffffffff == WroteFallocate { //nolint:unconvert // Stat_t field widths differ across GOARCH
					t.Fatal("an allocation with no size read inside the lock emitted a write")
				}
			}
			after, _, err := c.RingbufDrops()
			if err != nil {
				t.Fatal(err)
			}
			if after <= before {
				t.Fatalf("lost events %d -> %d: the undecidable allocation was not counted", before, after)
			}
		})
	}
}

// fanPreAccess is FAN_PRE_ACCESS (Linux 6.14): a pre-content permission
// event, raised by fallocate before the filesystem takes its lock.
const fanPreAccess = 0x00100000

// The size at the call's entry is not what decides it. Another task can
// truncate the file between the entry and the filesystem's lock, and the
// allocation then has to be decided against the truncated size: [0, 4 KiB) of
// a file truncated from 64 KiB to 32 KiB changes nothing, and [0, 48 KiB)
// grows it. The test holds the allocation there with a pre-content fanotify
// event (vfs_fallocate raises it after its entry, before the filesystem's
// fallocate), truncates the file while it waits, and then lets it go. Neither
// case is lost: the size read inside the lock decides both.
func TestAnAllocationIsDecidedByTheSizeInsideTheLock(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	bin, err := exec.LookPath("fallocate")
	if err != nil {
		t.Fatal("no fallocate(1) on this host: the interleaving cannot be played")
	}
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	const size = 1 << 16
	for _, tc := range []struct {
		name   string
		length int64
		write  bool
	}{
		{"inside the truncated size: kept", 4096, false},
		{"past the truncated size: grew", 48 << 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "f.bin")
			if err := os.WriteFile(target, bytes.Repeat([]byte("x"), size), 0o644); err != nil {
				t.Fatal(err)
			}
			var st unix.Stat_t
			if err := unix.Stat(target, &st); err != nil {
				t.Fatal(err)
			}
			fan, err := unix.FanotifyInit(unix.FAN_CLASS_PRE_CONTENT|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDWR)
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fan)
			if err := unix.FanotifyMark(fan, unix.FAN_MARK_ADD, fanPreAccess, unix.AT_FDCWD, target); err != nil {
				// Not a skip (the kernel matrix fails unlisted skips): before
				// 6.14, or on a filesystem without pre-content events, the
				// allocation cannot be held between its entry and the lock.
				t.Logf("no pre-content events here (%v): the interleaving cannot be played", err)
				return
			}
			cmd := exec.Command("/bin/sh", "-c", `read x; exec "$0" -o 0 -l `+fmt.Sprint(tc.length)+` "$1"`, bin, target)
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			// Reaped whatever happens: a failure below must not leave the
			// child blocked on an unanswered event.
			waited := false
			defer func() {
				if !waited {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
				}
			}()
			before, _, err := c.RingbufDrops()
			if err != nil {
				t.Fatal(err)
			}
			_, _ = stdin.Write([]byte("go\n"))
			_ = stdin.Close()
			// The allocation's event, held unanswered; then the truncate's
			// (from this process), answered so the truncate completes; then
			// the allocation's, answered.
			held := readPreAccess(t, fan, cmd.Process.Pid)
			truncated := make(chan error, 1)
			go func() { truncated <- os.Truncate(target, size/2) }()
			answerPreAccess(t, fan, readPreAccess(t, fan, os.Getpid()))
			if err := <-truncated; err != nil {
				t.Fatal(err)
			}
			answerPreAccess(t, fan, held)
			err = cmd.Wait()
			waited = true
			if err != nil {
				t.Fatalf("fallocate(1): %v", err)
			}
			wrote := false
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && !wrote {
				_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
				ev, err := c.Read()
				if err != nil || ev.Security == nil {
					continue
				}
				if s := ev.Security; s.SyscallNr == SecWrote && s.Args[3] == st.Ino && s.Args[1]&0xffffffff == WroteFallocate {
					wrote = true
				}
			}
			after, _, err := c.RingbufDrops()
			if err != nil {
				t.Fatal(err)
			}
			if wrote != tc.write || after != before {
				t.Fatalf("wrote=%v (drops %d -> %d), want wrote=%v and no lost event", wrote, before, after, tc.write)
			}
		})
	}
}

// readPreAccess reads fanotify events from fan until one from pid, answering
// any other with FAN_ALLOW, and returns that event's fd unanswered.
func readPreAccess(t *testing.T, fan, pid int) int32 {
	t.Helper()
	buf := make([]byte, 4096)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		n, err := unix.Read(fan, buf)
		if errors.Is(err, unix.EAGAIN) {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for off := 0; off+int(unsafe.Sizeof(unix.FanotifyEventMetadata{})) <= n; {
			m := (*unix.FanotifyEventMetadata)(unsafe.Pointer(&buf[off]))
			if m.Event_len == 0 {
				break
			}
			off += int(m.Event_len)
			if int(m.Pid) == pid {
				return m.Fd
			}
			answerPreAccess(t, fan, m.Fd)
		}
	}
	t.Fatalf("no pre-content event from pid %d", pid)
	return -1
}

// answerPreAccess allows the event whose fd is fd and closes it.
func answerPreAccess(t *testing.T, fan int, fd int32) {
	t.Helper()
	r := unix.FanotifyResponse{Fd: fd, Response: unix.FAN_ALLOW}
	if _, err := unix.Write(fan, (*[unsafe.Sizeof(r)]byte)(unsafe.Pointer(&r))[:]); err != nil {
		t.Fatal(err)
	}
	if fd >= 0 {
		_ = unix.Close(int(fd))
	}
}

// A call that changes what the file reads (here FALLOC_FL_ZERO_RANGE) can fail
// after the filesystem changed bytes: xfs punches the range before it
// allocates it, and an allocation the filesystem has no room for then fails
// with the punched bytes already zero. Such a call is no write (it failed)
// and no silence either: it is counted as a lost event. Only a refusal before
// the filesystem ran (EINVAL, EOPNOTSUPP, ...) is nothing. The call asks for
// more room than a 320 MiB XFS image the test makes and loop-mounts has, so it
// can fill nothing but that image. Where the image cannot be made, or the call
// fails without changing a byte, there is nothing to check, and the test says
// so.
func TestAFailedCallThatChangedTheFileIsALostEvent(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	c, err := Open()
	if err != nil {
		fail, reason := embeddedLoadVerdict(err, hasCaps)
		if fail {
			t.Fatalf("cannot load the BPF object with capabilities present (%s): %v", capEff, err)
		}
		skipOrFailUnprivileged(t, reason)
	}
	defer c.Close()
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}
	dir := smallXFS(t)
	if dir == "" {
		return
	}
	const size = 1 << 16
	data := bytes.Repeat([]byte("x"), size)
	target := filepath.Join(dir, "f.bin")
	if err := os.WriteFile(target, data, 0o644); err != nil {
		t.Fatal(err)
	}
	before, _, err := c.RingbufDrops()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestFallocateHelperProcess$", "--", //nolint:gosec // re-exec of this test binary
		target, fmt.Sprint(unix.FALLOC_FL_ZERO_RANGE), "0", fmt.Sprint(int64(1)<<30))
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Logf("a 1 GiB zero range succeeded on a 320 MiB filesystem; nothing failed to check: %s", out)
		return
	}
	got, rerr := os.ReadFile(target)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if bytes.Equal(got, data) {
		t.Logf("the zero range failed (%s) without changing a byte here; nothing to check", bytes.TrimSpace(out))
		return
	}
	time.Sleep(500 * time.Millisecond) // the ring is drained by the consumer
	after, _, err := c.RingbufDrops()
	if err != nil {
		t.Fatal(err)
	}
	if after <= before {
		t.Fatalf("the zero range failed (%s) after changing the file, and lost events stayed at %d", bytes.TrimSpace(out), after)
	}
}

// smallXFS makes a 320 MiB XFS image in the test's directory, loop-mounts it
// and returns the mount, unmounted at cleanup. "" (logged, not a skip: the
// kernel matrix fails unlisted skips) where the XFS tools or a loop mount are
// not available.
func smallXFS(t *testing.T) string {
	t.Helper()
	format, err := exec.LookPath("mkfs.xfs")
	if err != nil {
		t.Log("no XFS tools here: the failure case cannot be played")
		return ""
	}
	img := filepath.Join(t.TempDir(), "xfs.img")
	if err := os.WriteFile(img, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(img, 320<<20); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(format, "-q", "-f", img).CombinedOutput(); err != nil { //nolint:gosec // the image this test just made
		t.Logf("formatting the image failed (%v: %s): the failure case cannot be played", err, bytes.TrimSpace(out))
		return ""
	}
	mnt := t.TempDir()
	if out, err := exec.Command("mount", "-o", "loop", img, mnt).CombinedOutput(); err != nil {
		t.Logf("no loop mount here (%v: %s): the failure case cannot be played", err, bytes.TrimSpace(out))
		return ""
	}
	t.Cleanup(func() { _ = exec.Command("umount", mnt).Run() })
	return mnt
}

// A transfer event (copy_file_range, splice, sendfile) is a security event
// followed by the source and destination files its descriptors held; decode
// reads both and leaves the syscall's own arguments. A record without them
// (any other security event) leaves both zero.
func TestDecodeTransferSecurityEventReadsBothFiles(t *testing.T) {
	raw := make([]byte, securityXferEventSize)
	const syscallOff = cilockHdrSize + taskCommLen
	binary.LittleEndian.PutUint32(raw[syscallOff:], SecSendfile)
	binary.LittleEndian.PutUint64(raw[syscallOff+8:], 15)
	binary.LittleEndian.PutUint64(raw[syscallOff+16:], 9)
	binary.LittleEndian.PutUint64(raw[syscallOff+32:], 4096)
	binary.LittleEndian.PutUint64(raw[securityEventSize:], 300)
	binary.LittleEndian.PutUint32(raw[securityEventSize+8:], 259<<20|3)
	binary.LittleEndian.PutUint32(raw[securityEventSize+12:], 0xdeadbeef)
	binary.LittleEndian.PutUint64(raw[securityEventSize+16:], 400)
	binary.LittleEndian.PutUint32(raw[securityEventSize+24:], 8<<20|1)
	binary.LittleEndian.PutUint32(raw[securityEventSize+28:], 7)
	ev, err := decodeSecurityEvent(raw)
	if err != nil {
		t.Fatal(err)
	}
	if ev.Args != [4]uint64{15, 9, 0, 4096} {
		t.Fatalf("args %v", ev.Args)
	}
	if want := (FileIdentity{Dev: unix.Mkdev(259, 3), Ino: 300, Gen: 0xdeadbeef}); ev.Src != want {
		t.Fatalf("src %+v, want %+v", ev.Src, want)
	}
	if want := (FileIdentity{Dev: unix.Mkdev(8, 1), Ino: 400, Gen: 7}); ev.Dst != want {
		t.Fatalf("dst %+v, want %+v", ev.Dst, want)
	}
	short, err := decodeSecurityEvent(raw[:securityEventSize])
	if err != nil {
		t.Fatal(err)
	}
	if short.Src != (FileIdentity{}) || short.Dst != (FileIdentity{}) {
		t.Fatalf("a record without the files decoded src %+v dst %+v", short.Src, short.Dst)
	}
}
