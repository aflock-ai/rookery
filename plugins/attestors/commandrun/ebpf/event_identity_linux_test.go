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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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
