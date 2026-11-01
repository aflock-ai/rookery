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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const mmapDedupHelperEnv = "CILOCK_MMAP_DEDUP_HELPER_FILE"

// A process that maps a write-opened file privately and then maps the same
// descriptor shared must produce a MAP_SHARED mmap event: userspace reads that
// event as write evidence for the path (a store through a shared mapping has
// no write(2) to count), and a per-(pid, file) dedup that ignores the mapping
// kind dropped it behind the private one (#16245).
func TestSharedMappingAfterPrivateOneIsReported(t *testing.T) {
	hasCaps, capEff := bpfLoadCapabilities()
	if !hasCaps {
		skipOrFailUnprivileged(t, "runner lacks CAP_SYS_ADMIN and CAP_BPF+CAP_PERFMON ("+capEff+")")
	}
	c, err := Open()
	if err != nil && strings.HasPrefix(err.Error(), "remove memlock:") {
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

	target := filepath.Join(t.TempDir(), "mapped.bin")
	if err := os.WriteFile(target, make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	ino := st.Sys().(*syscall.Stat_t).Ino

	cmd := exec.Command(os.Args[0], "-test.run=^TestMmapDedupHelperProcess$") //nolint:gosec // re-exec of this test binary
	cmd.Env = append(os.Environ(), mmapDedupHelperEnv+"="+target)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("helper: %v: %s", err, out)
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
	private, shared := false, false
	for !shared {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended")
			}
			s := ev.Security
			if s == nil || s.SyscallNr != secMmap || s.Args[3] != uint64(ino) { //nolint:unconvert // Stat_t field widths differ across GOARCH
				continue
			}
			if s.Args[1]&unix.MAP_SHARED != 0 {
				shared = true
			} else {
				private = true
			}
		case <-deadline:
			t.Fatalf("no MAP_SHARED mmap event for %s within 10s (private one seen: %v)", target, private)
		}
	}
}

// TestMmapDedupHelperProcess is the watched child: it opens the file for
// writing, maps it privately, then maps the same descriptor shared.
func TestMmapDedupHelperProcess(t *testing.T) {
	path := os.Getenv(mmapDedupHelperEnv)
	if path == "" {
		t.Skip("run by TestSharedMappingAfterPrivateOneIsReported")
	}
	fd, err := unix.Open(path, unix.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	priv, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Munmap(priv) }()
	shared, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatal(err)
	}
	shared[0] = 1
	if err := unix.Munmap(shared); err != nil {
		t.Fatal(err)
	}
}
