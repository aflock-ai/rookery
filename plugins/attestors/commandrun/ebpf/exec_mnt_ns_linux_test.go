// jade:ring local
// Copyright 2026 TestifySec, Inc.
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
	"strconv"
	"strings"
	"testing"
	"time"
)

// mntNsOf is the inode number of the mount namespace /proc/<pid>/ns/mnt names.
func mntNsOf(t *testing.T, pid string) uint32 {
	t.Helper()
	link, err := os.Readlink("/proc/" + pid + "/ns/mnt")
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(link, "mnt:["), "]"), 10, 32)
	if err != nil {
		t.Fatalf("parse %q: %v", link, err)
	}
	return uint32(n)
}

// TestEBPFExecRecordsTheMountNamespace runs on a real kernel: an exec in our
// own mount namespace carries our namespace's inode number, and an exec
// inside a rootless user and mount namespace (where a build could bind-mount
// its own code over a system path) carries another one.
func TestEBPFExecRecordsTheMountNamespace(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	if missing, perr := KernelLacks(); perr == nil && len(missing) != 0 {
		t.Skipf("this kernel cannot load cilock's eBPF object, it lacks %s", strings.Join(missing, ", "))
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
	dir := t.TempDir()
	host := filepath.Join(dir, "mntns-host")
	inner := filepath.Join(dir, "mntns-inner")
	copyExecutable(t, "/bin/true", host)
	copyExecutable(t, "/bin/true", inner)

	got := make(chan *ExecveEvent, 64)
	go func() {
		defer close(got)
		for {
			ev, err := c.Read()
			if err != nil {
				return
			}
			if ev.Execve != nil {
				got <- ev.Execve
			}
		}
	}()
	if err := exec.Command(host).Run(); err != nil {
		t.Fatalf("run %s: %v", host, err)
	}
	unshared := exec.Command("unshare", "-Urm", inner).Run() == nil

	var hostEv, innerEv *ExecveEvent
	deadline := time.After(15 * time.Second)
	for hostEv == nil || (unshared && innerEv == nil) {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended early")
			}
			if ev.FromEntry {
				continue
			}
			switch ev.Filename {
			case host:
				hostEv = ev
			case inner:
				innerEv = ev
			}
		case <-deadline:
			t.Fatalf("saw host=%v inner=%v within 15s", hostEv != nil, innerEv != nil)
		}
	}
	if own := mntNsOf(t, "self"); !hostEv.MntNsValid || hostEv.MntNs != own {
		t.Fatalf("exec in our namespace: mnt_ns %d (valid %v), want %d", hostEv.MntNs, hostEv.MntNsValid, own)
	}
	if !unshared {
		t.Skip("unshare -Urm is not available here; the second half needs a rootless mount namespace")
	}
	if !innerEv.MntNsValid || innerEv.MntNs == hostEv.MntNs {
		t.Fatalf("exec in a rootless mount namespace: mnt_ns %d (valid %v), the same as ours %d", innerEv.MntNs, innerEv.MntNsValid, hostEv.MntNs)
	}
}
