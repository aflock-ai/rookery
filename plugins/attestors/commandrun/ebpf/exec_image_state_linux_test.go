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
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cilium/ebpf/btf"
)

// inodeCtimeFlavour names the spelling of struct inode's change time in the
// running kernel's BTF, the same three the program's CO-RE flavours try
// (inode_ctime_read in openat_kprobe.bpf.c). It fails the test on an inode with
// none of them.
func inodeCtimeFlavour(t *testing.T) string {
	t.Helper()
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		t.Skipf("no kernel BTF to name the ctime flavour: %v", err)
	}
	var in *btf.Struct
	if err := spec.TypeByName("inode", &in); err != nil {
		t.Skipf("kernel BTF has no struct inode: %v", err)
	}
	names := make([]string, 0, len(in.Members))
	for _, m := range in.Members {
		names = append(names, m.Name)
	}
	flavour := ctimeFlavourOf(names)
	if flavour == "none" {
		// Production still downgrades such a kernel to path-hash, so this is not a
		// product failure. The test fails because a struct inode with none of the
		// three known ctime spellings is a layout nobody has looked at, and a
		// silent early return would let the matrix call that cell green.
		t.Fatalf("kernel BTF has struct inode but none of i_ctime, __i_ctime, i_ctime_sec+i_ctime_nsec; inspect this kernel's layout")
	}
	return flavour
}

// ctimeFlavourOf names the ctime spelling among a struct inode's member names.
func ctimeFlavourOf(members []string) string {
	has := map[string]bool{}
	for _, m := range members {
		has[m] = true
	}
	switch {
	case has["i_ctime_sec"] && has["i_ctime_nsec"]:
		return "i_ctime_sec+i_ctime_nsec"
	case has["__i_ctime"]:
		return "__i_ctime"
	case has["i_ctime"]:
		return "i_ctime"
	}
	return "none"
}

func copyExecutable(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Skipf("no %s to copy: %v", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestEBPFExecRecordsImageState runs on a real kernel (the kernel matrix runs
// it on each cell): exec a binary, read the exec event, and require the
// kernel's (ctime, size) of the image to equal an fstat taken before the
// exec. The cell's resolved ctime flavour is logged so the matrix shows, per
// kernel, which spelling the program found; a kernel with none must report
// no state, never a guess. An interpreted exec (#!) leaves the state clear.
func TestEBPFExecRecordsImageState(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	if missing, perr := KernelLacks(); perr == nil && len(missing) != 0 {
		t.Skipf("this kernel cannot load cilock's eBPF object, it lacks %s", strings.Join(missing, ", "))
	}
	flavour := inodeCtimeFlavour(t)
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
	bin := filepath.Join(dir, "imgstate-bin")
	copyExecutable(t, "/bin/true", bin)
	script := filepath.Join(dir, "imgstate-script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(bin, &st); err != nil {
		t.Fatal(err)
	}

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
	for _, p := range []string{bin, script} {
		if err := exec.Command(p).Run(); err != nil {
			t.Fatalf("run %s: %v", p, err)
		}
	}

	var binEv, scriptEv *ExecveEvent
	deadline := time.After(15 * time.Second)
	for binEv == nil || scriptEv == nil {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatalf("event stream ended before both execs were seen (bin %v, script %v)", binEv != nil, scriptEv != nil)
			}
			if ev.FromEntry {
				continue // the entry kprobe fallback carries no image state by design
			}
			switch ev.Filename {
			case bin:
				binEv = ev
			case script:
				scriptEv = ev
			}
		case <-deadline:
			t.Fatalf("saw exec events for bin=%v script=%v within 15s", binEv != nil, scriptEv != nil)
		}
	}

	t.Logf("ctime flavour resolved by kernel BTF: %s; state valid on the plain exec: %v", flavour, binEv.ImageStateValid)
	// The matrix report lists test names, not logs: an empty subtest named for
	// the outcome is how each cell shows which ctime spelling it resolved.
	t.Run(fmt.Sprintf("btf_ctime=%s,state_valid=%v", flavour, binEv.ImageStateValid), func(*testing.T) {})
	if !binEv.ImageNamed || scriptEv.ImageNamed {
		t.Errorf("ImageNamed: plain exec %v (want true), #! exec %v (want false)", binEv.ImageNamed, scriptEv.ImageNamed)
	}
	if !binEv.ImageIDValid || !binEv.ImageStateValid {
		t.Fatalf("flavour %s resolves but the event has id=%v state=%v: %+v", flavour, binEv.ImageIDValid, binEv.ImageStateValid, binEv)
	}
	if binEv.ImageIno != st.Ino {
		t.Errorf("image ino = %d, fstat %d", binEv.ImageIno, st.Ino)
	}
	if binEv.ImageCtimeSec != int64(st.Ctim.Sec) || int64(binEv.ImageCtimeNsec) != int64(st.Ctim.Nsec) { //nolint:unconvert // Stat_t widths differ by arch
		t.Errorf("image ctime = %d.%09d, fstat %d.%09d", binEv.ImageCtimeSec, binEv.ImageCtimeNsec, st.Ctim.Sec, st.Ctim.Nsec)
	}
	if binEv.ImageSize != uint64(st.Size) { //nolint:gosec // a regular file's size
		t.Errorf("image size = %d, fstat %d", binEv.ImageSize, st.Size)
	}
	if scriptEv.ImageStateValid {
		t.Errorf("an interpreted exec carries image state, which names the interpreter's file or the exec-open ring's guess: %+v", scriptEv)
	}
}
