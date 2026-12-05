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

package commandrun

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/filecap"
	"golang.org/x/sys/unix"
)

// ambientChildOut names the file the ambient tracer child writes its result
// to; set only on the child TestTracedBuildUnderAmbientCapabilities starts.
const ambientChildOut = "CILOCK_TEST_AMBIENT_CHILD_OUT"

// ambientChildResult is what the ambient tracer child reports.
type ambientChildResult struct {
	// Self is the tracer's own sets at start: the precondition.
	Self     filecap.Sets
	Err      string
	Tracee   *V02HostTracee
	Backend  string
	Fanotify string
	Stdout   string
}

// TestTracedBuildUnderAmbientCapabilities is #25179: cilock started as a
// non-root user with ambient capabilities (systemd User= plus
// AmbientCapabilities=, setpriv or capsh --ambient-caps) passed every one of
// them to the traced build, because the ambient set survives a non-root
// exec, and recorded _meta.host.tracee.drop "none". The tracer here is this
// test binary run again as uid 65534 with the tracing set ambient, as the
// measurement in docs/design/planned/cilockd-system-service.md section 2 did.
// The build, a copy of this test binary, prints its own /proc/self/status; every set must be empty, and
// the record must say so. Without CAP_SETPCAP the bounding set cannot be
// emptied, and the drop must refuse before the build starts.
func TestTracedBuildUnderAmbientCapabilities(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e")
	}
	dir := traversableTempDir(t)
	bin := filepath.Join(dir, "commandrun.test")
	copyTestBinary(t, testBinary(t), bin)
	traceCaps := []int{unix.CAP_DAC_READ_SEARCH, unix.CAP_SYS_CHROOT, unix.CAP_SYS_PTRACE, unix.CAP_SYS_ADMIN,
		unix.CAP_PERFMON, unix.CAP_BPF}
	for _, tc := range []struct {
		name, mode, fanotify string
		setpcap              bool
	}{
		{name: "ptrace", mode: "ptrace", fanotify: "0", setpcap: true},
		{name: "ptrace+fanotify", mode: "ptrace", fanotify: "1", setpcap: true},
		{name: "ebpf", mode: "ebpf", fanotify: "0", setpcap: true},
		{name: "ebpf+fanotify", mode: "ebpf", fanotify: "1", setpcap: true},
		{name: "no CAP_SETPCAP refuses", mode: "ptrace", fanotify: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, tc.mode)
			if tc.mode == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			var ambient []uintptr
			var want uint64
			for _, c := range append(traceCaps, unix.CAP_SETPCAP) {
				if c > capLastCap() || (c == unix.CAP_SETPCAP && !tc.setpcap) {
					continue // CAP_BPF and CAP_PERFMON are Linux 5.8
				}
				ambient = append(ambient, uintptr(c))
				want |= filecap.Mask(c)
			}
			res := runAmbientTracer(t, bin, dir, tc.mode, tc.fanotify, ambient)
			if res.Self.Ambient != want || res.Self.Effective != want {
				t.Fatalf("the tracer started with ambient %#x effective %#x, want %#x: the case proves nothing",
					res.Self.Ambient, res.Self.Effective, want)
			}
			if !tc.setpcap {
				if strings.Contains(res.Stdout, "CapEff") {
					t.Errorf("the build ran:\n%s", res.Stdout)
				}
				if !strings.Contains(res.Err, "bounding set") {
					t.Errorf("attest err = %q, want the drop refused over the bounding set", res.Err)
				}
				return
			}
			if res.Err != "" {
				t.Fatalf("attest: %s\nstdout:\n%s", res.Err, res.Stdout)
			}
			if !strings.HasPrefix(res.Backend, tc.mode) {
				t.Fatalf("traced with %q, want %s", res.Backend, tc.mode)
			}
			if tc.fanotify == "1" && res.Fanotify != fanotifyActive {
				t.Fatalf("fanotify %q, want %s", res.Fanotify, fanotifyActive)
			}
			got, err := filecap.ParseStatus(res.Stdout)
			if err != nil {
				t.Fatalf("the build's status: %v\n%s", err, res.Stdout)
			}
			if got.Permitted|got.Effective|got.Inheritable|got.Ambient|got.Bounding != 0 || !got.NoNewPrivs {
				t.Errorf("the build ran with permitted %#x effective %#x inheritable %#x ambient %#x bounding %#x "+
					"no_new_privs %v; want every set empty and no_new_privs", got.Permitted, got.Effective,
					got.Inheritable, got.Ambient, got.Bounding, got.NoNewPrivs)
			}
			rec := res.Tracee
			if rec == nil || rec.Drop != TraceeDropAmbient || rec.UID == nil || *rec.UID != 65534 {
				t.Fatalf("_meta.host.tracee = %+v, want drop %q uid 65534", rec, TraceeDropAmbient)
			}
			for name, l := range map[string]*[]string{"capBounding": rec.CapBounding,
				"capInheritable": rec.CapInheritable, "capAmbient": rec.CapAmbient} {
				if l == nil || len(*l) != 0 {
					t.Errorf("tracee.%s = %v, want []", name, l)
				}
			}
			if rec.NoNewPrivs == nil || !*rec.NoNewPrivs {
				t.Error("tracee.noNewPrivs is not true")
			}
			if e := rec.Exec; e == nil {
				t.Error("tracee.exec is absent")
			} else {
				for name, l := range map[string]*[]string{"capPermitted": e.CapPermitted, "capEffective": e.CapEffective,
					"capInheritable": e.CapInheritable, "capAmbient": e.CapAmbient} {
					if l == nil || len(*l) != 0 {
						t.Errorf("tracee.exec.%s = %v, want []", name, l)
					}
				}
			}
		})
	}
}

// runAmbientTracer runs bin (this test binary) as uid 65534 with ambient
// raised, tracing a build that prints its own status, and returns its report.
func runAmbientTracer(t *testing.T, bin, dir, mode, fanotify string, ambient []uintptr) ambientChildResult {
	t.Helper()
	out := filepath.Join(dir, "result.json")
	_ = os.Remove(out)
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // the tracer runs as 65534
		t.Fatal(err)
	}
	c := exec.Command(bin, "-test.run=^TestAmbientTracerChild$", "-test.count=1")
	c.Dir = dir
	c.Env = append(os.Environ(), ambientChildOut+"="+out, EnvVarTraceMode+"="+mode, EnvVarFanotify+"="+fanotify,
		"HOME="+dir, "TMPDIR="+dir, traceeUserEnv+"=", "SUDO_UID=", "SUDO_GID=")
	c.SysProcAttr = &syscall.SysProcAttr{
		Credential:  &syscall.Credential{Uid: 65534, Gid: 65534, Groups: []uint32{}},
		AmbientCaps: ambient,
	}
	log, err := c.CombinedOutput()
	if errors.Is(err, syscall.EPERM) {
		t.Skipf("starting uid 65534 with ambient capabilities needs CAP_SETUID, CAP_SETGID and the set itself: %v", err)
	}
	b, rerr := os.ReadFile(out) //nolint:gosec // G304: the test's own file
	if rerr != nil {
		t.Fatalf("the ambient tracer wrote no result (%v, %v):\n%s", err, rerr, log)
	}
	var res ambientChildResult
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// TestAmbientTracerChild is the tracer runAmbientTracer starts; anywhere else
// it returns at once.
func TestAmbientTracerChild(t *testing.T) {
	out := os.Getenv(ambientChildOut)
	if out == "" {
		return
	}
	var res ambientChildResult
	if b, err := os.ReadFile("/proc/thread-self/status"); err == nil {
		res.Self, _ = filecap.ParseStatus(string(b))
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := attestTraced(t, []string{self, "-test.run=^TestAmbientTracedBuild$", "-test.count=1"})
	if err != nil {
		res.Err = err.Error()
	}
	res.Stdout = rc.Stdout
	res.Backend = rc.resolvedTraceBackend
	res.Fanotify = rc.fanotifyOutcome.State
	if rc.host != nil {
		res.Tracee = rc.host.Tracee
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestAmbientTracedBuild is the build TestAmbientTracerChild traces: it
// prints its own status and stays up long enough for tracee.exec to be read.
// Anywhere else it returns at once.
func TestAmbientTracedBuild(t *testing.T) {
	if os.Getenv(ambientChildOut) == "" {
		return
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	fmt.Print(string(b))
	time.Sleep(time.Second)
}

func copyTestBinary(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src) //nolint:gosec // G304: this test binary
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = in.Close() }()
	o, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755) //nolint:gosec // run by uid 65534
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(o, in); err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}
