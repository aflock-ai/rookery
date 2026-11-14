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

package commandrun

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

// injectProcFaults fails the tracer's /proc reads of kind op for the rest of
// t: every one when rate is 1, else each with probability rate, drawn from
// seed. It returns the count of reads it failed.
func injectProcFaults(t *testing.T, op string, rate float64, seed int64) *atomic.Int64 {
	t.Helper()
	var hits atomic.Int64
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(seed)) //nolint:gosec // fault timing, not secrets
	procFault = func(o, path string) error {
		if o != op || !strings.HasPrefix(path, "/proc/") {
			return nil
		}
		mu.Lock()
		fail := rate >= 1 || rng.Float64() < rate
		mu.Unlock()
		if !fail {
			return nil
		}
		hits.Add(1)
		return unix.ENOENT
	}
	t.Cleanup(func() { procFault = nil })
	return &hits
}

// Each /proc read the tracer makes of a build's descriptors can fail. Every
// failure must leave the out-of-band read hashed or in a files gap, never
// let the trace pass for complete. The fuzzer's descriptor techniques and
// the plain open run under ptrace and eBPF with each kind of read failing,
// always or at random.
func TestProcReadFaultsAreNeverSilent(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	keepBuildPrivileged(t)
	src, err := os.ReadFile("testdata/oobfuzz/oobfuzz.c")
	if err != nil {
		t.Fatal(err)
	}
	bin := compileCWithFlags(t, t.TempDir(), "oobfuzz", string(src), []string{"-Wall", "-Werror", "-pthread"})
	makeTraceeWorkspaceAccessible(bin)
	seed := oobSeed(t)
	t.Logf("OOBFUZZ seed=%d (OOBFUZZ_SEED replays it)", seed)
	wanted := map[string]bool{
		"path-open": true, "scm-rights-file": true, "scm-rights-memfd": true,
		"inherited-file": true, "inherited-memfd": true, "proc-fd-reopen-file": true, "proc-fd-reopen-memfd": true,
	}
	var techs []oobTechnique
	for _, tech := range oobTechniques() {
		if wanted[tech.name] {
			techs = append(techs, tech)
		}
	}
	if len(techs) != len(wanted) {
		t.Fatalf("found %d of the %d techniques", len(techs), len(wanted))
	}

	for _, backend := range []string{"ptrace", "ebpf"} {
		t.Run(backend, func(t *testing.T) {
			t.Setenv(EnvVarTraceMode, backend)
			t.Setenv(EnvVarFanotify, "off")
			if backend == "ebpf" {
				skipIfNoEBPFCaps(t)
			}
			run := func(t *testing.T, args []string) *CommandRun {
				t.Helper()
				rc, err := runIOChannelTraced(t, t.TempDir(), append([]string{bin}, args...))
				if err != nil {
					t.Fatalf("attest: %v", err)
				}
				if rc.Summary == nil || rc.Summary.Coverage == nil {
					t.Fatal("no summary coverage")
				}
				return rc
			}
			// The control is unfaulted: a fault that adds a files gap the
			// clean run lacks has surfaced.
			ctl := run(t, []string{"none", "0"})
			if ctl.ExitCode != 0 {
				t.Fatalf("control exit %d: %s", ctl.ExitCode, ctl.Stderr)
			}
			control := oobFilesGaps(ctl)
			for _, op := range []string{procOpStat, procOpReadlink, procOpFdinfo} {
				for _, rate := range []float64{1, 0.5} {
					t.Run(fmt.Sprintf("%s-%g", op, rate), func(t *testing.T) {
						for ti, tech := range techs {
							caseSeed := seed + int64(ti)
							t.Run(tech.name, func(t *testing.T) {
								hits := injectProcFaults(t, op, rate, caseSeed)
								outcome, line, refused := oobRunOnce(t, run, backend, tech, caseSeed, control)
								if refused != "" {
									t.Skipf("refused here: %s", refused)
								}
								t.Logf("PROCFAULT op=%s rate=%g failed=%d %s", op, rate, hits.Load(), line)
								if outcome == oobSilent {
									t.Errorf("%d failed %s reads, and the trace neither hashed the outside bytes nor added a files gap: %s",
										hits.Load(), op, line)
								}
							})
						}
					})
				}
			}
		})
	}
}

// The reads that answer "what does this descriptor name" fail closed: an
// fdinfo that cannot be read gives no access mode (the inherited file stays
// in its gap) and an open read as O_RDWR (a read and a write); a pin whose
// fdinfo cannot be read is taken as served by userspace (an unhashed open);
// a stat that fails is no regular file only where that keeps a gap.
func TestProcReadFaultsFailClosed(t *testing.T) {
	f, err := os.Open("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	fdinfo := fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd())
	link := fmt.Sprintf("/proc/self/fd/%d", f.Fd())
	injectProcFaults(t, procOpFdinfo, 1, 0)
	if _, ok := fdAccessMode(fdinfo); ok {
		t.Error("fdAccessMode with fdinfo unreadable: ok, want no access mode")
	}
	if got := fdOpenFlags(fdinfo, unix.O_RDONLY); got&unix.O_ACCMODE != unix.O_RDWR {
		t.Errorf("fdOpenFlags with fdinfo unreadable = %#o, want O_RDWR", got)
	}
	pin, ok, served := pinKernelServed(os.Getpid(), link)
	if ok && !served {
		_ = unix.Close(pin)
		t.Error("pinKernelServed with its pin's fdinfo unreadable: kernel-served, want served (unknown)")
	}
	injectProcFaults(t, procOpReadlink, 1, 0)
	if _, err := procReadlink(link); err == nil {
		t.Error("procReadlink with readlink failing: no error")
	}
	injectProcFaults(t, procOpStat, 1, 0)
	if regularFDs(os.Getpid()) != nil {
		t.Error("regularFDs with every stat failing: a table, want nil (unknown)")
	}
}
