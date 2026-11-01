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
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
)

// #15879. A build child exits; a process outside the build is handed its
// exact pid (ns_last_pid set back) and opens a sentinel file. watched_pids
// still held the child's number, so the eBPF tracer took the foreign process
// for the build. The control run gives the foreign process whatever pid comes
// next instead.
func TestWatchedPidReusedByAForeignProcessIsNotTraced(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	if _, err := os.Stat("/proc/sys/kernel/ns_last_pid"); err != nil {
		t.Skip("no ns_last_pid")
	}
	for _, reuse := range []bool{false, true} {
		t.Run("reuse="+strconv.FormatBool(reuse), func(t *testing.T) {
			ws, ctl := t.TempDir(), t.TempDir()
			sentinel := filepath.Join(ctl, "sentinel")
			if err := os.WriteFile(sentinel, []byte("foreign\n"), 0o644); err != nil { //nolint:gosec // read by the foreign process
				t.Fatal(err)
			}
			// Started before the trace so it is not cilock's descendant. It
			// also leaves when ctl is removed: an early failure's cleanup
			// writes trigger, but the TempDir removal right after can delete
			// it before the next poll, and the loop would spin forever.
			loop := `while [ -d ` + ctl + ` ] && [ ! -s ` + ctl + `/trigger ]; do sleep 0.02; done; ` +
				`[ -s ` + ctl + `/trigger ] || exit 0; ` +
				`read want < ` + ctl + `/trigger; ` +
				`if [ "$want" -gt 0 ]; then echo $((want - 1)) > /proc/sys/kernel/ns_last_pid; fi; ` +
				`/bin/sh -c 'echo $$ > ` + ctl + `/ran-as; exec /bin/cat ` + sentinel + ` >/dev/null'; ` +
				`echo $? > ` + ctl + `/done.tmp; mv ` + ctl + `/done.tmp ` + ctl + `/done`
			if out, err := exec.Command("/bin/sh", "-c", "setsid /bin/sh -c \"$0\" </dev/null >/dev/null 2>&1 &", loop).CombinedOutput(); err != nil {
				t.Fatalf("start foreign: %v: %s", err, out)
			}
			t.Cleanup(func() { _ = os.WriteFile(filepath.Join(ctl, "trigger"), []byte("0\n"), 0o600) })

			script := `sh -c 'echo $$ > cpid'; : > child-gone; while [ ! -e go ]; do sleep 0.05; done`
			// The driver reports through drvErr: it must not call t.Error,
			// since a t.Fatal below can end the test while it still runs.
			var cpid, ranAs int
			var drvErr error
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { _ = os.WriteFile(filepath.Join(ws, "go"), nil, 0o600) }()
				drvErr = func() error {
					if !waitFor(filepath.Join(ws, "child-gone")) {
						return errors.New("build child never finished")
					}
					var err error
					if cpid, err = atoiFile(filepath.Join(ws, "cpid")); err != nil {
						return err
					}
					want := 0
					if reuse {
						want = cpid
					}
					if err := os.WriteFile(filepath.Join(ctl, "trigger.tmp"), []byte(strconv.Itoa(want)+"\n"), 0o600); err != nil {
						return err
					}
					if err := os.Rename(filepath.Join(ctl, "trigger.tmp"), filepath.Join(ctl, "trigger")); err != nil {
						return err
					}
					if !waitFor(filepath.Join(ctl, "done")) {
						return errors.New("foreign process never ran")
					}
					// The foreign cat must have read the sentinel, or "not
					// recorded" proves nothing.
					if st, err := atoiFile(filepath.Join(ctl, "done")); err != nil || st != 0 {
						return fmt.Errorf("foreign cat exited %d (%v); it did not read the sentinel", st, err)
					}
					ranAs, err = atoiFile(filepath.Join(ctl, "ran-as"))
					return err
				}()
			}()
			actx, err := attestation.NewContext("watched-pid-reuse", []attestation.Attestor{},
				attestation.WithContext(context.Background()),
				attestation.WithWorkingDir(ws),
				attestation.WithHashes(defaultHashes()),
				attestation.WithCachePatternOptions(attestation.CachePatternOptions{DisableDefaults: true, DisableSystemQuery: true}),
			)
			if err != nil {
				<-done
				t.Fatal(err)
			}
			rc := New(WithCommand([]string{"/bin/sh", "-c", script}), WithTracing(true), WithSilent(true))
			attestErr := rc.Attest(actx)
			<-done
			if attestErr != nil {
				t.Fatalf("attest: %v", attestErr)
			}
			if drvErr != nil {
				t.Fatal(drvErr)
			}
			if reuse && ranAs != cpid {
				t.Skipf("foreign ran as %d, not the build child's %d", ranAs, cpid)
			}
			if !reuse && ranAs == cpid {
				t.Skipf("control: foreign landed on the child's pid %d by chance", cpid)
			}
			// watched_pids is keyed by the kernel-global pid, and ns_last_pid
			// sets back only this namespace's allocator. Only the kernel can
			// say the two are the same: the eBPF trace records kernel-global
			// pids, so the build child must appear there under the pid its
			// shell saw. In a nested pid namespace (a container with its own
			// /proc shows one NSpid entry too) it does not, and a set-back
			// would reuse only a local pid: skip rather than pass on that.
			globalIsLocal := false
			for _, p := range rc.Processes {
				if p.ProcessID == cpid {
					globalIsLocal = true
					break
				}
			}
			if !globalIsLocal {
				t.Skipf("the trace has no process %d (the build child's pid as its shell saw it): this pid namespace is not the kernel's, so a set-back here cannot reuse the kernel-global pid watched_pids is keyed by", cpid)
			}
			for _, p := range rc.Processes {
				if _, ok := p.OpenedFiles[sentinel]; ok {
					t.Fatalf("foreign process (pid %d, build child was %d) traced as the build: %s in pid %d comm %q",
						ranAs, cpid, sentinel, p.ProcessID, p.Comm)
				}
				if p.ProcessID == ranAs && p.Comm == "cat" {
					t.Fatalf("foreign cat (pid %d) recorded as a build process", ranAs)
				}
			}
			t.Logf("build child %d, foreign ran as %d, %d processes recorded, sentinel absent", cpid, ranAs, len(rc.Processes))
		})
	}
}

func waitFor(path string) bool {
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

func atoiFile(path string) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}
