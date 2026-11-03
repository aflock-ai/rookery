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

package ebpf

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// A build in a child pid namespace, reached only through a shell that forks
// and never opens anything itself, is the container case: no event pid is a
// number userspace has seen, so the header's lineage bit is all that admits
// it. Every cat must carry the bit, and every fork the hook saw must have
// marked its child.
func TestLineageFlagOnEveryForkInChildPidNamespace(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	if missing, perr := KernelLacks(); perr == nil && len(missing) != 0 {
		t.Skipf("this kernel cannot load cilock's eBPF object, it lacks %s (kernel feature probe; cilock traces with ptrace here)",
			strings.Join(missing, ", "))
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		t.Skip("unshare not installed")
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
	if !slices.Contains(c.AdmissionCapture().ForkHooks, "tp_btf/sched_process_fork") {
		t.Fatalf("tp_btf/sched_process_fork did not attach: %+v", c.AdmissionCapture())
	}
	if err := c.BootstrapRoot(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnableFilter(); err != nil {
		t.Fatal(err)
	}

	const n = 50
	target := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(target, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`for i in $(seq %d); do /bin/cat "$1" >/dev/null & done; wait`, n)
	if out, err := exec.Command("unshare", "-pf", "--mount-proc", "sh", "-c", script, "sh", target).CombinedOutput(); err != nil {
		t.Skipf("unshare -pf --mount-proc: %v: %s", err, out)
	}

	got := make(chan *Event, 1024)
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
	seen := map[uint32]bool{}
	deadline := time.After(15 * time.Second)
	for len(seen) < n {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended")
			}
			o := ev.Openat
			if o == nil || o.Path != target || !strings.HasPrefix(o.Comm, "cat") {
				continue
			}
			if !o.Admission.Lineage() || o.Admission.Heuristic() {
				t.Errorf("cat pid %d: admission %#x, want lineage only", o.PID, uint32(o.Admission))
			}
			seen[o.TGID] = true
		case <-deadline:
			t.Fatalf("saw %d of %d cats open %s within 15s", len(seen), n, target)
		}
	}

	a := c.AdmissionCapture()
	if a.Mode != "lineage" {
		t.Errorf("mode %q, want lineage", a.Mode)
	}
	if a.LineageFail != 0 {
		t.Errorf("%d lineage forks left a child unmarked: %+v", a.LineageFail, a)
	}
	// unshare, its forked child, sh and the cats, at least.
	if a.ForksMarked < n {
		t.Errorf("forks marked %d, want >= %d: %+v", a.ForksMarked, n, a)
	}
	t.Logf("admission: %+v", a)
}
