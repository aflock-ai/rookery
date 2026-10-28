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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Every event carries its task's tgid in cilock's own pid namespace, the
// number fanotify names a closer by: a child this process started has its
// pid there, and a task in a child namespace (unshare -p) still has one.
func TestEventNsTGIDIsTheTgidInCilocksNamespace(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
	// The same probe the commandrun e2e tests skip on (skipIfNoEBPFCaps): a
	// kernel proven to lack a type the object needs (task storage before
	// 5.11) traces with ptrace, so there is no eBPF event to check. An
	// inconclusive probe runs the test and lets the load fail loudly.
	if missing, perr := KernelLacks(); perr == nil && len(missing) != 0 {
		t.Skipf("this kernel cannot load cilock's eBPF object, it lacks %s (kernel feature probe; cilock traces with ptrace here)",
			strings.Join(missing, ", "))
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
	plain, nested := filepath.Join(dir, "plain"), filepath.Join(dir, "nested")
	for _, p := range []string{plain, nested} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The reference is the child's pid as this process sees it, which is the
	// number in this process's namespace whatever namespace that is.
	cat := exec.Command("/bin/cat", plain)
	if out, err := cat.CombinedOutput(); err != nil {
		t.Fatalf("cat: %v: %s", err, out)
	}
	plainPid := uint32(cat.ProcessState.Pid())
	wantNested := false
	if _, err := exec.LookPath("unshare"); err == nil {
		if out, err := exec.Command("unshare", "-p", "-f", "/bin/cat", nested).CombinedOutput(); err != nil {
			t.Logf("unshare -p: %v: %s (child namespace not checked)", err, out)
		} else {
			wantNested = true
		}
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
	seen := map[string]bool{}
	deadline := time.After(10 * time.Second)
	for !seen[plain] || (wantNested && !seen[nested]) {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended")
			}
			o := ev.Openat
			if o == nil || (o.Path != plain && o.Path != nested) || !strings.HasPrefix(o.Comm, "cat") {
				continue
			}
			if o.Path == plain && o.NsTGID != plainPid {
				t.Fatalf("%s: ns tgid %d, want %d, the child's pid here (global tgid %d)", o.Path, o.NsTGID, plainPid, o.TGID)
			}
			if o.Path == nested && (o.NsTGID == 0 || o.NsTGID <= 2) {
				t.Fatalf("%s: ns tgid %d: a task in a child namespace still has a number in this one, never its own 1 or 2", o.Path, o.NsTGID)
			}
			seen[o.Path] = true
		case <-deadline:
			t.Fatalf("no openat of %v within 10s (seen %v)", []string{plain, nested}, seen)
		}
	}
}
