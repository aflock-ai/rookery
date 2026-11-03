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

// The header names each task by (number, start_time) (#16198). A shell opens
// a marker itself, then runs two cats one after the other. Each cat's
// ParentStart must be the shell's LeaderStart, so a cat's parent is named for
// its lifetime, not by a number another task can reuse. Each single-threaded
// task is its own leader, and two tasks never share a start.
func TestHeaderCarriesTaskLifetimes(t *testing.T) {
	hasCaps, capEff := requireBPF(t)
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

	// A space and shell metacharacters in the directory: the paths reach the
	// script as positional parameters, never as script text.
	dir := filepath.Join(t.TempDir(), "a b;$(x)")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "marker")
	target := filepath.Join(dir, "target")
	for _, p := range []string{marker, target} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The redirect is the shell's own open; the trailing true keeps the
	// shell from exec'ing the second cat in its own process.
	script := `: < "$1"; /bin/cat "$2" >/dev/null; /bin/cat "$2" >/dev/null; true`
	if out, err := exec.Command("/bin/sh", "-c", script, "sh", marker, target).CombinedOutput(); err != nil {
		t.Fatalf("sh: %v: %s", err, out)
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
	var shell *OpenatEvent
	var cats []*OpenatEvent
	deadline := time.After(15 * time.Second)
	for shell == nil || len(cats) < 2 {
		select {
		case ev, ok := <-got:
			if !ok {
				t.Fatal("event stream ended")
			}
			o := ev.Openat
			switch {
			case o == nil:
			case o.Path == marker:
				shell = o
			case o.Path == target && strings.HasPrefix(o.Comm, "cat"):
				cats = append(cats, o)
			}
		case <-deadline:
			t.Fatalf("within 15s saw shell open %v and %d of 2 cat opens", shell != nil, len(cats))
		}
	}

	if shell.TaskStart == 0 || shell.LeaderStart != shell.TaskStart || shell.ParentStart == 0 {
		t.Errorf("shell pid %d: lifetime %+v, want a non-zero start equal to its leader's and a non-zero parent start",
			shell.PID, shell.TaskLifetime)
	}
	for _, cat := range cats {
		if cat.PPID != shell.TGID || cat.ParentStart != shell.LeaderStart {
			t.Errorf("cat pid %d: parent (%d, %d), want the shell (%d, %d)",
				cat.PID, cat.PPID, cat.ParentStart, shell.TGID, shell.LeaderStart)
		}
		if cat.TaskStart <= shell.TaskStart || cat.LeaderStart != cat.TaskStart {
			t.Errorf("cat pid %d: lifetime %+v, want a start after the shell's %d, equal to its leader's",
				cat.PID, cat.TaskLifetime, shell.TaskStart)
		}
	}
	if cats[0].TaskStart == cats[1].TaskStart {
		t.Errorf("two cats share start %d", cats[0].TaskStart)
	}
}
