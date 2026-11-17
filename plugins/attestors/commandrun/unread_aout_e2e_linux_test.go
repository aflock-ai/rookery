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
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// lldCommand is a real ld.lld: one on PATH, else the one inside the zig the
// kernel matrix carries (its cc is a wrapper around toolchain/zig/zig), which
// is the linker the cgo training builds run (zig ld.lld). Empty when neither.
func lldCommand() []string {
	if p, err := exec.LookPath("ld.lld"); err == nil {
		return []string{p}
	}
	if p, err := exec.LookPath("zig"); err == nil {
		return []string{p, "ld.lld"}
	}
	if cc, err := exec.LookPath("cc"); err == nil {
		zig := filepath.Join(filepath.Dir(cc), "..", "zig", "zig")
		if _, err := os.Stat(zig); err == nil {
			return []string{zig, "ld.lld"}
		}
	}
	return nil
}

// kernelCountsEntryProbeMisses: the running kernel reports a kprobe's missed
// runs in its link info (6.7 on), so an entry probe's skips are measured.
func kernelCountsEntryProbeMisses(t *testing.T) bool {
	t.Helper()
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		t.Fatalf("uname: %v", err)
	}
	var b strings.Builder
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		b.WriteByte(byte(c))
	}
	var major, minor int
	if _, err := fmt.Sscanf(b.String(), "%d.%d", &major, &minor); err != nil {
		t.Fatalf("kernel release %q: %v", b.String(), err)
	}
	return major > 6 || (major == 6 && minor >= 7)
}

// TestUnreadEBPFLldReplacingAPreviousOutput is the a.out lever in the kernel.
// A real ld.lld links a.out twice in one directory, as Go's external-linker
// probes do in /tmp/go-link-*: the second link's unlinkAsync opens the first
// output for reading, unlinks it and closes it on another thread, and the
// name then leads to the second output. That open is path-replaced, and the
// tracer must say it was released unread. Two shell controls replay the same
// open, unlink and replace, one never reading the old file and one reading a
// byte of it through the open (by a child that inherited the descriptor):
// the first is unread, the second is not.
func TestUnreadEBPFLldReplacingAPreviousOutput(t *testing.T) {
	requireEBPFAndFanotify(t)
	lld := lldCommand()
	if lld == nil {
		t.Skip("no ld.lld (and no zig) on this host")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no cc to build the linker's input")
	}
	dir := t.TempDir()
	_ = os.Chmod(dir, 0o777) //nolint:gosec // the tracee may run as SUDO_UID
	src := filepath.Join(dir, "t.c")
	if err := os.WriteFile(src, []byte("int main(void) { return 0; }\n"), 0o644); err != nil { //nolint:gosec // a test fixture the tracee reads
		t.Fatal(err)
	}
	obj := filepath.Join(dir, "t.o")
	if out, err := exec.Command(cc, "-c", "-o", obj, src).CombinedOutput(); err != nil { //nolint:gosec // the test's own source
		t.Fatalf("cc -c: %v: %s", err, out)
	}
	for _, d := range []string{"lld", "kept", "read"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o777); err != nil { //nolint:gosec // the tracee may run as SUDO_UID
			t.Fatal(err)
		}
	}
	link := strings.Join(lld, " ") + " --threads=4 --entry=main -o " + dir + "/lld/a.out " + obj
	// replay: open the old file on fd 3, unlink it, put a new file at the
	// name, optionally read a byte through fd 3 in a child, close it, and let
	// another process read the new file so the name led to two files.
	replay := func(sub, readThroughOpen string) string {
		return fmt.Sprintf(`printf old > %[1]s/a.out
sh -c 'exec 3<%[1]s/a.out; rm %[1]s/a.out; printf new > %[1]s/a.out.tmp; mv %[1]s/a.out.tmp %[1]s/a.out; %[2]s exec 3<&-'
cat %[1]s/a.out > /dev/null
`, dir+"/"+sub, readThroughOpen)
	}
	script := "set -e\n" + link + "\n" + link + "\ncat " + dir + "/lld/a.out > /dev/null\n" +
		replay("kept", "") + replay("read", "head -c1 <&3 > /dev/null;")
	rc := runUnderEBPFRun(t, []string{"/bin/sh", "-c", script})
	if rc.ExitCode != 0 {
		t.Fatalf("exit %d: %s", rc.ExitCode, rc.Stderr)
	}

	if rc.unreadReleases == nil {
		if rc.unreadUnobserved == "" {
			t.Fatal("the tracer kept no unread reports and recorded no reason")
		}
		if !kernelCountsEntryProbeMisses(t) && (strings.Contains(rc.unreadUnobserved, "not measured") ||
			strings.Contains(rc.unreadUnobserved, "not reported by this kernel")) {
			// Before 6.7 nothing reports an entry kprobe's skipped runs
			// (kprobe/vm_mmap_pgoff's among them), so no report is evidence:
			// the trace must fail closed, with no open marked unread.
			opened := map[string]bool{}
			for _, p := range rc.Processes {
				for path, opens := range p.openOrder {
					if filepath.Base(path) != "a.out" || filepath.Dir(filepath.Dir(path)) != dir {
						continue
					}
					for _, o := range opens {
						if o.read {
							opened[filepath.Base(filepath.Dir(path))] = true
						}
					}
				}
				for _, u := range p.UnhashedOpens {
					if u.Unread {
						t.Errorf("pid %d %s marked unread while the marking hooks were unobserved", p.ProcessID, u.Path)
					}
				}
			}
			for _, sub := range []string{"lld", "kept", "read"} {
				if !opened[sub] {
					t.Errorf("%s/a.out: no read open of it was traced, so the fail-closed check proves nothing", sub)
				}
			}
			// Not a skip: the kernel matrix fails a cell on an unexpected
			// skip, and the fail-closed result above is what this kernel
			// must show.
			t.Logf("this kernel cannot vouch for an unread open, and none was marked: %s", rc.unreadUnobserved)
			return
		}
		t.Fatalf("the tracer kept no unread reports: %s", rc.unreadUnobserved)
	}
	// Every read open of each a.out, by the opener's program, and whether the
	// kernel reported it released unread.
	type opener struct{ sub, comm string }
	released := map[opener][]bool{}
	for _, p := range rc.Processes {
		for path, opens := range p.openOrder {
			if filepath.Base(path) != "a.out" || filepath.Dir(filepath.Dir(path)) != dir {
				continue
			}
			for _, o := range opens {
				if !o.read {
					continue
				}
				k := opener{filepath.Base(filepath.Dir(path)), p.Comm}
				released[k] = append(released[k], rc.unreadReleases[unreadRelease{tid: o.tid, ts: o.ts, id: o.id}])
			}
		}
		for _, u := range p.UnhashedOpens {
			if filepath.Base(u.Path) == "a.out" && strings.HasPrefix(u.Reason, reasonPathReplaced) {
				t.Logf("pid %d (%s) %s: unread=%v (%s)", p.ProcessID, p.Comm, u.Path, u.Unread, u.Reason)
				if want := p.releasedUnread(u.Path, rc.unreadReleases); u.Unread != want {
					t.Errorf("%s: unread=%v, but its opens' releases say %v", u.Path, u.Unread, want)
				}
			}
		}
	}
	t.Logf("read opens of each a.out, released unread: %v", released)
	for k, want := range map[opener]bool{
		{"lld", "zig"}:  true, // unlinkAsync: opened, unlinked, closed unread
		{"lld", "cat"}:  false,
		{"kept", "sh"}:  true,
		{"read", "sh"}:  false, // a child read a byte through the open
		{"read", "cat"}: false,
	} {
		if strings.HasSuffix(lld[0], "ld.lld") && k.comm == "zig" {
			k.comm = "ld.lld"
		}
		marks := released[k]
		if len(marks) == 0 {
			t.Errorf("%s/a.out: %s made no read open of it, so the case proves nothing", k.sub, k.comm)
			continue
		}
		for _, m := range marks {
			if m != want {
				t.Errorf("%s/a.out opened by %s: released unread = %v, want %v", k.sub, k.comm, m, want)
			}
		}
	}
}
