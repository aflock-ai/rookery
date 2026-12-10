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
	"crypto"
	"crypto/sha256"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

// #25497: the ptrace backend hashed every Go tool's telemetry counter at its
// O_RDWR open, so the counters, rewritten by every tool process, became
// trace-write-open read conflicts, while the eBPF backend leaves them unhashed
// and names them in summary.toolStateOpens. These run real commands under
// ptrace and read the evidence back.

// counterKeeper is a program that keeps a file the way x/telemetry keeps a
// counter, or one of the ways that is not: open the path read-write, map a
// file shared and writable, store a byte through the mapping.
const counterKeeper = `package main

import (
	"os"
	"syscall"
)

// keeper <mode> <path> <byte> [<other>]
//   map:      open path O_RDWR, map it shared and writable, store the byte
//   rdwr:     open path O_RDWR, pwrite the byte, map nothing
//   mapother: open path O_RDWR and hold it, map <other> instead, store the byte there
//   rdonly:   open path O_RDWR and map it as in map, then open it read-only again
//   mapload:  as map, and load a byte through the mapping too
//   mapread:  as map, and read(2) the file through the same descriptor too
func main() {
	mode, path, b := os.Args[1], os.Args[2], os.Args[3][0]
	fd, err := syscall.Open(path, syscall.O_RDWR, 0)
	if err != nil {
		os.Exit(2)
	}
	target := fd
	if mode == "mapother" {
		if target, err = syscall.Open(os.Args[4], syscall.O_RDWR, 0); err != nil {
			os.Exit(3)
		}
	}
	if mode == "mapread" {
		buf := make([]byte, 16)
		if _, err := syscall.Read(fd, buf); err != nil {
			os.Exit(7)
		}
	}
	if mode == "rdwr" {
		if _, err := syscall.Pwrite(fd, []byte{b}, 0); err != nil {
			os.Exit(4)
		}
		return
	}
	m, err := syscall.Mmap(target, 0, 16, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_SHARED)
	if err != nil {
		os.Exit(5)
	}
	m[0] = b
	if mode == "mapload" && m[1] != '0' {
		os.Exit(8)
	}
	_ = syscall.Munmap(m)
	if mode == "rdonly" {
		r, err := syscall.Open(path, syscall.O_RDONLY, 0)
		if err != nil {
			os.Exit(6)
		}
		buf := make([]byte, 16)
		_, _ = syscall.Read(r, buf)
	}
}
`

// buildKeeper builds counterKeeper at dest.
func buildKeeper(t *testing.T, dest string) {
	t.Helper()
	// go test puts GOROOT/bin on the test's PATH, so a ring run always finds
	// go. The kernel matrix runs this package's prebuilt binary in an offline
	// image with no Go toolchain, and admits this skip by its text alone
	// (kernelmatrix.ExpectedSkips).
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go on PATH: the kernel matrix's offline image carries no Go toolchain, and a go test run always has one")
	}
	src := filepath.Join(t.TempDir(), "keeper.go")
	if err := os.WriteFile(src, []byte(counterKeeper), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil { //nolint:gosec // the tracee runs it
		t.Fatal(err)
	}
	cmd := exec.Command(goBin, "build", "-o", dest, src) //nolint:gosec // the test's own go
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=", "GOTOOLCHAIN=local", "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build keeper: %v\n%s", err, out)
	}
}

// counterName is a counter file name in x/telemetry's shape.
const counterName = "compile@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"

// Only an open the eBPF backend would name is left unhashed: a file at the
// exact counter path shape, opened read-write by a Go toolchain program that
// mapped that same inode shared and writable and never opened it read-only.
// Two processes keep each file with different bytes, so a file still hashed
// is a read conflict, and one left unhashed is no material at all.
func TestPtraceToolStateIsOnlyTheCounterItsToolchainKeeps(t *testing.T) {
	dir := realDir(t)
	compile := filepath.Join(dir, "goroot", "pkg", "tool", "linux_amd64", "compile")
	buildKeeper(t, compile)
	// A policy admits a named open by the opener's digest: the entry must
	// carry the bytes of the program that ran, whatever its path says.
	keeperBytes, err := os.ReadFile(compile) //nolint:gosec // the test's own binary
	if err != nil {
		t.Fatal(err)
	}
	keeperSum := fmt.Sprintf("%x", sha256.Sum256(keeperBytes))
	stranger := filepath.Join(dir, "bin", "compile")
	buildKeeper(t, stranger)
	home := filepath.Join(dir, "home")
	local := filepath.Join(home, ".config", "go", "telemetry", "local")
	counter := filepath.Join(local, counterName)
	other := filepath.Join(dir, "other.count")

	// The telemetry dir is placed by the wrapped command's own environment
	// (toolStateRules), not by one a script sets for itself later.
	telemetryHome(t, home)
	for _, tc := range []struct {
		name, program, mode, path string
		toolState                 bool
	}{
		{"the counter its toolchain keeps", compile, "map", counter, true},
		// A load through the mapping is no syscall: neither ptrace nor eBPF's
		// read tap tells it from the upkeep, so both name the open.
		{"the counter its toolchain keeps, loaded through its mapping", compile, "mapload", counter, true},
		// A read(2) through the descriptor it maps is ptrace's behaviour
		// only: ptrace has no read tap, while eBPF's sees the read and keeps
		// the digest. The digest ptrace took at the open stays on record.
		{"the counter its toolchain keeps, read(2) through that descriptor (ptrace only)", compile, "mapread", counter, true},
		{"a counter name with no counter's shape", compile, "map", filepath.Join(local, "state.count"), false},
		{"a counter's shape outside the telemetry dir", compile, "map", filepath.Join(dir, "src", counterName), false},
		{"a counter's shape one directory deeper", compile, "map", filepath.Join(local, "x", counterName), false},
		{"a counter's shape beside local", compile, "map", filepath.Join(home, ".config", "go", "telemetry", counterName), false},
		{"opened read-write and never mapped", compile, "rdwr", counter, false},
		{"another file mapped", compile, "mapother", counter, false},
		{"opened read-only as well", compile, "rdonly", counter, false},
		{"kept by a program outside the toolchain", stranger, "map", counter, false},
		{"a counter's name with no versions, goos or goarch", compile, "map", filepath.Join(local, "compile@x-2026-12-09.v1.count"), false},
		{"another program's counter", compile, "map", filepath.Join(local, "link@go1.27.4-go1.27.4-linux-amd64-2026-12-09.v1.count"), false},
		{"a counter of another platform than the opener's pkg/tool dir", compile, "map", filepath.Join(local, "compile@go1.27.4-go1.27.4-darwin-arm64-2026-12-09.v1.count"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, f := range []string{tc.path, other} {
				if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil { //nolint:gosec // the tracee writes it
					t.Fatal(err)
				}
				if err := os.WriteFile(f, []byte(strings.Repeat("0", 16)), 0o644); err != nil { //nolint:gosec // the tracee writes it
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { _ = os.Remove(tc.path) })
			script := fmt.Sprintf("set -e\n%s %s %s a %s\n%s %s %s b %s\n",
				tc.program, tc.mode, tc.path, other, tc.program, tc.mode, tc.path, other)
			rc := traceScript(t, dir, script)
			if rc.ExitCode != 0 {
				t.Fatalf("keeper exited %d: %s", rc.ExitCode, rc.Stderr)
			}
			var st unix.Stat_t
			if err := unix.Stat(tc.path, &st); err != nil {
				t.Fatal(err)
			}
			var named []ToolStateOpen
			for _, e := range rc.Summary.ToolStateOpens {
				if e.Path == tc.path {
					named = append(named, e)
				}
			}
			_, material := rc.TraceInputs()[tc.path]
			conflict := rc.TraceInputConflicts()[tc.path]
			if !tc.toolState {
				// Still a read of bytes that were there: hashed, a material
				// (a conflict when the two processes read different bytes),
				// and neither unhashed nor named as tool state.
				if len(named) != 0 || !material || unhashedFor(rc, tc.path) {
					t.Fatalf("%s: tool state %+v, material %v, unhashed %v: want a hashed read%s", tc.path, named, material, unhashedFor(rc, tc.path), conflictEvidence(rc, tc.path))
				}
				// The first process stored into the file before the second
				// opened it (except mapother, which stores elsewhere): both
				// contents stay, as a conflict.
				if want := 2; tc.mode != "mapother" && len(conflict) != want {
					t.Fatalf("%s: %d contents in conflict, want %d%s", tc.path, len(conflict), want, conflictEvidence(rc, tc.path))
				}
				return
			}
			if material || len(conflict) != 0 {
				t.Fatalf("%s: material %v, conflict %v: a counter its toolchain keeps is no read%s", tc.path, material, conflict, conflictEvidence(rc, tc.path))
			}
			if len(named) != 1 || named[0].Kind != "go-telemetry" || named[0].Count != 2 || named[0].Opener != compile ||
				named[0].Dev != uint64(st.Dev) || named[0].Ino != st.Ino || named[0].OpenerDigest[cryptoutil.DigestValue{Hash: crypto.SHA256}] != keeperSum { //nolint:unconvert // Dev's width differs across GOARCH
				t.Fatalf("%s: tool state %+v, want one go-telemetry entry for both opens by %s of dev %d ino %d, with its digest", tc.path, named, compile, st.Dev, st.Ino)
			}
			// Each keeper's record keeps the digest of the bytes it opened:
			// "a" the fresh file, "b" the file after "a" stored its byte.
			// A missing digest, or one reused across the two, fails.
			fresh := strings.Repeat("0", 16)
			want := map[string]string{"a": sha256Hex(t, []byte(fresh)), "b": sha256Hex(t, []byte("a"+fresh[1:]))}
			if got := keeperDigests(t, rc, compile, tc.path); !maps.Equal(got, want) {
				t.Fatalf("%s: open-time digests by keeper %v, want %v", tc.path, got, want)
			}
			if !unhashedFor(rc, tc.path) {
				t.Fatalf("%s: not in opens-unhashed; cilock exempts nothing, it only names it", tc.path)
			}
		})
	}
}

// telemetryHome makes home the HOME of the command cilock wraps, with no
// other variable placing Go's telemetry dir.
func telemetryHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("GOTELEMETRYDIR", "")
}

// keeperDigests is the sha256 each process of program kept of path in its
// openedFiles, by the byte its command line told it to store ("" when it kept none).
func keeperDigests(t *testing.T, rc *CommandRun, program, path string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for i := range rc.Processes {
		p := &rc.Processes[i]
		if p.Program != program {
			continue
		}
		argv := strings.Fields(p.Cmdline) // the test's paths hold no space
		if len(argv) < 4 {
			t.Fatalf("keeper %d: cmdline %q", p.ProcessID, p.Cmdline)
		}
		if _, dup := out[argv[3]]; dup {
			t.Fatalf("two keepers stored %q", argv[3])
		}
		out[argv[3]] = p.OpenedFiles[path][cryptoutil.DigestValue{Hash: crypto.SHA256}]
	}
	return out
}

// unhashedFor reports whether some process lists path as an unhashed open.
func unhashedFor(rc *CommandRun, path string) bool {
	for i := range rc.Processes {
		for _, u := range rc.Processes[i].UnhashedOpens {
			if u.Path == path {
				return true
			}
		}
	}
	return false
}

// The measurement behind #25497, as a test: a traced go build signs no read
// conflict on a telemetry counter, and names the counters its tools keep.
func TestPtraceGoBuildSignsNoTelemetryCounterConflict(t *testing.T) {
	// go test puts GOROOT/bin on the test's PATH, so a ring run always finds
	// go. The kernel matrix runs this package's prebuilt binary in an offline
	// image with no Go toolchain, and admits this skip by its text alone
	// (kernelmatrix.ExpectedSkips).
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go on PATH: the kernel matrix's offline image carries no Go toolchain, and a go test run always has one")
	}
	dir := realDir(t)
	for name, body := range map[string]string{
		"go.mod":     "module example.test/counters\n\ngo 1.21\n",
		"main.go":    "package main\n\nimport \"example.test/counters/lib\"\n\nfunc main() { println(lib.Name()) }\n",
		"lib/lib.go": "package lib\n\nfunc Name() string { return \"counters\" }\n",
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // a test fixture the tracee reads
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil { //nolint:gosec // a test fixture the tracee reads
			t.Fatal(err)
		}
	}
	home := filepath.Join(dir, "home")
	tele := filepath.Join(home, ".config", "go", "telemetry")
	telemetryHome(t, home)
	script := fmt.Sprintf(`set -e
export GOCACHE=%[4]s GOFLAGS=-mod=mod GOTOOLCHAIN=local GOWORK=off
mkdir -p "$HOME"
cd %[2]s
%[3]s build -o %[2]s/out.bin .
`, home, dir, goBin, warmedGoCache(t, goBin))
	rc := traceScript(t, dir, script)
	if rc.ExitCode != 0 {
		t.Fatalf("go build exited %d: %s", rc.ExitCode, rc.Stderr)
	}
	for path := range rc.TraceInputConflicts() {
		if strings.HasPrefix(path, tele+"/") {
			t.Errorf("telemetry counter %s is a read conflict%s", path, conflictEvidence(rc, path))
		}
	}
	kept := map[string]bool{}
	for _, e := range rc.Summary.ToolStateOpens {
		if e.Kind == "go-telemetry" && strings.HasPrefix(e.Path, tele+"/local/") {
			kept[strings.SplitN(filepath.Base(e.Path), "@", 2)[0]] = true
		}
	}
	// Not vacuous: the build compiled and linked with telemetry on, and the
	// counters of both tools are named.
	if !kept["compile"] || !kept["link"] {
		t.Errorf("toolStateOpens names counters of %v, want compile and link: %+v", kept, rc.Summary.ToolStateOpens)
	}
}
