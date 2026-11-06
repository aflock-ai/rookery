// jade:ring merge-queue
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

// End-to-end, under real eBPF (CAP_BPF + CAP_PERFMON; skipped otherwise).

package commandrun

import (
	"crypto"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

const execIndirectHelperEnv = "COMMANDRUN_EXEC_INDIRECT_HELPER"

// An execveat on a descriptor (a memfd with AT_EMPTY_PATH, a directory with a
// relative name) must be recorded under the kernel's name of the image with
// that image's digest, or withheld and counted; never as "/dev/fd/N", and
// never with a digest of a file cilock holds (tracecheck exec-indirect).
func TestEBPF_E2E_DescriptorExecsNameTheirImage(t *testing.T) {
	if testing.Short() || os.Getenv(execIndirectHelperEnv) != "" {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ebpf")
	skipIfNoEBPFCaps(t)
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep binary")
	}
	if sleep, err = filepath.EvalSymlinks(sleep); err != nil {
		t.Fatal(err)
	}
	want := fileSHA256(t, sleep)
	// fdlink: execve of a symlink to /proc/self/fd/N on the image. In cilock's
	// process that name reaches cilock's own descriptor N, so the record must
	// fall back to the kernel's name of the image (tracecheck exec-indirect x9).
	for _, mode := range []string{"memfd", "dirfd", "fdlink"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv(execIndirectHelperEnv, mode+":"+sleep)
			rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestExecIndirectHelper$", "-test.count=1"})
			var img *ProcessInfo
			for i := range rc.Processes {
				p := &rc.Processes[i]
				if p.Cmdline == "sleep 0.37" {
					img = p
				}
				if strings.HasPrefix(p.Program, "/dev/fd/") || strings.HasPrefix(p.Program, "/proc/") {
					t.Fatalf("pid %d recorded under the descriptor name %q", p.ProcessID, p.Program)
				}
			}
			if img == nil {
				t.Fatal("the indirectly exec'd image is in no process record")
			}
			undigested := uint64(0)
			if rc.Summary != nil {
				undigested = rc.Summary.Diagnostics.ExecsUndigested
			}
			if img.Program == "" || img.ProgramDigest == nil {
				// Only a kernel without the exec tracepoint or the open hook may
				// withhold, and then the trace must say so.
				if undigested == 0 {
					t.Fatalf("program=%q digest=%v with execsUndigested 0: an exec the trace cannot identify, claimed complete",
						img.Program, img.ProgramDigest)
				}
				if !img.execFromEntry && rc.openWitness.Attached {
					t.Fatalf("program=%q digest=%v recorded by the exec tracepoint with security_file_open attached",
						img.Program, img.ProgramDigest)
				}
				return
			}
			if got := firstHex(img.ProgramDigest); got != want {
				t.Fatalf("ProgramDigest = %s, want the image's %s (program %q)", got, want, img.Program)
			}
			if mode == "memfd" && !strings.HasPrefix(img.Program, "/memfd:sleep-indirect") {
				t.Fatalf("Program = %q, want the kernel's memfd name", img.Program)
			}
			if (mode == "dirfd" || mode == "fdlink") && img.Program != sleep {
				t.Fatalf("Program = %q, want %q", img.Program, sleep)
			}
		})
	}

	// A #! script reached through a symlink: the interpreter replaces the
	// image, so the identity is the first file the exec opened (the script),
	// and the digest is the script's, bound to that inode.
	// failed-first: an exec that fails after the kernel opened its file
	// (ENOEXEC) and then the script: the failed attempt's file must not
	// stand in for the script's identity (Codex round 4). It cannot be told
	// apart from a nested interpreter's open, so the script's digest is
	// withheld and counted (Codex round 6).
	for _, mode := range []string{"script", "failed-first"} {
		t.Run(mode, func(t *testing.T) { execIndirectScript(t, mode) })
	}

	// nested-path: execve("outer") where outer is a #! script whose
	// interpreter is another #! script, inner. The open before /bin/sh is
	// inner's; were it taken as the identity, replacing outer's pathname with
	// a link to inner before cilock hashed it would record inner's bytes as
	// what the caller ran (Codex round 6). Outer's digest is withheld and
	// counted; inner's digest never stands for outer. A kernel without the
	// exec tracepoint may record outer's path hash (nestedOuterVerdict).
	t.Run("nested-path", func(t *testing.T) {
		dir := t.TempDir()
		inner := filepath.Join(dir, "inner.sh")
		innerBody := "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(inner, []byte(innerBody), 0o755); err != nil {
			t.Fatal(err)
		}
		outer := filepath.Join(dir, "outer")
		outerBody := "#!" + inner + "\n"
		if err := os.WriteFile(outer, []byte(outerBody), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv(execIndirectHelperEnv, "script:"+outer)
		rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestExecIndirectHelper$", "-test.count=1"})
		innerDigest := sha256Hex(t, []byte(innerBody))
		var rec *ProcessInfo
		for i := range rc.Processes {
			p := &rc.Processes[i]
			if p.Program == inner || firstHex(p.ProgramDigest) == innerDigest {
				t.Fatalf("pid %d recorded the inner interpreter as the program the caller ran: %q", p.ProcessID, p.Program)
			}
			if p.Program == outer {
				rec = p
			}
		}
		if rec == nil {
			t.Fatal("the nested script exec is in no process record")
		}
		if msg := nestedOuterVerdict(rec, rc.Summary, sha256Hex(t, []byte(outerBody))); msg != "" {
			t.Fatal(msg)
		}
	})

	// nested-dirfd: execveat(dirfd, "outer") where outer is a #! script whose
	// interpreter is another #! script, inner. The open before /bin/sh is
	// inner, not outer: inner must never be recorded as what the caller ran
	// (Codex round 5). A descriptor exec of an interpreted file has no name,
	// so it is withheld and counted.
	t.Run("nested-dirfd", func(t *testing.T) {
		dir := t.TempDir()
		inner := filepath.Join(dir, "inner.sh")
		innerBody := "#!/bin/sh\nexit 0\n"
		if err := os.WriteFile(inner, []byte(innerBody), 0o755); err != nil {
			t.Fatal(err)
		}
		outer := filepath.Join(dir, "outer")
		if err := os.WriteFile(outer, []byte("#!"+inner+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv(execIndirectHelperEnv, "dirfd:"+outer)
		rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestExecIndirectHelper$", "-test.count=1"})
		innerDigest := sha256Hex(t, []byte(innerBody))
		for i := range rc.Processes {
			p := &rc.Processes[i]
			if p.Program == inner || firstHex(p.ProgramDigest) == innerDigest {
				t.Fatalf("pid %d recorded the inner interpreter as the program the caller ran: %q", p.ProcessID, p.Program)
			}
		}
		if rc.Summary == nil || rc.Summary.Diagnostics.ExecsUndigested == 0 {
			t.Fatal("the descriptor exec of an interpreted file was not counted in execsUndigested")
		}
	})
}

// nestedOuterVerdict judges the record of a nested #! script exec (outer,
// whose interpreter is another script): "" when it is acceptable, else why
// not. With the exec tracepoint the identity is the first file the exec
// opened, which is inner, so outer's digest must be withheld and counted.
// The syscall-entry fallback has no identity and hashes the path the caller
// named (execProgramHash.digestAt). Which of the two recorded rec is rec's own
// flag: the trace-wide execCmdlinesUnread also counts tracepoint execs whose
// argv the kernel did not deliver, so another exec could stand in for this
// one (#16847).
func nestedOuterVerdict(rec *ProcessInfo, sum *TraceSummary, outerDigest string) string {
	if rec.ProgramDigest == nil {
		if sum == nil || sum.Diagnostics.ExecsUndigested == 0 {
			return "the nested script exec was withheld but not counted in execsUndigested"
		}
		return ""
	}
	if !rec.execFromEntry {
		return fmt.Sprintf("outer recorded with digest %s by the exec tracepoint: its identity cannot be established",
			firstHex(rec.ProgramDigest))
	}
	if got := firstHex(rec.ProgramDigest); got != outerDigest {
		return fmt.Sprintf("outer recorded with digest %s by the syscall-entry fallback, want the path hash of outer %s", got, outerDigest)
	}
	return ""
}

func TestNestedOuterVerdict(t *testing.T) {
	outer := sha256Hex(t, []byte("outer"))
	digestOf := func(b string) cryptoutil.DigestSet {
		ds, err := cryptoutil.CalculateDigestSetFromBytes([]byte(b), []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err != nil {
			t.Fatal(err)
		}
		return ds
	}
	counted := &TraceSummary{}
	counted.Diagnostics.ExecsUndigested = 1
	unread := &TraceSummary{}
	unread.Diagnostics.ExecCmdlinesUnread = 1
	for _, c := range []struct {
		name     string
		digest   cryptoutil.DigestSet
		sum      *TraceSummary
		entry    bool
		accepted bool
	}{
		{"withheld and counted", nil, counted, false, true},
		{"withheld, not counted", nil, &TraceSummary{}, false, false},
		{"digest with the tracepoint", digestOf("outer"), counted, false, false},
		// The mixed case: another exec's unread argv, counted trace-wide,
		// says nothing about this record, which the tracepoint recorded.
		{"tracepoint digest beside unread cmdlines elsewhere", digestOf("outer"), unread, false, false},
		{"fallback path hash of outer", digestOf("outer"), &TraceSummary{}, true, true},
		{"fallback, another file's digest", digestOf("inner"), counted, true, false},
	} {
		got := nestedOuterVerdict(&ProcessInfo{ProgramDigest: c.digest, execFromEntry: c.entry}, c.sum, outer)
		if (got == "") != c.accepted {
			t.Errorf("%s: verdict %q, want accepted=%v", c.name, got, c.accepted)
		}
	}
}

func execIndirectScript(t *testing.T, mode string) {
	execIndirectScriptIn(t, mode, t.TempDir())
}

// execIndirectScriptIn is execIndirectScript with the script and its link in
// dir, so a caller can put them on a filesystem of its choosing.
func execIndirectScriptIn(t *testing.T, mode, dir string) {
	script := filepath.Join(dir, "indirect.sh")
	body := "#!/bin/sh\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(script, link); err != nil {
		t.Fatal(err)
	}
	target := link
	if mode == "failed-first" {
		bad := filepath.Join(dir, "noformat")
		if err := os.WriteFile(bad, []byte("no format the kernel knows\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		target = bad + ":" + link
	}
	t.Setenv(execIndirectHelperEnv, mode+":"+target)
	rc := runUnderEBPFRun(t, []string{os.Args[0], "-test.run=^TestExecIndirectHelper$", "-test.count=1"})
	for i := range rc.Processes {
		p := &rc.Processes[i]
		if p.Program != link && p.Program != script {
			continue
		}
		if p.ProgramDigest == nil {
			if rc.Summary == nil || rc.Summary.Diagnostics.ExecsUndigested == 0 {
				t.Fatalf("script exec recorded with no digest and execsUndigested 0")
			}
			if mode != "failed-first" && !p.execFromEntry && rc.openWitness.Attached {
				t.Fatalf("script exec undigested, recorded by the exec tracepoint with security_file_open attached")
			}
			return
		}
		if got, want := firstHex(p.ProgramDigest), sha256Hex(t, []byte(body)); got != want {
			t.Fatalf("script ProgramDigest = %s, want the script's %s", got, want)
		}
		return
	}
	t.Fatal("the script exec is in no process record")
}

// TestExecIndirectHelper is the traced process: it replaces itself with the
// image through execveat on a descriptor, so the exec names no path.
func TestExecIndirectHelper(t *testing.T) {
	mode, target, ok := strings.Cut(os.Getenv(execIndirectHelperEnv), ":")
	if !ok {
		return // run by TestEBPF_E2E_DescriptorExecsNameTheirImage; a skip here would turn the kernel matrix red
	}
	argv := []string{"sleep", "0.37"} // a multi-call coreutils dispatches on argv[0]
	var fd int
	var keep *os.File
	var name string
	flags := 0
	switch mode {
	case "memfd":
		mfd, err := unix.MemfdCreate("sleep-indirect", unix.MFD_CLOEXEC)
		if err != nil {
			t.Fatal(err)
		}
		src, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		keep = os.NewFile(uintptr(mfd), "memfd") // its finalizer must not close mfd before the exec
		if _, err := io.Copy(keep, src); err != nil {
			t.Fatal(err)
		}
		fd, name, flags = mfd, "", unix.AT_EMPTY_PATH
	case "dirfd":
		dfd, err := unix.Open(filepath.Dir(target), unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		fd, name = dfd, filepath.Base(target)
	case "fdlink":
		f, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(t.TempDir(), "fdlink")
		if err := os.Symlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), link); err != nil {
			t.Fatal(err)
		}
		err = syscall.Exec(link, argv, os.Environ())
		runtime.KeepAlive(f)
		t.Fatalf("exec %s: %v", link, err)
	case "script":
		err := syscall.Exec(target, []string{target}, os.Environ())
		t.Fatalf("exec %s: %v", target, err)
	case "failed-first":
		bad, script, _ := strings.Cut(target, ":")
		if err := syscall.Exec(bad, []string{bad}, os.Environ()); err != syscall.ENOEXEC {
			t.Fatalf("exec %s: %v, want ENOEXEC", bad, err)
		}
		err := syscall.Exec(script, []string{script}, os.Environ())
		t.Fatalf("exec %s: %v", script, err)
	default:
		t.Fatalf("mode %q", mode)
	}
	pname, err := unix.BytePtrFromString(name)
	if err != nil {
		t.Fatal(err)
	}
	pargv, err := syscall.SlicePtrFromStrings(argv)
	if err != nil {
		t.Fatal(err)
	}
	penv, err := syscall.SlicePtrFromStrings(os.Environ())
	if err != nil {
		t.Fatal(err)
	}
	_, _, errno := unix.Syscall6(unix.SYS_EXECVEAT, uintptr(fd), uintptr(unsafe.Pointer(pname)),
		uintptr(unsafe.Pointer(&pargv[0])), uintptr(unsafe.Pointer(&penv[0])), uintptr(flags), 0)
	runtime.KeepAlive(keep)
	t.Fatalf("execveat: %v", errno)
}
