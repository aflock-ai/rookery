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
	"debug/elf"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"golang.org/x/sys/unix"
)

// identifiedAs is an event for an open of path with the identity the kernel
// records for it, and no descriptor or task to reach it through: the path
// fallback's input. Unlike openedAs it does not skip on a filesystem with no
// inode generation; the fallback accepts those on device and inode.
func identifiedAs(t *testing.T, path string) *OpenatEvent {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	sys := st.Sys().(*syscall.Stat_t)
	ev := &OpenatEvent{Path: path, FD: -1, Ino: sys.Ino, Dev: statDev(t, st), Mode: sys.Mode, SizeAtOpen: uint64(st.Size())} //nolint:gosec // a file size is non-negative
	if f, err := os.Open(path); err == nil {
		if g, gerr := unix.IoctlGetUint32(int(f.Fd()), fsIocGetVersion); gerr == nil { //nolint:gosec // a descriptor fits an int
			ev.Gen = g
		}
		_ = f.Close()
	}
	return ev
}

func digestOfBytes(t *testing.T, b []byte) cryptoutil.DigestSet {
	t.Helper()
	ds, err := cryptoutil.CalculateDigestSetFromBytes(b, hashFuncs(t))
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

// #15947: with no descriptor to read through, the eBPF hasher opened the
// open's NAME from cilock's root. A task in a chroot names /x/dep.whl from
// the jail, and cilock's /x/dep.whl is another file, so the material was
// signed with the bytes of a file the build never read. The fallback now
// reads a file only if it is the one the kernel recorded for the open.
//
// The attacker places any file it likes at the name the open is recorded
// under. Every way that file can differ from the opened one is refused:
// another inode, the opened file's inode number with another generation (a
// recycled inode, where the filesystem reports one), and a record with no
// identity at all. None yields a digest.
func TestPathFallbackNeverHashesAnotherFileAtTheName(t *testing.T) {
	for _, c := range []struct {
		name     string
		identify func(t *testing.T, opened, decoy string) *OpenatEvent
	}{
		{"another inode at the name (chroot decoy, rename over)", func(t *testing.T, opened, decoy string) *OpenatEvent {
			ev := identifiedAs(t, opened)
			ev.Path = decoy
			return ev
		}},
		{"the record carries no identity", func(t *testing.T, _, decoy string) *OpenatEvent {
			return &OpenatEvent{Path: decoy, FD: -1}
		}},
		{"the decoy's inode with another generation (recycled inode)", func(t *testing.T, _, decoy string) *OpenatEvent {
			ev := openedAs(t, decoy) // skips where the filesystem reports no generation
			ev.Gen++
			ev.FD = -1
			return ev
		}},
		{"the decoy's inode on another device", func(t *testing.T, _, decoy string) *OpenatEvent {
			ev := identifiedAs(t, decoy)
			ev.Dev++
			return ev
		}},
		{"the decoy's inode recorded as a directory", func(t *testing.T, _, decoy string) *OpenatEvent {
			ev := identifiedAs(t, decoy)
			ev.Mode = unix.S_IFDIR | 0o755
			return ev
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			opened, decoy := filepath.Join(dir, "jail-dep.whl"), filepath.Join(dir, "dep.whl")
			if err := os.WriteFile(opened, []byte("the dependency the build read\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			decoyBytes := []byte("decoy, never read\n")
			if err := os.WriteFile(decoy, decoyBytes, 0o644); err != nil {
				t.Fatal(err)
			}
			res := HashOpenatEvent(c.identify(t, opened, decoy), hashFuncs(t))
			if res.Digest != nil {
				t.Fatalf("a digest was recorded for an open of another file (status %s; decoy's own: %v)",
					res.Status, reflect.DeepEqual(res.Digest, digestOfBytes(t, decoyBytes)))
			}
			if res.Status != TOCTOUError {
				t.Errorf("status %s (%s), want an unhashed open", res.Status, res.Reason)
			}
		})
	}
}

// The identity check does not cost the fallback the file it is for: the
// opened file at its own name is hashed, on whatever filesystem the test
// directory is (tmpfs and overlayfs report no generation and are accepted
// on device and inode).
func TestPathFallbackHashesTheOpenedFileAtItsName(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dep.whl")
	content := []byte("the dependency\n")
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
	res := HashOpenatEvent(identifiedAs(t, p), hashFuncs(t))
	if res.Status != TOCTOUStable || !reflect.DeepEqual(res.Digest, digestOfBytes(t, content)) {
		t.Fatalf("the opened file at its own name: status %s (%s), digest %v", res.Status, res.Reason, res.Digest)
	}
}

const taskRootHelperEnv = "EBPF_TEST_TASK_ROOT_HELPER"

// The chrooted task TestPathFallbackReadsThroughTheTaskRoot names is this test
// binary, run with taskRootHelperEnv set: it blocks until its stdin closes. An
// init, not a helper test, so no test skips where it is not the helper.
func init() {
	if os.Getenv(taskRootHelperEnv) != "1" {
		return
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

// A task in a chroot opened <base>/x/dep.whl inside its jail; cilock's
// <base>/x/dep.whl is a decoy. With the task alive and no descriptor, the
// fallback walks the name inside the task's root and hashes the jail's file,
// including through an absolute symlink, which the kernel resolved inside
// the jail too. Without the walk the identity check alone leaves a gap.
func TestPathFallbackReadsThroughTheTaskRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("chroot needs root")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if ef, err := elf.Open(self); err == nil {
		for _, p := range ef.Progs {
			if p.Type == elf.PT_INTERP {
				_ = ef.Close()
				t.Skip("the test binary is dynamically linked, so it cannot run in an empty jail (CGO_ENABLED=0 builds it static, as the kernel matrix does)")
			}
		}
		_ = ef.Close()
	}
	base := t.TempDir()
	jail := filepath.Join(base, "jail")
	name := filepath.Join(base, "x", "dep.whl")
	link := filepath.Join(base, "x", "link.whl")
	for _, d := range []string{filepath.Dir(name), filepath.Join(jail, filepath.Dir(name)), filepath.Join(jail, "abs")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	real, decoy := []byte("the jail's dependency\n"), []byte("cilock's decoy\n")
	if err := os.WriteFile(filepath.Join(jail, name), real, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jail, "abs", "target.whl"), real, 0o644); err != nil {
		t.Fatal(err)
	}
	// Inside the jail link.whl is /abs/target.whl; from cilock's root that
	// name would be a file outside the jail.
	if err := os.Symlink("/abs/target.whl", filepath.Join(jail, link)); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, decoy, 0o644); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(jail, "helper")
	b, err := os.ReadFile(self) //nolint:gosec // this test binary
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(helper, b, 0o755); err != nil { //nolint:gosec // an executable
		t.Fatal(err)
	}
	cmd := exec.Command("/helper")
	cmd.Env = []string{taskRootHelperEnv + "=1"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Chroot: jail}
	cmd.Dir = "/"
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the chrooted task: %v", err)
	}
	defer func() { _ = stdin.Close(); _ = cmd.Wait() }()

	for _, c := range []struct{ recorded, file string }{
		{name, filepath.Join(jail, name)},
		{link, filepath.Join(jail, "abs", "target.whl")},
	} {
		ev := identifiedAs(t, c.file)
		ev.Path, ev.PID, ev.NsPID = c.recorded, uint32(cmd.Process.Pid), uint32(cmd.Process.Pid) //nolint:gosec // a pid fits
		res := HashOpenatEvent(ev, hashFuncs(t))
		if !reflect.DeepEqual(res.Digest, digestOfBytes(t, real)) {
			t.Errorf("%s inside the jail: status %s (%s), digest %v; want the jail's bytes", c.recorded, res.Status, res.Reason, res.Digest)
		}
	}
}

// #17713: the inverse of "the decoy's inode recorded as a directory". The
// open reached a regular file; by the time the fallback hashes, the name is
// a directory or a FIFO. That is a gap in the record (the material the build
// read was never hashed), so it must come back as an unhashed open with
// ReasonNotTheOpenedFile. Tagged NonRegular, the dispatcher drops it as
// "nothing to hash" and the material vanishes from the attestation.
func TestPathFallbackRecordsARegularOpenReplacedByANonRegularFile(t *testing.T) {
	for _, c := range []struct {
		name    string
		replace func(t *testing.T, path string)
	}{
		{"directory", func(t *testing.T, path string) {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		}},
		{"fifo", func(t *testing.T, path string) {
			if err := unix.Mkfifo(path, 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "dep.whl")
			if err := os.WriteFile(p, []byte("the dependency the build read\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			ev := identifiedAs(t, p)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			c.replace(t, p)

			res := HashOpenatEvent(ev, hashFuncs(t))
			if res.Digest != nil {
				t.Fatalf("a digest was recorded for a %s at the opened file's name", c.name)
			}
			if res.NonRegular {
				t.Fatalf("tagged NonRegular (%s): the dispatcher drops it, so the opened file leaves no gap", res.Reason)
			}
			if res.Status != TOCTOUError || res.Reason != ReasonNotTheOpenedFile {
				t.Fatalf("status %s (%s), want an unhashed open with %q", res.Status, res.Reason, ReasonNotTheOpenedFile)
			}
		})
	}
}
