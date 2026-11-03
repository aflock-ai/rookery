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
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A build that runs `./configure` or `../../node_modules/.bin/tsc` execs a
// relative name. For an interpreted file (#!) the kernel gives no d_path, only
// the identity of the file the caller named, so the hash job opened the
// relative name from cilock's own cwd: another file or none, and the exec was
// recorded execs-undigested (tracerbench cmplt 2026-11-02: every one of the
// 1-8 undigested execs per coreutils, jaeger-ui and fluent-bit build). The
// name is now resolved against the exec'ing process's cwd, and only a cwd
// where it is the inode the kernel exec'd is taken.

// relativeScript writes an executable script in a fresh directory and returns
// the directory, its name there, and the exec event for "./<name>" carrying
// the script's identity and no kernel path, as an interpreted exec does.
func relativeScript(t *testing.T, pid int, body string) (dir string, ev *ebpf.ExecveEvent) {
	t.Helper()
	dir = t.TempDir()
	p := filepath.Join(dir, "configure")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	ev = execEvent(uint32(pid), "./configure", "configure", "./configure\x00")
	ev.ImageIno, ev.ImageDev, ev.ImageIDValid = st.Ino, st.Dev, true
	return dir, ev
}

func TestEBPFExec_RelativeScriptIsHashedFromTheExecersCwd(t *testing.T) {
	dead := reapedPID(t)
	dir, ev := relativeScript(t, dead, "#!/bin/sh\necho configure\n")
	decoy := t.TempDir() // a cwd where ./configure is another file
	if err := os.WriteFile(filepath.Join(decoy, "configure"), []byte("decoy"), 0o755); err != nil {
		t.Fatal(err)
	}

	ev.Filename = resolveExecRelative(ev, []string{decoy, dir})

	pctx := newDigestTestContext(t)
	pi := runExec(pctx, ev)
	if want := filepath.Join(dir, "configure"); pi.Program != want {
		t.Fatalf("Program = %q, want %q", pi.Program, want)
	}
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte("#!/bin/sh\necho configure\n")); got != want {
		t.Fatalf("ProgramDigest = %s, want the script's %s", got, want)
	}
}

func TestEBPFExec_RelativeNameNoCwdHoldsIsLeftUndigested(t *testing.T) {
	dead := reapedPID(t)
	_, ev := relativeScript(t, dead, "#!/bin/sh\n")
	decoy := t.TempDir()
	if err := os.WriteFile(filepath.Join(decoy, "configure"), []byte("decoy"), 0o755); err != nil {
		t.Fatal(err)
	}

	if got := resolveExecRelative(ev, []string{decoy, ""}); got != "./configure" {
		t.Fatalf("resolved to %q: a cwd where the name is another inode must not be taken", got)
	}
	pi := runExec(newDigestTestContext(t), ev)
	if pi.ProgramDigest != nil {
		t.Fatalf("a digest was recorded for %q though no cwd holds the exec'd inode", pi.Program)
	}
}

func TestEBPFExec_ResolveExecRelativeLeavesOtherNamesAlone(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"", "/usr/bin/env", "/dev/fd/3", "/dev/fd/3/rel"} {
		ev := execEvent(1, name, "x", "x\x00")
		ev.ImageIno, ev.ImageDev, ev.ImageIDValid = 1, 1, true
		if got := resolveExecRelative(ev, []string{dir}); got != name {
			t.Errorf("resolveExecRelative(%q) = %q, want it unchanged", name, got)
		}
	}
	// No kernel identity to check a cwd against: the first cwd known, as a
	// relative open is placed (resolveCwdRelative).
	ev := execEvent(1, "./tool", "tool", "tool\x00")
	ev.ImageIDValid = false
	if got, want := resolveExecRelative(ev, []string{"", dir}), filepath.Join(dir, "tool"); got != want {
		t.Errorf("resolveExecRelative without identity = %q, want %q", got, want)
	}
}

// A `..` name through a symlinked directory (node_modules/.bin/tsc from a
// linked workspace package) is joined, not cleaned: lexical cleaning of ".."
// across a symlink names another file. The cwd here is a link into ws/, and
// the lexically cleaned name holds a decoy; only the kernel's walk reaches
// the tsc that was exec'd.
func TestEBPFExec_RelativeDotDotNameIsJoinedNotCleaned(t *testing.T) {
	dead := reapedPID(t)
	root := t.TempDir()
	bin := filepath.Join(root, "ws", "node_modules", ".bin")
	pkg := filepath.Join(root, "ws", "packages", "ui")
	decoyBin := filepath.Join(root, "node_modules", ".bin")
	for _, d := range []string{bin, pkg, decoyBin, filepath.Join(root, "links")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	work := filepath.Join(root, "links", "ui")
	if err := os.Symlink(pkg, work); err != nil {
		t.Fatal(err)
	}
	const body = "#!/usr/bin/env node\n// tsc\n"
	tsc := filepath.Join(bin, "tsc")
	if err := os.WriteFile(tsc, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoyBin, "tsc"), []byte("decoy"), 0o755); err != nil {
		t.Fatal(err)
	}
	const name = "../../node_modules/.bin/tsc"
	if filepath.Join(work, name) != filepath.Join(decoyBin, "tsc") {
		t.Fatalf("setup: the cleaned name %q must be the decoy", filepath.Join(work, name))
	}
	var st syscall.Stat_t
	if err := syscall.Stat(tsc, &st); err != nil {
		t.Fatal(err)
	}
	ev := execEvent(uint32(dead), name, "tsc", "tsc\x00")
	ev.ImageIno, ev.ImageDev, ev.ImageIDValid = st.Ino, st.Dev, true

	ev.Filename = resolveExecRelative(ev, []string{work})
	if want := work + "/" + name; ev.Filename != want {
		t.Fatalf("resolved to %q, want %q", ev.Filename, want)
	}
	pi := runExec(newDigestTestContext(t), ev)
	if got, want := firstHex(pi.ProgramDigest), sha256Hex(t, []byte(body)); got != want {
		t.Fatalf("ProgramDigest = %s, want the exec'd tsc's %s (program %q)", got, want, pi.Program)
	}
}
