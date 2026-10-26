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

// #15640 against the real tracer: security_path_link names the new name inside
// the kernel and reads the type of the file it links to. The unit tests of the
// recording rule are in ebpf_link_record_linux_test.go; the io-channel matrix's
// link-out leaf covers the whole path on every kernel the kernel matrix boots.

import (
	"os"
	"path/filepath"
	"testing"
)

// A hard link to a regular file is a write of its new name. A hard link to a
// symlink (ln -P: link(2) does not follow a symlink source) makes a name that
// is a symlink, which is not content the build produced, so it is not.
func TestEBPFLinkRecordsTheNewNameOfARegularFileOnly(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	for _, tr := range ioTracers {
		if tr.name == "ebpf" {
			tr.setup(t)
		}
	}
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	ext := filepath.Join(root, "ext")
	for _, d := range []string{ws, ext} {
		if err := os.MkdirAll(d, 0o777); err != nil {
			t.Fatal(err)
		}
	}
	makeChainTraversable(ws)
	makeChainTraversable(ext)

	real := filepath.Join(ws, "real.bin")
	sym := filepath.Join(ws, "sym")
	hardOfReal := filepath.Join(ext, "hard-of-real")
	hardOfSym := filepath.Join(ext, "hard-of-sym")
	// Past a clock tick before the first write (#15639's window is a different
	// loss from the one this test is about).
	script := `sleep 0.05
echo built > "$1"
ln "$1" "$3"
ln -s "$1" "$2"
ln -P "$2" "$4"`

	rc, err := runIOChannelTraced(t, ws, []string{"/bin/sh", "-c", script, "sh", real, sym, hardOfReal, hardOfSym})
	if err != nil || rc.ExitCode != 0 {
		t.Fatalf("exit %d: %v %s", rc.ExitCode, err, rc.Stderr)
	}
	for _, p := range []string{hardOfReal, hardOfSym} {
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("the tracee did not make %s: %v", p, err)
		}
	}
	if fi, err := os.Lstat(hardOfSym); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Skipf("this ln made no hard link to a symlink here (%v): the symlink half cannot be measured", err)
	}

	// Exact paths: writeRecorded follows symlinks, so asking it about the
	// symlink hard-of-sym would match its target real.bin, which was written.
	recorded := func(p string) bool {
		for _, w := range writtenPaths(rc) {
			if w == p {
				return true
			}
		}
		return false
	}
	if !recorded(hardOfReal) {
		t.Errorf("the new name of a hard link to a regular file was not recorded as a write: %v", writtenPaths(rc))
	}
	if recorded(hardOfSym) {
		t.Errorf("a hard link to a symlink was recorded as a write of content: %v", writtenPaths(rc))
	}
	if _, ok := rc.TraceOutputs()[hardOfReal]; !ok {
		t.Errorf("the linked name outside the workspace is not a product: %v", rc.TraceOutputs())
	}
}
