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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The matrix accepts a named or counted loss; under ptrace these channels
// must be captured outright. #15628: a file read (or mmapped) through a
// descriptor inherited from before the trace is a material with its digest,
// seeded at attach, and leaves the files-inherited gap. #15629: an output
// link(2)ed into place outside the workspace is a product, as a rename
// destination is.
func TestPtraceCapturesInheritedReadsAndLinkedOutputs(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	bin := compileC(t, t.TempDir(), "chanio", chanioSource(t))
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	for _, tc := range []struct {
		ch        ioChannel
		in, outx  string
		inGapFree bool
	}{
		{ch: ioChannel{name: "inherited", inherited: true}, in: ioCaptured, outx: ioCaptured, inGapFree: true},
		{ch: ioChannel{name: "inherited-mmap", inherited: true}, in: ioCaptured, outx: ioCaptured, inGapFree: true},
		{ch: ioChannel{name: "hardlink"}, in: ioAliased, outx: ioCaptured},
	} {
		t.Run(tc.ch.name, func(t *testing.T) {
			res := runIOChannel(t, "ptrace", bin, tc.ch, nil)
			for _, d := range res.detail {
				t.Log("  " + d)
			}
			if res.in != tc.in || res.out != ioCaptured || res.outx != tc.outx {
				t.Fatalf("in=%s out=%s outx=%s, want in=%s out=%s outx=%s", res.in, res.out, res.outx, tc.in, ioCaptured, tc.outx)
			}
			if !tc.inGapFree {
				return
			}
			// The seeded read-only input leaves the gap; the two writable
			// outputs stay in it (a write through them may make no syscall).
			// Matched by name, not by total: the test process may itself
			// have inherited other files from its launcher.
			t.Logf("files-inherited: %q", res.inheritedFiles)
			for _, want := range []struct {
				name string
				in   bool
			}{{"/ws/input.bin (fd", false}, {"/ws/output.bin (fd", true}, {"/ext/output.bin (fd", true}} {
				found := slices.ContainsFunc(res.inheritedFiles, func(f string) bool { return strings.Contains(f, want.name) })
				if found != want.in {
					t.Errorf("files-inherited %q: %s listed=%v, want %v (the two outputs, not the seeded input)", res.inheritedFiles, want.name, found, want.in)
				}
			}
		})
	}
}

// linkSymlinkSource hard-links a symlink: link(2) and linkat(2) without
// AT_SYMLINK_FOLLOW do not follow the source, so the new names are symlinks to
// a file the build never wrote. argv: dir target.
const linkSymlinkSource = `#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
int main(int argc, char **argv) {
    char s[4096], a[4096], b[4096];
    snprintf(s, sizeof s, "%s/sym", argv[1]);
    snprintf(a, sizeof a, "%s/via-link", argv[1]);
    snprintf(b, sizeof b, "%s/via-linkat", argv[1]);
    if (symlink(argv[2], s) < 0) { perror("symlink"); return 1; }
    if (link(s, a) < 0) { perror("link"); return 1; }
    if (linkat(AT_FDCWD, s, AT_FDCWD, b, 0) < 0) { perror("linkat"); return 1; }
    return 0;
}
`

// A hard link to a symlink names a link, not content the build produced: it
// must not become a write path, or the product hash would follow it to a file
// the build never touched (Codex on #15653).
func TestPtraceLinkOfASymlinkIsNotAWrite(t *testing.T) {
	if testing.Short() {
		t.Skip("e2e test")
	}
	t.Setenv(EnvVarTraceMode, "ptrace")
	t.Setenv(EnvVarFanotify, "off")
	bin := compileC(t, t.TempDir(), "linksym", linkSymlinkSource)
	root := t.TempDir()
	ws := filepath.Join(root, "ws")
	if err := os.MkdirAll(ws, 0o777); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "untouched.bin")
	if err := os.WriteFile(target, []byte("bytes the build never wrote\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	makeTraceeWorkspaceAccessible(bin)
	makeChainTraversable(ws)
	rc, err := runIOChannelTraced(t, ws, []string{bin, ws, target})
	if err != nil || rc.ExitCode != 0 {
		t.Fatalf("linksym exit %d (%v): %s", rc.ExitCode, err, rc.Stderr)
	}
	for _, p := range rc.Processes {
		if p.FileOps == nil {
			continue
		}
		for _, w := range p.FileOps.Writes {
			if strings.HasSuffix(w.Path, "/via-link") || strings.HasSuffix(w.Path, "/via-linkat") {
				t.Errorf("a hard link to a symlink was recorded as a write: %s", w.Path)
			}
		}
	}
}
