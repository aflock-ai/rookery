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
	"slices"
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// `python -m build --wheel --outdir /w/out` writes the wheel at
// /w/out/.tmp-XXXX/pkg.whl (setuptools; hatchling and flit use /w/out/.tmpXXXX
// or /w/out/tmpXXXX.whl) and renames it to /w/out/pkg.whl. In a container
// where /w is a bind mount and /proc/kallsyms hides mount_lock (no
// CAP_SYSLOG), the kernel name walk cannot cross the mount, so the rename is
// unnamed and only counted (path-name-unproven). The written name is gone at
// export, the final name was never written by name, and /w/out is outside the
// workdir the survivor walk covers: the wheel was in no product set. The top1k
// corpus lost it in 107 of 137 PyPI builds (2026-11-05).
//
// The hook still read the rename's destination directory and last component
// off the kernel's own dentries (FileOpEvent.Ident). At export the build has
// exited, so the file found there is asked who it is, as the survivor walk
// asks: the inode the build wrote is its product at that name.

func unnamedMoveWorkspace(t *testing.T) (work, out string, rc *CommandRun, id fileID, final string) {
	t.Helper()
	root, start := identityWorkspace(t)
	work = filepath.Join(root, "src")
	out = filepath.Join(root, "out")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	const content = "PK wheel bytes"
	tmp := filepath.Join(out, ".tmp-1tivtib8", "pkg-1.0-py3-none-any.whl")
	writeProduct(t, tmp, content)
	id = idOf(t, tmp)
	final = filepath.Join(out, "pkg-1.0-py3-none-any.whl")
	if err := os.Rename(tmp, final); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Dir(tmp)); err != nil {
		t.Fatal(err)
	}
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/python3",
		FileOps:       &FileActivity{Writes: []FileWrite{{Path: tmp, Bytes: len(content)}}},
		writtenInodes: map[fileID]struct{}{id: {}}}
	rc = &CommandRun{traceeWorkdir: work, traceStartTime: start, writtenFilesSeen: true,
		resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc}}
	return work, out, rc, id, final
}

func TestTraceOutputs_UnnamedRenameOutsideTheWorkdirIsProvenByIdentity(t *testing.T) {
	_, out, rc, id, final := unnamedMoveWorkspace(t)
	dev, ino := dirIdent(t, out)

	if got := rc.TraceOutputs(); got[final].Digest != nil {
		t.Fatalf("precondition: with no unnamed move recorded the wheel is already a product: %+v", got[final])
	}

	rc.unnamedMoves = []unnamedMove{{dirDev: dev, dirIno: ino, name: filepath.Base(final), objDev: id.dev, objIno: id.ino}}
	got, ok := rc.TraceOutputs()[final]
	if !ok {
		t.Fatalf("the wheel renamed into place by an unnamed rename is not a product")
	}
	if got.Source != "trace-write-identity" || got.Digest["sha256"] != hexSum("PK wheel bytes") {
		t.Fatalf("product = %+v, want trace-write-identity with the wheel's digest", got)
	}
	if slices.Contains(rc.productsUnproven, final) {
		t.Fatalf("the inode the build wrote is named unproven: %v", rc.productsUnprovenReason)
	}
	if !slices.Contains(rc.productsIdentityBound, final) {
		t.Fatalf("proven by identity alone but not counted unguarded: %v", rc.productsIdentityBound)
	}
}

// What sits at the destination must be the file the build wrote. A file the
// build never wrote, at the name the rename named, is not admitted on the
// rename's word; nor is a name that is not one component, or a directory the
// trace never wrote under.
func TestTraceOutputs_UnnamedRenameAdmitsOnlyTheWrittenFile(t *testing.T) {
	_, out, rc, id, final := unnamedMoveWorkspace(t)
	dev, ino := dirIdent(t, out)
	stranger := filepath.Join(out, "stranger.whl")
	writeProduct(t, stranger, "not the build's")
	elsewhere := t.TempDir()
	writeProduct(t, filepath.Join(elsewhere, "pkg-1.0-py3-none-any.whl"), "not the build's either")
	edev, eino := dirIdent(t, elsewhere)

	rc.unnamedMoves = []unnamedMove{
		{dirDev: dev, dirIno: ino, name: "stranger.whl", objDev: id.dev, objIno: id.ino},
		{dirDev: dev, dirIno: ino, name: "../out/pkg-1.0-py3-none-any.whl", objDev: id.dev, objIno: id.ino},
		{dirDev: dev, dirIno: ino, name: "..", objDev: id.dev, objIno: id.ino},
		{dirDev: edev, dirIno: eino, name: "pkg-1.0-py3-none-any.whl", objDev: id.dev, objIno: id.ino},
	}
	got := rc.TraceOutputs()
	for p, e := range got {
		if p == stranger || filepath.Dir(p) == elsewhere {
			t.Fatalf("admitted %s (%+v) on an unnamed rename's word", p, e)
		}
	}
	if _, ok := got[final]; ok {
		t.Fatalf("the wheel was found through a name that is not one component or a directory the trace never wrote under")
	}
}

// recordEBPFFileOp keeps the destination the hook read for an unnamed rename
// or link, and only then: the count, and so the files gap, is unchanged.
func TestEBPFUnnamedRenameKeepsTheKernelsDestination(t *testing.T) {
	ident := ebpf.PathIdent{Kind: ebpf.PathOpRename, ObjIno: 11, ObjDev: 3, NewDirIno: 22, NewDirDev: 3, NewName: "pkg.whl"}
	for _, tc := range []struct {
		name string
		ev   ebpf.FileOpEvent
		want int
	}{
		{"rename with ident", ebpf.FileOpEvent{Op: ebpf.EVT_RENAMEAT, IdentOK: true, Ident: ident}, 1},
		{"link with ident", ebpf.FileOpEvent{Op: ebpf.EVT_LINKAT, IdentOK: true, Ident: ident}, 1},
		{"rename without ident", ebpf.FileOpEvent{Op: ebpf.EVT_RENAMEAT, Ident: ident}, 0},
		{"unlink", ebpf.FileOpEvent{Op: ebpf.EVT_UNLINKAT, IdentOK: true, Ident: ident}, 0},
		{"refused rename", ebpf.FileOpEvent{Op: ebpf.EVT_RENAMEAT, IdentOK: true, Ident: ident, Ret: -18}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newEBPFPctx()
			ev := tc.ev
			ev.PID, ev.TGID, ev.Path, ev.Path2 = 7, 7, "user/a", "user/b"
			recordEBPFFileOp(p, &ev)
			if len(p.unnamedMoves) != tc.want {
				t.Fatalf("unnamed moves %+v, want %d", p.unnamedMoves, tc.want)
			}
			if tc.want == 1 {
				m := p.unnamedMoves[0]
				if m != (unnamedMove{dirDev: 3, dirIno: 22, name: "pkg.whl", objDev: 3, objIno: 11}) {
					t.Fatalf("move = %+v", m)
				}
				if p.ebpfNamesUnverified != 1 {
					t.Fatalf("an unnamed rename is no longer counted unproven: %d", p.ebpfNamesUnverified)
				}
			}
		})
	}
}

// One output directory reached by two names (a bind mount seen at two paths,
// a symlinked parent): the recovered product's name is in signed evidence, so
// it must be the same every run, never whichever name a map iteration
// reached first. The lexically first name is kept.
func TestTraceOutputs_UnnamedRenameIntoAnAliasedDirectoryIsNamedStably(t *testing.T) {
	_, out, rc, id, final := unnamedMoveWorkspace(t)
	alias := out + "-alias"
	if err := os.Symlink(out, alias); err != nil {
		t.Fatal(err)
	}
	// A second write reaches the same directory through the alias.
	rc.Processes[0].FileOps.Writes = append(rc.Processes[0].FileOps.Writes,
		FileWrite{Path: filepath.Join(alias, ".tmp-other", "x"), Bytes: 1})
	dev, ino := dirIdent(t, out)
	rc.unnamedMoves = []unnamedMove{{dirDev: dev, dirIno: ino, name: filepath.Base(final), objDev: id.dev, objIno: id.ino}}
	aliased := filepath.Join(alias, filepath.Base(final))
	for i := 0; i < 50; i++ {
		got := rc.TraceOutputs()
		if _, ok := got[aliased]; ok {
			t.Fatalf("run %d named the wheel through the alias %s, not %s", i, aliased, final)
		}
		if got[final].Source != "trace-write-identity" {
			t.Fatalf("run %d: product at %s = %+v", i, final, got[final])
		}
	}
}
