// jade:ring local
// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0

//go:build linux

package commandrun

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
)

// Each TraceOutputs construction site sets the digest kind from the digest it
// holds, never from its Source string (product-digest-provenance.md section 10,
// Decided item 6). One fixture per row of the section 10.1 table; a site not
// yet migrated is not listed here and leaves the kind empty.
func TestTraceOutputs_DigestKindIsSetWhereTheDigestIsTaken(t *testing.T) {
	const content = "final bytes"
	cases := []struct {
		name       string
		site       func(t *testing.T) (*CommandRun, string)
		wantSource string
		wantDigest bool
		wantHex    string // the digest expected, when it is not of content
		wantKind   attestation.DigestKind
	}{{
		// :4196, the kernel hashed the file at close. The bytes on disk
		// differ, so a re-read of the path would not pass as the close digest.
		name: "fanotify-close-write",
		site: func(t *testing.T) (*CommandRun, string) {
			dir, start := identityWorkspace(t)
			p := filepath.Join(dir, "bin")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, traceStartTime: start,
				fanotifyProductDigests: map[string][32]byte{p: sha256.Sum256([]byte("bytes at close"))}}, p
		},
		wantSource: "fanotify-close-write", wantDigest: true, wantHex: hexSum("bytes at close"), wantKind: attestation.DigestKindClose,
	}, {
		// :4206, the close-write digest went stale and the file is not one
		// the trace saw written: no digest, so no kind; the product attestor
		// re-hashes it by name.
		name: "fanotify-close-write-unresolved, nil",
		site: func(t *testing.T) (*CommandRun, string) {
			dir, start := identityWorkspace(t)
			p := filepath.Join(dir, "lib.a")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{{ProcessID: 1}},
				fanotifyUnresolvedProducts: map[string]bool{p: true}}, p
		},
		wantSource: "fanotify-close-write-unresolved", wantDigest: false, wantKind: "",
	}, {
		// :4234, the same stale close-write, but the file is the inode the
		// trace saw written: hashed here through the checked descriptor.
		// Same Source string as the nil row, a different kind.
		name: "fanotify-close-write-unresolved, descriptor read",
		site: func(t *testing.T) (*CommandRun, string) {
			dir, start := identityWorkspace(t)
			p := filepath.Join(dir, "lib.a")
			writeProduct(t, p, content)
			proc := ProcessInfo{ProcessID: 1, writtenInodes: map[fileID]struct{}{idOf(t, p): {}}}
			return &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
				resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc},
				fanotifyUnresolvedProducts: map[string]bool{p: true}}, p
		},
		wantSource: "fanotify-close-write-unresolved", wantDigest: true, wantKind: attestation.DigestKindExitHash,
	}, {
		// :3988, the write-tap digest all writers agree on.
		name: "trace-write-tap",
		site: func(t *testing.T) (*CommandRun, string) {
			dir := t.TempDir()
			p := filepath.Join(dir, "out.o")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, Processes: []ProcessInfo{writeTapProcess(1, p, hexSum(content))}}, p
		},
		wantSource: "trace-write-tap", wantDigest: true, wantKind: attestation.DigestKindWriteTap,
	}, {
		// :4082, written, on disk, and neither openable nor readable by
		// name: no digest, no kind.
		name: "trace-write-only",
		site: func(t *testing.T) (*CommandRun, string) {
			dir := t.TempDir()
			p := filepath.Join(dir, "sealed")
			writeProduct(t, p, content)
			if err := os.Chmod(p, 0); err != nil {
				t.Fatal(err)
			}
			// Probe the read instead of the uid: a caller that can still
			// open a mode-0 file (root, CAP_DAC_OVERRIDE) cannot test this.
			if f, err := os.Open(p); err == nil {
				_ = f.Close()
				t.Skip("this process opens a mode-0 file")
			}
			return &CommandRun{traceeWorkdir: dir, Processes: []ProcessInfo{writtenByName(p)}}, p
		},
		wantSource: "trace-write-only", wantDigest: false, wantKind: "",
	}, {
		// :4095, no write-tap digest: hashed through the descriptor the
		// export opened.
		name: "trace-pathhash, descriptor read",
		site: func(t *testing.T) (*CommandRun, string) {
			dir := t.TempDir()
			p := filepath.Join(dir, "out.o")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, Processes: []ProcessInfo{writtenByName(p)}}, p
		},
		wantSource: "trace-pathhash", wantDigest: true, wantKind: attestation.DigestKindExitHash,
	}, {
		// :4095, a path the export cannot open without following a link:
		// hashed by name, still the export's own read.
		name: "trace-pathhash, by name",
		site: func(t *testing.T) (*CommandRun, string) {
			dir := t.TempDir()
			target := filepath.Join(dir, "real.o")
			writeProduct(t, target, content)
			p := filepath.Join(dir, "link.o")
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
			return &CommandRun{traceeWorkdir: dir, Processes: []ProcessInfo{writtenByName(p)}}, p
		},
		wantSource: "trace-pathhash", wantDigest: true, wantKind: attestation.DigestKindExitHash,
	}, {
		// :4095 with pathhashSource's other spelling: the overwrite flag is
		// not a digest kind (Decided item 5).
		name: "trace-pathhash-overwrite",
		site: func(t *testing.T) (*CommandRun, string) {
			dir := t.TempDir()
			p := filepath.Join(dir, "out.o")
			writeProduct(t, p, content)
			return &CommandRun{traceeWorkdir: dir, prePathsIncomplete: true, Processes: []ProcessInfo{writtenByName(p)}}, p
		},
		wantSource: "trace-pathhash-overwrite", wantDigest: true, wantKind: attestation.DigestKindExitHash,
	}, {
		// :4150, the survivor walk finds the inode the trace saw written at
		// a name no event used, and hashes it through the checked descriptor.
		name:       "survivor walk, trace-write-identity",
		site:       func(t *testing.T) (*CommandRun, string) { return renamedDirSurvivor(t, content, true) },
		wantSource: "trace-write-identity", wantDigest: true, wantKind: attestation.DigestKindExitHash,
	}, {
		// :4168, a survivor nothing the trace saw explains and no write-tap
		// digest: no digest, no kind; the product attestor re-hashes it.
		name:       "survivor walk, trace-mtime-survivor",
		site:       func(t *testing.T) (*CommandRun, string) { return renamedDirSurvivor(t, content, false) },
		wantSource: "trace-mtime-survivor", wantDigest: false, wantKind: "",
	}, {
		// :3719, an unnamed rename's destination holding the written inode.
		name:       "unnamed move, trace-write-identity",
		site:       func(t *testing.T) (*CommandRun, string) { return unnamedMoveFixture(t, false) },
		wantSource: "trace-write-identity", wantDigest: true, wantHex: hexSum("PK wheel bytes"), wantKind: attestation.DigestKindExitHash,
	}, {
		// :3724, the same move where the filesystem keeps no generation and
		// birth time binds the file: a descriptor read under the Source the
		// survivor walk gives a write-tap digest or none (section 10.2 item 1).
		name:       "unnamed move, trace-mtime-survivor",
		site:       func(t *testing.T) (*CommandRun, string) { return unnamedMoveFixture(t, true) },
		wantSource: "trace-mtime-survivor", wantDigest: true, wantHex: hexSum("PK wheel bytes"), wantKind: attestation.DigestKindExitHash,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rc, p := tc.site(t)
			got, ok := rc.TraceOutputs()[p]
			if !ok {
				t.Fatalf("%s is not a product", p)
			}
			if got.Source != tc.wantSource {
				t.Fatalf("source = %q, want %q", got.Source, tc.wantSource)
			}
			if (got.Digest != nil) != tc.wantDigest {
				t.Fatalf("digest = %v, want present=%v", got.Digest, tc.wantDigest)
			}
			want := tc.wantHex
			if want == "" {
				want = hexSum(content)
			}
			if tc.wantDigest && got.Digest["sha256"] != want {
				t.Fatalf("digest = %v, want %s", got.Digest, want)
			}
			if got.DigestKind != tc.wantKind {
				t.Fatalf("digest kind = %q, want %q", got.DigestKind, tc.wantKind)
			}
		})
	}
}

// TraceCacheArtifacts (:4739) hashes a cache path by name at export: exit-hash
// when the path could be read, no kind when it could not.
func TestTraceCacheArtifacts_DigestKind(t *testing.T) {
	dir := t.TempDir()
	kept := filepath.Join(dir, "cache", "kept")
	writeProduct(t, kept, "cached")
	gone := filepath.Join(dir, "cache", "gone")
	m, errs := attestation.NewCachePathMatcher([]string{filepath.Join(dir, "cache", "**")})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	proc := writtenByName(kept)
	proc.FileOps.Writes = append(proc.FileOps.Writes, FileWrite{Path: gone, Bytes: 1})
	rc := &CommandRun{traceeWorkdir: dir, Processes: []ProcessInfo{proc}}
	rc.SetCacheMatcher(m)
	out := rc.TraceCacheArtifacts()
	if e := out[kept]; e.Digest["sha256"] != hexSum("cached") || e.DigestKind != attestation.DigestKindExitHash {
		t.Fatalf("kept cache path = %+v, want its digest as exit-hash", e)
	}
	if e, ok := out[gone]; !ok || e.Digest != nil || e.DigestKind != "" {
		t.Fatalf("unreadable cache path = %+v (present %v), want no digest and no kind", e, ok)
	}
}

// writtenByName is a process that wrote p by name, with no write-tap digest.
func writtenByName(p string) ProcessInfo {
	return ProcessInfo{ProcessID: 1, Program: "/usr/bin/cc",
		FileOps: &FileActivity{Writes: []FileWrite{{Path: p, Bytes: 1}}}}
}

// renamedDirSurvivor writes out/d1/f and renames d1 to d2, so only the
// survivor walk finds out/d2/f; recorded says whether the trace saw its inode
// written.
func renamedDirSurvivor(t *testing.T, content string, recorded bool) (*CommandRun, string) {
	dir, start := identityWorkspace(t)
	old := filepath.Join(dir, "out", "d1", "f")
	writeProduct(t, old, content)
	id := idOf(t, old)
	if err := os.Rename(filepath.Join(dir, "out", "d1"), filepath.Join(dir, "out", "d2")); err != nil {
		t.Fatal(err)
	}
	proc := ProcessInfo{ProcessID: 1, Program: "/usr/bin/build",
		FileOps: &FileActivity{Writes: []FileWrite{{Path: old, Bytes: len(content)}}}}
	if recorded {
		proc.writtenInodes = map[fileID]struct{}{id: {}}
	}
	return &CommandRun{traceeWorkdir: dir, traceStartTime: start, writtenFilesSeen: true,
		resolvedTraceBackend: TraceBackendEBPF, Processes: []ProcessInfo{proc}}, filepath.Join(dir, "out", "d2", "f")
}

// unnamedMoveFixture is the wheel an unnamed rename moved out of the workdir.
// birthBound stubs a filesystem with no generation, where the written file is
// bound by its birth time instead.
func unnamedMoveFixture(t *testing.T, birthBound bool) (*CommandRun, string) {
	_, out, rc, id, final := unnamedMoveWorkspace(t)
	dev, ino := dirIdent(t, out)
	rc.unnamedMoves = []unnamedMove{{dirDev: dev, dirIno: ino, name: filepath.Base(final), objDev: id.dev, objIno: id.ino}}
	if birthBound {
		born := time.Unix(1_700_000_000, 0)
		gen, inode, birth := readFileGeneration, readInodeGeneration, readFileBirth
		t.Cleanup(func() { readFileGeneration, readInodeGeneration, readFileBirth = gen, inode, birth })
		readFileGeneration = func(*os.File) (generation, error) { return generation{}, errNoGeneration }
		readInodeGeneration = func(string) (fileID, error) { return fileID{dev: id.dev, ino: id.ino}, errNoGeneration }
		readFileBirth = func(string) (time.Time, bool) { return born, true }
		rc.Processes[0].writtenBirths = map[fileID]map[time.Time]struct{}{id: {born: {}}}
	}
	return rc, final
}
