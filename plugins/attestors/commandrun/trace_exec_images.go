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

//go:build !windows

package commandrun

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// maxLoaderLookupBytes bounds every read below. A file larger than this is not
// examined, so its loader stays counted: the trace leans toward reporting a
// loss.
const maxLoaderLookupBytes = 64 << 20

// execLoaderNames returns the ELF interpreters the kernel opened to exec the
// trace's processes (#15596 review: a dynamic program with no DT_NEEDED makes
// no open syscall, so its loader is the only file fanotify sees), and the
// interpreters #! scripts named, each under the names it was opened by, with
// the SHA-256 digest of the bytes read here.
//
// Only bytes the trace vouches for name a loader. The program (or, for a #!
// script, the interpreter the line names) is read once, through one
// non-blocking open that refuses anything but a regular file, and is used only
// when it hashes to the program or image digest recorded for that process; a
// file renamed over the program after the exec, or a FIFO left at its path, is
// skipped. The loader it names must be reached through a path only root can
// change (rootOnlyPath) and be a regular file owned by root and writable by
// nobody else, the shape of every system loader, so a tracee cannot point an
// exclusion at another file.
func execLoaderNames(processes []ProcessInfo) execNames {
	out := execNames{}
	sha := cryptoutil.DigestValue{Hash: crypto.SHA256}
	loaders := map[string]bool{}
	for i := range processes {
		p := &processes[i]
		want := map[string]bool{}
		for _, ds := range []cryptoutil.DigestSet{p.ProgramDigest, p.ExeDigest} {
			if h := ds[sha]; h != "" {
				want[h] = true
			}
		}
		path := p.Program
		for range 2 { // the program, then a #! line's interpreter
			b, _ := readImage(path, false)
			if b == nil || !want[imageSHA256Hex(b)] {
				break
			}
			if path != p.Program {
				for _, name := range programNames(path) {
					out.add(name, imageSHA256Hex(b))
				}
			}
			if interp := elfInterpreter(b); interp != "" {
				loaders[interp] = true
				break
			}
			path = shebangProgram(b)
		}
	}
	for l := range loaders {
		resolved, ok := rootOnlyPath(l)
		if !ok {
			continue
		}
		if b, _ := readImage(resolved, true); b != nil {
			h := imageSHA256Hex(b)
			if cleanAbs(l) {
				out.add(l, h)
			}
			out.add(resolved, h)
		}
	}
	return out
}

// programNames returns the names under which fanotify can report the file an
// exec of prog opened: prog itself when it is already a clean absolute name,
// and the file it resolves to when only root could have changed what it
// leads to (rootOnlyPath; the exec names /bin/cat where fanotify reports
// /usr/bin/cat on a merged-/usr host). A name is never cleaned lexically: the
// kernel resolves a symlink before a ".." after it, so /w/link/../tool runs
// link's target's sibling, not /w/tool (Codex review of #15644). A relative
// name, or one with "." or ".." components through a path the build could
// change, gives nothing: the file is then a material, not an image.
func programNames(prog string) []string {
	var names []string
	if cleanAbs(prog) {
		names = append(names, prog)
	}
	if r, ok := rootOnlyPath(prog); ok && (len(names) == 0 || r != names[0]) {
		names = append(names, r)
	}
	return names
}

// cleanAbs reports whether p is absolute and has no ".", ".." or empty
// component, so that it names what the kernel resolves without rewriting.
func cleanAbs(p string) bool {
	return strings.HasPrefix(p, "/") && filepath.Clean(p) == p
}

// maxPathLinks bounds the symlinks rootOnlyPath follows, as the kernel's
// MAXSYMLINKS does.
const maxPathLinks = 40

// rootOnlyPath resolves the absolute path p one component at a time and
// reports the result only when no one but root could have changed what it
// names (#15596 review, round 3): every directory walked is owned by root and
// writable by neither group nor other (a sticky /tmp is refused), and every
// symlink followed is owned by root and sits in such a directory. The program
// names its loader by path and the path is read after the build, so a tracee
// that can write a directory on it could point it at a root-owned input.
func rootOnlyPath(p string) (string, bool) {
	if !strings.HasPrefix(p, "/") {
		return "", false
	}
	rest := strings.Split(strings.Trim(p, "/"), "/")
	cur := "/"
	if !rootOnly(cur, true) {
		return "", false
	}
	links := 0
	for len(rest) > 0 {
		name := rest[0]
		rest = rest[1:]
		switch name {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, name)
		if contextDependent(next) {
			return "", false
		}
		fi, err := os.Lstat(next)
		if err != nil {
			return "", false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if links++; links > maxPathLinks || !rootOwned(fi) {
				return "", false
			}
			target, err := os.Readlink(next)
			if err != nil {
				return "", false
			}
			if strings.HasPrefix(target, "/") {
				cur = "/"
			}
			rest = append(strings.Split(strings.Trim(target, "/"), "/"), rest...)
			continue
		}
		if len(rest) > 0 && !rootOnly(next, true) {
			return "", false
		}
		cur = next
	}
	return cur, true
}

// contextDependentRoots are the trees whose names resolve per process: procfs
// magic links (/proc/self/exe, /proc/<pid>/root, /dev/fd/N) read here name
// cilock's files, where the kernel resolved the tracee's at exec (#15596
// review, round 4). Mounting another procfs elsewhere takes root, whom no
// check here holds back.
var contextDependentRoots = []string{"/proc", "/dev", "/sys"}

func contextDependent(p string) bool {
	for _, r := range contextDependentRoots {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return false
}

// rootOnly reports whether path (a directory when dir) is owned by root and
// writable by neither group nor other.
func rootOnly(path string, dir bool) bool {
	fi, err := os.Lstat(path)
	if err != nil || fi.IsDir() != dir {
		return false
	}
	return rootOwned(fi) && fi.Mode().Perm()&0o022 == 0
}

func rootOwned(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// readImage reads the regular file at path through one non-blocking open,
// fstat'ing that descriptor: nil for anything else, a file over maxLoaderLookupBytes,
// or, with systemOwned, a file not owned by root or writable by group or other.
func readImage(path string, systemOwned bool) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	f, err := openForHashing(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxLoaderLookupBytes {
		return nil, err
	}
	if systemOwned && (!rootOwned(fi) || fi.Mode().Perm()&0o022 != 0) {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxLoaderLookupBytes+1))
	if err != nil || len(b) > maxLoaderLookupBytes {
		return nil, err
	}
	return b, nil
}

func imageSHA256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// elfInterpreter returns the PT_INTERP path of the ELF image b, or "".
func elfInterpreter(b []byte) string {
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		return ""
	}
	for _, ph := range f.Progs {
		if ph.Type != elf.PT_INTERP {
			continue
		}
		interp, err := io.ReadAll(io.LimitReader(ph.Open(), 4096))
		if err != nil {
			return ""
		}
		return string(bytes.TrimRight(interp, "\x00"))
	}
	return ""
}

// shebangProgram returns the program a "#!" first line of b names, or "".
func shebangProgram(b []byte) string {
	rest, ok := bytes.CutPrefix(b, []byte("#!"))
	if !ok {
		return ""
	}
	line, _, _ := bytes.Cut(rest[:min(len(rest), 256)], []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}
