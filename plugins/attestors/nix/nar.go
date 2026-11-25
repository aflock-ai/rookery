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

package nix

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// This file serializes a path as a NAR (Nix ARchive) and hashes the stream,
// which is what Nix calls the narHash of a store path. It is written from the
// published format, not from Nix's source:
//
//	str(s)  = len(s) as 8 bytes little-endian, s, then zero bytes up to a multiple of 8
//	nar     = str("nix-archive-1") node
//	node    = str("(") body str(")")
//	regular = str("type") str("regular") [str("executable") str("")] str("contents") str(data)
//	symlink = str("type") str("symlink") str("target") str(target)
//	dir     = str("type") str("directory") { str("entry") str("(") str("name") str(n) str("node") node str(")") }
//
// Directory entries are in bytewise order of name. A file is executable when
// its owner-execute bit is set. Nothing else about a file (owner, other mode
// bits, times, xattrs) is in the archive. A device, socket or fifo is an error.
// testdata/handmade.nar.hex is a hand-derived archive this code is tested against.

const (
	narMagic = "nix-archive-1"

	// caseHackSuffix is what Nix appends on a case-insensitive store (macOS) to
	// the second of two names that differ only by case. A dump strips it.
	caseHackSuffix = "~nix~case~hack~"

	// hashBufSize is the copy buffer per hashing worker.
	hashBufSize = 256 << 10
)

// narOptions are the platform knobs of a dump.
type narOptions struct {
	// caseHack mirrors Nix's use-case-hack: names are dumped with the
	// "~nix~case~hack~N" suffix removed and sorted by the stripped name.
	caseHack bool
	// afterList, when set, runs after a directory's names are read and before its children are opened.
	// Tests use it to change the tree mid-walk.
	afterList func(dir string)
	// beforeOpen, when set, runs after a regular file is statted by name and before it is opened.
	beforeOpen func(path string)
}

// narWriter writes NAR tokens to w and remembers the first error and the count.
type narWriter struct {
	w   io.Writer
	n   int64
	err error
	buf []byte
}

func (nw *narWriter) write(p []byte) {
	if nw.err != nil {
		return
	}
	k, err := nw.w.Write(p)
	nw.n += int64(k)
	nw.err = err
}

func (nw *narWriter) u64(v uint64) {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	nw.write(b[:])
}

func (nw *narWriter) pad(length int64) {
	if r := length % 8; r != 0 {
		var z [8]byte
		nw.write(z[:8-r])
	}
}

func (nw *narWriter) str(s string) {
	nw.u64(uint64(len(s)))
	nw.write([]byte(s))
	nw.pad(int64(len(s)))
}

// writeNAR streams the NAR of the file tree at path to w. The final name is
// resolved once, in its parent directory; everything below it is resolved
// relative to directories held open, never by pathname again.
func writeNAR(w io.Writer, path string, opt narOptions) error {
	return (&narWriter{w: w}).dump(path, opt)
}

// dump writes the whole archive of the tree at path.
func (nw *narWriter) dump(path string, opt narOptions) error {
	nw.str(narMagic)
	parent, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = parent.Close() }()
	if err := nw.node(parent, filepath.Base(path), path, unlisted, opt); err != nil {
		return err
	}
	return nw.err
}

// unlisted is the listed type of the top of the archive, which no directory listing named.
const unlisted = ^fs.FileMode(0)

// changed is the error for a name that is not what it was when it was listed or statted.
func changed(path string) error {
	return fmt.Errorf("%s: changed while it was being read", path)
}

// node writes the entry name of dir. listed is the type its directory listing gave it, or unlisted for
// the top of the archive: an entry whose type is now different was swapped after it was listed.
func (nw *narWriter) node(dir *os.Root, name, path string, listed fs.FileMode, opt narOptions) error {
	if nw.err != nil {
		return nw.err
	}
	fi, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if listed != unlisted && fi.Mode().Type() != listed {
		return changed(path)
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		target, err := dir.Readlink(name)
		if err != nil {
			return err
		}
		nw.str("(")
		nw.str("type")
		nw.str("symlink")
		nw.str("target")
		nw.str(target)
		nw.str(")")
	case fi.Mode().IsRegular():
		return nw.regular(dir, name, path, fi, opt)
	case fi.IsDir():
		return nw.directory(dir, name, path, fi, opt)
	default:
		return fmt.Errorf("%s: unsupported file type %s", path, fi.Mode().Type())
	}
	return nw.err
}

func (nw *narWriter) regular(dir *os.Root, name, path string, lfi os.FileInfo, opt narOptions) error {
	if opt.beforeOpen != nil {
		opt.beforeOpen(path)
	}
	// The name was a regular file when it was statted, and may be anything now: a FIFO opened for reading
	// waits for a writer. O_NONBLOCK opens it at once, and the type is judged from the descriptor.
	f, err := dir.OpenFile(name, os.O_RDONLY|openNonBlock, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	// The name could have been swapped between the Lstat and the Open.
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return changed(path)
	}
	nw.str("(")
	nw.str("type")
	nw.str("regular")
	if fi.Mode().Perm()&0o100 != 0 {
		nw.str("executable")
		nw.str("")
	}
	nw.str("contents")
	size := fi.Size()
	nw.u64(uint64(size)) //nolint:gosec // G115: a file size is never negative
	if nw.err != nil {
		return nw.err
	}
	if err := nw.copyContents(f, path, size); err != nil {
		return err
	}
	nw.pad(size)
	nw.str(")")
	return nw.err
}

// copyContents streams exactly size bytes of f into the archive, and fails if the file shrank or grew.
// The end of the file is always read for: an empty file is checked as well, and a read that fails
// is an error, never the end.
func (nw *narWriter) copyContents(f *os.File, path string, size int64) error {
	if size > 0 {
		if nw.buf == nil {
			nw.buf = make([]byte, hashBufSize)
		}
		copied, err := io.CopyBuffer(&countingWriter{nw: nw}, io.LimitReader(f, size), nw.buf)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if copied != size {
			return fmt.Errorf("%s: shrank while it was being read (%d of %d bytes)", path, copied, size)
		}
	}
	var one [1]byte
	switch _, err := io.ReadFull(f, one[:]); err {
	case io.EOF:
		return nil
	case nil:
		return fmt.Errorf("%s: grew while it was being read", path)
	default:
		return fmt.Errorf("%s: %w", path, err)
	}
}

// countingWriter forwards file contents through the narWriter's accounting.
type countingWriter struct{ nw *narWriter }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.nw.write(p)
	if c.nw.err != nil {
		return 0, c.nw.err
	}
	return len(p), nil
}

// dirEntry is one name of a directory listing: how it is shown in the archive, how it is named on
// disk, and the type the listing gave it.
type dirEntry struct {
	shown, disk string
	typ         fs.FileMode
}

// listEntries reads the names of the open directory dir, and refuses two that show as one.
func listEntries(dir *os.Root, path string, opt narOptions) ([]dirEntry, error) {
	d, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	list, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return nil, err
	}
	if opt.afterList != nil {
		opt.afterList(path)
	}
	entries := make([]dirEntry, 0, len(list))
	seen := make(map[string]bool, len(list))
	for _, de := range list {
		n := de.Name()
		shown := n
		if opt.caseHack {
			if i := strings.Index(n, caseHackSuffix); i >= 0 {
				shown = n[:i]
			}
		}
		if seen[shown] {
			return nil, fmt.Errorf("%s: file name collision in %q", path, shown)
		}
		seen[shown] = true
		entries = append(entries, dirEntry{shown, n, de.Type()})
	}
	return entries, nil
}

// directory writes the directory name of parent. It is opened once and read through that
// descriptor, its children are resolved relative to it, and the name is checked afterwards to still
// be the same directory, so a swap for a link at any point fails the walk.
func (nw *narWriter) directory(parent *os.Root, name, path string, lfi os.FileInfo, opt narOptions) error {
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	self, err := dir.Stat(".")
	if err != nil {
		return err
	}
	if !os.SameFile(lfi, self) {
		return changed(path)
	}
	entries, err := listEntries(dir, path, opt)
	if err != nil {
		return err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].shown < entries[j].shown })

	nw.str("(")
	nw.str("type")
	nw.str("directory")
	for _, e := range entries {
		nw.str("entry")
		nw.str("(")
		nw.str("name")
		nw.str(e.shown)
		nw.str("node")
		if err := nw.node(dir, e.disk, filepath.Join(path, e.disk), e.typ, opt); err != nil {
			return err
		}
		nw.str(")")
	}
	nw.str(")")
	if nw.err != nil {
		return nw.err
	}
	now, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if !os.SameFile(lfi, now) {
		return changed(path)
	}
	return nil
}

// narHash returns the sha256 of the NAR of path and the NAR's length in bytes.
// The archive is streamed through the hash; it is never held in memory.
func narHash(path string, opt narOptions) ([]byte, int64, error) {
	h := sha256.New()
	bw := bufio.NewWriterSize(h, 64<<10)
	nw := &narWriter{w: bw}
	if err := nw.dump(path, opt); err != nil {
		return nil, 0, err
	}
	if err := bw.Flush(); err != nil {
		return nil, 0, err
	}
	return h.Sum(nil), nw.n, nil
}

// hashResult is one path's recomputed narHash.
type hashResult struct {
	Path string
	// Hash is the lowercase hex sha256 of the NAR; empty when Err is set.
	Hash string
	// Size is the NAR's length in bytes.
	Size int64
	Err  error
}

// hashPaths recomputes the narHash of every path with up to workers
// goroutines (0 picks a default). Results are in the order of paths, and a
// failure is recorded in its own result rather than stopping the others.
func hashPaths(paths []string, opt narOptions, workers int) []hashResult {
	if workers <= 0 {
		workers = 4
	}
	out := make([]hashResult, len(paths))
	idx := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range idx {
				out[i] = hashOne(paths[i], opt)
			}
		}()
	}
	for i := range paths {
		idx <- i
	}
	close(idx)
	wg.Wait()
	return out
}

func hashOne(p string, opt narOptions) (res hashResult) {
	res.Path = p
	// A panic on one pathological tree must not lose the others' results.
	defer func() {
		if r := recover(); r != nil {
			res.Hash, res.Size = "", 0
			res.Err = fmt.Errorf("%s: %v", p, r)
		}
	}()
	sum, n, err := narHash(p, opt)
	if err != nil {
		res.Err = err
		return res
	}
	res.Hash, res.Size = hex.EncodeToString(sum), n
	return res
}
