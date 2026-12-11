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

package testcache

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/readset"
)

// Refusals: reasons an entry is recorded but never served (design 3.3).
const (
	RefuseIncomplete  = "read-set-incomplete"
	RefuseRWOverlap   = "read-and-written"
	RefuseSelfListing = "listed-directory-written"
	RefuseUnhashable  = "unhashable-input"
	RefuseVerdictFail = "verdict-not-pass"
	RefuseNoRecorder  = "no-recorder"
)

// systemVolatile are never inputs a key can hold: the kernel makes them up.
var systemVolatile = []string{"/proc", "/sys", "/dev"}

func under(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// norm cuts Base from p, so equal trees at different paths share a key.
func (s Spec) norm(p string) string {
	// Two aliases can hold one path (a test binary built under the ring's run
	// root): the deepest wins, so the answer never depends on map order.
	best := ""
	for dir := range s.Alias {
		if under(p, dir) && len(dir) > len(best) {
			best = dir
		}
	}
	if best != "" {
		return s.Alias[best] + strings.TrimPrefix(p, strings.TrimSuffix(best, "/"))
	}
	if s.Base == "" {
		return p
	}
	if p == s.Base {
		return "."
	}
	if strings.HasPrefix(p, strings.TrimSuffix(s.Base, "/")+"/") {
		return "./" + strings.TrimPrefix(p, strings.TrimSuffix(s.Base, "/")+"/")
	}
	return p
}

// AbsPath is the on-disk path of a recorded one.
func (s Spec) AbsPath(p string) string { return s.abs(p) }

func (s Spec) abs(p string) string {
	for dir, name := range s.Alias {
		if p == name || strings.HasPrefix(p, name+"/") {
			return dir + strings.TrimPrefix(p, name)
		}
	}
	if p == "." {
		return s.Base
	}
	if strings.HasPrefix(p, "./") {
		return filepath.Join(s.Base, p[2:])
	}
	return p
}

// Build turns a read set into a manifest of what the tree holds now, and the
// reasons it may not be served. Everything is read from the tree after the
// run, so a path the run wrote is not an input and is refused if it was also
// read. A nil error and an empty refusals list is a servable manifest.
func (s Spec) Build(rs readset.ReadSet) (Manifest, []string, error) {
	m, refuse, _, err := s.BuildDetail(rs)
	return m, refuse, err
}

// BuildDetail is Build plus up to five example paths for each refusal, so a
// refusal that blocks every run can be traced to the inputs that cause it.
func (s Spec) BuildDetail(rs readset.ReadSet) (Manifest, []string, map[string][]string, error) {
	detail := map[string][]string{}
	note := func(code, p string) {
		if len(detail[code]) < 5 {
			detail[code] = append(detail[code], p)
		}
	}
	var refuse []string
	if !rs.Complete() {
		refuse = append(refuse, RefuseIncomplete)
	}
	written := map[string]bool{}
	writtenDirs := map[string]bool{}
	for _, w := range rs.Writes {
		written[w] = true
		writtenDirs[filepath.Dir(w)] = true
		// A write through a link and a read by the target's own name are one file.
		if rw, err := filepath.EvalSymlinks(w); err == nil {
			written[rw] = true
			writtenDirs[filepath.Dir(rw)] = true
		}
	}
	wasWritten := func(p string) bool {
		if written[p] {
			return true
		}
		rp, err := filepath.EvalSymlinks(p)
		return err == nil && written[rp]
	}
	skip := func(p string) bool {
		for _, v := range systemVolatile {
			if under(p, v) {
				return true
			}
		}
		for _, sc := range s.Scratch {
			// A scratch root that holds the tree itself (TMPDIR=/tmp, checkout
			// under /tmp) would drop the inputs: the tree is never scratch.
			if s.Base != "" && under(s.Base, sc) && under(p, s.Base) {
				break
			}
			if under(p, sc) {
				return true
			}
		}
		return false
	}
	var m Manifest
	unhashable, overlap, selfList := 0, 0, 0
	add := func(dst *[]Item, kind, p string) {
		if skip(p) {
			return
		}
		d, ok := evaluate(kind, p)
		if !ok {
			unhashable++
			note(RefuseUnhashable, p)
		}
		*dst = append(*dst, Item{Path: s.norm(p), Digest: d})
	}
	for _, p := range rs.Reads {
		if skip(p) {
			continue
		}
		if wasWritten(p) {
			overlap++
			note(RefuseRWOverlap, p)
			continue
		}
		if absent(p) {
			// open of a path that is not there is a lookup, not a read.
			add(&m.Probes, "probe", p)
			continue
		}
		add(&m.Reads, "file", p)
	}
	for _, p := range rs.Execs {
		if skip(p) {
			continue
		}
		if wasWritten(p) {
			overlap++ // an executable the run replaced: its pre-run bytes are unknown
			note(RefuseRWOverlap, p)
			continue
		}
		if absent(p) {
			add(&m.Probes, "probe", p) // a PATH search attempt
			continue
		}
		add(&m.Execs, "exec", p)
		if interp := shebang(p); interp != "" && !skip(interp) {
			if wasWritten(interp) {
				overlap++
				note(RefuseRWOverlap, interp)
				continue
			}
			add(&m.Execs, "exec", interp)
		}
	}
	for _, pr := range rs.Probes {
		if skip(pr.Path) {
			continue
		}
		if wasWritten(pr.Path) {
			overlap++ // a probe the run then satisfied itself: the answer it got is gone
			note(RefuseRWOverlap, pr.Path)
			continue
		}
		add(&m.Probes, "probe", pr.Path)
	}
	for _, p := range rs.Listings {
		if !skip(p) && writtenDirs[p] {
			selfList++
			note(RefuseSelfListing, p)
			continue
		}
		add(&m.Listings, "list", p)
	}
	for _, l := range []*[]Item{&m.Reads, &m.Execs, &m.Probes, &m.Listings} {
		sortItems(*l)
		*l = dedupe(*l)
	}
	if unhashable > 0 {
		refuse = append(refuse, RefuseUnhashable)
	}
	if overlap > 0 {
		refuse = append(refuse, RefuseRWOverlap)
	}
	if selfList > 0 {
		refuse = append(refuse, RefuseSelfListing)
	}
	return m, refuse, detail, nil
}

// absent is whether p cannot be found at all (a dangling link is not absent:
// the link is there).
func absent(p string) bool {
	if _, err := os.Lstat(p); err != nil {
		return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR)
	}
	return false
}

func dedupe(items []Item) []Item {
	out := items[:0]
	for i, it := range items {
		if i > 0 && it.Path == items[i-1].Path && it.Digest == items[i-1].Digest {
			continue
		}
		out = append(out, it)
	}
	return out
}

// Mismatch is the first fact of a manifest the tree no longer holds.
type Mismatch struct{ Kind, Path, Want, Got string }

func (m Mismatch) String() string {
	return fmt.Sprintf("%s %s changed (%s to %s)", m.Kind, m.Path, short(m.Want), short(m.Got))
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// Verify re-evaluates every fact of m against the tree now, in parallel, and
// returns the mismatches sorted by path. Empty means every fact still holds.
func (s Spec) Verify(m Manifest) []Mismatch {
	type job struct {
		kind string
		it   Item
	}
	var jobs []job
	for _, x := range []struct {
		kind  string
		items []Item
	}{{"file", m.Reads}, {"exec", m.Execs}, {"probe", m.Probes}, {"list", m.Listings}} {
		for _, it := range x.items {
			jobs = append(jobs, job{x.kind, it})
		}
	}
	var mu sync.Mutex
	var out []Mismatch
	ch := make(chan job)
	var wg sync.WaitGroup
	// A manifest is data from a store: it never gets to name the kernel's own
	// files (trace_pipe blocks and consumes), whatever its recorder said.
	for _, j := range jobs {
		for _, v := range systemVolatile {
			if under(s.abs(j.it.Path), v) {
				return []Mismatch{{j.kind, j.it.Path, j.it.Digest, "volatile system path"}}
			}
		}
	}
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				got, ok := evaluate(j.kind, s.abs(j.it.Path))
				if !ok || got != j.it.Digest {
					mu.Lock()
					out = append(out, Mismatch{j.kind, j.it.Path, j.it.Digest, got})
					mu.Unlock()
				}
			}
		}()
	}
	for _, j := range jobs {
		ch <- j
	}
	close(ch)
	wg.Wait()
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// evaluate is one fact about p as the tree holds it. ok is false when the fact
// could not be established (an unreadable file): such a fact never matches.
func evaluate(kind, p string) (string, bool) {
	switch kind {
	case "probe":
		return probe(p), true
	case "list":
		return listing(p)
	case "exec":
		// Whether the kernel may run it is part of what a run depended on.
		d, ok := fileDigest(p)
		if st, err := os.Stat(p); err == nil {
			d += fmt.Sprintf(";x=%t", st.Mode()&0o111 != 0)
		}
		return d, ok
	}
	return fileDigest(p)
}

func errName(err error) string {
	var en syscall.Errno
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "ENOENT"
	case errors.Is(err, syscall.ENOTDIR):
		return "ENOTDIR"
	case errors.As(err, &en):
		return en.Error()
	}
	return "ERR"
}

func typeOf(fi fs.FileInfo) string {
	switch m := fi.Mode(); {
	case m.IsRegular():
		return "f"
	case m.IsDir():
		return "d"
	case m&fs.ModeSymlink != 0:
		return "l"
	}
	return "o"
}

// probe is "what would stat, access or readlink have said": the type or the
// error, with and without following a final symlink. Never size or mtime.
func probe(p string) string {
	one := func(fi fs.FileInfo, err error) string {
		if err != nil {
			return errName(err)
		}
		// The permission bits decide what access(2) and a following open say.
		return typeOf(fi) + fmt.Sprintf("%03o", fi.Mode().Perm())
	}
	l, err := os.Lstat(p)
	res := "lstat:" + one(l, err)
	if err == nil && l.Mode()&fs.ModeSymlink != 0 {
		t, _ := os.Readlink(p)
		res += "->" + t
	}
	st, err := os.Stat(p)
	return res + "|stat:" + one(st, err)
}

// listing is sha256 of the sorted (name, type) entries of directory p.
func listing(p string) (string, bool) {
	es, err := os.ReadDir(p)
	if err != nil {
		return "err:" + errName(err), false
	}
	names := make([]string, 0, len(es))
	for _, e := range es {
		t := "o"
		switch m := e.Type(); {
		case m.IsRegular():
			t = "f"
		case m.IsDir():
			t = "d"
		case m&fs.ModeSymlink != 0:
			t = "l"
		}
		names = append(names, e.Name()+"\x00"+t)
	}
	sort.Strings(names)
	sum := sha256.Sum256([]byte(strings.Join(names, "\n")))
	return hex.EncodeToString(sum[:]), true
}

// fileDigest is the content hash of p, with the link target for a symlink. A
// directory, device or socket read is keyed by its type: its content is the
// listing's or the kernel's business, not a file's.
func fileDigest(p string) (string, bool) {
	l, err := os.Lstat(p)
	if err != nil {
		return "err:" + errName(err), false
	}
	prefix := ""
	if l.Mode()&fs.ModeSymlink != 0 {
		t, _ := os.Readlink(p)
		prefix = "link:" + t + ";"
	}
	st, err := os.Stat(p)
	if err != nil {
		return prefix + "err:" + errName(err), false
	}
	if !st.Mode().IsRegular() {
		return prefix + "type:" + typeOf(st), true
	}
	// A link can lead into the kernel's files (tracefs trace_pipe is a "regular"
	// file that never reaches EOF): judge the target, not the name.
	rp, rerr := filepath.EvalSymlinks(p)
	if rerr != nil {
		return prefix + "err:" + errName(rerr), false
	}
	for _, v := range systemVolatile {
		if under(rp, v) {
			return prefix + "err:volatile", false
		}
	}
	f, err := os.Open(p) //nolint:gosec // G304: the path is one the traced command opened
	if err != nil {
		return prefix + "err:" + errName(err), false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return prefix + "err:" + errName(err), false
	}
	return prefix + hex.EncodeToString(h.Sum(nil)), true
}

// shebang is the interpreter a script names: the kernel loads it on exec, so
// no recorder sees it opened.
func shebang(p string) string {
	// Judge the target, not the name: a link into the kernel's files is never opened.
	rp, err := filepath.EvalSymlinks(p)
	if err != nil {
		return ""
	}
	for _, v := range systemVolatile {
		if under(rp, v) {
			return ""
		}
	}
	p = rp
	// O_NONBLOCK: a FIFO with no writer must not hang the cache, and only a
	// regular file can be a script.
	f, err := os.OpenFile(p, os.O_RDONLY|openNonblock, 0) //nolint:gosec // G304: an exec'd path
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return ""
	}
	buf := make([]byte, 256)
	n, _ := f.Read(buf)
	line := string(buf[:n])
	if !strings.HasPrefix(line, "#!") {
		return ""
	}
	line, _, _ = strings.Cut(line[2:], "\n")
	fields := strings.Fields(line)
	if len(fields) == 0 || !filepath.IsAbs(fields[0]) {
		return ""
	}
	return fields[0]
}
