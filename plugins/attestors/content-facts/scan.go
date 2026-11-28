// Copyright 2026 The Aflock Authors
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

package contentfacts

// SHARED RULES. SniffClass (classify.go) and the scanner below are the same
// code as the vulnhash engine's content.go (testifysec/vulnhash-build master
// d01a99cc, scanner contentfacts/v0.3), which reads the facts this attestor emits. The
// engine module is private and pulls the engine's hash index, so it cannot be
// imported from this public module: the class half is vendored from the
// engine, the scan half was written here and ported there, and both trees run
// the same tests under the same names (TestSniffClass, TestScanContent*). A
// change to the class table, the needle rule, the containers expanded or
// refused, or a limit must land in both trees and change ScannerVersion; the
// engine accepts only scanner versions it implements.
//
// Deltas from the engine copy, on the input side only: hashes are [32]byte
// (the engine's hashindex.Hash, the same bytes); the facts record the digests
// of the products scanned and the scanner version; ParseContentFacts is
// engine-side only.
//
// What the rules add to the engine's first copy (v0.1), all stricter: plain
// zip shapes only (no prefix but a launcher script, unique names, store or
// deflate, every byte accounted for, local and central headers agreeing, no
// zip64, end record ending the buffer, directory entries that decode to
// nothing); tar V7 headers, sparse and contiguous entries read, other
// data-bearing entries, data after the end blocks and a leading empty tar
// refused; multi-member gzip searched joined and, unless the whole is a
// container, member by member; more refused formats (cpio crc and binary, cab,
// xar, compress, lzop, lzma, legacy lz4, big-endian squashfs, zstd skippable
// frames) and self-extracting scripts; memory caps (MaxHeld, MaxNeedleBytes).

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ScannerVersion names the rule set; the engine accepts facts only from scanner
// versions it implements. v0.4 is v0.3's rules and limits, recording class and
// size only for the data and text-config files the scan searches for: the
// engine drops nothing on another class and reads a missing class as unknown,
// so the facts decide the same, and a traced build's thousands of code and
// unknown reads no longer double its collection (2.7 MB of a 5.3 MB statement
// on a traced jade build).
const ScannerVersion = "contentfacts/v0.4"

// ContentClass is what SniffClass says a file's bytes are.
type ContentClass string

const (
	// ClassUnknown: not recognised as data. Never dropped.
	ClassUnknown ContentClass = "unknown"
	// ClassData: a binary data format that is never source or machine code.
	ClassData ContentClass = "data"
	// ClassText: INI-style configuration text.
	ClassText ContentClass = "text-config"
	// ClassCode: machine code, a script with a shebang, bytecode, an archive that may hold code.
	ClassCode ContentClass = "code"
)

// MinNeedle: a file shorter than this is never searched for.
const MinNeedle = 16

const maxSniffBytes = 8 << 20 // a read file larger than this is not classed

// ContentFacts: the class of each data or text-config read file, and whether its
// bytes occur in a product member. Keys are the hex sha256. A read with no class
// is code, unknown, or was not classed. The first six fields are the
// engine's ContentFacts, field for field.
type ContentFacts struct {
	Class map[string]ContentClass `json:"class"`
	Size  map[string]int          `json:"size"`
	// InProduct: the bytes occur verbatim in a product member (expanded). Meaningful only where Checked.
	InProduct map[string]bool `json:"inProduct"`
	// Checked: the occurrence search covered every product member for this file. Never set when the scan is incomplete.
	Checked map[string]bool `json:"checked"`
	// Complete: every product member was read and every container among them expanded within the limits.
	Complete bool   `json:"complete"`
	Reason   string `json:"reason,omitempty"`
	// ProductDigests: the sorted sha256 of every product whose bytes were scanned.
	ProductDigests []string `json:"productDigests"`
	// Scanner: the rule set that produced the facts (ScannerVersion).
	Scanner string `json:"scanner"`
}

// ReadFile: a file a traced process read, with a name its bytes may be at now.
type ReadFile struct {
	Hash [32]byte
	Path string
}

// Product: a signed product digest and the names it may be on disk under.
type Product struct {
	Digest [32]byte
	Paths  []string
}

// ScanLimits bound a scan; zero is the default. Going past one makes the scan incomplete.
type ScanLimits struct {
	MaxProductBytes int64 // one product file, as stored
	MaxExpanded     int64 // all decompressed bytes of one scan
	MaxMember       int64 // one decompressed member
	MaxDepth        int   // container nesting
	MaxWork         int64 // sum over scanned buffers of len*needles, a bound on search time
	MaxNeedleBytes  int64 // all data files held for the search at once
	MaxHeld         int64 // a product's bytes plus every expanded buffer alive at once
}

func (l ScanLimits) withDefaults() ScanLimits {
	if l.MaxProductBytes == 0 {
		l.MaxProductBytes = 2 << 30
	}
	if l.MaxExpanded == 0 {
		l.MaxExpanded = 8 << 30
	}
	if l.MaxMember == 0 {
		l.MaxMember = 1 << 30
	}
	if l.MaxDepth == 0 {
		l.MaxDepth = 4
	}
	if l.MaxWork == 0 {
		l.MaxWork = 64 << 30
	}
	if l.MaxNeedleBytes == 0 {
		l.MaxNeedleBytes = 256 << 20
	}
	if l.MaxHeld == 0 {
		l.MaxHeld = 512 << 20
	}
	return l
}

func newFacts() *ContentFacts {
	return &ContentFacts{Class: map[string]ContentClass{}, Size: map[string]int{}, InProduct: map[string]bool{},
		Checked: map[string]bool{}, Complete: true, ProductDigests: []string{}, Scanner: ScannerVersion}
}

// ScanContent classes each read file by its bytes and searches the products for
// those that could be dropped (data or config text of at least MinNeedle bytes
// whose bytes match their digest).
func ScanContent(reads []ReadFile, products []Product, lim ScanLimits) *ContentFacts {
	lim = lim.withDefaults()
	f := newFacts()
	needles, over := loadNeedles(reads, lim, f)
	if over {
		f.Complete, f.Reason = false, fmt.Sprintf("data files to search exceed %d bytes", lim.MaxNeedleBytes)
		return f
	}
	if len(products) == 0 {
		f.Complete, f.Reason = false, "no product member to search"
		return f
	}
	s := &scanner{lim: lim, needles: needles, found: map[string]bool{}}
	for _, p := range products {
		if s.fail != "" {
			break
		}
		s.product(p)
	}
	sort.Strings(s.scanned)
	f.ProductDigests = append(f.ProductDigests, s.scanned...)
	if s.fail != "" {
		f.Complete, f.Reason = false, s.fail
		return f
	}
	for k := range needles {
		f.Checked[k] = true
		f.InProduct[k] = s.found[k]
	}
	return f
}

type scanner struct {
	lim      ScanLimits
	needles  map[string][]byte
	found    map[string]bool
	expanded int64
	held     int64 // bytes of the product and the expanded buffers in use
	work     int64
	fail     string
	scanned  []string
}

// product scans the first of p.Paths whose bytes hash to p.Digest. One read per
// name: the bytes hashed are the bytes searched.
func (s *scanner) product(p Product) {
	want := hex.EncodeToString(p.Digest[:])
	why := "no name"
	for _, path := range p.Paths {
		st, err := os.Stat(path)
		if err != nil {
			why = "unreadable: " + err.Error()
			continue
		}
		if !st.Mode().IsRegular() {
			why = "not a regular file"
			continue
		}
		if st.Size() > min(s.lim.MaxProductBytes, s.lim.MaxHeld) {
			why = fmt.Sprintf("%d bytes, over the limit", st.Size())
			continue
		}
		b, err := readAtMost(path, min(s.lim.MaxProductBytes, s.lim.MaxHeld))
		if err != nil {
			why = "unreadable: " + err.Error()
			continue
		}
		if sha256.Sum256(b) != p.Digest {
			why = "bytes on disk differ from the signed digest"
			continue
		}
		s.scanned = append(s.scanned, want)
		s.held = int64(len(b))
		s.scan(b, 0)
		s.held = 0
		return
	}
	s.fail = fmt.Sprintf("product %s: %s", want, why)
}

func (s *scanner) search(b []byte) {
	if len(b) == 0 {
		return
	}
	live := 0
	for k := range s.needles {
		if !s.found[k] {
			live++
		}
	}
	if live == 0 || len(b) == 0 {
		return
	}
	s.work += int64(len(b)) * int64(live)
	if s.work > s.lim.MaxWork {
		s.fail = "search work over the limit"
		return
	}
	for k, nd := range s.needles {
		if !s.found[k] && bytes.Contains(b, nd) {
			s.found[k] = true
		}
	}
}

const nameCPIO = "cpio"

var unsupportedContainers = []struct {
	magic []byte
	name  string
}{
	{[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, "xz"}, {[]byte{0x28, 0xb5, 0x2f, 0xfd}, "zstd"}, {[]byte("BZh"), "bzip2"},
	{[]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, "7z"}, {[]byte{0x04, 0x22, 0x4d, 0x18}, "lz4"}, {[]byte{0x02, 0x21, 0x4c, 0x18}, "lz4 (legacy)"}, {[]byte{0xed, 0xab, 0xee, 0xdb}, "rpm"},
	{[]byte("!<arch>\n"), "ar/deb"}, {[]byte("070701"), nameCPIO}, {[]byte("070702"), nameCPIO}, {[]byte("070707"), nameCPIO}, {[]byte{0xc7, 0x71}, nameCPIO}, {[]byte{0x71, 0xc7}, nameCPIO}, {[]byte("LZIP"), "lzip"},
	{[]byte("hsqs"), "squashfs"}, {[]byte("Rar!"), "rar"},
	{[]byte("MSCF"), "cab"}, {[]byte("xar!"), "xar"}, {[]byte{0x1f, 0x9d}, "compress"}, {[]byte{0x1f, 0xa0}, "compress"},
	{[]byte{0x89, 'L', 'Z', 'O'}, "lzop"}, {[]byte{0x5d, 0x00, 0x00}, "lzma"}, {[]byte("sqsh"), "squashfs"},
}

// scriptPayloads: stream headers a self-extracting script appends after its text.
var scriptPayloads = []struct {
	magic []byte
	name  string
}{
	{[]byte{0x1f, 0x8b, 0x08}, "gzip"}, {[]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, "xz"}, {[]byte{0x28, 0xb5, 0x2f, 0xfd}, "zstd"},
	{[]byte("1AY&SY"), "bzip2"}, {[]byte{0x04, 0x22, 0x4d, 0x18}, "lz4"}, {[]byte("ustar"), "tar"},
}

func (s *scanner) scan(b []byte, depth int) {
	if s.fail != "" {
		return
	}
	s.search(b)
	if s.fail != "" {
		return
	}
	// An empty tar is only end blocks; one followed by another archive (tar
	// shards concatenated) starts with zeros that no format recognises.
	if len(b) >= 1024 && allZero(b[:1024]) && !allZero(b[1024:]) {
		s.fail = "data after a leading empty tar archive"
		return
	}
	switch {
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		s.container(depth, "gzip", func(emit func([]byte) bool) error { return s.gzipMembers(b, emit) })
	case bytes.HasPrefix(b, []byte("PK\x03\x04")) || bytes.HasPrefix(b, []byte("PK\x05\x06")):
		s.zip(b, depth)
	case tarHeader(b):
		s.container(depth, "tar", func(emit func([]byte) bool) error { return s.tarMembers(b, emit) })
	default:
		s.unrecognised(b, depth)
	}
}

// unrecognised handles a buffer that starts with no expanded container: a
// refused format fails the scan, a zip found by its trailer is expanded, and a
// self-extracting script fails the scan. Anything else was searched raw.
func (s *scanner) unrecognised(b []byte, depth int) {
	if zstdSkippable(b) {
		s.fail = "container format not expanded: zstd (skippable frame)"
		return
	}
	for _, u := range unsupportedContainers {
		if bytes.HasPrefix(b, u.magic) {
			s.fail = "container format not expanded: " + u.name
			return
		}
	}
	if zipTrailer(b) {
		s.zip(b, depth)
		return
	}
	if !bytes.HasPrefix(b, []byte("#!")) {
		return
	}
	for _, m := range scriptPayloads {
		if bytes.Contains(b, m.magic) {
			s.fail = "script carries an embedded " + m.name + " payload this scanner does not expand"
			return
		}
	}
}

// gzipMembers searches the decompressed stream whole (bgzip splits one file
// across members) and, when there are several members and the whole is no
// container, also each member on its own, so a container that starts a later
// member is expanded. A joined stream that is itself a container (a bgzip tar)
// is read whole; its members are block boundaries, not files.
func (s *scanner) gzipMembers(b []byte, emit func([]byte) bool) error {
	whole, ends, err := s.gzipJoined(b)
	if err != nil {
		return err
	}
	defer func(n int64) { s.held -= n }(int64(len(whole)))
	if !emit(whole) || len(ends) == 2 || recognised(whole) {
		return nil
	}
	for i := 1; i < len(ends); i++ {
		if !emit(whole[ends[i-1]:ends[i]]) {
			return nil
		}
	}
	return nil
}

// gzipJoined reads every member, one at a time, into one buffer and returns
// where each member ends.
func (s *scanner) gzipJoined(b []byte) ([]byte, []int, error) {
	br := bufio.NewReader(bytes.NewReader(b))
	zr, err := gzip.NewReader(br)
	if err != nil {
		return nil, nil, err
	}
	var whole []byte
	ends := []int{0}
	for {
		zr.Multistream(false)
		d, err := s.readLimited(zr)
		if err != nil {
			return nil, nil, err
		}
		if int64(len(whole)+len(d)) > s.lim.MaxMember {
			s.fail = "expanded size over the limit"
			return nil, nil, fmt.Errorf("expanded size over the limit")
		}
		if whole == nil {
			whole = d // one member: no copy
		} else {
			whole = append(whole, d...)
		}
		ends = append(ends, len(whole))
		if err := zr.Reset(br); err == io.EOF {
			return whole, ends, nil
		} else if err != nil {
			return nil, nil, err
		}
	}
}

// tarMembers reads each entry that carries file data and refuses data after
// the end blocks (a second archive, tar -A or cat a.tar b.tar, which the
// reader never reaches).
func (s *scanner) tarMembers(b []byte, emit func([]byte) bool) error {
	rd := bytes.NewReader(b)
	tr := tar.NewReader(rd)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			if !allZero(b[len(b)-rd.Len():]) {
				return fmt.Errorf("data after the end of the archive")
			}
			return nil
		}
		if err != nil {
			return err
		}
		if read, err := tarEntryRead(h); err != nil {
			return err
		} else if !read {
			continue
		}
		d, err := s.readLimited(tr)
		if err != nil {
			return err
		}
		ok := emit(d)
		s.held -= int64(len(d))
		if !ok {
			return nil
		}
	}
}

// tarEntryRead: regular, sparse (reconstructed by the reader) and contiguous
// entries are read; another type that carries data is refused.
func tarEntryRead(h *tar.Header) (bool, error) {
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeRegA, tar.TypeGNUSparse, tar.TypeCont: //nolint:staticcheck // TypeRegA: old archives still carry it
		return true, nil
	}
	if h.Size > 0 {
		return false, fmt.Errorf("entry %q of type %q carries data this scanner does not read", h.Name, h.Typeflag)
	}
	return false, nil
}

// tarHeader: a ustar/GNU header, or a pre-POSIX (V7) header recognised by its
// checksum: the octal field at 148 equals the byte sum of the 512-byte block
// with that field read as spaces, and the name is not empty.
func tarHeader(b []byte) bool {
	if len(b) < 512 {
		return false
	}
	if bytes.Equal(b[257:262], []byte("ustar")) {
		return true
	}
	if b[0] == 0 {
		return false
	}
	field := strings.TrimRight(strings.TrimLeft(string(b[148:156]), " "), " \x00")
	if field == "" {
		return false
	}
	want, err := strconv.ParseUint(field, 8, 32)
	if err != nil {
		return false
	}
	var sum uint64
	for i, c := range b[:512] {
		if i >= 148 && i < 156 {
			c = ' '
		}
		sum += uint64(c)
	}
	return sum == want
}

// zipTrailer: an end-of-central-directory record where a zip with a prefix (a
// zipapp or an executable jar behind a launcher script, a self-extracting
// archive) keeps it, in the last 22+65535 bytes. A chance match that does not
// parse makes the scan incomplete, never complete.
func zipTrailer(b []byte) bool {
	tail := b
	if len(tail) > 22+65535 {
		tail = tail[len(tail)-22-65535:]
	}
	return bytes.Contains(tail, []byte("PK\x05\x06"))
}

func (s *scanner) zip(b []byte, depth int) {
	s.container(depth, "zip", func(emit func([]byte) bool) error { return s.zipMembers(b, emit) })
}

// zipMembers reads each entry of a plain zip (zipOpen) once, refusing a name
// listed twice and any method but store or deflate.
func (s *scanner) zipMembers(b []byte, emit func([]byte) bool) error {
	zr, err := zipOpen(b)
	if err != nil {
		return err
	}
	names := make(map[string]bool, len(zr.File))
	for _, f := range zr.File {
		if names[f.Name] {
			return fmt.Errorf("entry name %q listed twice", f.Name)
		}
		names[f.Name] = true
		if f.Method != zip.Store && f.Method != zip.Deflate {
			return fmt.Errorf("entry %q uses compression method %d", f.Name, f.Method)
		}
		if f.FileInfo().IsDir() {
			// An empty directory may still be a deflate stream that decodes to
			// nothing; one that decodes to any byte carries data.
			if err := zipDirEmpty(f); err != nil {
				return err
			}
			continue
		}
		d, err := s.zipEntry(f)
		if err != nil {
			return err
		}
		ok := emit(d)
		s.held -= int64(len(d))
		if !ok {
			return nil
		}
	}
	return nil
}

func (s *scanner) zipEntry(f *zip.File) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return s.readLimited(rc)
}

// zipOpen accepts only a plain zip shape: an end record checked before the
// reader parses anything (a plain one lists at most 65534 entries, which bounds
// the directory the reader builds), every byte accounted for (zipLayout), and
// no prefix but a launcher script (a zipapp, an executable jar).
func zipOpen(b []byte) (*zip.Reader, error) {
	if zipDirectoryStart(b) < 0 {
		return nil, fmt.Errorf("no plain end record and central directory")
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	prefix, err := zipLayout(b, zr)
	if err != nil {
		return nil, err
	}
	if prefix > 0 && !launcherScript(b[:prefix]) {
		return nil, fmt.Errorf("%d bytes before the first entry that are not a launcher script", prefix)
	}
	return zr, nil
}

// container expands one container, scanning each member as it is read and
// dropping it before the next, so at most one member per nesting level is held.
// emit reports whether to go on.
func (s *scanner) container(depth int, name string, expand func(emit func([]byte) bool) error) {
	if depth >= s.lim.MaxDepth {
		s.fail = fmt.Sprintf("%s nested deeper than %d", name, s.lim.MaxDepth)
		return
	}
	err := expand(func(d []byte) bool {
		s.scan(d, depth+1)
		return s.fail == ""
	})
	if err != nil && s.fail == "" {
		s.fail = fmt.Sprintf("%s did not expand: %v", name, err)
	}
}

// readLimited reads a decompressed member, charging it to the expansion budget; one byte over a limit is a failure.
func (s *scanner) readLimited(r io.Reader) ([]byte, error) {
	room := min(s.lim.MaxExpanded-s.expanded, s.lim.MaxMember, s.lim.MaxHeld-s.held)
	if room < 0 {
		room = 0
	}
	d, err := io.ReadAll(io.LimitReader(r, room+1))
	if err != nil {
		return nil, err
	}
	if int64(len(d)) > room {
		s.fail = "expanded size over the limit"
		return nil, fmt.Errorf("expanded size over the limit")
	}
	s.expanded += int64(len(d))
	s.held += int64(len(d))
	return d, nil
}

// readAtMost reads a regular file of at most limit bytes. The stat before it is
// only a fast refusal: a file that grew since is caught here, by length, before
// more than limit+1 bytes are held.
func readAtMost(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- a path the traced build read or wrote
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var buf bytes.Buffer
	if st, err := f.Stat(); err == nil && st.Size() >= 0 && st.Size() <= limit {
		buf.Grow(int(st.Size()) + bytes.MinRead) // a size hint only; the read below is what is bounded
	}
	if _, err := buf.ReadFrom(io.LimitReader(f, limit+1)); err != nil {
		return nil, err
	}
	b := buf.Bytes()
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("over %d bytes", limit)
	}
	return b, nil
}

// zstdSkippable: a Zstandard skippable frame (magic 0x184D2A50..5F), which pzstd
// writes first.
func zstdSkippable(b []byte) bool {
	return len(b) >= 4 && b[0]&0xf0 == 0x50 && b[1] == 0x2a && b[2] == 0x4d && b[3] == 0x18
}

// recognised: a buffer that starts with a container scan expands or refuses.
// A zip found only by its trailer does not count: its prefix is not covered by
// the zip's own structure.
func recognised(b []byte) bool {
	if bytes.HasPrefix(b, []byte{0x1f, 0x8b}) || bytes.HasPrefix(b, []byte("PK\x03\x04")) || bytes.HasPrefix(b, []byte("PK\x05\x06")) ||
		tarHeader(b) || zstdSkippable(b) {
		return true
	}
	for _, u := range unsupportedContainers {
		if bytes.HasPrefix(b, u.magic) {
			return true
		}
	}
	return false
}

// zipLayout accounts for every byte of a zip from its first local header to its
// central directory: each listed entry's local header, data and optional data
// descriptor lie back to back in offset order, each central record names its
// own local header (one to one), and the central directory follows the last
// entry. A gap, an overlap, a second reference to one header or anything between
// the entries and the directory is refused. prefix is the offset of the first
// local header: the bytes before it belong to no entry.
func zipLayout(b []byte, zr *zip.Reader) (prefix int, err error) {
	es := make([]zipSpan, 0, len(zr.File))
	for _, f := range zr.File {
		e, err := zipEntrySpan(b, f)
		if err != nil {
			return 0, err
		}
		es = append(es, e)
	}
	if len(es) == 0 {
		if bytes.Contains(b, []byte("PK\x03\x04")) {
			return 0, fmt.Errorf("local file headers in an archive that lists none")
		}
		if cd := zipDirectoryStart(b); cd < 0 {
			return 0, fmt.Errorf("no plain central directory before the end record")
		}
		// An empty zip is its end record: everything before it (an installer
		// with an empty zip appended) is the prefix.
		return zipEndAt(b), nil
	}
	sort.Slice(es, func(i, j int) bool { return es[i].hdr < es[j].hdr })
	at := es[0].hdr
	for _, e := range es {
		if e.hdr != at {
			return 0, fmt.Errorf("bytes at %d belong to no listed entry", at)
		}
		at = e.end
		if e.desc {
			if at = skipDataDescriptor(b, at); at < 0 {
				return 0, fmt.Errorf("an entry's data descriptor does not lead to the next record")
			}
		}
	}
	if cd := zipDirectoryStart(b); cd < 0 || at != cd {
		return 0, fmt.Errorf("bytes at %d between the entries and the central directory", at)
	}
	return int(es[0].hdr), nil
}

// zipSpan is one listed entry's bytes: its local header, the end of its data,
// and whether a data descriptor follows.
type zipSpan struct {
	hdr, end int64
	desc     bool
}

// zipEntrySpan locates a listed entry's local header and data and checks that
// the local header agrees with the central record.
func zipEntrySpan(b []byte, f *zip.File) (zipSpan, error) {
	data, err := f.DataOffset()
	if err != nil {
		return zipSpan{}, err
	}
	hdr := localHeaderBefore(b, data)
	end := data + int64(f.CompressedSize64) //nolint:gosec // checked against len(b) next
	if hdr < 0 || end < data || end > int64(len(b)) {
		return zipSpan{}, fmt.Errorf("entry %q has no local header and data inside the archive", f.Name)
	}
	// A streaming reader decodes by the local header: it must agree with
	// the central record the scan decodes by, and nothing is encrypted.
	localFlags := binary.LittleEndian.Uint16(b[hdr+6:])
	if binary.LittleEndian.Uint16(b[hdr+8:]) != f.Method || localFlags&0x9 != f.Flags&0x9 || f.Flags&0x1 != 0 {
		return zipSpan{}, fmt.Errorf("entry %q: local and central headers disagree on method or flags", f.Name)
	}
	// Without a data descriptor a streaming reader takes the entry's length from
	// the local header: its crc and sizes must be the central record's.
	if f.Flags&0x8 == 0 && (binary.LittleEndian.Uint32(b[hdr+14:]) != f.CRC32 ||
		uint64(binary.LittleEndian.Uint32(b[hdr+18:])) != f.CompressedSize64 ||
		uint64(binary.LittleEndian.Uint32(b[hdr+22:])) != f.UncompressedSize64) {
		return zipSpan{}, fmt.Errorf("entry %q: local and central headers disagree on crc or sizes", f.Name)
	}
	return zipSpan{hdr, end, f.Flags&0x8 != 0}, nil
}

// localHeaderBefore finds the local file header whose name and extra fields end
// exactly at data, or -1.
func localHeaderBefore(b []byte, data int64) int64 {
	for p := data - 30; p >= 0 && p >= data-30-2*65535; p-- {
		if b[p] == 'P' && b[p+1] == 'K' && b[p+2] == 3 && b[p+3] == 4 &&
			p+30+int64(binary.LittleEndian.Uint16(b[p+26:]))+int64(binary.LittleEndian.Uint16(b[p+28:])) == data {
			return p
		}
	}
	return -1
}

// skipDataDescriptor steps over a data descriptor (optional signature, crc32,
// then 32- or 64-bit sizes) to where the next local header or the central
// directory starts, or returns -1.
func skipDataDescriptor(b []byte, at int64) int64 {
	for _, n := range []int64{16, 24, 12, 20} {
		if (n == 16 || n == 24) && !bytes.HasPrefix(b[at:], []byte("PK\x07\x08")) {
			continue
		}
		if next := at + n; next+4 <= int64(len(b)) &&
			(bytes.HasPrefix(b[next:], []byte("PK\x03\x04")) || bytes.HasPrefix(b[next:], []byte("PK\x01\x02"))) {
			return next
		}
	}
	return -1
}

// zipDirEmpty reads a directory entry's raw stored bytes (Go's Open returns
// nothing for a name ending in "/" whatever it stores): a stored entry must be
// empty and a deflated one must decode to nothing.
func zipDirEmpty(f *zip.File) error {
	if f.UncompressedSize64 > 0 {
		return fmt.Errorf("directory entry %q carries data", f.Name)
	}
	raw, err := f.OpenRaw()
	if err != nil {
		return err
	}
	r := raw
	switch f.Method {
	case zip.Store:
	case zip.Deflate:
		fr := flate.NewReader(raw)
		defer func() { _ = fr.Close() }()
		r = fr
	default:
		if f.CompressedSize64 > 0 {
			return fmt.Errorf("directory entry %q stores data by method %d", f.Name, f.Method)
		}
	}
	n, err := io.Copy(io.Discard, io.LimitReader(r, 1))
	if err != nil {
		return err
	}
	if n > 0 {
		return fmt.Errorf("directory entry %q carries data", f.Name)
	}
	return nil
}

// zipEndAt is the offset of the end-of-central-directory record that, with its
// comment, ends the buffer, or -1.
func zipEndAt(b []byte) int {
	for i := len(b) - 22; i >= 0 && i >= len(b)-22-65535; i-- {
		if b[i] == 'P' && b[i+1] == 'K' && b[i+2] == 5 && b[i+3] == 6 &&
			i+22+int(binary.LittleEndian.Uint16(b[i+20:])) == len(b) {
			return i
		}
	}
	return -1
}

// launcherScript: UTF-8 text with no NUL that starts with "#!". A compressed
// payload is not valid UTF-8, so a self-extracting script fails here.
func launcherScript(p []byte) bool {
	return bytes.HasPrefix(p, []byte("#!")) && utf8.Valid(p) && bytes.IndexByte(p, 0) < 0
}

// zipDirectoryStart is where the central directory the end record describes
// begins: the end record's offset minus the directory size it states. A zip64
// end record (sizes 0xFFFFFFFF) is not a plain shape and gives -1.
func zipDirectoryStart(b []byte) int64 {
	e := zipEndAt(b)
	if e < 0 {
		return -1
	}
	size := binary.LittleEndian.Uint32(b[e+12:])
	if size == 0xffffffff || binary.LittleEndian.Uint32(b[e+16:]) == 0xffffffff ||
		binary.LittleEndian.Uint16(b[e+8:]) == 0xffff || binary.LittleEndian.Uint16(b[e+10:]) == 0xffff {
		return -1
	}
	if size > 64<<20 { // a plain directory this large is not a product shape
		return -1
	}
	cd := int64(e) - int64(size)
	if cd < 0 || (size > 0 && !bytes.HasPrefix(b[cd:], []byte("PK\x01\x02"))) {
		return -1
	}
	return cd
}

// loadNeedles classes each read file whose bytes on disk still hash to the
// traced digest, records the data and config files, and holds those of at least
// MinNeedle bytes for the search. over: holding one more would pass
// MaxNeedleBytes (it is classed, never held).
func loadNeedles(reads []ReadFile, lim ScanLimits, f *ContentFacts) (map[string][]byte, bool) {
	needles := map[string][]byte{}
	classed := map[string]bool{}
	var held int64
	over := false
	for _, r := range reads {
		k := hex.EncodeToString(r.Hash[:])
		if classed[k] {
			continue
		}
		b := readTraced(r)
		if b == nil {
			continue // the bytes on disk are not the bytes the trace saw: say nothing about them
		}
		classed[k] = true
		c := SniffClass(b)
		if c != ClassData && c != ClassText {
			continue // recorded as nothing: the engine reads a missing class as unknown
		}
		f.Class[k], f.Size[k] = c, len(b)
		if len(b) < MinNeedle {
			continue
		}
		if held+int64(len(b)) > lim.MaxNeedleBytes {
			over = true
			continue
		}
		needles[k] = bytes.Clone(b) // exact size: held counts what is held
		held += int64(len(b))
	}
	return needles, over
}

// readTraced returns a read file's bytes when they are a regular file of at
// most maxSniffBytes that hashes to the traced digest, else nil.
func readTraced(r ReadFile) []byte {
	st, err := os.Stat(r.Path)
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxSniffBytes {
		return nil
	}
	b, err := readAtMost(r.Path, maxSniffBytes)
	if err != nil || sha256.Sum256(b) != r.Hash {
		return nil
	}
	return b
}
