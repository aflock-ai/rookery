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

package commandrun

import (
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// A .pyc read records its header and its sibling .py
// (docs/design/planned/pyc-source-record.md, #15877). A split-step Python
// build reads __pycache__/<mod>.<tag>.pyc and never <mod>.py, and the .pyc's
// digest differs on every install, so the record carries what a verifier
// needs to tie the read to a source: the header the build read, and the .py
// as found at Finalize. It states observations only; the verifier decides.
// judge-api's pushpolicy (pycsources.go, trace reader schema 9) reads the same
// keys and combinations and refuses any other.

// maxPycSources is the per-process cap; past it the process carries
// PycSourcesOmitted, the count it did not record.
const maxPycSources = 4096

// The words of the record. pycUnread: the .pyc half has no header because the
// file changed since the build read it, could not be read (with pycError), or
// held no PEP 552 header. py: the .py was verified absent, or could not be
// read (with pyError). Error classes are the readX constants.
const (
	pycChangedSinceRead = "changed-since-read"
	pycUnreadWord       = "unread"
	pycUnparsedHeader   = "unparsed-header"
	pyAbsent            = "absent"
	pyUnread            = "unread"
	pyAtFinalize        = "finalize"

	readENOENT     = "enoent"
	readEACCES     = "eacces"
	readTorn       = "torn"
	readNotRegular = "not-regular"
	readOther      = "other"
	readSymlink    = "symlink" // the .py only: its final component is a symlink
)

// pycFacts are the observed values of one entry, shared by the in-memory and
// wire forms. The .pyc half is either the header (Magic, Flags, and
// SrcMtime/SrcSize or SrcHash) or PycUnread; the .py half is either
// PySize/PyMtime/PyAt with a digest, or Py. Zero is a value here (flags 0,
// an empty .py), so the numbers are pointers and absent means absent.
type pycFacts struct {
	Magic     *uint32 `json:"magic,omitempty"`
	Flags     *uint32 `json:"flags,omitempty"`
	SrcMtime  *uint32 `json:"srcMtime,omitempty"`
	SrcSize   *uint32 `json:"srcSize,omitempty"`
	SrcHash   string  `json:"srcHash,omitempty"`
	PycUnread string  `json:"pycUnread,omitempty"`
	PycError  string  `json:"pycError,omitempty"`
	Py        string  `json:"py,omitempty"`
	PyError   string  `json:"pyError,omitempty"`
	PySize    *uint64 `json:"pySize,omitempty"`
	PyMtime   *uint64 `json:"pyMtime,omitempty"`
	PyAt      string  `json:"pyAt,omitempty"`
}

// PycSource is one .pyc read with its header and sibling .py (pycFacts).
type PycSource struct {
	Path     string               `json:"path"`
	PyPath   string               `json:"pyPath"`
	PyDigest cryptoutil.DigestSet `json:"pyDigest,omitempty"`
	pycFacts
}

// V02PycSource is a PycSource with its paths and .py digest interned.
// UnmarshalJSON refuses any key or combination PycSource never holds.
type V02PycSource struct {
	PathID     int  `json:"pathId"`
	PyPathID   int  `json:"pyPathId"`
	PyDigestID *int `json:"pyDigestId,omitempty"`
	pycFacts
}

// pycShape is <dir>/__pycache__/<name>.<tag>[.opt-<1|2>].pyc, the regular
// expression pushpolicy's reader holds; the sibling is <dir>/<name>.py.
var pycShape = regexp.MustCompile(`^(.*)/__pycache__/([^/]+?)\.([a-z]+-?[0-9]+)(?:\.opt-[12])?\.pyc$`)

// pycSibling is the .py a cached .pyc is compiled from, when path has the
// shape. A tag of opt-<n> is refused: the reader's expression would take
// x.cpython-312.opt-3.pyc as name x.cpython-312, tag opt-3, a file CPython
// never writes, so it is not recorded.
func pycSibling(path string) (string, bool) {
	m := pycShape.FindStringSubmatch(path)
	if m == nil || strings.HasPrefix(m[3], "opt-") {
		return "", false
	}
	return m[1] + "/" + m[2] + ".py", true
}

// recordPycSources fills each process's PycSources from its recorded reads.
// One observer serves every process, so a file many processes read is read
// once at Finalize.
func (rc *CommandRun) recordPycSources(ctx *attestation.AttestationContext) {
	hashes := []cryptoutil.DigestValue{{Hash: crypto.SHA256}}
	if ctx != nil && len(ctx.Hashes()) > 0 {
		hashes = ctx.Hashes()
	}
	o := newPycObserver(hashes)
	for i := range rc.Processes {
		p := &rc.Processes[i]
		p.PycSources, p.PycSourcesOmitted = o.collect(p.OpenedFiles)
	}
}

// collectPycSources is collect with an observer of its own.
func collectPycSources(opened map[string]cryptoutil.DigestSet, hashes []cryptoutil.DigestValue) ([]PycSource, int) {
	return newPycObserver(hashes).collect(opened)
}

// pycObserver reads each .pyc and .py once per Finalize: the .pyc's digest
// and first 16 bytes from one bracketed read, the .py half as recorded.
type pycObserver struct {
	hashes []cryptoutil.DigestValue
	pyc    map[string]pycRead
	py     map[string]PycSource // only its .py half is set
}

type pycRead struct {
	digest cryptoutil.DigestSet
	head   []byte
	err    error
}

func newPycObserver(hashes []cryptoutil.DigestValue) *pycObserver {
	return &pycObserver{hashes: hashes, pyc: map[string]pycRead{}, py: map[string]PycSource{}}
}

// collect records the first maxPycSources reads of a cached .pyc, in byte
// order of the path so the same reads always select the same entries, and
// counts the rest.
func (o *pycObserver) collect(opened map[string]cryptoutil.DigestSet) ([]PycSource, int) {
	var paths []string
	for p, d := range opened {
		if _, ok := pycSibling(p); ok && len(d) > 0 {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return nil, 0
	}
	sort.Strings(paths)
	omitted := 0
	if len(paths) > maxPycSources {
		omitted, paths = len(paths)-maxPycSources, paths[:maxPycSources]
	}
	out := make([]PycSource, 0, len(paths))
	for _, p := range paths {
		out = append(out, o.source(p, opened[p]))
	}
	return out, omitted
}

// source observes one .pyc the build read with digest read. The header is
// taken from the same bracketed read whose digest must equal read: a header
// from other bytes would describe bytes the build never read.
func (o *pycObserver) source(path string, read cryptoutil.DigestSet) PycSource {
	py, _ := pycSibling(path)
	r, seen := o.pyc[path]
	if !seen {
		var head headTap
		r.digest, _, r.err = hashNoFollow(path, o.hashes, &head)
		r.head = head.b
		o.pyc[path] = r
	}
	s := o.pyHalf(py)
	s.Path = path
	switch {
	case r.err != nil:
		s.PycUnread, s.PycError = pycUnreadWord, readClass(r.err)
		if s.PycError == readSymlink { // a class only the .py half takes
			s.PycError = readOther
		}
	case !r.digest.Equal(read):
		s.PycUnread = pycChangedSinceRead
	default:
		s.setHeader(r.head)
	}
	return s
}

// pyHalf is the .py as found at Finalize: its digest, size and mtime, or
// absent, or unread with the class.
func (o *pycObserver) pyHalf(py string) PycSource {
	if s, ok := o.py[py]; ok {
		return s
	}
	s := PycSource{PyPath: py}
	d, info, err := hashNoFollow(py, withSHA256(o.hashes), nil)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		s.Py = pyAbsent
	case err != nil:
		s.Py, s.PyError = pyUnread, readClass(err)
	case info.Size() > maxVersionReadValue || info.ModTime().Unix() < 0 || info.ModTime().Unix() > maxVersionReadValue:
		s.Py, s.PyError = pyUnread, readOther
	default:
		size, mtime := uint64(info.Size()), uint64(info.ModTime().Unix())
		s.PyDigest, s.PySize, s.PyMtime, s.PyAt = d, &size, &mtime, pyAtFinalize
	}
	o.py[py] = s
	return s
}

// setHeader parses a PEP 552 (Python 3.7+) header or records
// unparsed-header; nothing is guessed. Bytes 0-1 are the magic (3392, the
// first with the flags word, to 3999), 2-3 "\r\n", 4-7 the flags with no bit
// above 1; flags bit 0 clear: 8-11 the source mtime, 12-15 its size; set:
// 8-15 the source hash.
func (f *pycFacts) setHeader(b []byte) {
	if len(b) < 16 {
		f.PycUnread = pycUnparsedHeader
		return
	}
	magic, flags := uint32(binary.LittleEndian.Uint16(b)), binary.LittleEndian.Uint32(b[4:])
	if magic < 3392 || magic > 3999 || b[2] != '\r' || b[3] != '\n' || flags > 3 {
		f.PycUnread = pycUnparsedHeader
		return
	}
	f.Magic, f.Flags = &magic, &flags
	if flags&1 == 1 {
		f.SrcHash = hex.EncodeToString(b[8:16])
		return
	}
	mtime, size := binary.LittleEndian.Uint32(b[8:]), binary.LittleEndian.Uint32(b[12:])
	f.SrcMtime, f.SrcSize = &mtime, &size
}

// hashNoFollow hashes path through the settled, bracketed read
// (digestOpenFileStat), its final component opened without following a
// symlink. tap, when not nil, receives every byte hashed.
func hashNoFollow(path string, hashes []cryptoutil.DigestValue, tap io.Writer) (cryptoutil.DigestSet, os.FileInfo, error) {
	f, err := openForHashingNoFollow(osPath(path)) // path is a recorded name
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = f.Close() }()
	return digestOpenFileStatTap(f, hashes, nil, tap)
}

// headTap keeps the first 16 bytes written to it: the .pyc header, taken
// from the stream the digest is computed over.
type headTap struct{ b []byte }

func (h *headTap) Write(p []byte) (int, error) {
	if n := 16 - len(h.b); n > 0 {
		h.b = append(h.b, p[:min(n, len(p))]...)
	}
	return len(p), nil
}

// readClass names why a read did not complete.
func readClass(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return readENOENT
	case errors.Is(err, fs.ErrPermission):
		return readEACCES
	case errors.Is(err, syscall.ELOOP):
		return readSymlink
	case errors.Is(err, errTornRead), errors.Is(err, ebpf.ErrWillNotSettle):
		return readTorn
	case errors.Is(err, errNotRegularFile):
		return readNotRegular
	default:
		return readOther
	}
}

// withSHA256 is hashes with SHA-256 added when absent: the .py digest is
// looked up by its sha256, which the reader requires.
func withSHA256(hashes []cryptoutil.DigestValue) []cryptoutil.DigestValue {
	sha := cryptoutil.DigestValue{Hash: crypto.SHA256}
	if slices.Contains(hashes, sha) {
		return hashes
	}
	return append(slices.Clone(hashes), sha)
}

// pycSourceFields are V02PycSource's JSON names, matched exactly.
var pycSourceFields = map[string]bool{"pathId": true, "pyPathId": true, "pyDigestId": true, "magic": true, "flags": true,
	"srcMtime": true, "srcSize": true, "srcHash": true, "pycUnread": true, "pycError": true, "py": true, "pyError": true,
	"pySize": true, "pyMtime": true, "pyAt": true}

// UnmarshalJSON decodes a V02PycSource, refusing a key not spelled exactly
// as above or given twice, a number that is not whole and in its width, and
// any combination check refuses.
func (v *V02PycSource) UnmarshalJSON(b []byte) error {
	raw, err := strictObject(b, pycSourceFields, "pycSources entry")
	if err != nil {
		return err
	}
	str := func(name string) (string, error) {
		r, ok := raw[name]
		if !ok {
			return "", nil
		}
		var s string
		// An empty word is no word: present, it is refused, never read as
		// the field's absence.
		if err := json.Unmarshal(r, &s); err != nil || r[0] != '"' || s == "" {
			return "", fmt.Errorf("pycSources entry: %s %s is not a non-empty string", name, r)
		}
		return s, nil
	}
	num := func(name string, bits int) (*uint64, error) {
		if _, ok := raw[name]; !ok {
			return nil, nil
		}
		n, err := wholeField(raw, name, true, bits, "pycSources entry")
		return &n, err
	}
	var out V02PycSource
	var n *uint64
	for _, f := range []struct {
		name string
		bits int
		set  func(uint64)
	}{
		{"pathId", 31, func(x uint64) { out.PathID = int(x) }},
		{"pyPathId", 31, func(x uint64) { out.PyPathID = int(x) }},
		{"pyDigestId", 31, func(x uint64) { id := int(x); out.PyDigestID = &id }},
		{"magic", 32, func(x uint64) { m := uint32(x); out.Magic = &m }},
		{"flags", 32, func(x uint64) { m := uint32(x); out.Flags = &m }},
		{"srcMtime", 32, func(x uint64) { m := uint32(x); out.SrcMtime = &m }},
		{"srcSize", 32, func(x uint64) { m := uint32(x); out.SrcSize = &m }},
		{"pySize", 64, func(x uint64) { out.PySize = &x }},
		{"pyMtime", 64, func(x uint64) { out.PyMtime = &x }},
	} {
		if n, err = num(f.name, f.bits); err != nil {
			return err
		}
		if n != nil {
			f.set(*n)
		}
	}
	for _, f := range []struct {
		name string
		dst  *string
	}{{"srcHash", &out.SrcHash}, {"pycUnread", &out.PycUnread}, {"pycError", &out.PycError},
		{"py", &out.Py}, {"pyError", &out.PyError}, {"pyAt", &out.PyAt}} {
		if *f.dst, err = str(f.name); err != nil {
			return err
		}
	}
	if _, ok := raw["pathId"]; !ok {
		return fmt.Errorf("pycSources entry: pathId is required")
	}
	if _, ok := raw["pyPathId"]; !ok {
		return fmt.Errorf("pycSources entry: pyPathId is required")
	}
	if err := out.check(out.PyDigestID != nil); err != nil {
		return fmt.Errorf("pycSources entry: %w", err)
	}
	*v = out
	return nil
}

var pycHashHex = regexp.MustCompile(`^[0-9a-f]{16}$`)

// check refuses a combination the design does not name: each half is exactly
// one of its forms, an error class rides only with unread, and a header is a
// PEP 552 header. hasPyDigest is whether the .py digest is named.
func (f *pycFacts) check(hasPyDigest bool) error {
	header := f.Magic != nil || f.Flags != nil || f.SrcMtime != nil || f.SrcSize != nil || f.SrcHash != ""
	switch {
	case f.PycUnread != "" && header:
		return errors.New("carries both a header and pycUnread")
	case f.PycUnread == pycUnreadWord:
		if !isReadClass(f.PycError, false) {
			return fmt.Errorf("pycUnread unread needs a pycError class, not %q", f.PycError)
		}
	case f.PycUnread == pycChangedSinceRead, f.PycUnread == pycUnparsedHeader:
		if f.PycError != "" {
			return fmt.Errorf("pycUnread %s carries pycError", f.PycUnread)
		}
	case f.PycUnread != "":
		return fmt.Errorf("pycUnread %q is not a word this record knows", f.PycUnread)
	case f.PycError != "":
		return errors.New("carries pycError without pycUnread")
	case f.Magic == nil || *f.Magic < 3392 || *f.Magic > 3999:
		return errors.New("magic is not a Python 3.7+ magic number")
	case f.Flags == nil || *f.Flags > 3:
		return errors.New("flags is not a PEP 552 flags word")
	case *f.Flags&1 == 1 && (!pycHashHex.MatchString(f.SrcHash) || f.SrcMtime != nil || f.SrcSize != nil):
		return errors.New("a hash-based header carries srcHash (16 hex digits) and nothing else")
	case *f.Flags&1 == 0 && (f.SrcHash != "" || f.SrcMtime == nil || f.SrcSize == nil):
		return errors.New("a timestamp header carries srcMtime and srcSize and no srcHash")
	}
	found := hasPyDigest || f.PySize != nil || f.PyMtime != nil || f.PyAt != ""
	switch {
	case f.Py != "" && found:
		return errors.New("carries both a .py digest and py")
	case f.Py == pyAbsent:
		if f.PyError != "" {
			return errors.New("py absent carries pyError")
		}
	case f.Py == pyUnread:
		if !isReadClass(f.PyError, true) {
			return fmt.Errorf("py unread needs a pyError class, not %q", f.PyError)
		}
	case f.Py != "":
		return fmt.Errorf("py %q is not a word this record knows", f.Py)
	case f.PyError != "":
		return errors.New("carries pyError without py")
	case !hasPyDigest || f.PySize == nil || f.PyMtime == nil || f.PyAt != pyAtFinalize:
		return errors.New("a .py found carries pyDigestId, pySize, pyMtime and pyAt finalize")
	case *f.PySize > maxVersionReadValue || *f.PyMtime > maxVersionReadValue:
		return errors.New("pySize or pyMtime is past 2^53")
	}
	return nil
}

func isReadClass(c string, symlink bool) bool {
	switch c {
	case readENOENT, readEACCES, readTorn, readNotRegular, readOther:
		return true
	}
	return symlink && c == readSymlink
}

// wholeCount is a count on the wire, read as pushpolicy reads one: a whole,
// non-negative number of at most 2^53-1, never null or a string.
type wholeCount int

func (c *wholeCount) UnmarshalJSON(b []byte) error {
	n, err := wholeField(map[string]json.RawMessage{"count": b}, "count", true, 63, "pycSourcesOmitted")
	if err != nil {
		return err
	}
	*c = wholeCount(n)
	return nil
}

// pycSourceRefs refuses a process whose pycSources names a path or digest
// outside the body's tables, a .pyc path without the shape or a .py that is
// not its sibling, a .py digest with no sha256, or more than maxPycSources
// entries. pycSourcesOmitted is read as a wholeCount.
func pycSourceRefs(vp *V02Process, paths []string, digests []V02DigestEntry) error {
	if len(vp.PycSources) > maxPycSources {
		return fmt.Errorf("process %d has %d pycSources entries, over the cap of %d", vp.ProcessID, len(vp.PycSources), maxPycSources)
	}
	path := func(id int) string {
		if id < 0 || id >= len(paths) {
			return ""
		}
		return paths[id]
	}
	for _, s := range vp.PycSources {
		sib, ok := pycSibling(path(s.PathID))
		if !ok || path(s.PyPathID) != sib {
			return fmt.Errorf("process %d has a pycSources entry naming paths %d and %d, not a cached .pyc and its .py", vp.ProcessID, s.PathID, s.PyPathID)
		}
		if id := s.PyDigestID; id != nil && (*id < 0 || *id >= len(digests) || !isSHA256Hex(digests[*id].Digests["sha256"])) {
			return fmt.Errorf("process %d has a pycSources entry naming digest %d, not a sha256 in the table", vp.ProcessID, *id)
		}
	}
	return nil
}

// pycSources interns the paths and .py digest of each PycSource, in order.
func (in *v02Interner) pycSources(ps []PycSource) []V02PycSource {
	if len(ps) == 0 {
		return nil
	}
	out := make([]V02PycSource, 0, len(ps))
	for _, s := range ps {
		v := V02PycSource{PathID: in.path(s.Path), PyPathID: in.path(s.PyPath), pycFacts: s.pycFacts}
		if len(s.PyDigest) > 0 {
			id := in.digest(s.PyDigest)
			v.PyDigestID = &id
		}
		out = append(out, v)
	}
	return out
}

func (d v02Deinterner) pycSources(refs []V02PycSource) []PycSource {
	if len(refs) == 0 {
		return nil
	}
	out := make([]PycSource, 0, len(refs))
	for _, r := range refs {
		s := PycSource{Path: d.path(r.PathID), PyPath: d.path(r.PyPathID), pycFacts: r.pycFacts}
		if r.PyDigestID != nil {
			s.PyDigest = d.digest(*r.PyDigestID)
		}
		out = append(out, s)
	}
	return out
}
