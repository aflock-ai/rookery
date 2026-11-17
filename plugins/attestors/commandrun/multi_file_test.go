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

package commandrun

import (
	"crypto"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// The tracer's own opens say when a name led to two files: each records the
// inode it reached. fanotify cannot be the only witness, because hash-once
// ignore marks silence the second file's open when the build made that file
// itself (tracecheck swap-identity, where nothing was reported).
func TestMultiFilePathsComesFromTheOpensInodes(t *testing.T) {
	a, b := fileID{dev: 1, ino: 10, gen: 1}, fileID{dev: 1, ino: 11, gen: 1}
	p := ProcessInfo{ProcessID: 7, openOrder: map[string][]openOrder{
		"/w/swapped": {{read: true, id: a}, {read: true, id: b}},
		"/w/same":    {{read: true, id: a}, {read: true, id: a}},
		"/w/unknown": {{read: true}, {read: true, id: b}},
		"/w/written": {{write: true, id: a}, {read: true, id: a}},
	}}
	q := ProcessInfo{ProcessID: 8, openOrder: map[string][]openOrder{"/w/across": {{read: true, id: a}}}}
	r := ProcessInfo{ProcessID: 9, openOrder: map[string][]openOrder{"/w/across": {{read: true, id: b}}}}

	got := multiFilePaths([]ProcessInfo{p, q, r}, map[string]bool{"/w/fan": true})
	for path, want := range map[string]bool{"/w/swapped": true, "/w/across": true, "/w/fan": true, "/w/same": false, "/w/unknown": false, "/w/written": false} {
		if got[path] != want {
			t.Errorf("multiFilePaths()[%s] = %v, want %v (all: %v)", path, got[path], want, got)
		}
	}
}

// A process that read a name which led to more than one file holds one digest
// for it, which may be of the other file: the read is an unhashed open,
// counted in opens-unhashed, and the fanotify merge does not undo it.
func TestAReadOfANameThatLedToTwoFilesIsAnUnhashedOpen(t *testing.T) {
	const swapped, plain = "/w/swapped", "/w/plain"
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	procs := []ProcessInfo{{ProcessID: 10, OpenedFiles: map[string]cryptoutil.DigestSet{swapped: d, plain: d}}}
	markMultiFileReads(procs, map[string]bool{swapped: true}, fanotifyReuse{})
	markMultiFileReads(procs, map[string]bool{swapped: true}, fanotifyReuse{}) // once per path
	var reasons []string
	for _, u := range procs[0].UnhashedOpens {
		if u.Path == plain {
			t.Fatalf("a name that led to one file was marked unhashed: %+v", u)
		}
		if u.Path == swapped {
			reasons = append(reasons, u.Reason)
		}
	}
	if len(reasons) != 1 || !strings.HasPrefix(reasons[0], reasonPathReplaced) {
		t.Fatalf("unhashed reasons for %s = %v, want one %q", swapped, reasons, reasonPathReplaced)
	}
	if total, _, _ := countUnhashedOpens(procs); total != 1 {
		t.Fatalf("countUnhashedOpens total = %d, want 1 (the gap is counted)", total)
	}
}

// The narrowing (ruling 2026-11-02): a reader needs the gap only when an open
// it made reached another inode than the one its recorded digest was hashed
// from. mv tmp out followed by reads keeps every reader on the hashed inode,
// so it stays complete; a reader of the replaced file is the one that read
// other bytes. With the hash-time inode unknown the marking stays as it was.
func TestOnlyAReaderThatReachedAnotherInodeThanTheHashedOneGetsTheGap(t *testing.T) {
	const name = "/w/out"
	old, nw := fileID{dev: 1, ino: 10, gen: 1}, fileID{dev: 1, ino: 11, gen: 9}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	reader := func(pid int, opened ...fileID) ProcessInfo {
		p := ProcessInfo{ProcessID: pid, OpenedFiles: map[string]cryptoutil.DigestSet{name: d}, openOrder: map[string][]openOrder{}}
		for _, id := range opened {
			p.openOrder[name] = append(p.openOrder[name], openOrder{read: true, id: id})
		}
		return p
	}
	onHashed := reader(1, nw, nw)
	onHashed.noteDigestFrom(name, nw)
	onOther := reader(2, old)
	onOther.noteDigestFrom(name, nw) // fanotify's one digest is the new file's
	unknownHash := reader(3, old)
	procs := []ProcessInfo{onHashed, onOther, unknownHash}
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	got := map[int]int{}
	for _, p := range procs {
		for _, u := range p.UnhashedOpens {
			if u.Path == name && strings.HasPrefix(u.Reason, reasonPathReplaced) {
				got[p.ProcessID]++
			}
		}
	}
	if want := map[int]int{2: 1, 3: 1}; len(got) != len(want) || got[2] != 1 || got[3] != 1 {
		t.Fatalf("path-replaced gaps by pid = %v, want %v: only a reader off the hashed inode, or with it unknown", got, want)
	}
	// The generation is not compared: the eBPF tracer reports one, fanotify
	// identifies by birth time, and the hash-time inode may come from either.
	same := reader(4, fileID{dev: 1, ino: 11})
	same.noteDigestFrom(name, fileID{dev: 1, ino: 11, gen: 9})
	ps := []ProcessInfo{same}
	markMultiFileReads(ps, map[string]bool{name: true}, fanotifyReuse{})
	if len(ps[0].UnhashedOpens) != 0 {
		t.Fatalf("a reader on the hashed inode got a gap: %+v", ps[0].UnhashedOpens)
	}
}

// The build's own files are the ones it swaps: the process that wrote a name
// and then read it twice, across the swap, read another inode than its digest
// is of. Writing the name first does not excuse the reads (the DEV run's p0
// created sw-xa, read it, exchanged it with sw-xb, read it again).
func TestAWriterThatAlsoReadTheReplacedFileGetsTheGap(t *testing.T) {
	const name = "/w/sw-xa"
	first, second := fileID{dev: 1, ino: 844, gen: 1}, fileID{dev: 1, ino: 845, gen: 2}
	p := ProcessInfo{ProcessID: 1,
		OpenedFiles: map[string]cryptoutil.DigestSet{name: {{Hash: crypto.SHA256}: "bb"}},
		writeOpens:  map[string]struct{}{name: {}},
		openOrder: map[string][]openOrder{name: {
			{write: true, id: first}, {read: true, id: first}, {read: true, id: second},
		}},
	}
	p.noteDigestFrom(name, second)
	writerOnly := ProcessInfo{ProcessID: 2,
		OpenedFiles: map[string]cryptoutil.DigestSet{name: {{Hash: crypto.SHA256}: "bb"}},
		writeOpens:  map[string]struct{}{name: {}},
		openOrder:   map[string][]openOrder{name: {{write: true, id: first}}},
	}
	procs := []ProcessInfo{p, writerOnly}
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	if len(procs[0].UnhashedOpens) != 1 {
		t.Fatalf("the writer that read across the swap got %d gaps, want 1", len(procs[0].UnhashedOpens))
	}
	if len(procs[1].UnhashedOpens) != 0 {
		t.Fatalf("a process that only wrote the name got a gap: %+v", procs[1].UnhashedOpens)
	}
}

// The gap says which file the read reached and which file the digest is of, so
// a verifier (and the real-build audit) can check the claim from the trace
// alone; with the digest's file unknown it says so.
func TestAPathReplacedGapNamesBothFiles(t *testing.T) {
	const name = "/w/out"
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	known := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{name: d},
		openOrder: map[string][]openOrder{name: {{read: true, id: fileID{dev: 2049, ino: 10}}}}}
	known.noteDigestFrom(name, fileID{dev: 2049, ino: 11})
	unknown := ProcessInfo{ProcessID: 2, OpenedFiles: map[string]cryptoutil.DigestSet{name: d}}
	procs := []ProcessInfo{known, unknown}
	markMultiFileReads(procs, map[string]bool{name: true}, fanotifyReuse{})
	if got := procs[0].UnhashedOpens[0].Reason; !strings.Contains(got, "opened dev 2049 ino 10") || !strings.Contains(got, "digest is of dev 2049 ino 11") {
		t.Fatalf("reason %q does not name both files", got)
	}
	if got := procs[1].UnhashedOpens[0].Reason; !strings.Contains(got, "file the digest is of is unknown") {
		t.Fatalf("reason %q does not say the digest's file is unknown", got)
	}
}

// An inode number can be reused under one name: rm out; create out may hand
// the new file the old one's number, and only the generation tells the two
// lifetimes apart. A reader of one lifetime does not read the other's bytes,
// and where the digest's lifetime is unknown (fanotify identifies by dev and
// ino only) the read cannot be matched to it, so it is a gap too.
func TestAReusedInodeNumberIsAnotherFile(t *testing.T) {
	const name = "/w/out"
	old, nw := fileID{dev: 1, ino: 42, gen: 7}, fileID{dev: 1, ino: 42, gen: 8}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	reader := func(pid int, opened, from fileID) ProcessInfo {
		p := ProcessInfo{ProcessID: pid, OpenedFiles: map[string]cryptoutil.DigestSet{name: d},
			openOrder: map[string][]openOrder{name: {{read: true, id: opened}}}}
		p.noteDigestFrom(name, from)
		return p
	}
	procs := []ProcessInfo{
		reader(1, nw, nw),                       // the hashed lifetime: covered
		reader(2, old, nw),                      // the other lifetime: a gap
		reader(3, old, fileID{dev: 1, ino: 42}), // fanotify's digest, lifetime unknown: a gap
		reader(4, nw, fileID{dev: 1, ino: 42}),  // likewise, it cannot be told apart
	}
	multi := multiFilePaths(procs, nil)
	if !multi[name] {
		t.Fatalf("multiFilePaths() = %v, want %s: two lifetimes of one inode number", multi, name)
	}
	markMultiFileReads(procs, multi, fanotifyReuse{})
	for i, want := range []int{0, 1, 1, 1} {
		if got := len(procs[i].UnhashedOpens); got != want {
			t.Errorf("pid %d: %d path-replaced gaps, want %d: %+v", procs[i].ProcessID, got, want, procs[i].UnhashedOpens)
		}
	}
}

// On a filesystem with no generation the eBPF identities of two lifetimes of
// one inode number are equal, and fanotify's digest identity is dev and ino
// only; fanotify's birth times are then the only witness that the number was
// reused (ReusedInodePaths). Reads of 42 (old), 43, then 42 (new) under one
// name: the name led to two numbers and one was reused, and a read of either
// 42 cannot be matched to the digest's lifetime.
func TestAReusedInodeNumberFanotifySawIsAnotherFile(t *testing.T) {
	const name, plain = "/w/out", "/w/plain"
	n42, n43 := fileID{dev: 1, ino: 42}, fileID{dev: 1, ino: 43}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	reader := func(pid int, path string, opened fileID) ProcessInfo {
		p := ProcessInfo{ProcessID: pid, OpenedFiles: map[string]cryptoutil.DigestSet{path: d},
			openOrder: map[string][]openOrder{path: {{read: true, id: opened}}}}
		p.noteDigestFrom(path, n42) // fanotify kept the new 42's digest
		return p
	}
	procs := []ProcessInfo{reader(1, name, n42), reader(2, name, n43), reader(3, name, n42), reader(4, plain, n42)}
	multi := multiFilePaths(procs, map[string]bool{name: true})
	markMultiFileReads(procs, multi, fanotifyReuse{paths: map[string]bool{name: true}})
	for i, want := range []int{1, 1, 1, 0} {
		if got := len(procs[i].UnhashedOpens); got != want {
			t.Errorf("pid %d: %d gaps, want %d: %+v", procs[i].ProcessID, got, want, procs[i].UnhashedOpens)
		}
	}
	// Without fanotify's word the two 42s are one file to the merge: only
	// the reader of 43 is off the digest's file.
	procs = []ProcessInfo{reader(1, name, n42), reader(2, name, n43)}
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	if len(procs[0].UnhashedOpens) != 0 || len(procs[1].UnhashedOpens) != 1 {
		t.Fatalf("without a reuse: gaps %+v and %+v, want none and one", procs[0].UnhashedOpens, procs[1].UnhashedOpens)
	}
}

// When fanotify stopped tracking file identities (its cap), its multi-file
// and reuse sets are incomplete: every name is taken as possibly led to two
// files and reused, so a read whose identity has no generation is not
// matched to the digest's file.
func TestFanotifyIdentityOverflowFailsClosed(t *testing.T) {
	const name = "/w/out"
	n42 := fileID{dev: 1, ino: 42}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	p := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{name: d},
		openOrder: map[string][]openOrder{name: {{read: true, id: n42}}}}
	p.noteDigestFrom(name, n42)
	procs := []ProcessInfo{p}
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	if len(procs[0].UnhashedOpens) != 0 {
		t.Fatalf("gap without an overflow: %+v", procs[0].UnhashedOpens)
	}
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{overflow: true})
	if len(procs[0].UnhashedOpens) != 1 {
		t.Fatalf("gaps after an overflow = %+v, want one", procs[0].UnhashedOpens)
	}
	// A read whose generation matches the digest's is still matched.
	q := ProcessInfo{ProcessID: 2, OpenedFiles: map[string]cryptoutil.DigestSet{name: d},
		openOrder: map[string][]openOrder{name: {{read: true, id: fileID{dev: 1, ino: 42, gen: 5}}}}}
	q.noteDigestFrom(name, fileID{dev: 1, ino: 42, gen: 5})
	procs = []ProcessInfo{q}
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{overflow: true})
	if len(procs[0].UnhashedOpens) != 0 {
		t.Fatalf("a read of the digest's own generation got a gap after an overflow: %+v", procs[0].UnhashedOpens)
	}
}

// A build-written credit whose inode has no generation (BornGen 0) stands on
// a write of that dev/ino; under a name where fanotify saw the number reused
// (or stopped tracking identities), the write may have been of the other
// lifetime. The credit is then voided: the read stays a gap, counted as
// writers-unproven, never as build-written.
func TestAReusedNumberVoidsANoGenerationBuildWrittenCredit(t *testing.T) {
	const name, plain = "/w/out", "/w/plain"
	credited := func(path string, gen uint32) UnhashedOpen {
		return UnhashedOpen{Path: path, Reason: "no fd",
			writer: writerSnapshot{state: writerStateCreatedNow, id: fileID{dev: 1, ino: 42, gen: gen}, credited: true}}
	}
	procs := []ProcessInfo{{ProcessID: 1, UnhashedOpens: []UnhashedOpen{credited(name, 0), credited(name, 9), credited(plain, 0)}}}
	markMultiFileReads(procs, nil, fanotifyReuse{paths: map[string]bool{name: true}})
	got := procs[0].UnhashedOpens
	if got[0].writer.credited || !got[0].writer.voided {
		t.Errorf("no-generation credit under a reused name kept: %+v", got[0].writer)
	}
	if !got[1].writer.credited {
		t.Errorf("a credit matched by generation was voided: %+v", got[1].writer)
	}
	if !got[2].writer.credited {
		t.Errorf("a credit under a name with no reuse was voided: %+v", got[2].writer)
	}
	if built, voided := markBuildWrittenOpens(procs); built != 2 || voided != 1 {
		t.Fatalf("markBuildWrittenOpens = %d built, %d voided; want 2 and 1", built, voided)
	}
	// After an identity overflow every name is suspect.
	procs = []ProcessInfo{{ProcessID: 1, UnhashedOpens: []UnhashedOpen{credited(plain, 0)}}}
	markMultiFileReads(procs, nil, fanotifyReuse{overflow: true})
	if procs[0].UnhashedOpens[0].writer.credited {
		t.Fatal("a no-generation credit survived a fanotify identity overflow")
	}
}

// The gaps markMultiFileReads appends are in path order, whatever order the
// map of opened files iterates in: the same capture gives the same evidence.
func TestPathReplacedGapsAreInPathOrder(t *testing.T) {
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	names := []string{"/w/e", "/w/a", "/w/d", "/w/b", "/w/c", "/w/f", "/w/h", "/w/g"}
	multi := map[string]bool{}
	for run := 0; run < 20; run++ {
		p := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{}}
		for _, n := range names {
			p.OpenedFiles[n] = d
			multi[n] = true
		}
		procs := []ProcessInfo{p}
		markMultiFileReads(procs, multi, fanotifyReuse{})
		for i := 1; i < len(procs[0].UnhashedOpens); i++ {
			if procs[0].UnhashedOpens[i-1].Path > procs[0].UnhashedOpens[i].Path {
				t.Fatalf("gaps out of path order: %v then %v", procs[0].UnhashedOpens[i-1].Path, procs[0].UnhashedOpens[i].Path)
			}
		}
	}
}

// An inode number is reused across names too: /a written and deleted, its
// number handed to /b. A no-generation credit for a read of /b stands on a
// write of the number, which may have been /a's; fanotify's numbers that led
// to two files (ReusedInodeNumbers) void it whatever the name.
func TestANumberReusedUnderAnotherNameVoidsANoGenerationCredit(t *testing.T) {
	credit := UnhashedOpen{Path: "/w/b", Reason: "no fd",
		writer: writerSnapshot{state: writerStateCreatedNow, id: fileID{dev: 1, ino: 42}, credited: true}}
	other := credit
	other.Path, other.writer.id.ino = "/w/c", 43
	procs := []ProcessInfo{{ProcessID: 1, UnhashedOpens: []UnhashedOpen{credit, other}}}
	markMultiFileReads(procs, nil, fanotifyReuse{numbers: map[[2]uint64]bool{{1, 42}: true}})
	if procs[0].UnhashedOpens[0].writer.credited {
		t.Fatal("a no-generation credit on a number reused under another name was kept")
	}
	if !procs[0].UnhashedOpens[1].writer.credited {
		t.Fatal("a credit on a number never reused was voided")
	}
}

// Hash /out, delete it, give its number to /tmp, rename /tmp to /out: no one
// name led to two files under fanotify's eyes, but the number did
// (ReusedInodeNumbers). A read of /out whose identity has no generation then
// cannot be matched to a digest of that number.
func TestADigestOnANumberReusedUnderAnotherNameIsNotMatchedWithoutAGeneration(t *testing.T) {
	const name = "/w/out"
	n42 := fileID{dev: 1, ino: 42}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	reader := func() []ProcessInfo {
		p := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{name: d},
			openOrder: map[string][]openOrder{name: {{read: true, id: n42}}}}
		p.noteDigestFrom(name, n42)
		return []ProcessInfo{p}
	}
	procs := reader()
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	if len(procs[0].UnhashedOpens) != 0 {
		t.Fatalf("gap with no reuse seen: %+v", procs[0].UnhashedOpens)
	}
	procs = reader()
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{numbers: map[[2]uint64]bool{{1, 42}: true}})
	if len(procs[0].UnhashedOpens) != 1 {
		t.Fatalf("gaps = %+v, want one: the digest's number was reused under another name", procs[0].UnhashedOpens)
	}
}

// A credit with a known generation can still have stood on dev and ino alone,
// when the write's generation was unknown (writerSnapshot.byNumber): a reuse
// of the number voids it as it does a no-generation credit.
func TestAByNumberCreditIsVoidedByAReuse(t *testing.T) {
	u := UnhashedOpen{Path: "/w/out", Reason: "no fd",
		writer: writerSnapshot{state: writerStateCreatedNow, id: fileID{dev: 1, ino: 42, gen: 8}, credited: true, byNumber: true}}
	exact := u
	exact.writer.byNumber = false
	procs := []ProcessInfo{{ProcessID: 1, UnhashedOpens: []UnhashedOpen{u, exact}}}
	markMultiFileReads(procs, nil, fanotifyReuse{numbers: map[[2]uint64]bool{{1, 42}: true}})
	if procs[0].UnhashedOpens[0].writer.credited {
		t.Fatal("a by-number credit survived a reuse of its number")
	}
	if !procs[0].UnhashedOpens[1].writer.credited {
		t.Fatal("a credit matched by generation was voided")
	}
}

// cgo's link (#18055, lane 8): it creates /tmp/go-build*/b001/exe/a.out
// O_RDWR (file X), the external linker replaces the name with its own output
// (file Y), and link reads that back. The digest is Y's; the reads through
// X are of bytes link wrote itself, which the born ledger credited on the
// unhashed open X left. Those reads are accounted for, so the name leading
// to two files is no gap. Training run main-1109: 3 of the 4 non-container
// binaries still refused were this read.
//
// From the attacker's side: the credit is what excuses X, so every way an
// outsider can touch X or the name must leave the gap. An outsider write to X
// (the ledger tainted it: no credit), a credit voided by a reused number, a
// credit of another file than the one the read reached, and a read of a
// third file nobody credited all stay path-replaced.
func TestAReadOfTheBuildsOwnFileUnderAReplacedNameIsNotPathReplaced(t *testing.T) {
	const name = "/tmp/go-build1/b001/exe/a.out"
	x, y, z := fileID{dev: 1, ino: 92, gen: 5}, fileID{dev: 1, ino: 927, gen: 6}, fileID{dev: 1, ino: 931, gen: 7}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	link := func(w writerSnapshot, reads ...fileID) []ProcessInfo {
		p := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{name: d}, openOrder: map[string][]openOrder{},
			UnhashedOpens: []UnhashedOpen{{Path: name, Reason: "fanotify-authoritative: eBPF openat content hash skipped (fanotify holds the digest)", writer: w}}}
		p.openOrder[name] = append(p.openOrder[name], openOrder{read: true, write: true, created: true, id: x})
		for _, id := range reads {
			p.openOrder[name] = append(p.openOrder[name], openOrder{read: true, id: id})
		}
		p.noteDigestFrom(name, y)
		return []ProcessInfo{p}
	}
	credit := writerSnapshot{state: writerStateCreatedNow, id: fileID{dev: 1, ino: 92}, gen: 5, credited: true}
	replaced := func(procs []ProcessInfo) bool {
		return slices.ContainsFunc(procs[0].UnhashedOpens, func(u UnhashedOpen) bool { return strings.HasPrefix(u.Reason, reasonPathReplaced) })
	}

	procs := link(credit, y)
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	if replaced(procs) {
		t.Fatalf("link's read-back of its own credited file is path-replaced: %+v", procs[0].UnhashedOpens)
	}

	tainted := credit
	tainted.credited = false
	otherFile := credit
	otherFile.id, otherFile.gen = fileID{dev: 1, ino: 93}, 5
	otherLifetime := credit
	otherLifetime.gen = 4
	for _, c := range []struct {
		name  string
		w     writerSnapshot
		fan   fanotifyReuse
		reads []fileID
	}{
		{"an outsider wrote X: the ledger credits nothing", tainted, fanotifyReuse{}, []fileID{y}},
		{"the credit is of another inode", otherFile, fanotifyReuse{}, []fileID{y}},
		{"the credit is of another lifetime of X's number", otherLifetime, fanotifyReuse{}, []fileID{y}},
		{"X's number was reused and the credit stood on it alone", writerSnapshot{state: writerStateCreatedNow, id: fileID{dev: 1, ino: 92}, credited: true, byNumber: true}, fanotifyReuse{numbers: map[[2]uint64]bool{{1, 92}: true}}, []fileID{y}},
		{"a third file read under the name", credit, fanotifyReuse{}, []fileID{y, z}},
	} {
		t.Run(c.name, func(t *testing.T) {
			procs := link(c.w, c.reads...)
			markMultiFileReads(procs, multiFilePaths(procs, nil), c.fan)
			if !replaced(procs) {
				t.Fatalf("no path-replaced gap: %+v", procs[0].UnhashedOpens)
			}
		})
	}
}

// The lld a.out (#18055 rule 3, lever 1): lld opens the previous probe's
// output only to delete it, a file a build process created as a.out.tmp and
// renamed. The path-replaced gap for that read carries the born ledger's
// verdict on the file the read reached, so pushpolicy's ledger rule can
// place it, but only for a credit by that file's own generation, with every
// read of the name reaching that one file. Each other case stays a plain
// path-replaced gap with no identity and no credit.
func TestAPathReplacedGapCarriesTheLedgersCreditByGeneration(t *testing.T) {
	const name = "/tmp/go-link-1/a.out"
	old, digestOf := fileID{dev: 1, ino: 281639, gen: 3837288661}, fileID{dev: 1, ino: 281639}
	d := cryptoutil.DigestSet{{Hash: crypto.SHA256}: "aa"}
	lld := func(view writerSnapshot, reads ...fileID) []ProcessInfo {
		p := ProcessInfo{ProcessID: 1, OpenedFiles: map[string]cryptoutil.DigestSet{name: d}, openOrder: map[string][]openOrder{}}
		for _, id := range reads {
			p.openOrder[name] = append(p.openOrder[name], openOrder{read: true, id: id})
		}
		p.noteDigestFrom(name, digestOf)
		p.noteReadWriter(name, view)
		return []ProcessInfo{p}
	}
	byGen := writerSnapshot{state: writerStateCleanAtOpen, id: fileID{dev: 1, ino: 281639}, gen: old.gen, credited: true}
	gap := func(t *testing.T, procs []ProcessInfo) UnhashedOpen {
		t.Helper()
		markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{numbers: map[[2]uint64]bool{{1, 281639}: true}})
		markBuildWrittenOpens(procs)
		for _, u := range procs[0].UnhashedOpens {
			if u.Path == name {
				return u
			}
		}
		t.Fatalf("no gap for %s: %+v", name, procs[0].UnhashedOpens)
		return UnhashedOpen{}
	}

	u := gap(t, lld(byGen, old))
	if !strings.HasPrefix(u.Reason, reasonBuildWritten+": "+reasonPathReplaced) || u.WriterCredit != writerCreditGeneration ||
		u.Dev != old.dev || u.Ino != old.ino || u.Gen != old.gen {
		t.Fatalf("a read of a file the ledger credited by generation: %+v, want the build-written path-replaced gap of %+v by generation", u, old)
	}

	byNumber := byGen
	byNumber.byNumber = true
	noGen := byGen
	noGen.gen = 0
	tainted := byGen
	tainted.credited = false
	absent := writerSnapshot{state: writerStateAbsent, id: fileID{dev: 1, ino: 281700}, gen: 9}
	other := fileID{dev: 1, ino: 281700, gen: 9}
	for _, c := range []struct {
		name  string
		view  writerSnapshot
		reads []fileID
	}{
		// An outside process renames its own file over a.out: the read
		// reaches an inode the ledger never saw born (scenario g of
		// TestWriterIdentity: the child's read is ABSENT).
		{"an outside file renamed over the name", absent, []fileID{other}},
		// The credit stood on the inode number alone.
		{"a byNumber credit", byNumber, []fileID{old}},
		{"a credit with no generation", noGen, []fileID{old}},
		// An outside writer touched a.out.tmp before the rename: the
		// ledger taints the inode under any name, so nothing is credited
		// (scenario p of TestWriterIdentity).
		{"an outside writer tainted the .tmp", tainted, []fileID{old}},
		// The name led this process to two files.
		{"a read of another file under the name too", byGen, []fileID{old, other}},
		{"a read whose file is unknown", byGen, []fileID{old, {}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := gap(t, lld(c.view, c.reads...))
			if !strings.HasPrefix(u.Reason, reasonPathReplaced) || u.WriterCredit != "" || u.Ino != 0 || u.writer.credited {
				t.Errorf("gap %+v: want a plain path-replaced gap with no identity and no credit", u)
			}
		})
	}
}
