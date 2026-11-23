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
	"crypto"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// buildah's own storage files, as the 5 opens of every arm-5 container trace
// (smoke-arm-5 b007, b014, b021, b028, b035, b042) recorded them: path-replaced
// opens with no dev, ino or generation, counted in opens-unhashed. Three
// patterns, each replayed here through the tracer's own record, verdict and
// multi-file steps, in the order a run takes them:
//
//   - a lock file (images.lock, layers.lock) the process rewrites itself: one
//     inode, read twice with different bytes, so the second stable digest is a
//     "mutation" the build made to its own file;
//   - an atomically replaced JSON file (mountpoints.json): a temp file renamed
//     over the name each time, so every read reaches a new inode the build
//     wrote;
//   - sqlite's rollback journal (blob-info-cache-v1.sqlite-journal): made,
//     filled and unlinked again and again under one name, its one digest taken
//     by the fanotify merge from a file the trace cannot name.
//
// What the fix must record is the identity of each file the build read, with
// the born ledger's verdict on it, and it must record it only when the ledger
// vouches for that file: a read of a file the ledger cannot credit stays a
// counted gap.

const storeDev = 66305

// storeOpen is one readable open of a path by the replayed process.
type storeOpen struct {
	ino     uint64
	gen     uint32
	state   uint8 // the open's WriterState; 0 = clean at open
	created bool
	digest  string // a stable digest ("" = the open's hash was left to fanotify)
}

type storeReplay struct {
	path    string
	opens   []storeOpen
	clean   func(ino uint64) bool // the ledger at the end: true = every writer was the build's
	noWrite map[uint64]bool       // inodes no traced process was seen writing
	// digestFrom: where fanotify's merge says the one digest came from; none = unknown.
	unknownDigestFile bool
	// extraReach: a read open the trace recorded (openOrder) that no ledger view covers.
	extraReach []fileID
	// ext4: the ledger keys the files by device and inode number alone (OpenatEvent.BornGen 0), as on ext2/3/4,
	// while each open still reports the file's own i_generation (Gen).
	ext4 bool
}

// run replays the opens and the post-trace steps, returns the process and the
// opens-unhashed count (countUnhashedOpens' total).
func (s storeReplay) run(t *testing.T) (*ProcessInfo, uint64) {
	t.Helper()
	pctx := newDigestTestContext(t)
	for i, o := range s.opens {
		state := o.state
		if state == 0 {
			state = ebpf.WriterStateCleanAtOpen
		}
		ev := &ebpf.OpenatEvent{PID: 100, TGID: 100, PPID: 1, Path: s.path, Dev: storeDev, Ino: o.ino, Gen: o.gen, BornGen: s.bornGen(o),
			WriterState: state, Created: o.created, TimestampNs: uint64(1000 + i)}
		res := fanotifyAuthoritativeResult(s.path)
		if o.digest != "" {
			res = ebpf.HashResult{Path: s.path, Status: ebpf.TOCTOUStable, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: o.digest}}
		}
		recordEBPFOpenat(pctx, ev, res)
		pctx.processes[100].noteOpenOrder(s.path, openOrder{ts: ev.TimestampNs, tid: 100, read: true, id: fileID{dev: storeDev, ino: o.ino, gen: o.gen}, created: o.created})
		if !s.noWrite[o.ino] {
			pctx.processes[100].noteWritten(fileID{dev: storeDev, ino: o.ino, gen: o.gen}, time.Time{})
		}
	}
	for _, id := range s.extraReach {
		pctx.processes[100].noteOpenOrder(s.path, openOrder{ts: 9000, tid: 100, read: true, id: id})
	}
	if s.unknownDigestFile {
		pctx.processes[100].noteDigestFrom(s.path, fileID{})
	}
	on := ebpf.WritersCapture{Mode: ebpf.WritersModeBornLedger, MissesMeasured: true}
	applyWriterVerdicts(pctx.processes, on, func(_ uint64, ino uint64, gen uint32) (bool, bool, error) {
		if s.ext4 && gen != 0 {
			t.Errorf("the ledger was asked for inode %d under generation %d: an ext4 key has none", ino, gen)
		}
		return true, s.clean(ino), nil
	})
	procs := pctx.procInfoArray()
	markMultiFileReads(procs, multiFilePaths(procs, nil), fanotifyReuse{})
	finalizeBuildWrittenReads(procs)
	markBuildWrittenOpens(procs)
	total, _, _ := countUnhashedOpens(procs)
	return &procs[0], total
}

func (s storeReplay) bornGen(o storeOpen) uint32 {
	if s.ext4 {
		return 0
	}
	return o.gen
}

func (s storeReplay) gaps(p *ProcessInfo) []UnhashedOpen {
	var out []UnhashedOpen
	for _, u := range p.UnhashedOpens {
		if u.Path == s.path && strings.Contains(u.Reason, reasonPathReplaced) {
			out = append(out, u)
		}
	}
	return out
}

func allClean(uint64) bool { return true }

// the lock file: one inode, created by the build, rewritten by it between
// two reads.
func TestALockFileTheBuildRewritesIsIdentifiedAndNotAGap(t *testing.T) {
	s := storeReplay{
		path:  "/root/.kmx-buildah-data/containers/storage/vfs-images/images.lock",
		clean: allClean,
		opens: []storeOpen{
			{ino: 787899, gen: 2848664706, state: ebpf.WriterStateCreatedNow, created: true},
			{ino: 787899, gen: 2848664706, digest: "e3b0"},
			{ino: 787899, gen: 2848664706, digest: "bfc3"},
		},
	}
	p, total := s.run(t)
	if total != 0 {
		t.Errorf("opens-unhashed = %d, want 0: %+v", total, p.UnhashedOpens)
	}
	gaps := s.gaps(p)
	if len(gaps) == 0 {
		t.Fatalf("the second stable digest left no record at all: %+v", p.UnhashedOpens)
	}
	for _, u := range gaps {
		if u.Dev != storeDev || u.Ino != 787899 || u.Gen != 2848664706 {
			t.Errorf("a path-replaced open of the lock file has no identity: %+v", u)
		}
		if !strings.HasPrefix(u.Reason, reasonBuildWritten+": "+reasonPathReplaced) || u.WriterCredit != writerCreditGeneration {
			t.Errorf("the ledger's credit by generation is not on the open: reason %q credit %q", u.Reason, u.WriterCredit)
		}
		if u.Created {
			t.Errorf("an open that did not create the file is recorded as its creator: %+v", u)
		}
	}
}

// the JSON file replaced by rename: every read reaches a new inode.
func TestAFileTheBuildReplacesByRenameIsIdentifiedPerFile(t *testing.T) {
	s := storeReplay{
		path:  "/var/tmp/containers-user-3000006/containers/vfs-layers/mountpoints.json",
		clean: allClean,
		opens: []storeOpen{
			{ino: 100, gen: 11, digest: "d1"},
			{ino: 101, gen: 12, digest: "d2"},
			{ino: 102, gen: 13, digest: "d1"}, // the same bytes again, another file
			{ino: 103, gen: 14, digest: "d3"},
		},
	}
	p, total := s.run(t)
	if total != 0 {
		t.Errorf("opens-unhashed = %d, want 0: %+v", total, p.UnhashedOpens)
	}
	seen := map[uint64]bool{}
	for _, u := range s.gaps(p) {
		if u.Dev != storeDev || u.Ino == 0 || u.Gen == 0 || u.WriterCredit != writerCreditGeneration {
			t.Errorf("a path-replaced open of the replaced file has no identity or credit: %+v", u)
		}
		seen[u.Ino] = true
	}
	for _, ino := range []uint64{101, 102, 103} {
		if !seen[ino] {
			t.Errorf("the read of inode %d (not the digest's file) is not recorded with its identity: %+v", ino, p.UnhashedOpens)
		}
	}
}

// the journal: four files under one name, the digest of one of them taken by
// the fanotify merge from a file the trace cannot name.
func TestAJournalMadeAndUnlinkedFourTimesIsIdentifiedPerFile(t *testing.T) {
	s := storeReplay{
		path:              "/root/.kmx-buildah-data/containers/cache/blob-info-cache-v1.sqlite-journal",
		clean:             allClean,
		unknownDigestFile: true,
		opens: []storeOpen{
			{ino: 787917, gen: 1, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
			{ino: 787921, gen: 2, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
			{ino: 787922, gen: 3, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
			{ino: 787923, gen: 4, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
		},
	}
	p, total := s.run(t)
	if total != 0 {
		t.Errorf("opens-unhashed = %d, want 0: %+v", total, p.UnhashedOpens)
	}
	got := map[uint64]bool{}
	for _, u := range s.gaps(p) {
		if u.Dev != storeDev || u.Ino == 0 || u.Gen == 0 || u.WriterCredit != writerCreditGeneration {
			t.Errorf("a path-replaced open of the journal has no identity or credit: %+v", u)
		}
		got[u.Ino] = true
	}
	if len(got) != 4 {
		t.Errorf("the journal's files recorded with identity = %v, want all four: %+v", got, p.UnhashedOpens)
	}
}

// Fail closed. A file the ledger cannot credit, or cannot name, keeps the
// gap, counted, exactly as before the identity was recorded.
func TestAStorageFileTheLedgerCannotVouchForStaysAGap(t *testing.T) {
	journal := func(ino ...uint64) []storeOpen {
		out := make([]storeOpen, 0, len(ino))
		for i, n := range ino {
			out = append(out, storeOpen{ino: n, gen: uint32(i + 1), state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"})
		}
		return out
	}
	tainted := func(bad uint64) func(uint64) bool { return func(ino uint64) bool { return ino != bad } }
	for _, c := range []struct {
		name         string
		s            storeReplay
		wantUnproven bool
	}{
		{name: "an outsider wrote one of the journal's four files", s: storeReplay{clean: tainted(787922), unknownDigestFile: true, opens: journal(787917, 787921, 787922, 787923)}},
		{name: "no traced process was seen writing one of them", s: storeReplay{clean: allClean, unknownDigestFile: true, noWrite: map[uint64]bool{787921: true}, opens: journal(787917, 787921, 787922)}},
		{name: "one of the reads reached a file the ledger never saw born", wantUnproven: true, s: storeReplay{clean: allClean, unknownDigestFile: true,
			opens: append(journal(787917, 787921), storeOpen{ino: 5, gen: 9, state: ebpf.WriterStateAbsent, digest: "j1"})}},
		{name: "more files than the record keeps views of", wantUnproven: true, s: storeReplay{clean: allClean, unknownDigestFile: true, opens: journal(10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20)}},
		{name: "a read whose file has no generation (a credit by number alone)", s: storeReplay{clean: allClean, unknownDigestFile: true,
			opens: []storeOpen{{ino: 20, gen: 0, state: ebpf.WriterStateCreatedNow, digest: "j1"}, {ino: 21, gen: 0, state: ebpf.WriterStateCreatedNow, digest: "j1"}}}},
		{name: "a recorded read open no ledger view covers", s: storeReplay{clean: allClean, unknownDigestFile: true, opens: journal(787917, 787921), extraReach: []fileID{{dev: storeDev, ino: 99, gen: 7}}}},
		{name: "a read of a file the trace could not identify", s: storeReplay{clean: allClean, unknownDigestFile: true,
			opens: append(journal(787917, 787921), storeOpen{ino: 0, digest: "j1"})}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.s.path = "/root/.kmx-buildah-data/containers/cache/blob-info-cache-v1.sqlite-journal"
			p, total := c.s.run(t)
			if total == 0 {
				t.Fatalf("opens-unhashed = 0: a read of a file the ledger cannot vouch for is no longer a gap: %+v", p.UnhashedOpens)
			}
			for _, u := range c.s.gaps(p) {
				if strings.HasPrefix(u.Reason, reasonBuildWritten) && !u.writer.credited {
					t.Errorf("an uncredited open carries the build-written reason: %+v", u)
				}
			}
			if gaps := c.s.gaps(p); len(gaps) != 1 || gaps[0].Ino != 0 || gaps[0].writer.credited {
				t.Errorf("a path the ledger cannot vouch for file by file must keep its one plain gap, got %+v", gaps)
			}
			if set := p.readFiles[c.s.path]; c.wantUnproven && (set == nil || !set.unproven) {
				t.Errorf("the read set of the path is not marked unproven: %+v", set)
			}
		})
	}
}

// A mutated file the ledger credits does not excuse another one it does not:
// the credited entry must not stand for the whole path.
func TestACreditedMutationDoesNotExcuseAnUncreditedFile(t *testing.T) {
	s := storeReplay{
		path:  "/var/tmp/containers-user-3000006/containers/vfs-layers/mountpoints.json",
		clean: func(ino uint64) bool { return ino != 102 },
		opens: []storeOpen{
			{ino: 100, gen: 11, digest: "d1"},
			{ino: 101, gen: 12, digest: "d2"}, // credited
			{ino: 102, gen: 13, digest: "d1"}, // the ledger cannot credit it
		},
	}
	p, total := s.run(t)
	if total == 0 {
		t.Fatalf("a read of an uncredited file is not a gap: %+v", p.UnhashedOpens)
	}
	if !slices.ContainsFunc(s.gaps(p), func(u UnhashedOpen) bool { return !strings.HasPrefix(u.Reason, reasonBuildWritten) }) {
		t.Fatalf("no standing gap among %+v", p.UnhashedOpens)
	}
}

// The same file read twice through one pattern is not several files.
func TestOneCreditedFileReadTwiceIsOneRecord(t *testing.T) {
	s := storeReplay{path: "/w/x.lock", clean: allClean, opens: []storeOpen{
		{ino: 7, gen: 1, state: ebpf.WriterStateCreatedNow, created: true, digest: "a"},
		{ino: 7, gen: 1, digest: "b"},
		{ino: 7, gen: 1, digest: "c"},
	}}
	p, total := s.run(t)
	if total != 0 {
		t.Fatalf("opens-unhashed = %d: %+v", total, p.UnhashedOpens)
	}
	if n := len(s.gaps(p)); n != 1 {
		t.Fatalf("%d path-replaced records for one file, want 1: %+v", n, fmt.Sprint(p.UnhashedOpens))
	}
}

// The mutated file is judged by its own verdict: an outsider that wrote the
// lock file, a file the ledger never saw born, and a credit that stands on the
// inode number alone each leave the mutation a counted gap, with the identity
// the tracer did see.
func TestAMutatedStorageFileTheLedgerCannotVouchForStaysAGap(t *testing.T) {
	const lock = "/root/.kmx-buildah-data/containers/storage/vfs-layers/layers.lock"
	for _, c := range []struct {
		name string
		s    storeReplay
	}{
		{"an outsider wrote the lock file", storeReplay{clean: func(uint64) bool { return false }, opens: []storeOpen{
			{ino: 5, gen: 1, state: ebpf.WriterStateCreatedNow, created: true, digest: "a"}, {ino: 5, gen: 1, digest: "b"}}}},
		{"the lock file predates the build", storeReplay{clean: allClean, opens: []storeOpen{
			{ino: 5, gen: 1, state: ebpf.WriterStateAbsent, digest: "a"}, {ino: 5, gen: 1, state: ebpf.WriterStateAbsent, digest: "b"}}}},
		{"no traced process was seen writing it", storeReplay{clean: allClean, noWrite: map[uint64]bool{5: true}, opens: []storeOpen{
			{ino: 5, gen: 1, state: ebpf.WriterStateCreatedNow, created: true, digest: "a"}, {ino: 5, gen: 1, digest: "b"}}}},
		{"the credit stands on the number alone", storeReplay{clean: allClean, opens: []storeOpen{
			{ino: 5, gen: 0, state: ebpf.WriterStateCreatedNow, created: true, digest: "a"}, {ino: 5, gen: 0, digest: "b"}}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.s.path = lock
			p, total := c.s.run(t)
			if c.name == "the credit stands on the number alone" {
				// byNumber credit: counted as build-written by number, never by generation.
				for _, u := range c.s.gaps(p) {
					if u.WriterCredit == writerCreditGeneration {
						t.Fatalf("a credit with no generation is recorded by generation: %+v", u)
					}
				}
				return
			}
			if total == 0 {
				t.Fatalf("opens-unhashed = 0 for a file the ledger cannot vouch for: %+v", p.UnhashedOpens)
			}
			if gaps := c.s.gaps(p); len(gaps) == 0 || gaps[0].Ino != 5 || gaps[0].Dev != storeDev {
				t.Fatalf("the gap does not carry the identity of the file read: %+v", gaps)
			}
		})
	}
}

// The filesystem the smoke captures run on (b007: dev 66305, the instance's
// ext4 root): the ledger keys a file by device and inode number, its BornGen is
// 0 and the lookup carries no generation, but every open reports the file's own
// i_generation, which is what tells two lifetimes of a reused number apart.
// ext2/3/4 hand a freed number to the next file, so a journal made and unlinked
// again may come back under the number it died with. The ledger's taint word
// speaks for the number's whole history in the trace: 0 when every writer of
// every file that bore it was the build's.
func TestAnExt4FileWhoseNumberDiedAndWasReusedIsCreditedByItsGeneration(t *testing.T) {
	const journal = "/root/.kmx-buildah-data/containers/cache/blob-info-cache-v1.sqlite-journal"
	reused := []storeOpen{
		{ino: 787917, gen: 3001, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
		{ino: 787917, gen: 3002, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
		{ino: 787917, gen: 3003, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
		{ino: 787921, gen: 3004, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
	}
	t.Run("taint 0: every file of the number was the build's", func(t *testing.T) {
		s := storeReplay{path: journal, ext4: true, unknownDigestFile: true, clean: allClean, opens: reused}
		p, total := s.run(t)
		if total != 0 {
			t.Fatalf("opens-unhashed = %d, want 0: %+v", total, p.UnhashedOpens)
		}
		gens := map[uint32]bool{}
		for _, u := range s.gaps(p) {
			if u.Dev != storeDev || u.Ino == 0 || u.Gen == 0 || u.WriterCredit != writerCreditGeneration {
				t.Errorf("a journal file recorded without identity or by number only: %+v", u)
			}
			gens[u.Gen] = true
		}
		for _, g := range []uint32{3001, 3002, 3003, 3004} {
			if !gens[g] {
				t.Errorf("the lifetime with i_generation %d has no record: %+v", g, p.UnhashedOpens)
			}
		}
	})
	t.Run("taint 1: an outsider wrote a file that bore the number", func(t *testing.T) {
		s := storeReplay{path: journal, ext4: true, unknownDigestFile: true, clean: func(ino uint64) bool { return ino != 787917 }, opens: reused}
		p, total := s.run(t)
		if total == 0 {
			t.Fatalf("a tainted number is credited: %+v", p.UnhashedOpens)
		}
		if gaps := s.gaps(p); len(gaps) != 1 || gaps[0].Ino != 0 || gaps[0].writer.credited {
			t.Fatalf("a tainted number must keep the one plain gap, got %+v", gaps)
		}
	})
	t.Run("no generation on a read: nothing is credited by generation", func(t *testing.T) {
		s := storeReplay{path: journal, ext4: true, unknownDigestFile: true, clean: allClean, opens: []storeOpen{
			{ino: 787917, gen: 0, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
			{ino: 787917, gen: 0, state: ebpf.WriterStateCreatedNow, created: true, digest: "j1"},
		}}
		// The two opens read as one file (same number, no generation): as before the
		// change there is nothing to tell them apart, and nothing may claim a credit by
		// generation for them.
		p, _ := s.run(t)
		for _, u := range p.UnhashedOpens {
			if u.WriterCredit == writerCreditGeneration {
				t.Fatalf("a credit by generation for files with no generation: %+v", u)
			}
		}
	})
}

// The same keying for the lock file the build rewrites (images.lock, layers.lock
// on the capture box's ext4 root): one inode, credited by the open's generation.
func TestAnExt4LockFileTheBuildRewritesIsCreditedByItsGeneration(t *testing.T) {
	open := func(clean func(uint64) bool) (*ProcessInfo, uint64, storeReplay) {
		s := storeReplay{path: "/root/.kmx-buildah-data/containers/storage/vfs-layers/layers.lock", ext4: true, clean: clean, opens: []storeOpen{
			{ino: 787907, gen: 184470879, state: ebpf.WriterStateCreatedNow, created: true},
			{ino: 787907, gen: 184470879, digest: "32d9"},
			{ino: 787907, gen: 184470879, digest: "1b9d"},
		}}
		p, total := s.run(t)
		return p, total, s
	}
	p, total, s := open(allClean)
	if total != 0 {
		t.Fatalf("opens-unhashed = %d, want 0: %+v", total, p.UnhashedOpens)
	}
	if gaps := s.gaps(p); len(gaps) != 1 || gaps[0].Ino != 787907 || gaps[0].Gen != 184470879 || gaps[0].WriterCredit != writerCreditGeneration {
		t.Fatalf("the mutation is not recorded with identity and a credit by generation: %+v", gaps)
	}
	p, total, s = open(func(uint64) bool { return false })
	if total == 0 {
		t.Fatalf("a tainted lock file is credited: %+v", p.UnhashedOpens)
	}
	if gaps := s.gaps(p); len(gaps) != 1 || gaps[0].Ino != 787907 || gaps[0].writer.credited {
		t.Fatalf("a tainted lock file must keep a counted gap that still names the file: %+v", gaps)
	}
}
