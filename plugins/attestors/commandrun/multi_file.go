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
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// reasonPathReplaced marks a read of a path that led to more than one file
// during the run. The process's digest of it is of one of those files, so the
// read may be of another: an unhashed open, counted in opens-unhashed.
const reasonPathReplaced = "path-replaced"

// multiFilePaths returns the paths whose reads reached more than one file
// during the run, by the inode each traced open reached (ProcessInfo.openOrder),
// across every process, together with extra (fanotify's own set). fanotify
// alone misses them: its hash-once ignore marks silence the open of a file it
// already hashed, which is every file the build made itself. An open whose file
// is unknown (zero id) says nothing either way.
func multiFilePaths(processes []ProcessInfo, extra map[string]bool) map[string]bool {
	out := make(map[string]bool, len(extra))
	for p := range extra {
		out[p] = true
	}
	first := map[string]fileID{}
	for i := range processes {
		for path, opens := range processes[i].openOrder {
			for _, o := range opens {
				if !o.read || o.id == (fileID{}) {
					continue
				}
				switch f, seen := first[path]; {
				case !seen:
					first[path] = o.id
				case f != o.id:
					out[path] = true
				}
			}
		}
	}
	return out
}

// noteDigestFrom records the file the digest of path was hashed from.
func (p *ProcessInfo) noteDigestFrom(path string, id fileID) {
	if id.ino == 0 {
		delete(p.digestFrom, path)
		return
	}
	if p.digestFrom == nil {
		p.digestFrom = make(map[string]fileID)
	}
	p.digestFrom[path] = id
}

// reusedInodePaths returns the paths whose read opens reached one device and
// inode number in more than one generation: the number was reused under the
// name (rm out; create out), and only the generation tells the files apart.
func reusedInodePaths(processes []ProcessInfo) map[string]bool {
	type num struct{ dev, ino uint64 }
	gens := map[string]map[num]uint32{}
	out := map[string]bool{}
	for i := range processes {
		for path, opens := range processes[i].openOrder {
			for _, o := range opens {
				if !o.read || o.id.ino == 0 || o.id.gen == 0 {
					continue
				}
				k := num{o.id.dev, o.id.ino}
				if gens[path] == nil {
					gens[path] = map[num]uint32{}
				}
				switch g, seen := gens[path][k]; {
				case !seen:
					gens[path][k] = o.id.gen
				case g != o.id.gen:
					out[path] = true
				}
			}
		}
	}
	return out
}

// sameFile reports whether an open reached the file a digest was hashed from.
// Device and inode must agree. The generation is compared only when both sides
// have one: the eBPF tracer reports it and fanotify identifies by dev and ino
// alone, so a hash-time file from one and an open from the other usually agree
// on those two only. On a name whose inode number was reused (reused), an
// identity without a generation cannot say which file it is, and it is not
// taken for the digest's.
func sameFile(a, b fileID, reused bool) bool {
	if a.dev != b.dev || a.ino != b.ino {
		return false
	}
	if a.gen != 0 && b.gen != 0 {
		return a.gen == b.gen
	}
	return !reused
}

// pathReplacedReason returns why p's read of path may be of another file than
// its recorded digest's, naming the files, or "" when it is not. Known
// hash-time file: when an open p made for reading reached another inode, or
// reached one the tracer could not identify on a name that led to more than
// one file. Unknown: whenever the name led to more than one file (the
// conservative marking). reused: the name's inode number was reused
// (reusedInodePaths), so an identity without a generation is not the digest's;
// numbers: inode numbers reused under any names (fanotify), likewise.
func (p *ProcessInfo) pathReplacedReason(path string, multi, reused bool, numbers map[[2]uint64]bool) string {
	from, known := p.digestFrom[path]
	if !known {
		if !multi {
			return ""
		}
		return reasonPathReplaced + ": another file was opened under this name during the run, and the file the digest is of is unknown"
	}
	for _, o := range p.openOrder[path] {
		if !o.read {
			continue
		}
		if o.id == (fileID{}) {
			if multi {
				return fmt.Sprintf("%s: this process opened an unidentified file under a name that led to more than one; the digest is of dev %d ino %d", reasonPathReplaced, from.dev, from.ino)
			}
			continue
		}
		if sameFile(o.id, from, reused || numbers[[2]uint64{from.dev, from.ino}]) {
			continue
		}
		if p.creditedFile(path, o.id, reused || numbers[[2]uint64{o.id.dev, o.id.ino}]) {
			continue
		}
		if o.id.dev == from.dev && o.id.ino == from.ino {
			return fmt.Sprintf("%s: this process opened dev %d ino %d gen %d under this name, a reused inode number; the digest is of gen %d (0: unknown)", reasonPathReplaced, o.id.dev, o.id.ino, o.id.gen, from.gen)
		}
		return fmt.Sprintf("%s: this process opened dev %d ino %d under this name; the digest is of dev %d ino %d", reasonPathReplaced, o.id.dev, o.id.ino, from.dev, from.ino)
	}
	return ""
}

// creditedFile reports whether p's reads of path through file id are of
// bytes the build wrote: p's unhashed open of the path that reached id stayed
// unhashed and the born ledger credited it build-written (every writer of the
// file was the build's, and a traced write of it was seen). Those reads are
// accounted for by that credit, not by the path's digest, so the name leading
// to another file as well does not make them path-replaced. cgo's link creates
// a.out, the external linker replaces it, and link reads both (#18055). A
// credit voided by a reused number (voidAmbiguousWriterCredits, which runs
// first) or of another file accounts for nothing.
func (p *ProcessInfo) creditedFile(path string, id fileID, reused bool) bool {
	return slices.ContainsFunc(p.UnhashedOpens, func(u UnhashedOpen) bool {
		return u.Path == path && u.writer.credited && sameFile(id, u.writer.lifetime(), reused)
	})
}

// boundOpenDigest is the digest fanotify took for p's opens of path, when
// every one of them is bound to a permission event (openOrder.fanSeq) the
// harvest holds, all to the same bytes, at least one reads, and none created
// the file. Those bytes are what each open began on, and so the only bytes
// the process read through them that it did not write itself. An open that
// created the file began on nothing the process did not write: whatever it
// read back is the process's own writes, which the born ledger proves or the
// gap keeps (#18220).
func (p *ProcessInfo) boundOpenDigest(path string, bound map[uint32][32]byte) ([32]byte, bool) {
	var d [32]byte
	opens := p.openOrder[path]
	if len(bound) == 0 || len(opens) == 0 {
		return d, false
	}
	reads := false
	for i, o := range opens {
		got, held := bound[o.fanSeq]
		if o.fanSeq == 0 || !held || o.created || (i > 0 && got != d) {
			return [32]byte{}, false
		}
		d = got
		reads = reads || o.read
	}
	return d, reads
}

// writeOpenedFiles is every file the traced processes opened with write
// intent (writeOpenedIn): by the name each was opened under, and by device
// and inode. A write-open reaches its file under any of the file's names: a
// temporary renamed over a path, or a hard link to it, is the same file to a
// descriptor its writer still holds.
type writeOpenedFiles struct {
	paths map[string]bool
	ids   map[[2]uint64]bool
	// unknown: some write-open's file was not identified, so no file can be
	// shown to be one that open did not reach.
	unknown bool
}

// writeOpenedIn collects writeOpenedFiles from every process: each write-only
// open (a nil OpenedFiles entry), each path in writeOpens, and the file each
// write-intent openOrder entry reached. A write-open by name with no
// identified write-intent open of that name is unknown.
func writeOpenedIn(processes []ProcessInfo) writeOpenedFiles {
	w := writeOpenedFiles{paths: map[string]bool{}, ids: map[[2]uint64]bool{}}
	for i := range processes {
		p := &processes[i]
		named := func(path string) {
			w.paths[path] = true
			if !slices.ContainsFunc(p.openOrder[path], func(o openOrder) bool { return o.write && o.id != (fileID{}) }) {
				w.unknown = true
			}
		}
		for path, ds := range p.OpenedFiles {
			if ds == nil {
				named(path)
			}
		}
		for path := range p.writeOpens {
			named(path)
		}
		for _, opens := range p.openOrder {
			for _, o := range opens {
				if !o.write {
					continue
				}
				if o.id == (fileID{}) {
					w.unknown = true
					continue
				}
				w.ids[[2]uint64{o.id.dev, o.id.ino}] = true
			}
		}
	}
	return w
}

// unwritten reports whether no traced process opened the file p reached at
// path with write intent: not under this name, and not, by device and inode,
// under any other. The generation is not compared, so a reused inode number
// counts as written. With any write-open unidentified, or with some write-open
// in the run and one of p's opens of path unidentified, it is false.
func (w writeOpenedFiles) unwritten(p *ProcessInfo, path string) bool {
	if w.unknown || w.paths[path] {
		return false
	}
	for _, o := range p.openOrder[path] {
		if o.id == (fileID{}) {
			if len(w.ids) > 0 {
				return false
			}
			continue
		}
		if w.ids[[2]uint64{o.id.dev, o.id.ino}] {
			return false
		}
	}
	return true
}

// readsBoundTo reports whether every read open p made of path is bound to a
// fanotify permission event (openOrder.fanSeq) whose digest is the one p
// records for path. Such a read is of the digest's bytes whatever its inode
// number did elsewhere: the handler hashed that very open, with the opener
// blocked in it (#18197). One unbound read, or one bound to other bytes,
// leaves the path to pathReplacedReason. A process with no read open of the
// path, or no SHA-256 digest of it, is not bound.
func (p *ProcessInfo) readsBoundTo(path string, bound map[uint32][32]byte) bool {
	if len(bound) == 0 {
		return false
	}
	want, ok := p.OpenedFiles[path][cryptoutil.DigestValue{Hash: crypto.SHA256}]
	if !ok {
		return false
	}
	reads := 0
	for _, o := range p.openOrder[path] {
		if !o.read {
			continue
		}
		d, held := bound[o.fanSeq]
		if o.fanSeq == 0 || !held || hex.EncodeToString(d[:]) != want {
			return false
		}
		reads++
	}
	return reads > 0
}

// fanotifyReuse is what fanotify saw of inode-number reuse, by birth time:
// the names under which one number led to two files, the numbers that led to
// two files under any names, and whether it stopped tracking identities (its
// cap), in which case every name and number is suspect.
type fanotifyReuse struct {
	paths    map[string]bool
	numbers  map[[2]uint64]bool
	overflow bool
	// bound is each bound open's digest by its record's fanSeq
	// (fanotifyOrder.bound): what that open read, decided in the kernel's
	// own pairing of the open and its permission event, not by identity.
	bound map[uint32][32]byte
}

// voidAmbiguousWriterCredits voids every build-written credit of p that stood
// on dev and ino alone (a read whose generation is unknown, the ledger's key
// and the open's both 0, or a write whose generation was unknown:
// writerSnapshot.byNumber) when its inode number was reused, under this name or any other, or when fanotify stopped tracking
// identities: the observed write it stands on (writeIndex.covers, by dev and
// ino) may have been to the number's other file. A voided open stays a gap
// (markBuildWrittenOpens counts it with the writers-unproven ones).
func voidAmbiguousWriterCredits(p *ProcessInfo, reused map[string]bool, fan fanotifyReuse) {
	for j := range p.UnhashedOpens {
		u := &p.UnhashedOpens[j]
		num := [2]uint64{u.writer.id.dev, u.writer.id.ino}
		if u.writer.credited && (u.writer.lifetime().gen == 0 || u.writer.byNumber) && (fan.overflow || reused[u.Path] || fan.numbers[num]) {
			u.writer.credited = false
			u.writer.voided = true
		}
	}
	// The same credit, held per read path for BuildWrittenReads.
	for path, w := range p.readWriters {
		num := [2]uint64{w.id.dev, w.id.ino}
		if w.credited && (w.lifetime().gen == 0 || w.byNumber) && (fan.overflow || reused[path] || fan.numbers[num]) {
			w.credited = false
			w.voided = true
			p.readWriters[path] = w
		}
	}
}

// readOpened reports whether the tracer saw p open path for reading.
func (p *ProcessInfo) readOpened(path string) bool {
	return slices.ContainsFunc(p.openOrder[path], func(o openOrder) bool { return o.read })
}

// markMultiFileReads adds, for every process whose read of a path may have
// been of another file than its recorded digest's (pathReplacedReason), one
// unhashed open of that path: the digest stands for one file, never for a file
// the process did not read (tracecheck swap-identity). Paths that led to one
// file only are left alone unless the process itself reached another inode. A
// process that only opened the path to write it read nothing from it; one that
// wrote it and read it too is judged by its reads.
//
// fan is what fanotify saw of inode-number reuse (birth times).
func markMultiFileReads(processes []ProcessInfo, multiFile map[string]bool, fan fanotifyReuse) {
	reused := reusedInodePaths(processes)
	for path := range fan.paths {
		reused[path] = true
	}
	fanOverflow := fan.overflow
	for i := range processes {
		p := &processes[i]
		voidAmbiguousWriterCredits(p, reused, fan)
		for _, path := range slices.Sorted(maps.Keys(p.OpenedFiles)) {
			if p.OpenedFiles[path] == nil {
				continue
			}
			if _, w := p.writeOpens[path]; w && !p.readOpened(path) {
				continue // it wrote the name and read nothing through it
			}
			if p.readsBoundTo(path, fan.bound) {
				continue // every read of it is bound to the digest it carries
			}
			why := p.pathReplacedReason(path, multiFile[path] || fanOverflow, reused[path] || fanOverflow, fan.numbers)
			if why == "" {
				continue
			}
			// A standing gap already stands for the path; a credited entry stands
			// for its own file only, so it excuses nothing else the path reached.
			if slices.ContainsFunc(p.UnhashedOpens, func(u UnhashedOpen) bool {
				return u.Path == path && strings.HasPrefix(u.Reason, reasonPathReplaced) && !u.writer.credited
			}) {
				continue
			}
			u := UnhashedOpen{Path: path, Reason: why}
			if files := p.creditedFiles(path); len(files) > 0 {
				for _, v := range files {
					id := v.lifetime()
					p.UnhashedOpens = append(p.UnhashedOpens, UnhashedOpen{Path: path, Reason: why, Dev: id.dev, Ino: id.ino, Gen: id.gen, writer: v})
				}
				continue
			}
			if v, id, ok := p.creditedReplacement(path); ok {
				// The ledger's verdict on the file every read reached rides
				// on the gap; markBuildWrittenOpens writes it into Reason
				// and writerCredit (#18055 rule 3, the lld a.out).
				u.Dev, u.Ino, u.Gen, u.writer = id.dev, id.ino, id.gen, v
			}
			p.UnhashedOpens = append(p.UnhashedOpens, u)
		}
	}
}

// creditedReplacement is the born ledger's verdict on the one file every
// read open of path by p reached, when the ledger credited p's reads of the
// path (readWriters: the weakest view over every read open, so two files
// under the name are never credited) by that file's own generation. lld
// renames its new output over a.out and opens the old one only to delete it
// in the background; the old a.out was born to a build process as
// a.out.tmp, renamed, and no outside task could write it (an outside write,
// truncate or receipt under either name taints the inode, and an outside
// file renamed over the name was never born to the build). A credit by
// inode number alone (byNumber) or with no generation could be another
// lifetime of the number, and is never carried.
func (p *ProcessInfo) creditedReplacement(path string) (writerSnapshot, fileID, bool) {
	v, ok := p.readWriters[path]
	if !ok || !v.credited || v.byNumber {
		return writerSnapshot{}, fileID{}, false
	}
	id := v.lifetime()
	if id.gen == 0 {
		return writerSnapshot{}, fileID{}, false
	}
	reads := 0
	for _, o := range p.openOrder[path] {
		if !o.read {
			continue
		}
		if o.id != id {
			return writerSnapshot{}, fileID{}, false
		}
		reads++
	}
	return v, id, reads > 0
}

// creditedFiles is the born ledger's verdict on each file p's reads of path
// reached, when the path reached several and the ledger credited every one by
// its own generation: the files the build made and wrote itself (a name made
// and removed again, a file replaced by rename), whose bytes are accounted by
// the credit and not by the path's one digest. Each is then recorded as its
// own path-replaced open with its identity, as creditedReplacement records the
// one file of a name that reached one. Nil, which leaves the path's single
// gap, unless every read of the path (openOrder) reached a file in the set, the
// set holds every file (no overflow, no read the ledger could not vouch for),
// and each is credited by generation. The digest's own file, when known, and a
// file a credited open of the path already records are left out: the digest or
// that entry accounts for them. Left with none to record, nil too.
func (p *ProcessInfo) creditedFiles(path string) []writerSnapshot {
	set := p.readFiles[path]
	if set == nil || set.unproven || len(set.views) < 2 {
		return nil
	}
	reached := map[fileID]bool{}
	for _, o := range p.openOrder[path] {
		if o.read {
			reached[o.id] = true
		}
	}
	var out []writerSnapshot
	for _, v := range set.views {
		id := v.lifetime()
		if !v.credited || v.byNumber || id.ino == 0 || id.gen == 0 {
			return nil
		}
		delete(reached, id)
		if from, known := p.digestFrom[path]; known && from.gen != 0 && id == from {
			continue
		}
		if p.creditedFile(path, id, false) {
			continue
		}
		out = append(out, v)
	}
	if len(reached) > 0 {
		return nil // a read reached a file the set does not hold, or none identified
	}
	return out
}
