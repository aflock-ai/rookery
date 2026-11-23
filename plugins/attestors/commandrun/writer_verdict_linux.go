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
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun/ebpf"
)

// applyWriterVerdicts takes the born ledger's verdict on every unhashed open
// of procs, after the tracee tree is dead and the ring is drained and before
// the programs detach: an open is build-written iff its snapshot at the open
// was CREATED_NOW or CLEAN_AT_OPEN and the ledger's final entry is present
// and clean (lookup) and the ledger was healthy (cap.Mode). The snapshot
// alone would miss a later outside write; the final state alone would credit
// a read of bytes that predate the trace. A lookup error, or a ledger that is
// off, voids the verdict: the read stays a gap and is counted Voided. The
// caller holds the lock over procs. A credited open is marked, not renamed:
// markBuildWrittenOpens writes the reason after the fanotify merge.
func applyWriterVerdicts(procs map[int]*ProcessInfo, cap ebpf.WritersCapture,
	lookup func(dev, ino uint64, gen uint32) (present, clean bool, err error)) *WritersDiagnostics {
	d := &WritersDiagnostics{
		Mode: cap.Mode, Reason: cap.Reason, HookMisses: cap.HookMisses, MissesMeasured: cap.MissesMeasured,
		BornOverflow: cap.Overflow, Births: cap.Births, ReusedKeys: cap.EExist,
		TaintOpens: cap.TaintOpen, TaintReceives: cap.TaintRecv, TaintTruncates: cap.TaintTrunc,
		RaceTaints: cap.RaceTaint, LineageMisses: cap.LineageMiss, TaintPermissions: cap.TaintPerm,
		TaintIoctls: cap.TaintIoctl, FilesReceived: cap.Received, ReceiptsObserved: cap.ReceiptsObserved,
		MemoryCrossProcess: cap.MemoryCrossProcess, MemoryAccessObserved: cap.MemoryAccessObserved,
	}
	applyRaceEvents(d, cap)
	healthy := cap.Mode == ebpf.WritersModeBornLedger
	// One ledger read per inode: the unhashed opens and the per-path views
	// (BuildWrittenReads) of one file share it.
	type bornKey struct {
		dev, ino uint64
		gen      uint32
	}
	type bornAnswer struct {
		present, clean bool
		err            error
	}
	answers := map[bornKey]bornAnswer{}
	rawLookup := lookup
	lookup = func(dev, ino uint64, gen uint32) (bool, bool, error) {
		k := bornKey{dev, ino, gen}
		if a, ok := answers[k]; ok {
			return a.present, a.clean, a.err
		}
		pr, cl, err := rawLookup(dev, ino, gen)
		answers[k] = bornAnswer{pr, cl, err}
		return pr, cl, err
	}
	written := observedWrites(procs)
	for _, p := range procs {
		for i := range p.UnhashedOpens {
			u := &p.UnhashedOpens[i]
			switch u.writer.state {
			case ebpf.WriterStateCreatedNow, ebpf.WriterStateCleanAtOpen:
			case ebpf.WriterStateTaintedAtOpen:
				d.TaintedAtOpen++
				continue
			case ebpf.WriterStateUnsupportedFS:
				d.UnsupportedFS++
				continue
			case ebpf.WriterStateMulti:
				d.Multi++
				continue
			default:
				d.Absent++
				continue
			}
			if !healthy {
				d.VoidedAtVerdict++
				u.writer.voided = true
				continue
			}
			present, clean, err := lookup(u.writer.id.dev, u.writer.id.ino, u.writer.id.gen)
			covered, byNumber := written.covers(u.writer.lifetime())
			switch {
			case err != nil:
				d.VoidedAtVerdict++
				u.writer.voided = true
			case !present:
				d.Absent++
			case !clean:
				d.TaintedLater++
			case !covered:
				// Born and clean, but no hook saw the build write it (a tmpfs
				// mounted in the build's own user namespace over a host file
				// of the same name): build-written would be a guess, so the
				// read stays a gap.
				d.WriteUnobserved++
			default:
				d.BuildWritten++
				u.writer.credited = true
				u.writer.byNumber = byNumber
			}
		}
	}
	// The same verdict for every read path, hashed or not, quietly (the
	// diagnostics above count the unhashed opens only): BuildWrittenReads.
	for _, p := range procs {
		for path, w := range p.readWriters {
			if !w.creditable() || !healthy {
				continue
			}
			present, clean, err := lookup(w.id.dev, w.id.ino, w.id.gen)
			covered, byNumber := written.covers(w.lifetime())
			if err != nil || !present || !clean || !covered {
				continue
			}
			w.credited, w.byNumber = true, byNumber
			p.readWriters[path] = w
		}
		// Each file of a path that reached several, by its own verdict. A credit
		// that stands on a number alone, or on a lifetime with no generation, could
		// be another file of the number: not carried (creditedFiles).
		for _, set := range p.readFiles {
			for i := range set.views {
				w := &set.views[i]
				if set.unproven || !healthy || w.lifetime().gen == 0 {
					continue
				}
				present, clean, err := lookup(w.id.dev, w.id.ino, w.id.gen)
				covered, byNumber := written.covers(w.lifetime())
				if err == nil && present && clean && covered && !byNumber {
					w.credited = true
				}
			}
		}
	}
	return d
}

// applyRaceEvents copies the ledger's race events into the diagnostics, and
// only when the ledger was healthy and classified every race.
func applyRaceEvents(d *WritersDiagnostics, cap ebpf.WritersCapture) {
	if !cap.RaceObserved || cap.Mode != ebpf.WritersModeBornLedger {
		return
	}
	d.RaceEventsObserved = true
	for _, e := range cap.Races {
		d.RaceEvents = append(d.RaceEvents, WriterRaceEvent{Dev: e.Dev, Ino: e.Ino, Gen: e.Gen, Racers: e.Racers})
		switch e.Racers {
		case ebpf.RacersBuild:
			d.RaceBuild++
		case ebpf.RacersOutside:
			d.RaceOutside++
		default:
			d.RaceUnknown++
		}
	}
}

// writeIndex is, per device and inode number, the generations a traced
// process was seen writing (writtenInodes) and every non-zero generation the
// trace saw for that number (those writes and every traced open). A number
// can be reused, and only the generation tells its files apart.
type writeIndex struct {
	written map[devIno]map[uint32]bool
	seen    map[devIno]map[uint32]bool
}

type devIno struct{ dev, ino uint64 }

func observedWrites(procs map[int]*ProcessInfo) writeIndex {
	x := writeIndex{written: map[devIno]map[uint32]bool{}, seen: map[devIno]map[uint32]bool{}}
	add := func(m map[devIno]map[uint32]bool, id fileID) {
		k := devIno{id.dev, id.ino}
		if m[k] == nil {
			m[k] = map[uint32]bool{}
		}
		m[k][id.gen] = true
	}
	for _, p := range procs {
		for id := range p.writtenInodes {
			add(x.written, id)
			if id.gen != 0 {
				add(x.seen, id)
			}
		}
		for _, opens := range p.openOrder {
			for _, o := range opens {
				if o.id.ino != 0 && o.id.gen != 0 {
					add(x.seen, o.id)
				}
			}
		}
	}
	return x
}

// covers reports whether a traced process was seen writing the file id names
// (writerSnapshot.lifetime: the open's generation, 0 only when unknown). With
// the generation known, a write of that generation covers it, and so does a
// write whose generation is unknown while the trace saw no other lifetime of
// the number. With it
// unknown, any write of the number covers it only while the trace saw one
// lifetime of the number at most: past that the match is ambiguous, and it
// fails closed.
//
// byNumber says the match stood on dev and ino alone (a generation unknown on
// either side), which a reuse of the number that the trace did not see by
// generation can still undo (voidAmbiguousWriterCredits).
func (x writeIndex) covers(id fileID) (ok, byNumber bool) {
	k := devIno{id.dev, id.ino}
	gens := x.written[k]
	if len(gens) == 0 {
		return false, false
	}
	lifetimes := len(x.seen[k])
	if id.gen != 0 && !x.seen[k][id.gen] {
		lifetimes++
	}
	if id.gen != 0 && gens[id.gen] {
		return true, false
	}
	if id.gen != 0 {
		return gens[0] && lifetimes <= 1, true
	}
	return lifetimes <= 1, true
}
