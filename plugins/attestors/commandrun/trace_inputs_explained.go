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
	"slices"

	"github.com/aflock-ai/rookery/attestation"
)

// Which read conflicts the trace can explain (#24999, design
// docs/design/planned/trace-material-read-conflicts.md section 11).
//
// A path read with several contents is a conflict whatever wrote those
// contents. A build makes many on files that are its own: the compiler writes
// a package archive, the go command rewrites its build ID, the linker reads it
// back; every tool process updates a telemetry counter in place. The conflict
// is still signed, with every content, and its source names the class: the
// step read only bytes it wrote (trace-own-write), or kept the file read-write
// (trace-write-open). The source is evidence for a policy, not an exemption:
// no verifier rule reads it (design 11 Decided 2).
//
// The claim is made per open that read, from the order and identity the
// tracer recorded, never from the path's name or from "the step also wrote
// this path": a plugin that rewrites a source file between two compiler reads
// wrote the path too, and the compiler's first read was of bytes the step was
// given. One read the trace cannot place leaves the whole conflict
// unexplained.

// readExplanation is how the trace accounts for one open that read a path.
type readExplanation int

const (
	// readGiven: nothing shows the bytes were the step's own. The zero value,
	// so an open the code below does not reach is read as given.
	readGiven readExplanation = iota
	// readOwnWrite: the open reached a file an earlier open of the step's had
	// emptied or created (ptrace: FileWrite.Replaces at a lower Seq on the
	// same dev and ino), or the eBPF born ledger credits the process's reads
	// of the path to the build (ProcessInfo.BuildWrittenReads).
	readOwnWrite
	// readWriteOpen: the open itself asked for write access, or the same
	// process already held a read-write open of the same file (ptrace:
	// ReadEvent.Write). It read bytes that were there, but as state the
	// process keeps in place, not through an open a reader of inputs makes.
	readWriteOpen
)

// conflictSources returns the signed source of each disputed path that the
// trace explains. A path it does not return is unexplained.
func conflictSources(processes []ProcessInfo, disputed map[string]struct{}) map[string]string {
	if len(disputed) == 0 {
		return nil
	}
	type fileAt struct {
		path     string
		dev, ino uint64
	}
	// The earliest open, in any proven process, that emptied or created each
	// file at a disputed path.
	replaced := make(map[fileAt]uint64)
	for i := range processes {
		p := &processes[i]
		if p.DescentUnproven || p.FileOps == nil {
			continue
		}
		for _, w := range p.FileOps.Writes {
			if _, ok := disputed[w.Path]; !ok || !w.Replaces || w.Seq == 0 || w.Ino == 0 {
				continue
			}
			k := fileAt{w.Path, w.Dev, w.Ino}
			if have, ok := replaced[k]; !ok || w.Seq < have {
				replaced[k] = w.Seq
			}
		}
	}
	// A path's verdict over every open that read it: one given read leaves
	// it unexplained, and one write-open read names the weaker source.
	type verdict struct {
		given, writeOpen, any bool
	}
	verdicts := make(map[string]*verdict, len(disputed))
	note := func(path string, e readExplanation) {
		v := verdicts[path]
		if v == nil {
			v = &verdict{}
			verdicts[path] = v
		}
		v.any = true
		v.given = v.given || e == readGiven
		v.writeOpen = v.writeOpen || e == readWriteOpen
	}
	for i := range processes {
		p := &processes[i]
		if p.DescentUnproven {
			continue // contributes no digest to the conflict (traceReads)
		}
		// This process's earliest read-write open of each file at a disputed
		// path. A later read-only open of the same file by the same process
		// is the keeper looking at its own state (the go command opens its
		// telemetry counter O_RDWR and then reads it back read-only).
		keeps := make(map[fileAt]uint64)
		for _, ev := range p.ReadEvents {
			if _, ok := disputed[ev.Path]; !ok || !ev.Write || ev.Ino == 0 || ev.Seq == 0 {
				continue
			}
			k := fileAt{ev.Path, ev.Dev, ev.Ino}
			if have, ok := keeps[k]; !ok || ev.Seq < have {
				keeps[k] = ev.Seq
			}
		}
		placed := make(map[string]bool)
		for _, ev := range p.ReadEvents {
			if _, ok := disputed[ev.Path]; !ok {
				continue
			}
			placed[ev.Path] = true
			k := fileAt{ev.Path, ev.Dev, ev.Ino}
			switch {
			case ev.Ino == 0 || ev.Seq == 0:
				note(ev.Path, readGiven)
			case replacedBefore(replaced, k, ev.Seq):
				note(ev.Path, readOwnWrite)
			case ev.Write || replacedBefore(keeps, k, ev.Seq):
				note(ev.Path, readWriteOpen)
			default:
				note(ev.Path, readGiven)
			}
		}
		// A digest with no read event behind it: the eBPF backend records
		// none, and its ledger answers for the whole process instead.
		for path, ds := range p.OpenedFiles {
			if _, ok := disputed[path]; !ok || ds == nil || placed[path] {
				continue
			}
			if slices.Contains(p.BuildWrittenReads, path) {
				note(path, readOwnWrite)
			} else {
				note(path, readGiven)
			}
		}
	}
	out := make(map[string]string, len(verdicts))
	for path, v := range verdicts {
		switch {
		case !v.any || v.given:
		case v.writeOpen:
			out[path] = attestation.MaterialConflictSourceWriteOpen
		default:
			out[path] = attestation.MaterialConflictSourceOwnWrite
		}
	}
	return out
}

// replacedBefore reports whether the open recorded for k (one of the step's that
// emptied or created the file, or a process's own read-write open of it) came
// before the open numbered seq. An open that both replaces and
// reads shares one number and is not before itself.
func replacedBefore[K comparable](replaced map[K]uint64, k K, seq uint64) bool {
	at, ok := replaced[k]
	return ok && at < seq
}
