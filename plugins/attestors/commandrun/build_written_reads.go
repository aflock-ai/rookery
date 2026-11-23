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

import "slices"

// BuildWrittenReads (ProcessInfo): the born ledger's verdict per read path,
// whether the read was hashed or not. See writer_verdict.go for the ledger.
//
// UnhashedOpens carries the same verdict for reads that stayed unhashed
// (reasonBuildWritten), but a build-written read the hasher or fanotify did
// hash is no UnhashedOpens entry, and the evidence that its bytes were the
// build's own, not an older file's of the same name, was thrown away with it.
// That left a reader of the trace with only the name to go on (the path is
// also in fileOps.writes), which a file that predates the build satisfies
// too.

// noteReadWriter folds one read open's ledger view of path into the process's
// record: the weakest view wins (writerSnapshot.merge), so a path whose reads
// are not all creditable on one inode is never proven.
func (p *ProcessInfo) noteReadWriter(path string, v writerSnapshot) {
	if path == "" {
		return
	}
	if p.readWriters == nil {
		p.readWriters = make(map[string]writerSnapshot)
	}
	if old, ok := p.readWriters[path]; ok {
		p.noteReadFile(path, old, v)
		v = old.merge(v)
	}
	p.readWriters[path] = v
}

// finalizeBuildWrittenReads lists, per process, the paths whose ledger view
// ended credited (applyWriterVerdicts, then voidAmbiguousWriterCredits). It
// runs after both, on the records that are attested.
func finalizeBuildWrittenReads(processes []ProcessInfo) {
	for i := range processes {
		p := &processes[i]
		var out []string
		for path, w := range p.readWriters {
			if w.credited {
				out = append(out, path)
			}
		}
		slices.Sort(out)
		p.BuildWrittenReads = out
	}
}

// readFileSet is the ledger's view of each file a process's reads of one path
// reached, kept only for a path that reached more than one (a name made and
// removed again, a file replaced by rename). readWriters keeps the weakest
// view over all of them, so it proves nothing for such a path; the set keeps
// each file's own, to be judged by its own verdict. views holds creditable
// views only, one per file. unproven: some read of the path was not
// creditable, or the files outnumber what the record keeps (maxWriterViewsPerPath),
// so the set says nothing about the path.
type readFileSet struct {
	views    []writerSnapshot
	unproven bool
}

// noteReadFile folds one more read's view v of path into its set. old is the
// path's view so far (readWriters, before v is merged in).
func (p *ProcessInfo) noteReadFile(path string, old, v writerSnapshot) {
	set := p.readFiles[path]
	if set == nil {
		if !old.apart(v) {
			return // one file so far, or a read the ledger cannot vouch for
		}
		if p.readFiles == nil {
			p.readFiles = make(map[string]*readFileSet)
		}
		set = &readFileSet{views: []writerSnapshot{old}}
		p.readFiles[path] = set
	}
	if set.unproven {
		return
	}
	switch {
	case !v.creditable():
		set.unproven = true
	case slices.ContainsFunc(set.views, func(w writerSnapshot) bool { return !w.apart(v) }):
		// A view of a file already in the set.
	case len(set.views) >= maxWriterViewsPerPath:
		set.unproven = true
	default:
		set.views = append(set.views, v)
	}
}
