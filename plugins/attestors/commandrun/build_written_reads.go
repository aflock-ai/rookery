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
