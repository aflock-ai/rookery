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
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/invopop/jsonschema"
)

// Write spans: when each process changed each file generation, in eBPF kernel
// time (docs/design/planned/ebpf-ordered-build-written-read.md, rule 2,
// #18055). A verifier orders a read (UnhashedOpen.OpenNs) against every write
// to the file it reached, and a reused inode number is another generation, so
// another file.

// writeSpan is one process's changes to one file generation: the kernel time
// of the first and the last, and whether it mapped the file shared and
// writable, whose stores have no time.
type writeSpan struct {
	first, last uint64
	mapped      bool
	// created: one of this process's opens created the generation
	// (FMODE_CREATED, or O_CREAT|O_EXCL that returned a descriptor).
	created bool
}

// noteWriteSpan widens p's span of id to the kernel time ns. A file the
// kernel did not identify names nothing.
func (p *ProcessInfo) noteWriteSpan(id fileID, ns uint64, mapped bool) {
	p.noteWriteSpanCreated(id, ns, mapped, false)
}

// noteWriteSpanCreated is noteWriteSpan for a write that may be the open that
// created the generation.
func (p *ProcessInfo) noteWriteSpanCreated(id fileID, ns uint64, mapped, created bool) {
	if id.ino == 0 {
		return
	}
	if p.writeSpans == nil {
		p.writeSpans = make(map[fileID]writeSpan)
	}
	s, ok := p.writeSpans[id]
	if !ok {
		s = writeSpan{first: ns, last: ns}
	}
	s.first, s.last, s.mapped, s.created = min(s.first, ns), max(s.last, ns), s.mapped || mapped, s.created || created
	p.writeSpans[id] = s
}

// sinceOrigin is a kernel time as nanoseconds since the trace's origin, so
// the number stays well below 2^53 (a verifier decoding JSON numbers as
// float64 holds it exactly) whatever the host's uptime. An event at or before
// the origin reads 0.
func sinceOrigin(ns, origin uint64) uint64 {
	if ns <= origin {
		return 0
	}
	return ns - origin
}

// openSinceOrigin is sinceOrigin for an open's time, where 0 means unknown
// and stays so.
func openSinceOrigin(ns, origin uint64) uint64 {
	if ns == 0 {
		return 0
	}
	return sinceOrigin(ns, origin)
}

// v02WriteSpanColumns are the columns of a V02WriteSpan, in order.
var v02WriteSpanColumns = []string{"dev", "ino", "gen", "firstNs", "lastNs", "mapped", "created"}

// V02WriteSpan is a writeSpan on the wire: Dev, Ino and Gen name the file
// generation, FirstNs and LastNs are nanoseconds since the trace's origin,
// Mapped is 1 for a shared writable mapping, and Created is 1 when one of
// the process's opens created the generation.
type V02WriteSpan struct {
	Dev, Ino        uint64
	Gen             uint32
	FirstNs, LastNs uint64
	Mapped, Created bool
}

func (s V02WriteSpan) MarshalJSON() ([]byte, error) {
	return json.Marshal([]any{s.Dev, s.Ino, s.Gen, s.FirstNs, s.LastNs, bit(s.Mapped), bit(s.Created)})
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// UnmarshalJSON takes the seven columns, each a non-negative integer literal,
// with gen a uint32 and mapped and created 0 or 1; or the six a trace from
// before the created column carries, which reads as created 0 (unknown, so
// never a claim of creation).
func (s *V02WriteSpan) UnmarshalJSON(b []byte) error {
	var cols []json.RawMessage
	if err := json.Unmarshal(b, &cols); err != nil {
		return fmt.Errorf("write span: %w", err)
	}
	if len(cols) != len(v02WriteSpanColumns) && len(cols) != len(v02WriteSpanColumns)-1 {
		return fmt.Errorf("write span has %d columns, not %d", len(cols), len(v02WriteSpanColumns))
	}
	var u [7]uint64
	for i, raw := range cols {
		c := string(bytes.TrimSpace(raw))
		if _, err := fmt.Sscan(c, &u[i]); err != nil || c != fmt.Sprint(u[i]) {
			return fmt.Errorf("write span column %s is %q, not a non-negative integer", v02WriteSpanColumns[i], c)
		}
	}
	if u[2] > 1<<32-1 || u[5] > 1 || u[6] > 1 {
		return fmt.Errorf("write span column out of range")
	}
	*s = V02WriteSpan{Dev: u[0], Ino: u[1], Gen: uint32(u[2]), FirstNs: u[3], LastNs: u[4], Mapped: u[5] == 1, Created: u[6] == 1}
	return nil
}

// JSONSchema describes the array form: the seven columns, or the six of a
// trace from before the created column, as UnmarshalJSON takes them.
func (V02WriteSpan) JSONSchema() *jsonschema.Schema {
	col := &jsonschema.Schema{Type: "integer", Minimum: json.Number("0")}
	most := uint64(len(v02WriteSpanColumns))
	least := most - 1
	return &jsonschema.Schema{Type: "array", PrefixItems: []*jsonschema.Schema{col, col, col, col, col, col, col}, MinItems: &least, MaxItems: &most}
}

// v02WriteSpans is p's spans on the wire, times taken from origin; nil
// unless the run saw every write channel (CommandRun.writeSpansComplete).
func v02WriteSpans(p *ProcessInfo, origin uint64, complete bool) []V02WriteSpan {
	if !complete || len(p.writeSpans) == 0 {
		return nil
	}
	out := make([]V02WriteSpan, 0, len(p.writeSpans))
	for id, s := range p.writeSpans {
		out = append(out, V02WriteSpan{Dev: id.dev, Ino: id.ino, Gen: id.gen,
			FirstNs: sinceOrigin(s.first, origin), LastNs: sinceOrigin(s.last, origin), Mapped: s.mapped, Created: s.created})
	}
	sortWriteSpans(out)
	return out
}

// sortWriteSpans orders spans by file then time, so a record's bytes do not
// depend on map order.
func sortWriteSpans(s []V02WriteSpan) {
	slices.SortFunc(s, func(a, b V02WriteSpan) int {
		return cmp.Or(cmp.Compare(a.Dev, b.Dev), cmp.Compare(a.Ino, b.Ino), cmp.Compare(a.Gen, b.Gen), cmp.Compare(a.FirstNs, b.FirstNs))
	})
}

// writeSpansOf is the inverse of v02WriteSpans, with the origin at 0.
func writeSpansOf(spans []V02WriteSpan) map[fileID]writeSpan {
	if len(spans) == 0 {
		return nil
	}
	out := make(map[fileID]writeSpan, len(spans))
	for _, s := range spans {
		out[fileID{dev: s.Dev, ino: s.Ino, gen: s.Gen}] = writeSpan{first: s.FirstNs, last: s.LastNs, mapped: s.Mapped, created: s.Created}
	}
	return out
}
