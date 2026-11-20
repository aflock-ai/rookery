// Copyright 2026 TestifySec, Inc.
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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

// The coalesced trace companion, command-run-trace/v0.2
// (docs/design/planned/trace-overhead-accounting.md). Its body is the v0.2
// document with one difference: each process's fileOps.writes holds one
// record per (path, file identity) instead of one per write(2), as an array
// whose columns _meta.writeColumns names. A cold jade-build spent 63.7 of its
// 81.6 MB on per-call write records.
//
// The body's _meta.version is trace/v0.2, so a verifier that reads only the
// first companion refuses it whichever way it fetched the bytes, and the
// array form makes a reader that decodes writes as objects fail rather than
// read every write as one with no path.
const traceBodyVersionV02 = "trace/v0.2"

// v02WriteColumns are the columns of a V02WriteSet, in order.
var v02WriteColumns = []string{"pathId", "dev", "ino", "calls", "bytes"}

// V02WriteSet is every write one process made to one file under one name.
// Dev and Ino are the file the tracer saw written, 0 and 0 when it saw no
// identity; Calls counts the write records merged and Bytes sums them (a call
// of unknown size adds 0).
type V02WriteSet struct {
	PathID int
	Dev    uint64
	Ino    uint64
	Calls  int
	Bytes  int
}

func (w V02WriteSet) MarshalJSON() ([]byte, error) {
	return json.Marshal([]any{w.PathID, w.Dev, w.Ino, w.Calls, w.Bytes})
}

// UnmarshalJSON takes exactly the five columns, each a non-negative integer
// literal: json.Number would also take a quoted "0", so each cell is read raw.
func (w *V02WriteSet) UnmarshalJSON(b []byte) error {
	var cols []json.RawMessage
	if err := json.Unmarshal(b, &cols); err != nil {
		return fmt.Errorf("write record: %w", err)
	}
	if len(cols) != len(v02WriteColumns) {
		return fmt.Errorf("write record has %d columns, not %d", len(cols), len(v02WriteColumns))
	}
	var u [5]uint64
	for i, raw := range cols {
		c := string(bytes.TrimSpace(raw))
		if _, err := fmt.Sscan(c, &u[i]); err != nil || c != fmt.Sprint(u[i]) {
			return fmt.Errorf("write record column %s is %q, not a non-negative integer", v02WriteColumns[i], c)
		}
	}
	const maxInt = uint64(^uint(0) >> 1)
	if u[0] > maxInt || u[3] > maxInt || u[4] > maxInt {
		return errors.New("write record column out of range")
	}
	*w = V02WriteSet{PathID: int(u[0]), Dev: u[1], Ino: u[2], Calls: int(u[3]), Bytes: int(u[4])} //nolint:gosec // bounded above
	return nil
}

// JSONSchema describes the array form, so Schema() of the companion admits it.
func (V02WriteSet) JSONSchema() *jsonschema.Schema {
	col := &jsonschema.Schema{Type: "integer", Minimum: json.Number("0")}
	n := uint64(len(v02WriteColumns))
	return &jsonschema.Schema{Type: "array", PrefixItems: []*jsonschema.Schema{col, col, col, col, col}, MinItems: &n, MaxItems: &n}
}

// V02TraceFileOps is FileActivity with coalesced writes.
type V02TraceFileOps struct {
	Writes      []V02WriteSet    `json:"writes,omitempty"`
	Renames     []FileRename     `json:"renames,omitempty"`
	Deletes     []FileDelete     `json:"deletes,omitempty"`
	PermChanges []FilePermChange `json:"permChanges,omitempty"`
}

// V02TraceProcess is a V02Process whose fileOps are coalesced. The outer
// FileOps shadows the embedded one in encoding/json.
type V02TraceProcess struct {
	V02Process
	FileOps *V02TraceFileOps `json:"fileOps,omitempty"`
}

// V02TracePredicate is the trace/v0.2 body.
type V02TracePredicate struct {
	V02Predicate
	Processes []V02TraceProcess `json:"processes"`
}

type writeKey struct {
	pathID   int
	dev, ino uint64
}

// marshalTraceV02 encodes v02 as a trace/v0.2 body. It returns the body and
// the v0.2 view of it (paths extended with the written names, counts
// updated) that the skeleton is built from. v02 is not changed.
func marshalTraceV02(v02 *V02Predicate) ([]byte, *V02Predicate, error) {
	tp := V02TracePredicate{V02Predicate: *v02}
	tp.Meta.Version = traceBodyVersionV02
	tp.Meta.WriteColumns = v02WriteColumns
	tp.Paths = slices.Clone(v02.Paths)
	ids := make(map[string]int, len(tp.Paths))
	for i, p := range tp.Paths {
		ids[p] = i
	}
	tp.Processes = make([]V02TraceProcess, len(v02.Processes))
	for i := range v02.Processes {
		tproc := V02TraceProcess{V02Process: v02.Processes[i]}
		tproc.V02Process.FileOps = nil
		if fo := v02.Processes[i].FileOps; fo != nil {
			tfo := &V02TraceFileOps{Renames: fo.Renames, Deletes: fo.Deletes, PermChanges: fo.PermChanges}
			at := map[writeKey]int{}
			for _, w := range fo.Writes {
				id := intern(ids, &tp.Paths, w.Path)
				if id < 0 {
					return nil, nil, fmt.Errorf("process %d has a write with no path", tproc.ProcessID)
				}
				k := writeKey{id, w.dev, w.ino}
				j, seen := at[k]
				if !seen {
					j = len(tfo.Writes)
					at[k] = j
					tfo.Writes = append(tfo.Writes, V02WriteSet{PathID: id, Dev: w.dev, Ino: w.ino})
				}
				tfo.Writes[j].Calls += max(w.calls, 1)
				tfo.Writes[j].Bytes = addWriteBytes(tfo.Writes[j].Bytes, w.Bytes)
			}
			tproc.FileOps = tfo
		}
		tp.Processes[i] = tproc
	}
	tp.Meta.Counts.UniquePaths = len(tp.Paths)
	body, _, err := marshalV02Sections(&tp.V02Predicate, tp.Processes)
	if err != nil {
		return nil, nil, err
	}
	view, err := decodeTraceBody(body)
	if err != nil {
		return nil, nil, fmt.Errorf("internal: the trace/v0.2 body does not decode: %w", err)
	}
	return body, view, nil
}

// addWriteBytes adds one write's count to a set's total. The total saturates
// at math.MaxInt rather than wrap (an older tracer recorded math.MaxInt for a
// single write, and two of them to one file made the body refuse itself), and
// a negative count adds nothing, as a call of unknown size does.
func addWriteBytes(total, n int) int {
	if n <= 0 {
		return total
	}
	if total > math.MaxInt-n {
		return math.MaxInt
	}
	return total + n
}

// decodeTraceBody reads a companion body of either version into the v0.2
// document a verifier evaluates. A trace/v0.2 write record expands to one
// FileWrite carrying the merged bytes; a path id outside the table refuses the
// whole body rather than drop the write.
func decodeTraceBody(body []byte) (*V02Predicate, error) {
	var head struct {
		Meta struct {
			Version      string   `json:"version"`
			WriteColumns []string `json:"writeColumns"`
		} `json:"_meta"`
	}
	if err := json.Unmarshal(body, &head); err != nil {
		return nil, fmt.Errorf("companion is not a command-run body: %w", err)
	}
	if err := keysOnce(body); err != nil {
		return nil, err
	}
	switch head.Meta.Version {
	case "v0.2":
		if head.Meta.WriteColumns != nil {
			return nil, errors.New("a v0.2 companion carries writeColumns")
		}
		var p V02Predicate
		if err := json.Unmarshal(body, &p); err != nil {
			return nil, err
		}
		if err := versionReadRefsOf(&p); err != nil {
			return nil, err
		}
		return &p, nil
	case traceBodyVersionV02:
	default:
		return nil, fmt.Errorf("companion version %q is not v0.2 or %s", head.Meta.Version, traceBodyVersionV02)
	}
	if !slices.Equal(head.Meta.WriteColumns, v02WriteColumns) {
		return nil, fmt.Errorf("writeColumns %v, not %v", head.Meta.WriteColumns, v02WriteColumns)
	}
	var tp V02TracePredicate
	if err := json.Unmarshal(body, &tp); err != nil {
		return nil, err
	}
	p := tp.V02Predicate
	p.Processes = make([]V02Process, len(tp.Processes))
	for i, tproc := range tp.Processes {
		vp := tproc.V02Process
		if tfo := tproc.FileOps; tfo != nil {
			fo := &FileActivity{Renames: tfo.Renames, Deletes: tfo.Deletes, PermChanges: tfo.PermChanges}
			for _, w := range tfo.Writes {
				path := lookup(p.Paths, w.PathID)
				if path == "" || w.Calls < 1 {
					return nil, fmt.Errorf("process %d has a write record with path id %d and %d calls", vp.ProcessID, w.PathID, w.Calls)
				}
				fo.Writes = append(fo.Writes, FileWrite{Path: path, Bytes: w.Bytes, dev: w.Dev, ino: w.Ino, calls: w.Calls})
			}
			vp.FileOps = fo
		}
		p.Processes[i] = vp
	}
	return &p, nil
}

// traceTypeOf is the companion type a skeleton names for this body: empty
// for the first version, which older skeletons name by leaving it out.
func traceTypeOf(p *V02Predicate) string {
	if p.Meta.Version == traceBodyVersionV02 {
		return attestation.TraceCompanionTypeV02
	}
	return ""
}

// traceV02Schema is the JSON Schema of a trace/v0.2 body.
func traceV02Schema() *jsonschema.Schema {
	s := jsonschema.Reflect(&V02TracePredicate{})
	admitNullWhereEncodingJSONEmitsIt(s.Definitions, reflect.TypeOf(V02TracePredicate{}), map[reflect.Type]bool{})
	return s
}

// hasWrite reports a write record of path and file id (dev and ino; zero is
// "no identity", its own key). It indexes the records appended since its last
// call instead of scanning them all: a scan made every write-intent open cost
// one pass over every write the process had recorded, quadratic under the
// trace's lock, and on a Gradle daemon (a million write records) that lock
// starved the event dispatcher until the events ring overflowed
// (apache/pulsar, 1.0M events dropped). The caller holds the lock that
// guards fo. Records are only ever appended; a shorter slice is re-indexed.
func hasWrite(fo *FileActivity, path string, id fileID) bool {
	if fo.writeKeys == nil || fo.indexed > len(fo.Writes) {
		fo.writeKeys, fo.indexed = make(map[writeRecordKey]struct{}, len(fo.Writes)), 0
	}
	for _, w := range fo.Writes[fo.indexed:] {
		fo.writeKeys[writeRecordKey{path: w.Path, dev: w.dev, ino: w.ino}] = struct{}{}
	}
	fo.indexed = len(fo.Writes)
	_, ok := fo.writeKeys[writeRecordKey{path: path, dev: id.dev, ino: id.ino}]
	return ok
}
