package commandrun

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
)

// StreamNormalize returns the bytes json.Marshal produces for the run that
// decodeTraceBody + FromV02 build from a v0.2 or trace/v0.2 command-run body,
// without ever holding every process as a struct: the policy-visible view of a
// command-run attestor (evidenceindex, design invariant I4) for the 89 MB trace
// companion. Processes are decoded, de-interned, re-interned and re-encoded one
// at a time through the same functions the typed path uses (FromV02,
// v02Interner.process, marshalV02Sections), so the output is byte-identical by
// construction and by the differential test, not by a second implementation.
//
// ok is false whenever the streaming path is not certain to match: unusual key
// order or case, a decode error, an unknown version. The caller then takes the
// typed path, which also owns every error message. ok is never true on a body
// the typed path would refuse.
func StreamNormalize(body []byte) (out []byte, ok bool) {
	st, ok := streamNormalize(body)
	if !ok {
		return nil, false
	}
	return st.view, true
}

// streamed is a streaming pass's result: the policy-visible bytes plus what
// the skeleton check needs from the body (everything but the processes).
type streamed struct {
	view   []byte
	head   V02Predicate // the body's non-process fields; Processes is nil
	nproc  int
	opened int // total wire openedFiles entries, as the skeleton's pointer counts them
}

func streamNormalize(body []byte) (*streamed, bool) {
	if keysOnce(body) != nil {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	type pair struct {
		key string
		raw json.RawMessage
	}
	var pairs []pair
	var (
		procBuf   []byte
		nproc     int
		opened    int
		sawProcs  bool
		tbl       V02Predicate // tables as interned while streaming
		in        *v02Interner
		headOnly  V02Predicate // tables as decoded from the body, for FromV02
		decodeOne func(*json.Decoder) (ProcessInfo, bool)
	)
	assemble := func() ([]byte, bool) {
		var b bytes.Buffer
		b.WriteByte('{')
		for i, p := range pairs {
			if i > 0 {
				b.WriteByte(',')
			}
			k, err := json.Marshal(p.key)
			if err != nil {
				return nil, false
			}
			b.Write(k)
			b.WriteByte(':')
			b.Write(p.raw)
		}
		b.WriteByte('}')
		return b.Bytes(), true
	}
	for dec.More() {
		kt, err := dec.Token()
		key, isStr := kt.(string)
		if err != nil || !isStr {
			return nil, false
		}
		if strings.EqualFold(key, "processes") {
			if key != "processes" || sawProcs {
				return nil, false
			}
			sawProcs = true
			head, hok := assemble()
			if !hok {
				return nil, false
			}
			var ver struct {
				Meta struct {
					Version      string   `json:"version"`
					WriteColumns []string `json:"writeColumns"`
				} `json:"_meta"`
			}
			if json.Unmarshal(head, &ver) != nil || json.Unmarshal(head, &headOnly) != nil || headOnly.Processes != nil {
				return nil, false
			}
			switch {
			case ver.Meta.Version == "v0.2" && ver.Meta.WriteColumns == nil:
				decodeOne = func(d *json.Decoder) (ProcessInfo, bool) {
					var vp V02Process
					if d.Decode(&vp) != nil || versionReadRefs(&vp, headOnly.Paths, headOnly.Digests) != nil {
						return ProcessInfo{}, false
					}
					opened += len(vp.OpenedFiles)
					return deinternProcess(&headOnly, vp), true
				}
			case ver.Meta.Version == traceBodyVersionV02 && slices.Equal(ver.Meta.WriteColumns, v02WriteColumns):
				decodeOne = func(d *json.Decoder) (ProcessInfo, bool) {
					var tproc V02TraceProcess
					if d.Decode(&tproc) != nil || versionReadRefs(&tproc.V02Process, headOnly.Paths, headOnly.Digests) != nil {
						return ProcessInfo{}, false
					}
					vp := tproc.V02Process
					if tfo := tproc.FileOps; tfo != nil {
						fo := &FileActivity{Renames: tfo.Renames, Deletes: tfo.Deletes, PermChanges: tfo.PermChanges}
						for _, w := range tfo.Writes {
							path := lookup(headOnly.Paths, w.PathID)
							if path == "" || w.Calls < 1 {
								return ProcessInfo{}, false
							}
							fo.Writes = append(fo.Writes, FileWrite{Path: path, Bytes: w.Bytes, dev: w.Dev, ino: w.Ino, calls: w.Calls})
						}
						vp.FileOps = fo
					}
					opened += len(vp.OpenedFiles)
					return deinternProcess(&headOnly, vp), true
				}
			default:
				return nil, false
			}
			if t, err := dec.Token(); err != nil || t != json.Delim('[') {
				return nil, false
			}
			hr := FromV02(&headOnly)
			if hr == nil {
				return nil, false
			}
			in = newV02Interner(&tbl)
			in.origin, in.spansComplete = hr.traceOriginNs, hr.writeSpansComplete
			procBuf = make([]byte, 0, len(body)+len(body)/8) // the view is about 1.1x the companion
			procBuf = append(procBuf, '[')
			for dec.More() {
				pi, pok := decodeOne(dec)
				if !pok {
					return nil, false
				}
				enc, err := json.Marshal(in.process(&pi))
				if err != nil {
					return nil, false
				}
				if nproc > 0 {
					procBuf = append(procBuf, ',')
				}
				procBuf = append(procBuf, enc...)
				nproc++
			}
			if t, err := dec.Token(); err != nil || t != json.Delim(']') {
				return nil, false
			}
			procBuf = append(procBuf, ']')
			continue
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return nil, false
		}
		if sawProcs && isTableKey(key) {
			return nil, false // a table that arrives after the processes it numbers
		}
		pairs = append(pairs, pair{key, raw})
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) || !sawProcs {
		return nil, false
	}
	all, aok := assemble()
	if !aok {
		return nil, false
	}
	var p V02Predicate
	if json.Unmarshal(all, &p) != nil || p.Processes != nil {
		return nil, false
	}
	rc0 := FromV02(&p)
	if rc0 == nil {
		return nil, false
	}
	v02 := rc0.ToV02()
	v02.Digests, v02.Paths, v02.Comms, v02.Cmdlines = tbl.Digests, tbl.Paths, tbl.Comms, tbl.Cmdlines
	backfillCounts(v02, rc0.Summary, nproc)
	out, _, err := marshalV02Sections(v02, json.RawMessage(procBuf))
	if err != nil {
		return nil, false
	}
	return &streamed{view: out, head: p, nproc: nproc, opened: opened}, true
}

func isTableKey(k string) bool {
	for _, t := range []string{"_meta", "digests", "paths", "comms", "cmdlines"} {
		if strings.EqualFold(k, t) {
			return true
		}
	}
	return false
}

// deinternProcess de-interns one wire process against the body's tables, exactly as
// FromV02 does for the whole predicate.
func deinternProcess(tables *V02Predicate, vp V02Process) ProcessInfo {
	one := *tables
	one.Processes = []V02Process{vp}
	return FromV02(&one).Processes[0]
}
