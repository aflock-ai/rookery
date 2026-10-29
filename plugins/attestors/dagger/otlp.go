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

package dagger

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"

	"google.golang.org/protobuf/encoding/protowire"
)

// The OTLP trace wire format, decoded by hand with protowire rather than the
// generated go.opentelemetry.io/proto/otlp types: the attestor reads eleven
// fields of five messages, and the generated package would add a module to
// every cilock binary for that. Field numbers are from
// opentelemetry/proto/{collector/trace/v1/trace_service,trace/v1/trace,
// common/v1/common,resource/v1/resource}.proto, which are stable (OTLP 1.0).
const (
	fExportResourceSpans = 1 // ExportTraceServiceRequest.resource_spans

	fResourceSpansResource   = 1 // ResourceSpans.resource
	fResourceSpansScopeSpans = 2 // ResourceSpans.scope_spans
	fResourceAttributes      = 1 // Resource.attributes
	fScopeSpansSpans         = 2 // ScopeSpans.spans

	fSpanTraceID      = 1
	fSpanSpanID       = 2
	fSpanParentSpanID = 4
	fSpanName         = 5
	fSpanStart        = 7 // fixed64 start_time_unix_nano
	fSpanEnd          = 8 // fixed64 end_time_unix_nano
	fSpanAttributes   = 9
	fSpanStatus       = 15
	fStatusCode       = 3

	fKeyValueKey   = 1
	fKeyValueValue = 2

	fAnyString = 1
	fAnyBool   = 2
	fAnyInt    = 3
	fAnyDouble = 4
	// Array (5) and key-value-list (6) values are not decoded; see decodeScalar.
)

// OTLP Status.code.
const (
	statusUnset = 0
	statusOK    = 1
	statusError = 2
)

// Span attributes the record is built from. Everything else a span carries is
// dropped at decode time, so a long trace costs memory for its tree, not for
// every GraphQL argument Dagger attaches.
const (
	attrCheckName     = "dagger.io/check.name"
	attrCheckPassed   = "dagger.io/check.passed"
	attrCacheOutcome  = "dagger.io/cache.outcome"
	attrContentDigest = "dagger.io/dag.content_preferred_digest"
	attrExecArgv      = "wcprof.exec.argv"
	attrTestCase      = "test.case.name"
	attrTestSuite     = "test.suite.name"
	attrTestResult    = "test.case.result.status"

	// Resource attribute naming the Dagger CLI release that exported the trace.
	attrClientVersion = "dagger.io/client.version"
)

var keptSpanAttrs = map[string]bool{
	attrCheckName: true, attrCheckPassed: true, attrCacheOutcome: true, attrContentDigest: true,
	attrExecArgv: true, attrTestCase: true, attrTestSuite: true, attrTestResult: true,
}

// maxSpans bounds the spans one run may hold. A dagger check of a large
// workspace exports tens of thousands; past this the set is marked truncated
// and further spans are counted, not kept.
var maxSpans = 1 << 20 // a var so a test can exercise the cap

// maxBytes bounds the bytes the kept spans hold (ids, names and the kept
// attribute values), so a few huge spans cannot exhaust memory below the span
// cap. Past it the set is marked truncated, as for the span cap.
var maxBytes = 256 << 20

// maxVersions bounds the distinct Dagger versions kept; a real run has one
// per CLI invocation.
const maxVersions = 16

type span struct {
	traceID, id, parent string
	name                string
	start, end          uint64
	status              int
	attrs               map[string]any
}

// spanSet accumulates the spans of every trace export a run receives. Dagger
// exports a long-running span more than once (on start and on end), so spans
// are keyed by id and the later-ending copy wins.
type spanSet struct {
	mu        sync.Mutex
	spans     map[string]*span
	versions  map[string]bool
	received  int // spans decoded, duplicates included
	bytes     int // retained size of the kept spans, see spanSize
	truncated bool
}

func newSpanSet() *spanSet {
	return &spanSet{spans: map[string]*span{}, versions: map[string]bool{}}
}

// decoded is one span of an export request, with the Dagger version its
// resource names.
type decoded struct {
	sp      *span
	version string
}

// addAll merges one fully decoded export request into the set.
func (s *spanSet) addAll(batch []decoded) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range batch {
		s.addLocked(d.sp, d.version)
	}
}

func (s *spanSet) addLocked(sp *span, version string) {
	s.received++
	if version != "" && !s.versions[version] {
		// Versions are retained too, so they count against the byte budget,
		// and a run names only a handful of distinct ones.
		if len(s.versions) >= maxVersions || s.bytes+len(version) > maxBytes {
			s.truncated = true
		} else {
			s.versions[version] = true
			s.bytes += len(version)
		}
	}
	key := sp.traceID + "/" + sp.id
	prev, replacing := s.spans[key]
	next := sp
	if replacing {
		switch {
		case sp.end > prev.end:
		case sp.end == prev.end:
			next = conservative(prev, sp)
		default:
			next = prev
		}
		if next == prev {
			return
		}
	}
	grow := spanSize(next)
	if replacing {
		grow -= spanSize(prev)
	}
	if (!replacing && len(s.spans) >= maxSpans) || s.bytes+grow > maxBytes {
		s.truncated = true
		return
	}
	s.bytes += grow
	s.spans[key] = next
}

// spanSize is the retained size of a kept span: its ids, name and kept
// attribute keys and values, plus a fixed allowance for the span struct and
// each map entry. Kept attribute values are scalars (decodeScalar).
func spanSize(sp *span) int {
	const spanOverhead, attrOverhead = 160, 48
	n := spanOverhead + len(sp.traceID) + len(sp.id) + len(sp.parent) + len(sp.name)
	for k, v := range sp.attrs {
		n += attrOverhead + len(k)
		if s, ok := v.(string); ok {
			n += len(s)
		}
	}
	return n
}

// conservative picks between two copies of one span that end at the same
// time, whatever order they arrived in: an ERROR status beats any other, a
// check or test marked failed beats one marked passed, and otherwise the
// copy with the smaller canonical encoding wins. A conflicting copy can
// therefore only ever make the record report a failure, never hide one.
func conservative(a, b *span) *span {
	if ra, rb := failRank(a), failRank(b); ra != rb {
		if ra > rb {
			return a
		}
		return b
	}
	if canonical(a) <= canonical(b) {
		return a
	}
	return b
}

func failRank(sp *span) int {
	rank := 0
	if sp.status == statusError {
		rank += 4
	}
	if passed, ok := sp.attrs[attrCheckPassed].(bool); ok && !passed {
		rank += 2
	}
	if result, ok := sp.attrs[attrTestResult].(string); ok && result != "pass" {
		rank++
	}
	return rank
}

func canonical(sp *span) string {
	attrs, _ := json.Marshal(sp.attrs) // map keys are sorted
	return fmt.Sprintf("%s\x00%s\x00%d\x00%d\x00%s", sp.name, sp.parent, sp.status, sp.start, attrs)
}

var errTruncated = errors.New("truncated protobuf message")

// errSpanBudget refuses one export request holding more spans than a whole
// run may keep, before it allocates them all.
var errSpanBudget = errors.New("export holds more spans than the attestor keeps for a whole run")

// fields walks one protobuf message, calling fn for each field. fn receives
// the raw value bytes for length-delimited fields, the integer for varint and
// fixed fields.
func fields(b []byte, fn func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error) error {
	for len(b) > 0 {
		num, typ, tl := protowire.ConsumeTag(b)
		if tl < 0 {
			return errTruncated
		}
		b = b[tl:]
		var (
			v  []byte
			n  uint64
			vl int
		)
		switch typ {
		case protowire.BytesType:
			v, vl = protowire.ConsumeBytes(b)
		case protowire.VarintType:
			n, vl = protowire.ConsumeVarint(b)
		case protowire.Fixed64Type:
			n, vl = protowire.ConsumeFixed64(b)
		case protowire.Fixed32Type:
			var n32 uint32
			n32, vl = protowire.ConsumeFixed32(b)
			n = uint64(n32)
		default:
			vl = protowire.ConsumeFieldValue(num, typ, b)
		}
		if vl < 0 {
			return errTruncated
		}
		b = b[vl:]
		if err := fn(num, typ, v, n); err != nil {
			return err
		}
	}
	return nil
}

// decodeExportRequest decodes one OTLP ExportTraceServiceRequest into set.
// It is all or nothing: the request is decoded in full before any span is
// merged, so a request that fails to decode changes nothing.
func decodeExportRequest(body []byte, set *spanSet) error {
	var batch []decoded
	err := messages(body, fExportResourceSpans, func(v []byte) error {
		return decodeResourceSpans(v, func(sp *span, version string) error {
			if len(batch) >= maxSpans {
				return errSpanBudget
			}
			batch = append(batch, decoded{sp, version})
			return nil
		})
	})
	if err != nil {
		return err
	}
	set.addAll(batch)
	return nil
}

// messages calls fn with each length-delimited field num of b.
func messages(b []byte, num protowire.Number, fn func(v []byte) error) error {
	return fields(b, func(n protowire.Number, typ protowire.Type, v []byte, _ uint64) error {
		if n != num || typ != protowire.BytesType {
			return nil
		}
		return fn(v)
	})
}

func decodeResourceSpans(b []byte, emit func(*span, string) error) error {
	// The resource may follow the spans on the wire, so read it first.
	var version string
	err := messages(b, fResourceSpansResource, func(v []byte) error {
		var err error
		version, err = resourceVersion(v)
		return err
	})
	if err != nil {
		return err
	}
	return messages(b, fResourceSpansScopeSpans, func(scope []byte) error {
		return messages(scope, fScopeSpansSpans, func(v []byte) error {
			sp, err := decodeSpan(v)
			if err != nil {
				return err
			}
			return emit(sp, version)
		})
	})
}

// resourceVersion returns the resource's dagger.io/client.version, if any.
func resourceVersion(resource []byte) (string, error) {
	var version string
	err := messages(resource, fResourceAttributes, func(v []byte) error {
		k, val, err := decodeKeyValue(v)
		if s, ok := val.(string); ok && k == attrClientVersion {
			version = s
		}
		return err
	})
	return version, err
}

func decodeSpan(b []byte) (*span, error) {
	sp := &span{attrs: map[string]any{}}
	err := fields(b, func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error {
		switch typ {
		case protowire.Fixed64Type:
			if num == fSpanStart {
				sp.start = n
			} else if num == fSpanEnd {
				sp.end = n
			}
		case protowire.BytesType:
			return sp.decodeField(num, v)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if sp.id == "" {
		return nil, fmt.Errorf("span %q has no span id", sp.name)
	}
	return sp, nil
}

// decodeField decodes one length-delimited Span field.
func (sp *span) decodeField(num protowire.Number, v []byte) error {
	switch num {
	case fSpanTraceID:
		sp.traceID = hex.EncodeToString(v)
	case fSpanSpanID:
		sp.id = hex.EncodeToString(v)
	case fSpanParentSpanID:
		sp.parent = hex.EncodeToString(v)
	case fSpanName:
		sp.name = string(v)
	case fSpanAttributes:
		k, val, err := decodeKeyValue(v)
		if keptSpanAttrs[k] {
			sp.attrs[k] = val
		}
		return err
	case fSpanStatus:
		return fields(v, func(num protowire.Number, typ protowire.Type, _ []byte, n uint64) error {
			if num == fStatusCode && typ == protowire.VarintType {
				sp.status = int(n) //nolint:gosec // G115: OTLP status codes are 0..2
			}
			return nil
		})
	}
	return nil
}

func decodeKeyValue(b []byte) (string, any, error) {
	var key string
	var val any
	err := fields(b, func(num protowire.Number, typ protowire.Type, v []byte, _ uint64) error {
		if typ != protowire.BytesType {
			return nil
		}
		switch num {
		case fKeyValueKey:
			key = string(v)
		case fKeyValueValue:
			var err error
			val, err = decodeScalar(v)
			return err
		}
		return nil
	})
	return key, val, err
}

// decodeScalar decodes an AnyValue that is a string, bool, int or double.
// Array and key-value-list values decode to nil: no attribute the record
// reads is one, and not building them keeps a sender from making the
// receiver allocate containers it never uses.
func decodeScalar(b []byte) (any, error) {
	var out any
	err := fields(b, func(num protowire.Number, typ protowire.Type, v []byte, n uint64) error {
		switch {
		case num == fAnyString && typ == protowire.BytesType:
			out = string(v)
		case num == fAnyBool && typ == protowire.VarintType:
			out = n != 0
		case num == fAnyInt && typ == protowire.VarintType:
			out = int64(n) //nolint:gosec // G115: int64 on the wire, two's complement
		case num == fAnyDouble && typ == protowire.Fixed64Type:
			out = math.Float64frombits(n)
		}
		return nil
	})
	return out, err
}
