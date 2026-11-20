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

package workflow

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Statement size limit.
//
// Every attestation this package signs is an in-toto statement: the predicate
// (a collection, or one exported attestor) framed with its type and subjects,
// marshalled to JSON, then base64-encoded into a DSSE envelope. The statement
// JSON is what a consumer decodes and parses, so it is the unit the limit is
// measured in, and it is measured on the exact bytes handed to dsse.Sign.
//
// Why a limit at all: the platform's push evaluation downloads and parses
// every envelope that matches the commit, three times, and only caches
// envelopes under 512 KiB. Measured 2026-09-15 at about 0.4 s per MB: a
// commit with no large envelope evaluates in 0.95 s, one 45 MB envelope
// takes 18.6 s, two take 32 s, against a 25 s edge timeout. The regression
// that produced those envelopes was a command-run attestor carrying a whole
// `go test -json` stream. The limit turns the next such regression into a
// refusal at mint time instead of a timeout at push time.
//
// The library default is unlimited so existing callers keep their behaviour;
// the cilock CLI sets its own default (4 MiB) and passes it in.

// MaxStatementContributors bounds the per-attestor breakdown carried by a
// StatementTooLargeError: the largest five is enough to say what to fix.
const MaxStatementContributors = 5

// RunWithMaxStatementBytes refuses to sign any statement whose JSON encoding
// is larger than n bytes. Zero (the default) or a negative value disables the
// check. It applies to the collection and to every exported attestor
// envelope; companions (CompanionExporter: detached file inventories and
// material manifests) are exempt, because they are keyed by tree root, never
// opened by a commit-keyed evaluation, and carry their own ceiling and their
// own upload consent.
func RunWithMaxStatementBytes(n int) RunOption {
	return func(ro *runOptions) {
		ro.maxStatementBytes = n
	}
}

// StatementContributor is one predicate's share of an oversized statement.
// For a collection statement it is one attestor entry (Type is the attestor's
// predicate type URI); for a single-predicate statement it is the predicate.
type StatementContributor struct {
	Type  string
	Bytes int
	// Fields are the largest top-level fields of the contributor's JSON,
	// largest first, at most MaxContributorFields. Empty when the
	// contributor is not a JSON object.
	Fields []StatementField
	// Members are the nested object members, below the top level, whose
	// JSON is over MemberReportBytes, named by dotted path, largest first, at
	// most MaxContributorMembers. They are found by walking the JSON, so a
	// field that grows without bound is named without anyone having listed it.
	Members []StatementField
}

// MemberReportBytes is the size a nested member must exceed to be listed in
// StatementContributor.Members.
const MemberReportBytes = 64 << 10

// MaxContributorMembers bounds StatementContributor.Members.
const MaxContributorMembers = 20

// MaxContributorFields bounds StatementContributor.Fields.
const MaxContributorFields = 3

// StatementField is one top-level field of a contributor. Count is the entry
// count when the field is a JSON list, -1 otherwise.
type StatementField struct {
	Name  string
	Bytes int
	Count int
}

// contributorFields measures the top-level fields of one attestor's JSON.
// It runs only once a statement has already been refused.
func contributorFields(attestation json.RawMessage) []StatementField {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(attestation, &obj); err != nil || len(obj) == 0 {
		return nil
	}
	fields := make([]StatementField, 0, len(obj))
	for name, raw := range obj {
		fields = append(fields, measureField(name, raw))
	}
	sortFields(fields)
	if len(fields) > MaxContributorFields {
		fields = fields[:MaxContributorFields]
	}
	return fields
}

// contributorMembers walks the objects under one attestor's top-level fields
// and returns every member over MemberReportBytes. It never names anything
// inside a list, whose entries have no name to report.
//
// It is one pass of the tokenizer over the bytes: each member's size is the
// distance between where its value starts and ends, and its dotted path is a
// chain of parent links built only for the members that make the final list.
// Decoding each level into a map instead re-copies the whole subtree once per
// level, so a large leaf under deep nesting costs depth times its size on a
// statement that has already been refused for being too big.
func contributorMembers(attestation json.RawMessage) []StatementField {
	w := memberWalker{src: attestation}
	dec := json.NewDecoder(bytes.NewReader(attestation))
	// A number too big for a float64 (1e400) is valid JSON; keep it as text.
	dec.UseNumber()
	for {
		before := int(dec.InputOffset())
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil || !w.token(tok, before, int(dec.InputOffset())) {
			return nil
		}
	}
	return w.members()
}

// memberNode is one named object member: its key and its parent's node, -1
// for a top-level field.
type memberNode struct {
	parent int
	name   string
}

// memberFrame is one open object or list.
type memberFrame struct {
	object  bool
	node    int  // this container's memberNode, -1 for the root or anything unnamed
	named   bool // members directly inside get names (an object reached only through objects)
	record  bool // this container is itself a reportable member
	start   int
	count   int
	key     string
	wantKey bool
}

// memberCandidate is a member over MemberReportBytes whose path is not built
// yet. start is its offset, so ties can be broken in document order.
type memberCandidate struct {
	node, bytes, count, start int
}

type memberWalker struct {
	src        []byte
	nodes      []memberNode
	candidates []memberCandidate
	stack      []memberFrame
}

// token consumes one decoder token that began at or after before and ended at
// end. It returns false when the attestor is not a JSON object.
func (w *memberWalker) token(tok json.Token, before, end int) bool {
	d, isDelim := tok.(json.Delim)
	switch {
	case len(w.stack) == 0:
		if !isDelim || d != '{' {
			return false
		}
		w.stack = append(w.stack, memberFrame{object: true, node: -1, named: true, wantKey: true})
	case isDelim && (d == '}' || d == ']'):
		w.closeContainer(end)
	case w.top().object && w.top().wantKey:
		w.top().key, _ = tok.(string)
		w.top().wantKey = false
	default:
		w.value(d, isDelim, w.valueStart(before), end)
	}
	return true
}

func (w *memberWalker) top() *memberFrame { return &w.stack[len(w.stack)-1] }

// valueStart skips the separator and whitespace the decoder leaves before a value.
func (w *memberWalker) valueStart(i int) int {
	for i < len(w.src) && strings.IndexByte(" \t\r\n:,", w.src[i]) >= 0 {
		i++
	}
	return i
}

// value handles a value starting at start: a scalar ending at end, or the
// opening delimiter of a container.
func (w *memberWalker) value(d json.Delim, isDelim bool, start, end int) {
	top := w.top()
	id, record := -1, false
	if top.object && top.named {
		w.nodes = append(w.nodes, memberNode{parent: top.node, name: top.key})
		id, record = len(w.nodes)-1, len(w.stack) > 1
	} else if !top.object {
		top.count++
	}
	if isDelim {
		w.stack = append(w.stack, memberFrame{object: d == '{', node: id, named: d == '{' && id >= 0,
			record: record, start: start, wantKey: d == '{'})
		return
	}
	if record && end-start > MemberReportBytes {
		w.candidates = append(w.candidates, memberCandidate{node: id, bytes: end - start, count: -1, start: start})
	}
	if top.object {
		top.wantKey = true
	}
}

func (w *memberWalker) closeContainer(end int) {
	f := w.stack[len(w.stack)-1]
	w.stack = w.stack[:len(w.stack)-1]
	if f.record && end-f.start > MemberReportBytes {
		count := -1
		if !f.object {
			count = f.count
		}
		w.candidates = append(w.candidates, memberCandidate{node: f.node, bytes: end - f.start, count: count, start: f.start})
	}
	if len(w.stack) > 0 && w.top().object {
		w.top().wantKey = true
	}
}

// members keeps the largest MaxContributorMembers candidates, ties in
// document order, and only then builds their paths, so a long shared prefix
// is copied at most MaxContributorMembers times.
func (w *memberWalker) members() []StatementField {
	c := w.candidates
	sort.Slice(c, func(i, j int) bool {
		if c[i].bytes != c[j].bytes {
			return c[i].bytes > c[j].bytes
		}
		return c[i].start < c[j].start
	})
	if len(c) > MaxContributorMembers {
		c = c[:MaxContributorMembers]
	}
	members := make([]StatementField, 0, len(c))
	for _, m := range c {
		var parts []string
		for n := m.node; n >= 0; n = w.nodes[n].parent {
			parts = append(parts, memberComponent(w.nodes[n].name))
		}
		slices.Reverse(parts)
		members = append(members, StatementField{Name: strings.Join(parts, "."), Bytes: m.bytes, Count: m.count})
	}
	sortFields(members)
	return members
}

// MaxMemberKeyBytes bounds each key as rendered in a member path, so twenty
// results under one huge key do not become twenty copies of it.
const MaxMemberKeyBytes = 256

// memberComponent renders one key of a dotted member path. A key that is
// longer than MaxMemberKeyBytes is cut on a rune boundary and marked with an
// ellipsis; one holding a dot, a quote, or anything unprintable (or one that
// was cut) is Go-quoted, so a path reads back unambiguously and a key decoded
// from the statement cannot put a terminal escape or a newline in the report.
func memberComponent(key string) string {
	quote := false
	if len(key) > MaxMemberKeyBytes {
		cut := MaxMemberKeyBytes
		for cut > 0 && !utf8.RuneStart(key[cut]) {
			cut--
		}
		key, quote = key[:cut]+"\u2026", true
	}
	for _, r := range key {
		if r == '.' || r == '"' || r == utf8.RuneError || !strconv.IsPrint(r) {
			quote = true
			break
		}
	}
	if quote {
		return strconv.Quote(key)
	}
	return key
}

// measureField is one field's size, with its entry count when it is a list.
func measureField(name string, raw json.RawMessage) StatementField {
	f := StatementField{Name: name, Bytes: len(raw), Count: -1}
	if len(raw) > 0 && raw[0] == '[' {
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil {
			f.Count = len(list)
		}
	}
	return f
}

// sortFields orders fields largest first, ties by name so runs agree.
func sortFields(fields []StatementField) {
	sort.Slice(fields, func(i, j int) bool {
		if fields[i].Bytes != fields[j].Bytes {
			return fields[i].Bytes > fields[j].Bytes
		}
		return fields[i].Name < fields[j].Name
	})
}

// StatementTooLargeError is returned instead of a signed envelope when a
// statement exceeds the configured limit. Nothing has been signed, written
// or uploaded when it is returned.
type StatementTooLargeError struct {
	// PredicateType is the statement's predicate type (the collection type,
	// or the exported attestor's type).
	PredicateType string
	// Bytes is the measured size of the statement JSON; Limit the ceiling.
	Bytes int
	Limit int
	// Contributors lists the largest predicates in the statement, largest
	// first, at most MaxStatementContributors entries.
	Contributors []StatementContributor
	// Detached names what was already moved into signed companions before
	// the statement was measured again and still refused, so the breakdown is
	// read as what REMAINED.
	Detached []string
	// Statement is the refused statement JSON, unsigned. A caller may write it
	// out for diagnosis; it must never be signed or uploaded.
	Statement []byte
}

func (e *StatementTooLargeError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "attestation too large: the %s statement is %d bytes, over the %d byte limit; refusing to sign it", e.PredicateType, e.Bytes, e.Limit)
	for _, c := range e.Contributors {
		fmt.Fprintf(&b, "\n  %d bytes  %s", c.Bytes, c.Type)
	}
	return b.String()
}

// CheckStatementSize returns a StatementTooLargeError when stmtJSON is over
// limit bytes. A limit of zero or less is unlimited. predicateType only
// labels the error.
func CheckStatementSize(stmtJSON []byte, predicateType string, limit int) error {
	if limit <= 0 || len(stmtJSON) <= limit {
		return nil
	}
	return &StatementTooLargeError{
		PredicateType: predicateType,
		Bytes:         len(stmtJSON),
		Limit:         limit,
		Contributors:  StatementContributors(stmtJSON),
		Statement:     stmtJSON,
	}
}

// StatementContributors measures the predicates inside a statement's JSON
// and returns the largest MaxStatementContributors of them, largest first.
// It works on the bytes rather than a typed collection so `cilock sign` can
// explain a statement it was handed as a file with the same code as `cilock
// run` uses for one it built, and so no attestor is marshalled a second time
// on the success path: this runs only once a statement has already been
// refused. Bytes that do not parse as a statement yield no contributors.
func StatementContributors(stmtJSON []byte) []StatementContributor {
	var stmt struct {
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(stmtJSON, &stmt); err != nil || len(stmt.Predicate) == 0 {
		return nil
	}
	var collection struct {
		Attestations []struct {
			Type        string          `json:"type"`
			Attestation json.RawMessage `json:"attestation"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(stmt.Predicate, &collection); err != nil || len(collection.Attestations) == 0 {
		return []StatementContributor{{Type: stmt.PredicateType, Bytes: len(stmt.Predicate)}}
	}
	contributors := make([]StatementContributor, 0, len(collection.Attestations))
	for _, entry := range collection.Attestations {
		contributors = append(contributors, StatementContributor{
			Type: entry.Type, Bytes: len(entry.Attestation), Fields: contributorFields(entry.Attestation),
			Members: contributorMembers(entry.Attestation),
		})
	}
	// Largest first; ties broken by type so the order is stable across runs.
	sort.SliceStable(contributors, func(i, j int) bool {
		if contributors[i].Bytes != contributors[j].Bytes {
			return contributors[i].Bytes > contributors[j].Bytes
		}
		return contributors[i].Type < contributors[j].Type
	})
	if len(contributors) > MaxStatementContributors {
		contributors = contributors[:MaxStatementContributors]
	}
	return contributors
}
