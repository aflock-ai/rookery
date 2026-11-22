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
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
)

// minSecretValueLen is the shortest environment value this pass looks for. A
// value of one to seven bytes ("ci", "true", "prod") is in ordinary text all
// the time, and matching it would blank those words out of every log. A
// credential that short is guessable anyway. It is main's floor
// (minRedactableValueLen) and is not configurable.
const minSecretValueLen = minRedactableValueLen

// secretValues finds the values of this run's secret environment variables in
// text, in the spellings a program echoes one in, and replaces them with
// redactedOutputValue. It runs before every scrub main already had, and
// changes no byte outside the matches. Overlapping and adjacent matches are
// one replacement. It is built per run and holds no process-wide state.
//
// A nil *secretValues is the identity.
//
// A value is matched whole (a multi-line value is not matched a line at a
// time) in these forms: as written, base64 (standard and URL-safe alphabets,
// padded and not) and percent-encoded (all bytes but the unreserved ones,
// upper and lower case hex, plus the query and path escapes of net/url). Not
// matched: a value embedded in a longer base64 run, hex, or JSON escapes.
// base64("user:"+value) is found only as the run after "Basic " (scrubBasic). A secret that is not in the environment is
// not found here either; the scrubs that follow see it as they did.
type secretValues struct {
	m *matcher
	// w holds only the base64 forms, matched in the text with its line breaks
	// removed (wrappedRanges).
	w *matcher
}

// newSecretValues reads the run's secret values from the process environment,
// using the sensitive-key policy the environment attestor uses: the default
// list plus --env-add-sensitive-key, minus --env-exclude-key (the default list
// stays on when the operator disables it for the environment attestor, as in
// the secretscan attestor: a token echoed to the log is still a secret).
func newSecretValues(ctx *attestation.AttestationContext) *secretValues {
	return newSecretValuesFromEnv(os.Environ(), ctx.EnvAdditionalKeys(), ctx.EnvExcludeKeys())
}

func newSecretValuesFromEnv(environ, additional, exclude []string) *secretValues {
	list := attestation.DefaultSensitiveEnvList()
	for _, k := range additional {
		list[k] = struct{}{}
	}
	excluded := make(map[string]struct{}, len(exclude))
	for _, k := range exclude {
		excluded[k] = struct{}{}
	}
	// SecretNames is the shared SensitiveEnvMatcher plus the guards that keep
	// *PAT* from matching PATH and *KEY* MONKEY, which a scrub of text needs.
	names := attestation.NewSecretNames(list, excluded)
	seen := map[string]bool{}
	var needles, b64 [][]byte
	for _, kv := range environ {
		key, val, ok := strings.Cut(kv, "=")
		if !ok || len(val) < minSecretValueLen || !names.IsSecretVar(key) || seen[val] {
			continue
		}
		seen[val] = true
		needles = append(needles, secretForms(val)...)
		for _, f := range base64Forms(val) {
			b64 = append(b64, []byte(f))
		}
	}
	if len(needles) == 0 {
		return nil
	}
	return &secretValues{m: newMatcher(needles), w: newMatcher(b64)}
}

// base64Forms are the four base64 spellings of v: standard and URL-safe,
// padded and not.
func base64Forms(v string) []string {
	out := make([]string, 0, 4)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		out = append(out, enc.EncodeToString([]byte(v)))
	}
	return out
}

// secretForms are the spellings of v that scrub looks for.
func secretForms(v string) [][]byte {
	forms := make([]string, 0, 9)
	forms = append(forms, v)
	forms = append(forms, base64Forms(v)...)
	var strict strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			strict.WriteByte(c)
		} else {
			fmt.Fprintf(&strict, "%%%02X", c)
		}
	}
	forms = append(forms, strict.String(), lowerHex(strict.String()), url.QueryEscape(v), url.PathEscape(v))
	out := make([][]byte, 0, len(forms))
	for _, f := range forms {
		out = append(out, []byte(f))
	}
	return out
}

// lowerHex lowercases the hex digits of the %XX escapes of s and nothing else.
func lowerHex(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1], b[i+2] = b[i+1]|0x20, b[i+2]|0x20
			i += 2
		}
	}
	return string(b)
}

// basicCredential finds the base64 run after "Basic " (any case, one or more
// spaces) in an Authorization header, as "curl -u user:pw -v" prints it.
var basicCredential = regexp.MustCompile(`(?i)(basic +)([A-Za-z0-9+/]+=*)`)

// basicRanges are the base64 runs after "Basic " that decode (standard
// alphabet, padded or not) to "user:rest" where either field holds a secret
// value in any form ("curl -u $GITHUB_TOKEN:x-oauth-basic" puts it in the
// user). A run is never taken by its shape alone.
func (s *secretValues) basicRanges(text string) [][2]int {
	var out [][2]int
	for _, m := range basicCredential.FindAllStringSubmatchIndex(text, -1) {
		run := text[m[4]:m[5]]
		dec, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(run, "="))
		if err != nil {
			continue
		}
		user, pw, ok := strings.Cut(string(dec), ":")
		if ok && (s.holds(user) || s.holds(pw)) {
			out = append(out, [2]int{m[4], m[5]})
		}
	}
	return out
}

// pushRange adds [start,end) to ranges, whose ranges are ordered and apart,
// merging every range it overlaps or touches. start may reach back over
// several; end is not below the last end.
func pushRange(ranges [][2]int, start, end int) [][2]int {
	for n := len(ranges); n > 0 && start <= ranges[n-1][1]; n = len(ranges) {
		start = min(start, ranges[n-1][0])
		ranges = ranges[:n-1]
	}
	return append(ranges, [2]int{start, end})
}

// wrappedRanges finds the base64 forms of a secret in text read without its
// line breaks ("\n" and "\r\n"), as base64(1) writes a long value wrapped at 76
// columns (GNU's default) or at -w. A match is mapped back to the original
// bytes, and its range covers the whole wrapped block, line breaks inside it
// included. Only the base64 forms are looked for this way: any other form
// would join unrelated lines into false matches. The text is read in place:
// no stripped copy and no offset table, so a large log costs no memory here.
func (s *secretValues) wrappedRanges(text string) [][2]int {
	if s.w == nil || strings.IndexByte(text, '\n') < 0 {
		return nil
	}
	var ranges [][2]int
	s.w.findUnwrapped(text, func(start, end int) { ranges = pushRange(ranges, start, end) })
	return ranges
}

// isLineBreak reports whether text[i] is a "\n", or the "\r" of a "\r\n".
func isLineBreak(text string, i int) bool {
	return text[i] == '\n' || text[i] == '\r' && i+1 < len(text) && text[i+1] == '\n'
}

// findUnwrapped is find over text with its line breaks skipped. hit gets
// offsets in text: the matched needle's first byte, and the end of its last.
func (m *matcher) findUnwrapped(text string, hit func(start, end int)) {
	state := int32(0)
	for i := 0; i < len(text); i++ {
		if isLineBreak(text, i) {
			continue
		}
		b := text[i]
		for state != 0 && m.child(state, b) == 0 {
			state = m.fail[state]
		}
		state = m.child(state, b)
		if n := int(m.outLen[state]); n > 0 {
			j := i + 1
			for left := n; left > 0; {
				if j--; !isLineBreak(text, j) {
					left--
				}
			}
			hit(j, i+1)
		}
	}
}

// holds reports whether text contains a secret value in any form.
func (s *secretValues) holds(text string) bool {
	found := false
	s.m.find(text, func(int, int) { found = true })
	return found
}

// scrub replaces every secret value in text, in any listed form. Both
// detectors, the exact-value matcher and the Basic decode-check, work out
// their ranges on the ORIGINAL bytes and neither reads the other's output;
// the ranges are merged (overlapping and adjacent ones are one) and the text
// is rewritten once.
func (s *secretValues) scrub(text string) string {
	if s == nil || text == "" {
		return text
	}
	// Hits arrive in order of their end. Overlapping or adjacent ranges are
	// merged as they arrive, so memory follows the replacements and not the
	// matches (a value of eight identical bytes matches at every byte).
	var ranges [][2]int
	s.m.find(text, func(start, end int) { ranges = pushRange(ranges, start, end) })
	// The other detectors read the same original bytes. Their ranges and the
	// matcher's are one union.
	if more := append(s.basicRanges(text), s.wrappedRanges(text)...); len(more) > 0 {
		ranges = append(ranges, more...)
		sort.Slice(ranges, func(i, j int) bool { return ranges[i][0] < ranges[j][0] })
		merged := ranges[:1]
		for _, r := range ranges[1:] {
			if last := &merged[len(merged)-1]; r[0] <= last[1] {
				last[1] = max(last[1], r[1])
			} else {
				merged = append(merged, r)
			}
		}
		ranges = merged
	}
	if len(ranges) == 0 {
		return text
	}
	var out strings.Builder
	pos := 0
	for _, r := range ranges {
		out.WriteString(text[pos:r[0]])
		out.WriteString(redactedOutputValue)
		pos = r[1]
	}
	out.WriteString(text[pos:])
	return out.String()
}

// matcher is an Aho-Corasick automaton: it finds every needle in one pass over
// the text, whatever the number of needles. Edges are a sorted slice per node
// and a dense table at the root, because a value may be long. Lifted from
// fix/sec-redact2 (attestation/redact/scrub_values.go), without the rest.
type matcher struct {
	root   [256]int32 // node reached from the root on a byte; 0 = stay
	edges  [][]edge   // per node, sorted by byte; edges[0] is unused
	fail   []int32
	outLen []int32 // length of the longest needle that ends at this node
}

type edge struct {
	b  byte
	to int32
}

func newMatcher(needles [][]byte) *matcher {
	m := &matcher{edges: [][]edge{nil}, fail: []int32{0}, outLen: []int32{0}}
	for _, n := range needles {
		if len(n) == 0 {
			continue
		}
		state := int32(0)
		for _, b := range n {
			next := m.child(state, b)
			if next == 0 {
				next = int32(len(m.edges))
				m.edges = append(m.edges, nil)
				m.fail = append(m.fail, 0)
				m.outLen = append(m.outLen, 0)
				if state == 0 {
					m.root[b] = next
				} else {
					m.edges[state] = insertEdge(m.edges[state], edge{b, next})
				}
			}
			state = next
		}
		m.outLen[state] = int32(len(n))
	}
	// Breadth-first, so a node's failure link is set before its children's.
	queue := make([]int32, 0, len(m.edges))
	for b := 0; b < 256; b++ {
		if n := m.root[b]; n != 0 {
			queue = append(queue, n)
		}
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for _, e := range m.edges[n] {
			f := m.fail[n]
			for f != 0 && m.child(f, e.b) == 0 {
				f = m.fail[f]
			}
			if t := m.child(f, e.b); t != 0 && t != e.to {
				m.fail[e.to] = t
			}
			if m.outLen[e.to] == 0 {
				m.outLen[e.to] = m.outLen[m.fail[e.to]]
			}
			queue = append(queue, e.to)
		}
	}
	return m
}

func insertEdge(es []edge, e edge) []edge {
	i := len(es)
	for i > 0 && es[i-1].b > e.b {
		i--
	}
	es = append(es, edge{})
	copy(es[i+1:], es[i:])
	es[i] = e
	return es
}

func (m *matcher) child(state int32, b byte) int32 {
	if state == 0 {
		return m.root[b]
	}
	for _, e := range m.edges[state] {
		if e.b == b {
			return e.to
		}
		if e.b > b {
			break
		}
	}
	return 0
}

// find calls hit(start, end) for the longest needle ending at each position.
// A shorter needle ending at the same place lies inside it, and the caller
// unions the ranges, so it need not be reported.
func (m *matcher) find(data string, hit func(start, end int)) {
	state := int32(0)
	for i := 0; i < len(data); i++ {
		b := data[i]
		for state != 0 && m.child(state, b) == 0 {
			state = m.fail[state]
		}
		state = m.child(state, b)
		if n := m.outLen[state]; n > 0 {
			hit(i+1-int(n), i+1)
		}
	}
}
