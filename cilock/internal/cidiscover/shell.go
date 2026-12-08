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

package cidiscover

import (
	"path"
	"regexp"
	"strings"
)

// srcLine is one logical shell line: backslash continuations joined, numbered
// by the file line it starts on.
type srcLine struct {
	text string
	line int
}

// scriptLines splits a script body whose first line is file line first.
func scriptLines(body string, first int) []srcLine {
	var out []srcLine
	var cur strings.Builder
	start := 0
	for i, l := range strings.Split(body, "\n") {
		if cur.Len() == 0 {
			start = first + i
		}
		if strings.HasSuffix(l, "\\") {
			cur.WriteString(strings.TrimSuffix(l, "\\"))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(l)
		if t := strings.TrimSpace(cur.String()); t != "" {
			out = append(out, srcLine{text: t, line: start})
		}
		cur.Reset()
	}
	if t := strings.TrimSpace(cur.String()); t != "" {
		out = append(out, srcLine{text: t, line: start})
	}
	return out
}

// shellState is what earlier lines of one script tell later ones: the
// directory a `cd` moved to, the variables an assignment set, which of them
// were exported, and whether a block or here-document is still open.
type shellState struct {
	dir      string // repository-relative; "" once a cd could not be resolved
	vars     map[string]string
	exported map[string]string
	ciVar    func(string) bool // a variable the CI itself sets
	safeVar  func(string) bool // a variable any runner has (HOME, PATH)
	heredoc  string            // the delimiter of an open here-document
	depth    int               // open if/for/while/case/{ blocks
	// exportCI and exportUnknown are the inputs of exported values: every
	// later command's environment carries them.
	exportCI, exportUnknown []string
}

// shellCmd is one simple command from a script line.
type shellCmd struct {
	argv    []string
	env     map[string]string // exported variables and FOO=bar prefix assignments
	dir     string
	text    string
	line    int
	problem string   // why it cannot be placed; empty when it can
	ciOnly  []string // inputs only the CI has
	unknown []string // inputs discovery could not classify
}

var (
	blockOpen  = map[string]bool{"if": true, "for": true, "while": true, "until": true, "case": true, "select": true, "function": true}
	blockClose = map[string]bool{"fi": true, "done": true, "esac": true}
	shellWords = map[string]bool{"then": true, "else": true, "elif": true, "do": true, "{": true, "}": true, "[[": true}
	assignRE   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	heredocRE  = regexp.MustCompile(`<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?`)
)

// closeBlock never takes depth below zero: a stray fi must not open the
// next block's contents to transposition.
func (st *shellState) closeBlock() {
	if st.depth > 0 {
		st.depth--
	}
}

// countBlock tracks a block keyword.
func (st *shellState) countBlock(w string) {
	switch {
	case blockOpen[w]:
		st.depth++
	case blockClose[w]:
		st.closeBlock()
	}
}

// commands turns one logical line into simple commands, updating st. A line
// whose shell this reader does not model is one command with a problem: it is
// reported, never guessed at. A command inside a block or here-document is
// conditional or data, so it is reported too, never transposed.
func (st *shellState) commands(l srcLine) []shellCmd {
	if why := st.lineProblem(l.text); why != "" {
		return []shellCmd{{text: l.text, line: l.line, dir: st.dir, problem: why}}
	}
	segs, _ := splitSegments(l.text) // lineProblem refused every line it cannot split
	var out []shellCmd
	for _, seg := range segs {
		if c, ok := st.segment(seg, l.line); ok {
			out = append(out, c)
		}
	}
	return out
}

// lineProblem answers for a whole line: a here-document, a brace block, or
// a line the splitter refuses. It still tracks the blocks such a line opens,
// so `if grep -q x f 2>/dev/null; then` makes the next line conditional.
func (st *shellState) lineProblem(text string) string {
	if st.heredoc != "" {
		if text == st.heredoc {
			st.heredoc = ""
		}
		return "inside a here-document"
	}
	if m := heredocRE.FindStringSubmatch(text); m != nil {
		st.heredoc = m[1]
		return "here-document is not read"
	}
	switch trimmed := strings.TrimSpace(text); {
	case strings.HasSuffix(trimmed, "{"):
		st.depth++
		return "shell function or brace block is not read"
	case trimmed == "}":
		st.closeBlock()
		return "inside a shell block"
	}
	_, problem := splitSegments(text)
	if problem != "" {
		for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r == ' ' || r == '\t' || r == ';' }) {
			st.countBlock(w)
		}
	}
	return problem
}

// segment reads one simple command. ok is false for a line that only
// changes state (an assignment, an export, a cd).
func (st *shellState) segment(seg string, line int) (shellCmd, bool) {
	c := shellCmd{text: seg, line: line, dir: st.dir, env: copyMap(st.exported)}
	// Count blocks from the raw first word, whatever else the segment
	// holds: `if [ -n "$X" ]` must open a block even though `[` is refused.
	first := strings.Fields(seg)[0]
	st.countBlock(first)
	words, problem := st.words(seg)
	if c.problem = st.segmentProblem(first, problem); c.problem != "" {
		return c, true
	}
	c.ciOnly = mergeUnique(st.exportCI, words.ciOnly)
	c.unknown = mergeUnique(st.exportUnknown, words.unknown)
	prefix, args, export := splitAssignments(words.args)
	if export || len(args) == 0 {
		st.assign(prefix, args, export, words)
		return c, false
	}
	for k, v := range prefix {
		c.env[k] = v
	}
	if args[0] == "cd" {
		st.dir = cdTo(st.dir, args[1:], len(c.ciOnly)+len(c.unknown) > 0)
		return c, false
	}
	if st.dir == "" {
		c.problem = "an earlier cd moved to a directory discovery could not resolve"
	}
	c.argv = args
	return c, true
}

// segmentProblem: a block keyword is not a command, and anything inside a
// block runs conditionally.
func (st *shellState) segmentProblem(first, problem string) string {
	switch {
	case blockOpen[first] || blockClose[first] || shellWords[first]:
		return "shell construct " + first + " is not read"
	case problem == "" && st.depth > 0:
		return "inside a shell block"
	}
	return problem
}

// splitAssignments reads `[export] A=1 B=2 cmd args`.
func splitAssignments(args []string) (prefix map[string]string, rest []string, export bool) {
	if len(args) > 0 && args[0] == "export" {
		args, export = args[1:], true
	}
	prefix = map[string]string{}
	for len(args) > 0 && assignRE.MatchString(args[0]) {
		k, v, _ := strings.Cut(args[0], "=")
		prefix[k] = v
		args = args[1:]
	}
	return prefix, args, export
}

// assign records an assignment for later lines. A value built from an
// unresolved input leaves later references unknown; an exported one carries
// its inputs into every later command.
func (st *shellState) assign(prefix map[string]string, names []string, export bool, w wordResult) {
	resolved := len(w.ciOnly)+len(w.unknown) == 0
	for k, v := range prefix {
		if resolved {
			st.vars[k] = v
		} else {
			delete(st.vars, k)
		}
	}
	if !export {
		return
	}
	for k, v := range prefix {
		st.exported[k] = v
	}
	st.exportCI = mergeUnique(st.exportCI, w.ciOnly)
	st.exportUnknown = mergeUnique(st.exportUnknown, w.unknown)
	for _, k := range names { // export NAME of an earlier assignment
		if v, ok := st.vars[k]; ok {
			st.exported[k] = v
		}
	}
}

func cdTo(dir string, args []string, unresolved bool) string {
	if dir == "" || unresolved || len(args) != 1 {
		return ""
	}
	a := args[0]
	if strings.HasPrefix(a, "/") || strings.HasPrefix(a, "~") || a == "-" {
		return ""
	}
	return cleanRel(path.Join(dir, a))
}

// cleanRel cleans a repository-relative path; "" when it leaves the repository.
func cleanRel(p string) string {
	p = path.Clean(p)
	if p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") {
		return ""
	}
	return p
}

// Byte classes of a shell line: how each byte is quoted.
const (
	qNone   byte = iota // unquoted: operators, globs and expansion apply
	qSingle             // literal: single-quoted or backslash-escaped
	qDouble             // double-quoted: expansion applies, nothing else
	qDrop               // a quote delimiter or escaping backslash: not part of the word
)

// quoteMask classifies every byte of s, and returns where an unquoted
// comment starts (len(s) when none): an apostrophe in `# don't` opens no
// quote.
func quoteMask(s string) ([]byte, int, string) {
	mask := make([]byte, len(s))
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		switch quote {
		case '\'':
			quote = maskSingle(s, i, mask)
		case '"':
			i, quote = maskDouble(s, i, mask)
		default:
			if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
				return mask, i, ""
			}
			i, quote = maskNone(s, i, mask)
		}
	}
	if quote != 0 {
		return nil, 0, "unterminated quote"
	}
	return mask, len(s), ""
}

func maskSingle(s string, i int, mask []byte) byte {
	if s[i] == '\'' {
		mask[i] = qDrop
		return 0
	}
	mask[i] = qSingle
	return '\''
}

func maskDouble(s string, i int, mask []byte) (int, byte) {
	switch {
	case s[i] == '"':
		mask[i] = qDrop
		return i, 0
	case s[i] == '\\' && i+1 < len(s) && strings.IndexByte("\"\\$`", s[i+1]) >= 0:
		mask[i], mask[i+1] = qDrop, qSingle
		return i + 1, '"'
	}
	mask[i] = qDouble
	return i, '"'
}

func maskNone(s string, i int, mask []byte) (int, byte) {
	switch ch := s[i]; {
	case ch == '\\' && i+1 < len(s):
		mask[i], mask[i+1] = qDrop, qSingle
		return i + 1, 0
	case ch == '\'' || ch == '"':
		mask[i] = qDrop
		return i, ch
	}
	return i, 0 // qNone
}

// substitutes reports `$(` or a backtick that the shell would run.
func substitutes(s string, mask []byte, i int) bool {
	if mask[i] != qNone && mask[i] != qDouble {
		return false
	}
	return s[i] == '`' || (s[i] == '$' && i+1 < len(s) && s[i+1] == '(')
}

// splitSegments splits a line on top-level `&&` and `;`, dropping a trailing
// comment. Pipes, redirections, `||`, subshells, background jobs and command
// substitution change what success means, so such a line is not placed.
func splitSegments(s string) ([]string, string) {
	mask, end, problem := quoteMask(s)
	if problem != "" {
		return nil, problem
	}
	var segs []string
	start := 0
	for i := 0; i < end; i++ {
		if substitutes(s, mask, i) {
			return nil, "command substitution is not read"
		}
		if mask[i] != qNone {
			continue
		}
		width, problem := separator(s, i)
		if problem != "" {
			return nil, problem
		}
		if width > 0 {
			segs = append(segs, s[start:i])
			start = i + width
			i = start - 1
		}
	}
	segs = append(segs, s[start:end])
	var out []string
	for _, seg := range segs {
		if t := strings.TrimSpace(seg); t != "" {
			out = append(out, t)
		}
	}
	return out, ""
}

// separator is the width of an unquoted `&&` or `;` at i, or a refusal for
// any other operator there.
func separator(s string, i int) (int, string) {
	switch ch := s[i]; {
	case ch == '&' && i+1 < len(s) && s[i+1] == '&':
		return 2, ""
	case ch == ';':
		return 1, ""
	case strings.IndexByte("|&<>()", ch) >= 0:
		return 0, "shell operator " + string(ch) + " is not read"
	}
	return 0, ""
}

type wordResult struct {
	args            []string
	ciOnly, unknown []string
}

var varRE = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`)

// words tokenizes one segment, expanding a variable only where its value is
// known. An unknown or CI-provided variable stays literal and is recorded.
func (st *shellState) words(seg string) (wordResult, string) {
	var r wordResult
	mask, _, problem := quoteMask(seg) // a segment holds no comment
	if problem != "" {
		return r, problem
	}
	var word strings.Builder
	inWord := false
	for i := 0; i < len(seg); {
		switch {
		case mask[i] == qNone && (seg[i] == ' ' || seg[i] == '\t'):
			if inWord {
				r.args = append(r.args, word.String())
			}
			word.Reset()
			inWord = false
			i++
			continue
		case mask[i] == qNone && strings.IndexByte("*?[", seg[i]) >= 0:
			return r, "glob " + string(seg[i]) + " expands at run time and is not read"
		}
		inWord = true
		j := runEnd(seg, mask, i)
		switch mask[i] {
		case qSingle:
			word.WriteString(seg[i:j])
		case qNone, qDouble:
			word.WriteString(st.expand(seg[i:j], &r))
		}
		i = j
	}
	if inWord {
		r.args = append(r.args, word.String())
	}
	return r, ""
}

// runEnd is the end of the run of bytes from i that share i's class and
// hold no unquoted blank or glob.
func runEnd(s string, mask []byte, i int) int {
	j := i + 1
	for j < len(s) && mask[j] == mask[i] && (mask[j] != qNone || strings.IndexByte(" \t*?[", s[j]) < 0) {
		j++
	}
	return j
}

func (st *shellState) expand(s string, r *wordResult) string {
	return varRE.ReplaceAllStringFunc(s, func(m string) string {
		sub := varRE.FindStringSubmatch(m)
		name := sub[1] + sub[2]
		if v, ok := st.vars[name]; ok {
			return v
		}
		switch {
		case st.safeVar(name):
		case st.ciVar(name):
			r.ciOnly = appendUnique(r.ciOnly, "CI variable $"+name)
		default:
			r.unknown = appendUnique(r.unknown, "variable $"+name+" has no definition in the repository")
		}
		return m
	})
}

func appendUnique(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}
