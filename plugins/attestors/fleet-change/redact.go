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

package fleetchange

import (
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/redact"
	"gopkg.in/yaml.v3"
)

// Redacted replaces every masked span. The hashes beside the text stay over
// the raw bytes.
const Redacted = "[REDACTED]"

// minKnownValueLen guards the known-value rule against scrubbing ordinary
// text: a short environment value ("1", "ci") is not a credential.
const minKnownValueLen = 8

// sensitiveKeyWords name a key whose value is a credential, in an
// environment variable, a shell assignment, a flag, a URL query or a JSON
// key. The list is command-run's (plugins/attestors/commandrun) and is
// deliberately narrow: "KEY" alone would mask MONKEY and PATH.
var sensitiveKeyWords = []string{
	"TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASSPHRASE", "CREDENTIAL",
	"PRIVATE_KEY", "PRIVATE-KEY", "ACCESS_KEY", "ACCESS-KEY", "APIKEY", "API_KEY", "API-KEY",
	"SIGNING_KEY", "SIGNING-KEY", "SSH_KEY", "SSH-KEY",
}

// locationSuffixes mark a key whose value is where a credential lives, not
// the credential: AWS_SHARED_CREDENTIALS_FILE is a path.
var locationSuffixes = []string{"_FILE", "-FILE", "FILE", "_PATH", "-PATH", "PATH", "_DIR", "-DIR"}

// SensitiveKey reports whether key names a credential value.
func SensitiveKey(key string) bool {
	u := strings.ToUpper(key)
	for _, s := range locationSuffixes {
		if strings.HasSuffix(u, s) {
			return false
		}
	}
	for _, w := range sensitiveKeyWords {
		if strings.Contains(u, w) {
			return true
		}
	}
	return false
}

// SensitiveEnvValues returns the values of environ's sensitive variables
// (os.Environ form, "KEY=value") that are long enough to mask. The producer
// passes them as Redact's known values: a secret the operator expanded into
// an argv or that a step echoed is caught by its bytes.
func SensitiveEnvValues(environ []string) []string {
	var vals []string
	for _, kv := range environ {
		key, val, ok := strings.Cut(kv, "=")
		if ok && len(val) >= minKnownValueLen && SensitiveKey(key) {
			vals = append(vals, val)
		}
	}
	return vals
}

var (
	// pemBlock is a private key in PEM, header to footer.
	pemBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	// knownFormats are credential formats recognisable by shape alone. A
	// format with a group masks that group only.
	knownFormats = []*regexp.Regexp{
		regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),                                              // AWS access key id
		regexp.MustCompile(`\b(?:ASIA)[0-9A-Z]{16}\b`),                                          // AWS temporary access key id
		regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`),                                    // GitHub tokens
		regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`),                                  // GitHub fine-grained PAT
		regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`),                                  // Slack
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), // JWT
		regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})`),                           // Authorization: Bearer <token>
	}
	// sensitiveKeyPattern is a key word (letters, digits, '_', '-', '.')
	// that holds one of the sensitive words.
	sensitiveKeyPattern = `[A-Za-z0-9_.-]*(?:token|secret|password|passwd|passphrase|credential|private[_-]key|access[_-]key|apikey|api[_-]key|signing[_-]key|ssh[_-]key)[A-Za-z0-9_.-]*`
	// keySeparator is a key and the '=' or ':' after it: a shell assignment,
	// a URL query member, a JSON member ("\"key\":") or a flag with '='. The
	// value starts after the separator. Group 1 is the key.
	keySeparator = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.-])(?:--?)?(` + sensitiveKeyPattern + `)["']?[ \t]*[=:]`)
	// flagWord is a flag followed on its line by a word: "--password x". The
	// value starts at that word's first character, the last rune the match
	// takes (\S is a whole rune, not a byte). Group 1 is the key.
	flagWord = regexp.MustCompile(`(?i)(?:^|\s)--?(` + sensitiveKeyPattern + `)[ \t]+\S`)
)

// span is a masked byte range [a, b) of the original text.
type span struct{ a, b int }

// Redact masks credentials in free text: known values (the producer's
// sensitive environment), PEM private keys, URL userinfo (the
// attestation/redact rules), credential formats recognisable by shape, and
// everything after a sensitive key, to the end of its line. That last rule
// reads no value: a quote, an escape, a bracket or a '&' cannot end it early,
// and the cost, by design, is that what follows a sensitive key on its line
// is lost from the record. Text that holds a sensitive key followed by ':' is
// also read as YAML, and every value under a sensitive key is masked whole,
// where the parser says it is; text that does not parse is masked whole. It
// returns the text and how many spans it masked.
// What it cannot see is named in the design: a secret typed inline under a
// name that says nothing.
func Redact(text string, known []string) (string, int) {
	return replaceSpans(text, spansIn(text, known))
}

// spansIn returns what every rule finds in text. Every rule reads the
// original text and nothing is replaced until all have run, so no rule's
// mask hides what another would have found: a known value "password" does
// not take the key from "password=x", and a mask that runs through a URL's
// '@' does not hide the userinfo before it.
func spansIn(text string, known []string) []span {
	var spans []span
	for _, v := range known {
		if len(v) < minKnownValueLen {
			continue
		}
		for i := 0; ; {
			j := strings.Index(text[i:], v)
			if j < 0 {
				break
			}
			spans = append(spans, span{i + j, i + j + len(v)})
			i += j + 1
		}
	}
	for _, m := range pemBlock.FindAllStringIndex(text, -1) {
		spans = append(spans, span{m[0], m[1]})
	}
	spans = urlUserinfoSpans(text, spans)
	spans = keySpans(keySeparator, false, text, spans)
	spans = keySpans(flagWord, true, text, spans)
	spans = yamlSpans(text, spans)
	for _, re := range knownFormats {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			if len(m) > 2 && m[2] >= 0 {
				m = m[2:]
			}
			spans = append(spans, span{m[0], m[1]})
		}
	}
	return spans
}

// keySpans appends, for every match of re whose key (group 1) is sensitive,
// the span from where its value starts (the match's end, or with
// lastRuneIsValue the start of the match's last rune) to valueEndFrom. Every match resumes the search at the end of its key, sensitive
// or not ("--token-file=password=x"), so no mask hides a key after it.
func keySpans(re *regexp.Regexp, lastRuneIsValue bool, text string, spans []span) []span {
	var cur valueCover
	for pos := 0; pos < len(text); {
		m := re.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			break
		}
		if !SensitiveKey(text[pos+m[2] : pos+m[3]]) {
			pos += m[3]
			continue
		}
		start := pos + m[1]
		if lastRuneIsValue {
			_, size := utf8.DecodeLastRuneInString(text[pos+m[0] : pos+m[1]])
			start -= size
		}
		// The search resumes after this key, not after its mask: a key inside
		// the mask can have a value that runs past the mask's end, so every key
		// is evaluated on its own and the spans merge in replaceSpans.
		pos += m[3]
		if cur.covers(text, start) {
			continue // its mask would lie inside one already taken
		}
		end, c := scanValue(text, start)
		if end > cur.end {
			cur = c
		}
		if start < end {
			spans = append(spans, span{start, end})
		}
	}
	return spans
}

// noHead marks a position of a scanned value that is inside a quoted string.
const noHead = -1 << 30

// valueCover is the widest value scanned so far in one keySpans pass, with
// the bracket depth the scan had at every position it read outside a quoted
// string. A later key starting inside it needs no scan of its own when its
// value would end no later (see covers), which keeps a line of many sensitive
// keys linear: without it every key rescanned the rest of the line (#17086,
// a million bytes of "password=x " took tens of billions of byte visits).
type valueCover struct {
	from, end int
	depth     []int32 // depth[i-from] is the bracket depth before text[i]
}

// covers reports whether the value starting at start ends at or before the
// cover's end. It does when the cover reaches the end of the text, since no
// value ends after that, and when the cover's scan was outside any string at
// the value's first character with brackets still open or balanced: the same
// characters then follow in both scans, and a fresh scan's depth is never
// above the cover's, so it meets its closing newline no later.
func (c valueCover) covers(text string, start int) bool {
	if c.depth == nil {
		return false
	}
	p := start
	for p < len(text) && strings.IndexByte(" \t\r\n", text[p]) >= 0 {
		p++
	}
	if p < c.from || p >= c.end {
		return false
	}
	if c.end == len(text) {
		return true
	}
	if p-c.from >= len(c.depth) {
		return false // the scan never read this position outside a string
	}
	d := c.depth[p-c.from]
	return d != noHead && d >= 0
}

// scanValue is valueEndFrom that also returns what covers needs.
func scanValue(text string, i int) (int, valueCover) {
	for i < len(text) && strings.IndexByte(" \t\r\n", text[i]) >= 0 {
		i++
	}
	// The depths are recorded only for the bytes the scan reads, so a value
	// that ends at the next newline costs its own length, not the rest of the
	// text's (a 70,000-line input allocated ~147 GB when this was sized to it).
	rec := []int32{}
	end := valueEndFrom(text, i, &rec)
	return end, valueCover{from: i, end: end, depth: rec}
}

// valueEndFrom returns the end of the line a value starts on at i. Blank space
// before the value is skipped, a newline included, so a JSON value that
// starts on the next line ("\"password\":\n  \"x\"") is followed there. The
// line runs on past a newline that a backslash escapes (a shell continuation),
// past one inside a JSON object or array the value opened, counted by
// brackets, and past one inside a quoted string. A quote, single or double,
// anywhere from the value's start opens a string that may hold raw newlines,
// as a shell word's quoted segment can (pre"alpha<NL>secret" is one word,
// #17086): it runs to its closing quote, or to the end of the text when none
// closes it, and the line it closes on is masked on to its end. A quote in the
// value cannot be shown to close one opened before the key, so a stray one
// runs the mask on to the end of the text: masking more is the safe side.
// Inside a string a bracket does not count. An unclosed bracket runs on,
// which masks more, to the end of the text at most. This is the shell and
// JSON reading of a line. YAML's layouts (block scalars, indented mappings,
// anchors, tags, comments, multi-line plain scalars) are read by a YAML
// parser instead, in yamlSpans.
//
// valueEndFrom takes i past any blank space. A non-nil rec receives the
// bracket depth at each position read outside a string, noHead for the
// positions a string skipped; it grows only as far as the scan reads.
func valueEndFrom(text string, i int, rec *[]int32) int {
	base := i
	depth := 0
	for ; i < len(text); i++ {
		if rec != nil {
			for len(*rec) < i-base {
				*rec = append(*rec, noHead)
			}
			*rec = append(*rec, int32(depth))
		}
		switch text[i] {
		case '"', '\'':
			i = quotedEnd(text, i)
		case '{', '[':
			depth++
		case '}', ']':
			depth--
		}
		if i < len(text) && text[i] == '\n' && depth <= 0 && (i == 0 || text[i-1] != '\\') {
			return i
		}
	}
	return len(text)
}

// anySensitiveWord finds a key word anywhere, whatever follows it.
var anySensitiveWord = regexp.MustCompile(`(?i)` + sensitiveKeyPattern)

// keyEscape is an escape sequence that decodes to a character: YAML and JSON
// double-quoted keys can spell a letter that way.
var keyEscape = regexp.MustCompile(`\\[uUx][0-9A-Fa-f]`)

// hasSensitiveColonKey reports whether text could be a YAML (or JSON) mapping
// that holds a sensitive key: it names one and has a ':' at or after it. The
// separator is not required to follow the key: YAML's explicit key ("? password"
// then ": x" on the next line), a comment, a tag or an alias between a key and
// its ':', and JSON with a newline before the colon all put other bytes there,
// and a gate that read only "key:" skipped them (#17086). A gate this wide
// parses more text; text that is not YAML then fails closed, which is the safe
// side. A shell line without any ':' is still read by the line scanners alone.
func hasSensitiveColonKey(text string) bool {
	last := strings.LastIndexByte(text, ':')
	if last < 0 {
		return false
	}
	// A key written with an escape ("\u0070assword") names a sensitive word
	// only after decoding, which the parser does and a scan of the bytes does
	// not: text with a \u, \U or \x escape is parsed whatever it names.
	if keyEscape.MatchString(text[:last]) {
		return true
	}
	for _, m := range anySensitiveWord.FindAllStringIndex(text[:last], -1) {
		if SensitiveKey(text[m[0]:m[1]]) {
			return true
		}
	}
	return false
}

// yamlSpans appends what the YAML reading of text finds. Text that holds a
// sensitive key followed by ':' is parsed as a YAML stream (JSON is YAML), and
// every value under a sensitive mapping key is masked whole: a scalar, a
// mapping or a sequence, from where the value starts to where the next node
// after it starts. The parser, not a scanner of ours, decides where a value
// ends, so anchors, tags, comments, block scalars, flow collections and plain
// scalars continued over lines are all its problem (#17086: thirteen review
// rounds each found one more layout a hand scanner missed). A value reached by
// an alias is masked where its anchor defines it too. Text that does not parse
// fails closed: the whole text is one span. That loses the record of output
// that mentions "password:" without being YAML; the alternative is guessing
// where a value we could not read ends, which is what the rounds kept breaking.
func yamlSpans(text string, spans []span) []span {
	if !hasSensitiveColonKey(text) {
		return spans
	}
	found, ok := yamlValueSpans(text)
	if !ok {
		return append(spans, span{0, len(text)})
	}
	return append(spans, found...)
}

// yamlValueSpans parses text and returns the span of every value under a
// sensitive key, or false when text is not YAML or a position cannot be
// placed in it.
func yamlValueSpans(text string) (found []span, ok bool) {
	defer func() {
		if recover() != nil {
			found, ok = nil, false
		}
	}()
	docs, err := yamlDocs(text)
	if err != nil {
		return nil, false
	}
	y := &yamlText{text: text, marked: map[*yaml.Node]bool{}}
	y.lines()
	for _, d := range docs {
		y.collect(d)
	}
	sort.Ints(y.starts)
	for _, d := range docs {
		y.visit(d)
	}
	return y.found, !y.bad
}

// yamlDocs decodes every document of the stream in text.
func yamlDocs(text string) ([]*yaml.Node, error) {
	var docs []*yaml.Node
	dec := yaml.NewDecoder(strings.NewReader(text))
	for {
		var doc yaml.Node
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, err
		}
		docs = append(docs, &doc)
	}
}

// isEmptyNull reports whether n is a value left empty ("password:"), which
// holds nothing and whose position is the next token's.
func isEmptyNull(n *yaml.Node) bool {
	return n.Kind == yaml.ScalarNode && n.Tag == "!!null" && n.Value == ""
}

// isSensitiveMappingKey reports whether n.Content[i] is a key of mapping n
// that names a credential.
func isSensitiveMappingKey(n *yaml.Node, i int) bool {
	if n.Kind != yaml.MappingNode || i%2 != 0 || i+1 >= len(n.Content) {
		return false
	}
	k := n.Content[i]
	name := k.Value
	if k.Kind == yaml.AliasNode && k.Alias != nil {
		name = k.Alias.Value
	}
	return SensitiveKey(name)
}

// yamlText maps the parser's positions (1-based line and column, the column
// in characters) to byte offsets of the text, and collects the spans of the
// values under sensitive keys.
type yamlText struct {
	text string
	// start and end hold each line's first byte and the byte its break starts
	// at. A break is what YAML counts as one: CRLF, CR, LF, NEL, LS, PS.
	start, end []int
	starts     []int // every node's offset, sorted
	marked     map[*yaml.Node]bool
	found      []span
	bad        bool // a position could not be placed: the caller fails closed
}

func (y *yamlText) lines() {
	t := y.text
	y.start = append(y.start, 0)
	for i := 0; i < len(t); {
		r, size := utf8.DecodeRuneInString(t[i:])
		brk := 0
		switch {
		case r == '\r' && i+1 < len(t) && t[i+1] == '\n':
			brk = 2
		case r == '\r' || r == '\n' || r == '\u0085' || r == '\u2028' || r == '\u2029':
			brk = size
		}
		if brk > 0 {
			y.end = append(y.end, i)
			y.start = append(y.start, i+brk)
		}
		i += max(brk, size)
	}
	y.end = append(y.end, len(t))
}

func (y *yamlText) offset(n *yaml.Node) (int, bool) {
	if n.Line < 1 || n.Line > len(y.start) || n.Column < 1 {
		return 0, false
	}
	off := y.start[n.Line-1]
	for c := 1; c < n.Column; c++ {
		if off >= y.end[n.Line-1] {
			return 0, false
		}
		_, size := utf8.DecodeRuneInString(y.text[off:])
		off += size
	}
	return off, true
}

// pos returns n's offset, or -1 for an empty value, which has no position of
// its own. A position outside the text marks y bad.
func (y *yamlText) pos(n *yaml.Node) int {
	if isEmptyNull(n) {
		return -1
	}
	off, ok := y.offset(n)
	if !ok {
		y.bad = true
		return -1
	}
	return off
}

// collect records the offset of n and of every node under it.
func (y *yamlText) collect(n *yaml.Node) {
	if off := y.pos(n); off >= 0 {
		y.starts = append(y.starts, off)
	}
	for _, c := range n.Content {
		y.collect(c)
	}
}

// visit marks the value of every sensitive key under n. A value under a
// sensitive key is masked whole, so visit does not go into it: nested
// sensitive keys would otherwise each walk their subtree again.
func (y *yamlText) visit(n *yaml.Node) {
	for i := 0; i < len(n.Content); i++ {
		if isSensitiveMappingKey(n, i) {
			y.mark(n.Content[i], n.Content[i+1])
			i++
			continue
		}
		y.visit(n.Content[i])
	}
}

// mark records the span of value v under key (nil for an anchor's node
// reached by an alias), and of every anchor an alias in v points at.
func (y *yamlText) mark(key, v *yaml.Node) {
	if y.marked[v] || isEmptyNull(v) {
		return
	}
	y.marked[v] = true
	if sp, ok := y.valueSpan(key, v); ok {
		y.found = append(y.found, sp)
	} else {
		y.bad = true
	}
	y.markAliases(v)
}

func (y *yamlText) markAliases(n *yaml.Node) {
	if n.Kind == yaml.AliasNode && n.Alias != nil {
		y.mark(nil, n.Alias)
	}
	for _, c := range n.Content {
		y.markAliases(c)
	}
}

// lastStart returns the greatest offset of a node in n's subtree, at least last.
func (y *yamlText) lastStart(n *yaml.Node, last int) int {
	last = max(last, y.pos(n))
	for _, c := range n.Content {
		last = y.lastStart(c, last)
	}
	return last
}

// lineOf returns the index of the line holding byte off.
func (y *yamlText) lineOf(off int) int {
	return sort.Search(len(y.start), func(i int) bool { return y.start[i] > off }) - 1
}

// valueSpan returns the span of value v under key. It starts at v, or at the
// end of the key's line when v starts on a later one, so a comment, tag or
// anchor between them goes with it. It ends where the first node after v's
// subtree starts, backed off over blank space and a ',': masking more than v
// (a comment after it, a flow closer) is the safe side.
func (y *yamlText) valueSpan(key, v *yaml.Node) (span, bool) {
	a, ok := y.offset(v)
	if !ok {
		return span{}, false
	}
	if key != nil && v.Line > key.Line {
		a = y.end[key.Line-1]
	}
	b := trimSpaceBack(y.text, a, y.nextStart(y.lastStart(v, a)))
	if b > a && y.text[b-1] == ',' {
		b = trimSpaceBack(y.text, a, b-1)
	}
	return span{a, b}, b > a
}

// nextStart returns where the first node after offset last starts, or the
// end of the text. When that node opens its line, behind only indent and
// block indicators ("- ", "? "), it returns the line's start instead.
func (y *yamlText) nextStart(last int) int {
	i := sort.SearchInts(y.starts, last+1)
	if i == len(y.starts) {
		return len(y.text)
	}
	b := y.starts[i]
	if ls := y.start[y.lineOf(b)]; strings.Trim(y.text[ls:b], " \t-?") == "" {
		return ls
	}
	return b
}

// trimSpaceBack moves b back over blank space, not before a.
func trimSpaceBack(t string, a, b int) int {
	for b > a && strings.IndexByte(" \t\r\n", t[b-1]) >= 0 {
		b--
	}
	return b
}

// quotedEnd returns the index of the quote that closes the string opening at
// text[i], or len(text) when none does. A raw newline does not end it. In a
// double-quoted string a backslash escapes the byte after it; a single-quoted
// string has no escapes, as in the shell.
func quotedEnd(text string, i int) int {
	q := text[i]
	for i++; i < len(text); i++ {
		switch {
		case q == '"' && text[i] == '\\':
			i++
		case text[i] == q:
			return i
		}
	}
	return len(text)
}

// replaceSpans replaces every span with Redacted, merging spans that overlap
// or touch, so a secret that contains a shorter one ("abcdefgh12345678" and
// "abcdefgh") is masked whole rather than left as "[REDACTED]12345678". Each
// merged span counts once.
func replaceSpans(text string, spans []span) (string, int) {
	if len(spans) == 0 {
		return text, 0
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].a < spans[j].a })
	var out strings.Builder
	written, n := 0, 0
	for i := 0; i < len(spans); {
		cur := spans[i]
		for i++; i < len(spans) && spans[i].a <= cur.b; i++ {
			cur.b = max(cur.b, spans[i].b)
		}
		out.WriteString(text[written:cur.a])
		out.WriteString(Redacted)
		written = cur.b
		n++
	}
	out.WriteString(text[written:])
	return out.String(), n
}

// urlUserinfoSpans appends the userinfo spans attestation/redact finds in
// text. That package reads text a word at a time (a word ends at a C0
// control or a space) and rewrites a changed word in place, so each word it
// changes is compared with its rewrite: the bytes between their common
// prefix and common suffix are the span ("https://u:p@h" against
// "https://******@h" is "u:p"; a key it takes with the userinfo,
// "HTTPS_PROXY=u:p@proxy:3128", falls inside the span too).
func urlUserinfoSpans(text string, spans []span) []span {
	if !strings.Contains(text, "@") {
		return spans
	}
	for i := 0; i < len(text); {
		if text[i] <= ' ' {
			i++
			continue
		}
		j := i
		for j < len(text) && text[j] > ' ' {
			j++
		}
		if word := text[i:j]; strings.Contains(word, "@") {
			if sp, ok := changedSpan(word, redact.URLCredentialsInText(word)); ok {
				spans = append(spans, span{i + sp.a, i + sp.b})
			}
		}
		i = j
	}
	return spans
}

// changedSpan returns the bytes of orig between the common prefix and the
// common suffix it shares with rewritten.
func changedSpan(orig, rewritten string) (span, bool) {
	if orig == rewritten {
		return span{}, false
	}
	p := 0
	for p < len(orig) && p < len(rewritten) && orig[p] == rewritten[p] {
		p++
	}
	q := 0
	for q < len(orig)-p && q < len(rewritten)-p && orig[len(orig)-1-q] == rewritten[len(rewritten)-1-q] {
		q++
	}
	if p >= len(orig)-q {
		return span{}, false
	}
	return span{p, len(orig) - q}, true
}

// RedactArgv redacts each element of argv and returns the total. An argv
// element is exactly one value, so the rule for a sensitive key is applied at
// that level as well as to the element as text: an element holding a
// sensitive key and '=' or ':' ("--password=&x", "--build-arg=TOKEN=x") has
// the rest of the element masked, and a sensitive flag that is one element
// ("--password", "--password-stdin") has the whole next element masked,
// whatever it is. A URL's userinfo is also found as attestation/redact reads
// one argv element, a space included ("http://u:my pw@proxy:3128").
func RedactArgv(argv []string, known []string) ([]string, int) {
	out := make([]string, len(argv))
	n := 0
	prev := ""
	for i, a := range argv {
		var c int
		if isSensitiveFlag(prev) {
			out[i], c = Redacted, 1
		} else {
			out[i], c = replaceSpans(a, argSpans(a, known))
		}
		n += c
		prev = a
	}
	return out, n
}

// argSpans returns what every rule finds in one argv element: the text rules,
// the inline value of a sensitive key, and the userinfo URLCredentialsInArg
// finds when its whole-element reading differs from the text reading.
func argSpans(a string, known []string) []span {
	spans := spansIn(a, known)
	if at := inlineValueAt(a); at >= 0 {
		spans = append(spans, span{at, len(a)})
	}
	if whole := redact.URLCredentialsInArg(a); whole != redact.URLCredentialsInText(a) {
		if sp, ok := changedSpan(a, whole); ok {
			spans = append(spans, sp)
		}
	}
	return spans
}

// inlineValueAt returns where the value of the first sensitive key in arg
// begins: the byte after a '=' or ':' whose preceding run of key bytes
// ('-' included, so "--api-key" reads whole) is a sensitive key. It returns
// -1 when there is none or the value is empty.
func inlineValueAt(arg string) int {
	for i := 0; i < len(arg); i++ {
		if arg[i] != '=' && arg[i] != ':' {
			continue
		}
		k := i
		for k > 0 && isKeyByte(arg[k-1]) {
			k--
		}
		if k < i && i+1 < len(arg) && SensitiveKey(arg[k:i]) {
			return i + 1
		}
	}
	return -1
}

func isKeyByte(b byte) bool {
	return b == '_' || b == '-' || b == '.' || '0' <= b && b <= '9' || 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
}

// isSensitiveFlag reports whether s is a flag ("-password", "--api-key")
// with no value in it, whose name is sensitive.
func isSensitiveFlag(s string) bool {
	name, ok := strings.CutPrefix(s, "-")
	name = strings.TrimPrefix(name, "-")
	return ok && name != "" && !strings.ContainsAny(name, "=:") && SensitiveKey(name)
}
