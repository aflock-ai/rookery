// Copyright 2024 The Witness Contributors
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

package redact

import (
	"regexp"
	"slices"
	"strings"
)

// authorizationHeader finds an HTTP credential header as curl -v, git's
// http.extraheader and a -H argument print it: `Authorization: Basic dXNl...`,
// `authorization=bearer abc`, a quoted JSON `"Authorization": "Bearer abc"`.
// Group 1 is everything up to the token, kept; group 2 is the token.
// The scheme is required, so prose that names the header is left alone.
// Go's regexp is RE2: matching is linear in the input, there is no
// backtracking to attack.
var authorizationHeader = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?(?:basic|bearer|token)\s+)([^\s"'<>]+)`)

// authorizationDigest is the Digest scheme, whose credential is a list of
// parameters (username="u", response="..."). digestSecretParam picks out the
// ones that identify the caller or prove the password (group 2 is the value);
// realm, nonce, uri and algorithm are the server's and stay. These four are
// always quoted (RFC 7616), so only a quoted value is taken and a neighbouring
// log field such as `response=503` is left alone. Only the parameter values
// go, so a Digest header inside a JSON log line leaves its neighbours intact.
var authorizationDigest = regexp.MustCompile(`(?i)authorization["']?\s*[:=]\s*["']?digest\s+[^\r\n]+`)
var digestSecretParam = regexp.MustCompile(`(?i)\b(username\*?|response|cnonce|opaque)=(\\"[^"\\]*\\"|"[^"]*")`)

// jwtShape is a compact JWS: two base64url JSON segments ("eyJ" is `{"`)
// and a signature segment that may be empty.
var jwtShape = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`)

// CredentialShapes replaces credentials that are recognisable by their
// shape wherever they appear in text, whatever variable they came from: the
// token of an Authorization header (Basic, Bearer, Token, Digest) and a JWT.
// A Basic header is base64 of "user:password", which no value-for-value scrub
// of the password can find. Both checks are skipped by a cheap substring test
// first, so output that holds neither costs one pass.
func CredentialShapes(s string) string {
	return ReplaceSpans(s, CredentialShapeSpans(s))
}

// CredentialShapeSpans is where CredentialShapes finds its credentials: the
// byte ranges of s that it would replace with Marker.
func CredentialShapeSpans(s string) []Span {
	if len(s) < 16 {
		return nil
	}
	var spans []Span
	if strings.Contains(s, "eyJ") {
		for _, m := range jwtShape.FindAllStringIndex(s, -1) {
			spans = append(spans, Span{m[0], m[1]})
		}
	}
	if containsFold(s, "authorization") {
		for _, m := range authorizationHeader.FindAllStringSubmatchIndex(s, -1) {
			spans = append(spans, Span{m[4], m[5]})
		}
		for _, h := range authorizationDigest.FindAllStringIndex(s, -1) {
			for _, m := range digestSecretParam.FindAllStringSubmatchIndex(s[h[0]:h[1]], -1) {
				spans = append(spans, Span{h[0] + m[4], h[0] + m[5]})
			}
		}
	}
	return spans
}

// Span is a half-open byte range [Start, End) of a string.
type Span struct{ Start, End int }

// MergeSpans sorts spans and joins those that overlap or touch.
func MergeSpans(spans []Span) []Span {
	if len(spans) < 2 {
		return spans
	}
	sorted := append([]Span(nil), spans...)
	slices.SortFunc(sorted, func(a, b Span) int { return a.Start - b.Start })
	out := sorted[:1]
	for _, sp := range sorted[1:] {
		last := &out[len(out)-1]
		if sp.Start <= last.End {
			last.End = max(last.End, sp.End)
			continue
		}
		out = append(out, sp)
	}
	return out
}

// ReplaceSpans replaces each span of s with Marker. The spans may overlap.
func ReplaceSpans(s string, spans []Span) string {
	if len(spans) == 0 {
		return s
	}
	var out strings.Builder
	pos := 0
	for _, sp := range MergeSpans(spans) {
		out.WriteString(s[pos:sp.Start])
		out.WriteString(Marker)
		pos = sp.End
	}
	out.WriteString(s[pos:])
	return out.String()
}

// containsFold reports whether s holds the lower-case ASCII word w in any
// case, without allocating a lower-cased copy of s.
func containsFold(s, w string) bool {
	first := w[0]
	upper := first - 'a' + 'A'
	for i := 0; i+len(w) <= len(s); i++ {
		if c := s[i]; c != first && c != upper {
			continue
		}
		if strings.EqualFold(s[i:i+len(w)], w) {
			return true
		}
	}
	return false
}

// SecretKeyedValue masks the value of a "key=value" word whose key names a
// secret ("-Dgpg.passphrase=x", "--client-secret=x", "NPM_TOKEN=x"). The key
// is kept, so the record still says which property was set. Only an
// assignment key counts (IsAssignmentKey): in "token:c2VjcmV0MQ==@proxy" the
// first '=' is base64 padding inside a password. Callers run the URL scrub
// first for the same reason. A boolean value is not a secret.
// isSecret decides by name; nil masks nothing.
func SecretKeyedValue(arg string, isSecret func(key string) bool) string {
	key, value, ok := strings.Cut(arg, "=")
	if !ok || value == "" || value == Marker || value == "[REDACTED]" || !IsAssignmentKey(key) {
		return arg
	}
	if isSecret == nil || !isSecret(key) || strings.EqualFold(value, "true") || strings.EqualFold(value, "false") {
		return arg
	}
	return key + "=" + Marker
}

// SecretKeyedWords is SecretKeyedValue over every whitespace-separated word of
// a value that is a command line in miniature: MAVEN_OPTS, JAVA_TOOL_OPTIONS,
// GRADLE_OPTS ("-Dhttp.proxyPassword=x -Dsonar.token=y"). A secret flag with
// its value in the next word ("--password hunter2") loses that word. A quoted
// run is one word, spaces included; a masked quoted value takes its quotes
// with it, a quoted argument keeps both of its own. Whitespace between words is kept as written.
func SecretKeyedWords(value string, isSecret func(key string) bool) string {
	if !strings.Contains(value, "=") && !strings.Contains(value, "-") {
		return value
	}
	var out strings.Builder
	maskNext, changed := false, false
	unclosed := map[byte]bool{}
	for i := 0; i < len(value); {
		j := wordEnd(value, i, unclosed)
		if j > i {
			word := value[i:j]
			var masked string
			masked, maskNext = maskWord(word, maskNext, isSecret)
			changed = changed || masked != word
			out.WriteString(masked)
		}
		k := j
		for k < len(value) && isWordSpace(value[k]) {
			k++
		}
		out.WriteString(value[j:k])
		i = k
	}
	if !changed {
		return value
	}
	return out.String()
}

// wordEnd is the end of the word that starts at i. unclosed[q] is set once no q
// is left in value, so a quote is looked up at most once and the scan stays
// linear.
func wordEnd(value string, i int, unclosed map[byte]bool) int {
	j := i
	for j < len(value) && !isWordSpace(value[j]) {
		if value[j] == '\\' && j+1 < len(value) {
			j += 2 // an escaped byte never opens or closes a quote
			continue
		}
		if q := value[j]; (q == '"' || q == '\'') && !unclosed[q] {
			// A quoted run is one word, spaces included
			// (-Dgpg.passphrase="two words").
			if end := closingQuote(value[j+1:], q); end >= 0 {
				j += end + 2
				continue
			}
			unclosed[q] = true
		}
		j++
	}
	return j
}

// maskWord masks one word, and says whether the next word is the value of a
// secret flag.
func maskWord(word string, maskNext bool, isSecret func(key string) bool) (string, bool) {
	if maskNext && !strings.HasPrefix(word, "-") {
		return Marker, false
	}
	bare := strings.TrimLeft(word, `"'`)
	lead := word[:len(word)-len(bare)]
	closed := lead != "" && strings.HasSuffix(bare, lead[:1])
	if closed {
		bare = bare[:len(bare)-1] // the quote that closes the word
	}
	if r := SecretKeyedValue(bare, isSecret); r != bare {
		if closed {
			r += lead[:1] // a quoted argument keeps both of its quotes
		}
		return lead + r, false
	}
	secretFlag := strings.HasPrefix(bare, "-") && !strings.Contains(bare, "=") &&
		IsAssignmentKey(bare) && isSecret != nil && isSecret(bare)
	return word, secretFlag
}

// closingQuote is the index of the first q in s that a backslash does not
// escape, or -1.
func closingQuote(s string, q byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case q:
			return i
		}
	}
	return -1
}

func isWordSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// IsAssignmentKey reports whether key is a variable, property or flag name:
// up to two leading '-', then [A-Za-z_][A-Za-z0-9_.-]*. "-Dgpg.passphrase",
// "--client-secret" and "NPM_TOKEN" are; "token:c2Vj", a URL and a script
// are not.
func IsAssignmentKey(key string) bool {
	name := strings.TrimPrefix(strings.TrimPrefix(key, "-"), "-")
	if name == "" || !isNameStart(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		if !isNameByte(name[i]) {
			return false
		}
	}
	return true
}

func isNameStart(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

func isNameByte(b byte) bool {
	return isNameStart(b) || b == '.' || b == '-' || b >= '0' && b <= '9'
}
