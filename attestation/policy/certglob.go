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

package policy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/gobwas/glob"
)

// certGlob is the matcher every cert-constraint glob goes through.
//
// gobwas/glob v0.2.3 is kept only to decide which patterns are valid. Its
// matcher is not used, because on this constraint language it:
//
//   - matched the EMPTY string for patterns that reduce to one-rune matchers
//     ("?", "[!a]", "{a,?}"), so a constraint meant as "exactly one
//     character" accepted a certificate whose field was absent;
//   - let a literal prefix and suffix overlap ("a*a", "{a}*a" and "[a]*a"
//     all matched "a", and "{?,aa}..*" matched "..a..");
//   - counted '?' in bytes in some positions ("?b" refused "ßb", and
//     "ßς?😀" refused itself);
//   - panicked on some brace patterns.
//
// Instead the pattern is translated into an anchored RE2 regular expression,
// which matches runes, never backtracks, and runs in time linear in the value
// for a fixed pattern. On literals, '*' and '?' it is the cilock-policy Lean
// model's globMatch (formal/cilock-policy Trust.lean); see the differential
// tests in certglob_test.go.
//
// Separately, a pattern other than the explicit AllowAllConstraint ("*")
// never matches an empty value, even one that could match it in glob terms
// ("{,a}"): an absent certificate field must not satisfy a constraint that
// names something. That is the fail-open shape
// RejectEmptyConstraintEmptyField exists to prevent.
type certGlob struct {
	re         *regexp.Regexp
	allowEmpty bool
}

func (g certGlob) Match(s string) bool {
	if s == "" {
		return g.allowEmpty
	}
	return g.re.MatchString(s)
}

// compileCertGlob compiles a cert-constraint glob pattern. Callers pass the
// pattern already normalized (case-folded) where their path requires it. A
// pattern gobwas refuses is refused here too, so the set of accepted
// constraints is unchanged.
func compileCertGlob(pattern string) (glob.Glob, error) {
	return compileCertGlobSep(pattern, 0)
}

// compileCertGlobSep is compileCertGlob with a separator rune (0 for none)
// that '*' and '?' do not match and '**' does; see globToRegexp. URI globs
// that contain '@' compile with '@' so a ref pin stays a ref pin.
func compileCertGlobSep(pattern string, sep rune) (glob.Glob, error) {
	if _, err := glob.Compile(pattern); err != nil {
		return nil, err
	}
	expr, err := globToRegexp(pattern, sep)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("glob %q: %w", pattern, err)
	}
	return certGlob{re: re, allowEmpty: pattern == AllowAllConstraint}, nil
}

// globToRegexp translates the gobwas glob grammar into RE2 syntax. With sep
// 0 (no separator, as cert constraints compile):
//
//   - and **      any run of runes, including none
//     ?              exactly one rune
//     \c             the rune c, literally
//     [abc] [!abc]   one rune in / not in the listed runes (escapes allowed)
//     [a-z] [!a-z]   one rune in / not in the range (one range per class)
//     {x,y,...}      any one alternative; alternatives nest
//
// With a separator (allowedUntracked passes '/'), '*' and '?' do not match
// it, and a run of two or more '*' matches any run of runes. Classes are
// unchanged: gobwas does not apply the separator to them, so "[!a]" matches
// '/'.
//
// Outside an alternation ',' and '}' are literal, and ']' is always literal
// outside a class, as in gobwas's lexer. The translator refuses anything it
// does not recognise; callers only pass patterns gobwas accepted.
func globToRegexp(pattern string, sep rune) (string, error) {
	t := globTranslator{p: []rune(pattern), sep: sep}
	t.b.WriteString(`\A(?s:`)
	for t.i = 0; t.i < len(t.p); t.i++ {
		if err := t.step(); err != nil {
			return "", fmt.Errorf("glob %q: %w", pattern, err)
		}
	}
	if t.depth != 0 {
		return "", fmt.Errorf("glob %q: unclosed alternation", pattern)
	}
	t.b.WriteString(`)\z`)
	return t.b.String(), nil
}

// globTranslator holds globToRegexp's position, output and alternation depth.
type globTranslator struct {
	p     []rune
	i     int
	depth int
	sep   rune // 0: none
	b     strings.Builder
}

// step translates the element that starts at p[i], leaving i on its last rune.
func (t *globTranslator) step() error {
	switch r := t.p[t.i]; r {
	case '*':
		run := t.i
		for t.i+1 < len(t.p) && t.p[t.i+1] == '*' {
			t.i++
		}
		if t.sep == 0 || t.i > run {
			t.b.WriteString(`.*`)
		} else {
			t.b.WriteString(`[^` + regexp.QuoteMeta(string(t.sep)) + `]*`)
		}
	case '?':
		if t.sep == 0 {
			t.b.WriteString(`.`)
		} else {
			t.b.WriteString(`[^` + regexp.QuoteMeta(string(t.sep)) + `]`)
		}
	case '\\':
		if t.i+1 < len(t.p) {
			t.i++
			writeLiteral(&t.b, t.p[t.i])
		}
	case '[':
		end, class, err := globClass(t.p, t.i)
		if err != nil {
			return err
		}
		t.b.WriteString(class)
		t.i = end
	default:
		t.alternation(r)
	}
	return nil
}

// alternation handles '{', ',' and '}' (literal outside braces) and literals.
func (t *globTranslator) alternation(r rune) {
	switch {
	case r == '{':
		t.depth++
		t.b.WriteString(`(?:`)
	case r == ',' && t.depth > 0:
		t.b.WriteString(`|`)
	case r == '}' && t.depth > 0:
		t.depth--
		t.b.WriteString(`)`)
	default:
		writeLiteral(&t.b, r)
	}
}

// globClass translates the class that opens at p[open] and returns the index
// of its closing ']'.
func globClass(p []rune, open int) (int, string, error) {
	i := open + 1
	negate := false
	if i < len(p) && p[i] == '!' {
		negate = true
		i++
	}
	var items strings.Builder
	switch {
	case i+2 < len(p) && p[i+1] == '-':
		// A range is exactly lo-hi, read raw (no escapes), then ']'. An
		// inverted range fails regexp.Compile, so it is refused.
		fmt.Fprintf(&items, `\x{%x}-\x{%x}`, p[i], p[i+2])
		i += 3
	default:
		for i < len(p) && p[i] != ']' {
			if p[i] == '\\' {
				i++
				if i >= len(p) {
					break
				}
			}
			fmt.Fprintf(&items, `\x{%x}`, p[i])
			i++
		}
	}
	if i >= len(p) || p[i] != ']' {
		return 0, "", fmt.Errorf("unclosed character class")
	}
	switch {
	case items.Len() == 0 && negate:
		return i, `.`, nil // "[!]" excludes nothing: any one rune
	case items.Len() == 0:
		return i, `[^\x00-\x{10FFFF}]`, nil // "[]" admits no rune
	case negate:
		return i, `[^` + items.String() + `]`, nil
	default:
		return i, `[` + items.String() + `]`, nil
	}
}

func writeLiteral(b *strings.Builder, r rune) {
	b.WriteString(regexp.QuoteMeta(string(r)))
}

// CertPatternLiteral reports whether s, written into a certificate-constraint
// pattern, matches exactly s and nothing else. It is the one place that
// answers "is this value safe to interpolate into a pattern": a value is
// literal when the pattern translator emits nothing but the escaped literal
// for it, so it is derived from the matcher and cannot drift from it. A
// character the grammar gives a meaning (* ? [ ] { } and the \ escape, today)
// makes the pattern something other than s, so any code that builds a pattern
// from a repository, a file name, a trust domain or an id refuses such a value
// instead of widening who may sign. The empty string is not a literal.
func CertPatternLiteral(s string) bool {
	if s == "" {
		return false
	}
	if _, err := glob.Compile(s); err != nil {
		return false
	}
	for _, sep := range []rune{0, '@'} {
		got, err := globToRegexp(s, sep)
		if err != nil {
			return false
		}
		var want strings.Builder
		want.WriteString(`\A(?s:`)
		for _, r := range s {
			writeLiteral(&want, r)
		}
		want.WriteString(`)\z`)
		if got != want.String() {
			return false
		}
	}
	return true
}
