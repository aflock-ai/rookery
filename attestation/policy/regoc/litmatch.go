package regoc

import (
	"strings"
	"sync/atomic"
)

// litOff turns the literal specialization off so a test can run OPA's
// regex.match next to it.
var litOff atomic.Bool

// litHits counts regex.match calls the literal matcher answered (tests assert it).
var litHits atomic.Int64

// literalMatch specializes regex.match for the pattern shapes a policy uses to
// name a path component: a plain literal L, ^L, and (^|/)L, where L has no
// regex metacharacter. Each is exactly an unanchored RE2 search, so
// strings.Contains / HasPrefix answer it identically (a literal over
// [A-Za-z0-9_/-] matches the same bytes in either engine). ok is false for any
// other pattern, which goes to OPA's builtin, which also owns every error.
//
// The pattern can be input-controlled (regex.match(input.pat, input.s)), so
// nothing is cached by pattern: the shape test is a scan of the pattern, no
// longer than the pattern. Matching is strings.Contains and HasPrefix, which are
// linear in the input (a hand-rolled scan for "/"+L is quadratic on overlapping
// literals, where RE2 is not).
func literalMatch(pat, s string) (match, ok bool) {
	switch {
	case strings.HasPrefix(pat, "(^|/)") && isLiteral(pat[5:]):
		l := pat[5:]
		return strings.HasPrefix(s, l) || strings.Contains(s, "/"+l), true
	case strings.HasPrefix(pat, "^") && isLiteral(pat[1:]):
		return strings.HasPrefix(s, pat[1:]), true
	case isLiteral(pat):
		return strings.Contains(s, pat), true
	}
	return false, false
}

func isLiteral(l string) bool {
	if l == "" {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '_', c == '-', c == '/':
		default:
			return false
		}
	}
	return true
}
