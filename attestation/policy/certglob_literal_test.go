// jade:ring local

package policy

import (
	"fmt"
	"testing"
)

// Every character, against what the matcher does with it. A character is
// literal when the pattern a<c>b matches the string a<c>b and no other string
// of a probe set; CertPatternLiteral must say exactly that, in both directions,
// so a metacharacter the grammar gains later is refused by the predicate
// without anyone remembering to add it to a list.
func TestCertPatternLiteralAgreesWithTheMatcherOnEveryCharacter(t *testing.T) {
	probes := []string{"ab", "axb", "axxb", "a b", "a\\b", "a/b", "a,b", "a-b", "a.b", "a@b", "A b"}
	for c := rune(1); c < 0x80; c++ {
		probes = append(probes, "a"+string(c)+"b")
	}
	for c := rune(1); c < 0x80; c++ {
		pattern := "a" + string(c) + "b"
		literalByBehaviour := false
		for _, sep := range []rune{0, '@'} {
			g, err := compileCertGlobSep(pattern, sep)
			if err != nil {
				literalByBehaviour = false
				break
			}
			matches := 0
			self := g.Match(pattern)
			for _, probe := range probes {
				if probe != pattern && g.Match(probe) {
					matches++
				}
			}
			literalByBehaviour = self && matches == 0
			if !literalByBehaviour {
				break
			}
		}
		if got := CertPatternLiteral(pattern); got != literalByBehaviour {
			t.Errorf("%q: CertPatternLiteral=%v but the matcher treats it as literal=%v", pattern, got, literalByBehaviour)
		}
	}
}

// The specific characters the grammar documents are refused, alone and inside
// a longer value, and ordinary values pass.
func TestCertPatternLiteralRefusesEveryGlobCharacter(t *testing.T) {
	for _, c := range []string{"*", "?", "[", "{", "\\", "[!", "[a-z]", "{a,b}", "**"} {
		for _, v := range []string{c, "ci" + c + ".yml", c + "ci.yml", ".github/workflows/ci" + c + "yml"} {
			if CertPatternLiteral(v) {
				t.Errorf("%q was accepted as a literal", v)
			}
		}
	}
	for _, v := range []string{"ci.yml", ".github/workflows/release-1.2_x.yml", "acme/widget", "judge.example", "0b1f6a52-9c53-4f6e-8a35-1f0f6f2f3b11", "gitlab.example.com", "a,b", "a}b", "a]b"} {
		if !CertPatternLiteral(v) {
			t.Errorf("%q was refused as a literal", v)
		}
	}
	if CertPatternLiteral("") {
		t.Error("the empty string is not a literal")
	}
	_ = fmt.Sprint
}
