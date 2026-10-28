// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package product

import (
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/registry"
)

// THE ERROR MESSAGE IS A COMMAND THE OPERATOR IS INVITED TO PASTE INTO A SHELL,
// and every path in it comes from the build's own output — which in a supply
// chain tool is exactly the data an attacker may influence.
//
// A directory named `deps'; touch /tmp/pwned; #` closes the single quote that
// was supposed to contain it, and the rest runs as a command. The operator is
// not doing anything careless: they are following the tool's own instruction.
//
// The rule this file enforces is a SWEEP, not a patch for that one string:
// NO directory name, whatever it contains, may reach the suggested command
// unless it is conservatively safe. Unsafe names are still REPORTED — they are
// the diagnostic — but they are shown as quoted data, never as command text.

// hostileDirNames is the adversarial table. Each entry is a directory name a
// build could plausibly produce, deliberately or otherwise.
var hostileDirNames = []string{
	`deps'; touch /tmp/pwned; #`,     // quote break-out, the reported finding
	`a'$(id)'b`,                      // command substitution
	"a`id`b",                         // backtick substitution
	`x"; rm -rf /; echo "`,           // double-quote break-out
	"newline\ninjected",              // a second line in the pasted command
	"carriage\rreturn",               // terminal line-overwrite
	`glob*star`,                      // glob metacharacters change what is excluded
	`brace{a,b}`,                     // brace expansion — the suggestion's own syntax
	`question?mark`,                  //
	`bracket[a-z]`,                   //
	`--looks-like-a-flag`,            // argument injection rather than command injection
	"tab\there",                      //
	`semi;colon`,                     //
	`dollar$var`,                     //
	string([]byte{'n', 'u', 'l', 0}), // NUL
}

// shellMetacharacters are the bytes that must never appear inside the emitted
// command. Listed explicitly so the assertion states the property rather than
// re-deriving it from the implementation.
const shellMetacharacters = "'\"`$;&|<>(){}[]*?!\\\n\r\t\x00"

// excludeGlobFlag is the flag the remediation actually prints, derived the same
// way the message derives it so this harness cannot pin a stale spelling.
//
// That is not hypothetical: every caller below treats "no suggestion line" as an
// ACCEPTABLE outcome, so a matcher that quietly stopped matching would leave the
// adversarial sweep green while asserting nothing at all (#9230).
var excludeGlobFlag = "--" + registry.AttestorFlagName(Name, optExcludeGlob)

// suggestionLine returns the `--attestor-product-exclude-glob '...'` line from
// an error message, or "" when the message offers no command.
func suggestionLine(msg string) string {
	for _, l := range strings.Split(msg, "\n") {
		if strings.Contains(l, excludeGlobFlag) {
			return l
		}
	}
	return ""
}

// TestErrorMessageNeverEmitsAnUnsafePathIntoACommand is the sweep: it quantifies
// over every hostile name, not over the one that was reported.
func TestErrorMessageNeverEmitsAnUnsafePathIntoACommand(t *testing.T) {
	for _, name := range hostileDirNames {
		a := New(WithMaxProducts(1))
		SetProductsForTesting(a, productSet(t, map[string]int{name: 5}))

		msg := limitMessageOf(t, a)
		line := suggestionLine(msg)
		if line == "" {
			// Refusing to offer a command for an unsafe path is a correct
			// outcome — the operator still gets the directory in the report.
			// Assert the message SAYS it withheld the command, so a matcher
			// that silently stopped matching cannot pass this sweep vacuously.
			if !strings.Contains(msg, "no ready-made") {
				t.Errorf("%q: no suggested command and no explanation of why — either the "+
					"suggestion line moved or the message lost its fallback:\n%s", name, msg)
			}
			continue
		}
		// A command WAS offered, so it must contain nothing that a shell would
		// act on beyond the glob we intend.
		payload := line
		payload = strings.TrimPrefix(strings.TrimSpace(payload), excludeGlobFlag)
		for _, r := range shellMetacharacters {
			// The wrapping quotes and the glob's own {,} / ** are ours, so strip
			// the parts we generate before checking what came from the path.
			inner := extractQuoted(payload)
			if inner == "" {
				continue
			}
			if strings.ContainsRune(stripOurGlobSyntax(inner), r) {
				t.Errorf("%q: emitted command carries shell metacharacter %q from an "+
					"untrusted directory name — an operator pasting this executes it.\nline: %s",
					name, string(r), line)
				break
			}
		}
	}
}

// TestUnsafePathIsStillReportedJustNotAsCommandText — refusing to build a
// command must not silently drop the diagnostic. The operator still needs to
// know which directory blew the budget.
func TestUnsafePathIsStillReportedJustNotAsCommandText(t *testing.T) {
	const name = `deps'; touch /tmp/pwned; #`
	a := New(WithMaxProducts(1))
	SetProductsForTesting(a, productSet(t, map[string]int{name: 5}))

	msg := limitMessageOf(t, a)
	if !strings.Contains(msg, "deps") {
		t.Errorf("the offending directory must still appear in the report, or the "+
			"error stops being actionable:\n%s", msg)
	}
	if strings.Contains(suggestionLine(msg), "touch /tmp/pwned") {
		t.Errorf("the payload reached the suggested command:\n%s", msg)
	}
}

// TestSafePathsStillGetACommand — the hardening must not cost the feature. A
// perfectly ordinary directory still produces the copy-pasteable fix.
func TestSafePathsStillGetACommand(t *testing.T) {
	a := New(WithMaxProducts(1))
	SetProductsForTesting(a, productSet(t, map[string]int{"web/node_modules": 5}))

	msg := limitMessageOf(t, a)
	line := suggestionLine(msg)
	if !strings.Contains(line, "web/node_modules/**") {
		t.Errorf("an ordinary path must still get a copy-pasteable command; got: %q", line)
	}
}

// extractQuoted returns the text between the first pair of single quotes.
func extractQuoted(s string) string {
	i := strings.Index(s, "'")
	if i < 0 {
		return ""
	}
	j := strings.LastIndex(s, "'")
	if j <= i {
		return ""
	}
	return s[i+1 : j]
}

// stripOurGlobSyntax removes the characters this package itself puts into the
// suggestion, so the assertion only sees what came from the directory names.
func stripOurGlobSyntax(s string) string {
	r := strings.NewReplacer("**", "", "{", "", "}", "", ",", "", "/", "")
	return r.Replace(s)
}

// limitMessageOf returns the product-limit message whichever way it surfaced:
// the refusal (legacy profile) or the warning (compact). Both are built by
// overLimitMessage, which is what these sweeps are about.
func limitMessageOf(t *testing.T, a *Attestor) string {
	t.Helper()
	if err := a.buildTree(); err != nil {
		return err.Error()
	}
	if msg := a.LimitWarning(); msg != "" {
		return msg
	}
	t.Fatal("over the cap, the attestor must explain itself in a refusal or a warning")
	return ""
}
