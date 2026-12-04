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

package cli

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/attestation/policy"
)

// DenialStep is a refused step and the text of every rejection it recorded.
type DenialStep struct {
	Step       string   `json:"step"`
	Rejections []string `json:"rejections"`
}

// DenialExternal is a refused or missing required external and the text of
// each candidate refusal (for a missing one, the not-found error itself).
type DenialExternal struct {
	External string   `json:"external"`
	Refusals []string `json:"refusals"`
}

// denialSteps lists every step with no passed collection, by name, with each
// rejection's text as recorded: no classification, no deduplication.
func denialSteps(steps map[string]policy.StepResult) []DenialStep {
	names := make([]string, 0, len(steps))
	for name, result := range steps {
		if len(result.Passed) == 0 {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	out := make([]DenialStep, 0, len(names))
	for _, name := range names {
		d := DenialStep{Step: name, Rejections: []string{}}
		for _, rc := range steps[name].Rejected {
			if rc.Reason != nil {
				d.Rejections = append(d.Rejections, rc.Reason.Error())
			}
		}
		out = append(out, d)
	}
	return out
}

// denialExternals finds every typed refused or missing required external in
// the verify error, Unwrap() []error included, sorted by name. A rejected
// external's rejections are walked on, so a typed external nested in one (a
// chained VSA's missing upstream) is listed too. Each external is listed once
// per place in the chain (groupExternals).
func denialExternals(err error) []DenialExternal {
	var found []foundExternal
	var walk func(e error, parent string)
	walk = func(e error, parent string) {
		if e == nil {
			return
		}
		var d DenialExternal
		var nested []error
		switch x := e.(type) {
		case policy.ErrExternalAttestationRejected:
			d, nested = rejectedExternal(x), x.Rejections
		case *policy.ErrExternalAttestationRejected:
			d, nested = rejectedExternal(*x), x.Rejections
		case policy.ErrMissingExternalAttestation:
			d = DenialExternal{External: x.Name, Refusals: []string{x.Error()}}
		case *policy.ErrMissingExternalAttestation:
			d = DenialExternal{External: x.Name, Refusals: []string{x.Error()}}
		default:
			if m, ok := e.(interface{ Unwrap() []error }); ok {
				for _, c := range m.Unwrap() {
					walk(c, parent)
				}
				return
			}
			walk(errors.Unwrap(e), parent)
			return
		}
		// Each name is quoted, so no name can span two path components.
		path := parent + strconv.Quote(d.External)
		found = append(found, foundExternal{path: path, d: d})
		for _, r := range nested {
			walk(r, path)
		}
	}
	walk(err, "")
	return groupExternals(found)
}

// foundExternal is one external reached in the verify error, keyed by its
// path of external names from the outermost, so an external of a chained
// policy is not merged with a same-named one of the policy verified.
type foundExternal struct {
	path string
	d    DenialExternal
}

// groupExternals lists each external once per path, with the refusals of
// every candidate that reached it, in order: a nested external two candidates
// both failed on is one external refused, not two.
func groupExternals(found []foundExternal) []DenialExternal {
	var out []DenialExternal
	at := map[string]int{}
	for _, f := range found {
		i, seen := at[f.path]
		if !seen {
			i = len(out)
			at[f.path] = i
			out = append(out, DenialExternal{External: f.d.External, Refusals: []string{}})
		}
		out[i].Refusals = append(out[i].Refusals, f.d.Refusals...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].External < out[j].External })
	return out
}

// denialReport is the human form of a denied verdict's steps and externals.
// reportCommandError prints it under the error's first line in place of the
// rest of the error text. hint is the exported-type hint runVerify appends
// to the error, which neither list carries.
type denialReport struct {
	steps     []DenialStep
	externals []DenialExternal
	hint      string
}

// denialReportText renders r in the JSON's order (steps by name, then
// externals by name) with every recorded string whole and escaped
// (escapeLine): its first line after "- ", the rest indented under it.
// moreText says the error has lines the report stands in for, so the last
// line says where to find them. It is written through writeUntrusted.
func denialReportText(r *denialReport, moreText bool) string {
	var b strings.Builder
	var counts []string
	if n := len(r.steps); n > 0 {
		counts = append(counts, fmt.Sprintf("%d %s", n, plural(n, "step", "steps")))
	}
	if n := len(r.externals); n > 0 {
		counts = append(counts, fmt.Sprintf("%d %s refused", n, plural(n, "external", "externals")))
	}
	fmt.Fprintf(&b, "denied: %s\n", strings.Join(counts, ", "))
	for _, s := range r.steps {
		fmt.Fprintf(&b, "  step %s:\n", escapeLine(escapeControls(s.Step)))
		writeDenialItems(&b, s.Rejections)
	}
	for _, e := range r.externals {
		fmt.Fprintf(&b, "  external %s:\n", escapeLine(escapeControls(e.External)))
		writeDenialItems(&b, e.Refusals)
	}
	if r.hint != "" {
		b.WriteString(escapeLines(r.hint, "\n") + "\n")
	}
	if moreText {
		b.WriteString("  full error text: --log-level debug\n")
	}
	return b.String()
}

// writeUntrusted is the one sink for text built from a policy or evidence
// (the denial report, the rest of a command error), already escaped line by
// line. Under GitHub Actions it is bracketed by ::stop-commands::<token> and
// ::<token>::, the documented way to print untrusted text: the runner runs no
// workflow command in between. The token is random per call, never derived
// from the text, so the text cannot end the bracket early.
func writeUntrusted(w io.Writer, block string) {
	if inGitHubActions() {
		var tok [16]byte
		_, _ = rand.Read(tok[:]) // crypto/rand.Read never fails (Go 1.24+)
		t := hex.EncodeToString(tok[:])
		block = "::stop-commands::" + t + "\n" + block + "::" + t + "::\n"
	}
	// Best effort: stderr is already the failure channel, and a write error
	// here has nowhere left to be reported.
	_, _ = io.WriteString(w, block)
}

func writeDenialItems(b *strings.Builder, items []string) {
	if len(items) == 0 {
		b.WriteString("    - (none recorded)\n")
	}
	// Every line of recorded text starts behind a marker ("- ", then "| " for
	// continuation lines), so once a CI log trims leading whitespace no line
	// begins with text from a policy or evidence: GitHub Actions parses a
	// trimmed line starting "::" as a workflow command (::error::,
	// ::add-mask::, ::stop-commands::).
	//
	// Identical texts are written once with their count (#24940): every
	// candidate refused for the same reason (two envelopes signed by one
	// untrusted key) repeated the whole block and buried the next reason.
	// The JSON lists keep every text.
	count := make(map[string]int, len(items))
	for _, item := range items {
		count[item]++
	}
	for _, item := range items {
		n := count[item]
		if n == 0 {
			continue
		}
		count[item] = 0
		b.WriteString("    - " + escapeLines(item, "\n      | ") + "\n")
		if n > 1 {
			fmt.Fprintf(b, "      | (reported %d times)\n", n)
		}
	}
}

// escapeLines escapes each line of s (escapeLine) and joins the lines with
// sep: a recorded "\n" stays a line break behind sep's indent and marker, so
// text from a policy or evidence cannot start a report line of its own.
func escapeLines(s, sep string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = escapeLine(line)
	}
	return strings.Join(lines, sep)
}

// escapeLine neutralizes one line of untrusted text for a terminal and a CI
// log, on every runner: control characters (escapeControls), the legacy
// "##[" command marker anywhere in the line, and a leading "::" after
// whitespace (a workflow command) are written as visible escapes. Tabs are
// kept: they move no cursor and are trimmed like spaces.
func escapeLine(line string) string {
	parts := strings.Split(line, "\t")
	for i, p := range parts {
		parts[i] = escapeControls(p)
	}
	line = strings.ReplaceAll(strings.Join(parts, "\t"), "##[", `#\x23[`)
	if rest := strings.TrimLeftFunc(line, unicode.IsSpace); strings.HasPrefix(rest, "::") {
		line = line[:len(line)-len(rest)] + `\x3a` + rest[1:]
	}
	return line
}

// mustEscape is a rune that can move the cursor, end a line in a log viewer
// (U+2028, U+2029), or reorder what is displayed (bidi controls).
func mustEscape(r rune) bool {
	return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Bidi_Control, r)
}

// escapeControls writes every mustEscape rune (a carriage return, an escape
// sequence's ESC, a newline in a name, a line separator, a bidi override)
// as \xNN or \uNNNN, so the text cannot move the cursor, start a line or
// change what the operator reads. A byte that is not valid UTF-8 is written
// as \xNN too: a lone 0x9b is CSI to a terminal that takes 8-bit controls.
func escapeControls(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, mustEscape) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !mustEscape(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		i += size
	}
	return b.String()
}

func rejectedExternal(e policy.ErrExternalAttestationRejected) DenialExternal {
	d := DenialExternal{External: e.Name, Refusals: make([]string, 0, len(e.Rejections))}
	for _, r := range e.Rejections {
		if r != nil {
			d.Refusals = append(d.Refusals, r.Error())
		}
	}
	return d
}
