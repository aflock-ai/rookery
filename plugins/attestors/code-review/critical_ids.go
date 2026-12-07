package code_review

import (
	"fmt"
	"regexp"
	"strings"
)

// The ids an approval's resolves names (judge
// docs/design/planned/review-approval-resolves-criticals.md): C1..Cn over the
// critical lines of an agent review's signed findings, in order, one per line.
// judge-reviewed-push v11's rego computes the same list with the same RE2
// expressions (deploy/pushgate/judge-reviewed-push/v11/code-review-resolves.rego);
// testdata/critical-ids.json is the table both are held to.
//
// A line is critical when it is one of the review pipeline's own critical
// lines (at column zero), or, trimmed, a rated finding of severity critical
// in any shape judge's findings parser reads (jade/cmd/review_findings_sarif.go
// reviewFindingLine and reviewFindingPara) or a list item that rates itself
// critical in a shape it cannot read (reviewRatedItem). The last keeps an
// unreadable critical inside the set a person must answer.
var (
	criticalItemRe  = regexp.MustCompile(`(?i)^(?:[-*+]|\d+[.)])\s+(?:\*\*\s*\[?critical\b|\[critical\]|critical\s*[:\x{2014}\x{2013}-])`)
	criticalParaRe  = regexp.MustCompile(`(?i)^(?:\*\*\s*\[?critical\]?\s*(?:\*\*)?\s*[:\x{2014}\x{2013}-]|\[critical\]|critical\s*[\x{2014}\x{2013}]|critical\s+-\s)`)
	criticalRatedRe = regexp.MustCompile(`(?i)^(?:[-*+]|\d+[.)])\s+\W{0,4}critical\b`)
)

// criticalPipelinePrefixes are the lines the review pipeline appends at column
// zero when it declares critical itself.
var criticalPipelinePrefixes = []string{"CODEX_LOCKFILE_GATE_FAILED (", "CODEX_SEVERITY_FORCED_CRITICAL ("}

// CriticalLines is each critical line of findings, trimmed, in order; the
// line at index i has id C<i+1>.
func CriticalLines(findings string) []string {
	var out []string
	for _, raw := range strings.Split(findings, "\n") {
		l := strings.TrimSpace(raw)
		if isPipelineCritical(raw) || criticalItemRe.MatchString(l) || criticalParaRe.MatchString(l) || criticalRatedRe.MatchString(l) {
			out = append(out, l)
		}
	}
	return out
}

func isPipelineCritical(raw string) bool {
	for _, p := range criticalPipelinePrefixes {
		if strings.HasPrefix(raw, p) {
			return true
		}
	}
	return false
}

// CriticalID is the id of the critical line at index i of CriticalLines.
func CriticalID(i int) string { return fmt.Sprintf("C%d", i+1) }
