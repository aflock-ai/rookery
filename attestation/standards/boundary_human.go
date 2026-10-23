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

package standards

import (
	"fmt"
	"strings"
)

// boundaryChecks are the launch-boundary checks a credited report passed, in
// order, each labelled from what nodeevidence checks (B1 to B9 are the only
// checks today, docs/architecture/alps2-contract.md). A label names no value
// the report does not carry: no tenant, no uid.
var boundaryChecks = []struct{ id, label string }{
	{"B1", "receipt signed by the registered node key"},
	{"B2", "registration anchored, in date, unrevoked"},
	{"B3", "node key held in an attested TPM"},
	{"B4", "launch profile published and recomputed"},
	{"B5", "launch facts read back by the node"},
	{"B6", "agent, cilock and interpreters measured"},
	{"B7", "collection signed by the receipt's session key"},
	{"B8", "receipt timestamped inside the registration window"},
	{"B9", "dedicated agent uid, coverage stated"},
}

// BoundaryCheck is one launch-boundary check and the label a person reads.
type BoundaryCheck struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// BoundaryChecks are B1 to B9 in order, labelled exactly as `cilock verify`
// prints them, so another surface (the platform's attestation page) shows
// the same words.
func BoundaryChecks() []BoundaryCheck {
	out := make([]BoundaryCheck, 0, len(boundaryChecks))
	for _, c := range boundaryChecks {
		out = append(out, BoundaryCheck{ID: c.id, Label: c.label})
	}
	return out
}

// boundaryNoteFixes are the fix lines a report note names, and the check each
// one fixes. A note whose check did not fail prints nothing.
var boundaryNoteFixes = map[string]struct{ check, fix string }{
	"revocation_unchecked_offline": {
		check: "B2",
		fix: "the registration was read from a file, which carries no revocation state; " +
			"verify without --boundary-receipt and --node-registration so the platform's live registration is read",
	},
}

const boundaryTitle = "ALPS 2 launch boundary"

// boundaryLabelWidth pads every label to one column so the verdicts align.
func boundaryLabelWidth() int {
	w := 0
	for _, c := range boundaryChecks {
		w = max(w, len(c.label))
	}
	return w + 3
}

// writeBoundaryBlock renders the report as a person reads it: every check
// when credited, else only the failures, each reason verbatim. It reads the
// report and nothing else.
func writeBoundaryBlock(b *strings.Builder, indent string, r *BoundaryReport) {
	if r == nil {
		return
	}
	w := boundaryLabelWidth()
	verdict := "not credited"
	if r.Credited {
		verdict = "credited"
	}
	fmt.Fprintf(b, "%s%-*s%s\n", indent, w+6, boundaryTitle, verdict)
	if r.Credited {
		for _, c := range boundaryChecks {
			fmt.Fprintf(b, "%s  %-4s%-*sok\n", indent, c.id, w, c.label)
		}
		return
	}
	fixes := r.noteFixes()
	for i, f := range r.Failed {
		fmt.Fprintf(b, "%s  %s %s\n", indent, f.Check, f.Reason)
		last := i == len(r.Failed)-1 || r.Failed[i+1].Check != f.Check
		if fix, ok := fixes[f.Check]; ok && last {
			fmt.Fprintf(b, "%s  %s fix: %s\n", indent, strings.Repeat(" ", len(f.Check)), fix)
			delete(fixes, f.Check)
		}
	}
}

// noteFixes maps a check to the fix the report's notes name for it.
func (r *BoundaryReport) noteFixes() map[string]string {
	out := map[string]string{}
	for _, n := range r.Notes {
		if nf, ok := boundaryNoteFixes[n]; ok {
			out[nf.check] = nf.fix
		}
	}
	return out
}
