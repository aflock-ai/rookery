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

package options

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// SecretScanReport is the run-summary view of the secretscan attestor's
// findings: rule, location and line only, never the secret.
type SecretScanReport struct {
	Findings []SecretScanFinding `json:"findings"`
}

// SecretScanFinding is one finding as the run summary reports it.
type SecretScanFinding struct {
	RuleID   string `json:"rule_id"`
	Location string `json:"location"`
	Line     int    `json:"line,omitempty"`
}

// MarshalJSON adds the finding count, so a reader need not count the list.
func (r SecretScanReport) MarshalJSON() ([]byte, error) {
	type plain SecretScanReport
	return json.Marshal(struct {
		Count int `json:"count"`
		plain
	}{len(r.Findings), plain(r)})
}

// maxListedFindings caps the human line; the attestation carries every
// finding.
const maxListedFindings = 10

// secretScanAttestor is the secretscan attestor's registered name (cred-leak since #11397).
const secretScanAttestor = "cred-leak"

// secretScanLine is the findings line for every summary mode, without indent
// or newline, or "" when there is nothing to report (#14622). Before it,
// findings were one warning log line, and --summary short dropped that.
func (s *RunSummary) secretScanLine() string {
	if s.SecretScan == nil || len(s.SecretScan.Findings) == 0 {
		return ""
	}
	fs := s.SecretScan.Findings
	noun := "findings"
	if len(fs) == 1 {
		noun = "finding"
	}
	shown := fs[:min(len(fs), maxListedFindings)]
	listed := make([]string, 0, len(shown)+1)
	for _, f := range shown {
		at := findingPlace(f.Location)
		if f.Line > 0 {
			at += ":" + strconv.Itoa(f.Line)
		}
		listed = append(listed, sanitizeForTerminal(f.RuleID)+" at "+sanitizeForTerminal(at))
	}
	if extra := len(fs) - len(shown); extra > 0 {
		listed = append(listed, fmt.Sprintf("+%d more", extra))
	}
	line := fmt.Sprintf("secretscan: %d %s: %s", len(fs), noun, strings.Join(listed, ", "))
	if !s.attestorFailed(secretScanAttestor) {
		line += " (exit code is unchanged; --attestor-cred-leak-fail-on-detection fails the run on findings)"
	}
	return line
}

// findingPlace drops the file: and product: kind from a finding's location,
// leaving the path. An attestation:<name> location keeps its kind, since it
// names no file.
func findingPlace(loc string) string {
	for _, kind := range []string{"file:", "product:"} {
		if rest, ok := strings.CutPrefix(loc, kind); ok {
			return rest
		}
	}
	return loc
}

func (s *RunSummary) attestorFailed(name string) bool {
	for _, a := range s.Attestors {
		if a.Name == name && a.Status == AttestorStatusFailed {
			return true
		}
	}
	return false
}
