// Copyright 2025 The Witness Contributors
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

package secretscan

import (
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/zricethezav/gitleaks/v8/report"
)

// processGitleaksFindings converts Gitleaks findings to secure Finding objects
// with the following enhancements:
//  1. Filters out allowlisted matches when using manual allowlist
//  2. Deduplicates findings across different layers of scanning
//  3. Securely hashes secrets instead of storing them directly
//  4. Tracks encoding information for multi-layer encoded secrets
func (a *Attestor) processGitleaksFindings(
	gitleaksFindings []report.Finding,
	filePath string,
	isApproximate bool,
	processedInThisScan map[string]struct{}) []Finding {

	findings := []Finding{}

	// Only apply manual allowlist if no custom config path is provided
	applyManualAllowlist := a.configPath == "" && a.allowList != nil

	for _, gf := range gitleaksFindings {
		// Skip allowlisted matches when using manual allowlist
		if applyManualAllowlist && isMatchAllowlisted(gf.Match, a.allowList) {
			log.Debugf("(attestation/secretscan) allowlisted finding: %s in %s", gf.RuleID, filePath)
			continue
		}

		// Every match counts, at every decoding layer, BEFORE duplicates are
		// collapsed: a diff scan compares how many copies of a secret a read
		// carries with the base's (added_lines.go, countedScan).
		if a.occurrenceCounts != nil {
			a.occurrenceCounts[strings.ToLower(gf.RuleID)+"\x00"+a.fingerprint(gf.Secret)]++
		}

		// Deduplicate findings across scan layers using a composite key. The key
		// holds the plaintext secret, so it stays in memory and is never logged:
		// CI logs are kept and read widely (#14387).
		if processedInThisScan != nil {
			findingKey := fmt.Sprintf("%s:%s", filePath, gf.Secret)
			if _, exists := processedInThisScan[findingKey]; exists {
				log.Debugf("(attestation/secretscan) skipping duplicate %s finding in %s", gf.RuleID, filePath)
				continue
			}
			processedInThisScan[findingKey] = struct{}{}
		}

		findings = append(findings, a.createSecureFinding(gf, filePath, nil, isApproximate))
	}

	if len(findings) > 0 {
		allowlistSource := "using allowlist from " + a.configPath
		if a.configPath == "" {
			allowlistSource = fmt.Sprintf("manual allowlist applied: %t", applyManualAllowlist)
		}

		log.Debugf("(attestation/secretscan) returning %d findings after filtering (%s) for: %s",
			len(findings), allowlistSource, filePath)
	}

	return findings
}

// createSecureFinding converts a Gitleaks finding to a Finding that carries no
// byte of the secret: only where it was, which rule matched, and the run's
// keyed fingerprint of it. gf.Match and gf.Entropy are deliberately dropped.
func (a *Attestor) createSecureFinding(
	gf report.Finding,
	filePath string,
	encodingPath []string,
	isApproximate bool) Finding {

	// Create a deep copy of the encoding path to prevent shared references
	var encodingPathCopy []string
	if encodingPath != nil {
		encodingPathCopy = make([]string, len(encodingPath))
		copy(encodingPathCopy, encodingPath)
	}

	return Finding{
		RuleID:      strings.ToLower(gf.RuleID), // Normalize rule IDs to lowercase
		Description: gf.Description,
		Location:    filePath, // Will be updated later with proper identifier
		// gitleaks counts from 0 for a fragment with no StartLine, and
		// scanner.go never sets one; Line is 1-based, as envscan records it.
		Line:                gf.StartLine + 1,
		Fingerprint:         a.fingerprint(gf.Secret),
		EncodingPath:        encodingPathCopy,
		LocationApproximate: isApproximate,
	}
}

// setAttestationLocation updates the location field for findings from attestations
// Format: "attestation:<attestor-name>"
func (a *Attestor) setAttestationLocation(findings []Finding, attestorName string) {
	for i := range findings {
		findings[i].Location = fmt.Sprintf("attestation:%s", attestorName)
		findings[i].source = findings[i].Location
	}
}

// setReadLocation marks findings as read under a subject key. Their location
// is cleared of the first-pass file path here and set from the bytes read by
// locate (location.go) once the whole scan is done; only this process sees
// the key.
func setReadLocation(findings []Finding, key string) {
	for i := range findings {
		findings[i].Location = ""
		findings[i].source = key
	}
}
