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
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
)

// A build chooses its file names, and a name is signed as it is: in statement
// subjects (every attestor's), and in the product and material predicates,
// whose Merkle roots bind the path. A name cannot be scrubbed, so a run whose
// names hold a credential signs nothing at all (#25645,
// docs/design/planned/cred-leak-credential-in-a-file-name.md, option A).

var _ attestation.SigningGuard = &Attestor{}

// maxNamedRefusals bounds how many names a refusal lists.
const maxNamedRefusals = 10

// CheckBeforeSigning refuses the run when a subject name of any completed
// attestor, or any product or material path, holds what this attestor's
// detector (its rules, allowlist and sensitive environment values) matches.
// It runs whatever failOnDetection says: a finding in a file's bytes is
// recorded and gated by policy, but a finding in a file's name would be
// published by the evidence that records it. The refusal names each hit by
// its kind and its place in sorted order, never by the name.
func (a *Attestor) CheckBeforeSigning() error {
	ctx := a.ctx
	if ctx == nil {
		return nil // Attest never ran, so this attestor recorded nothing
	}
	hits, err := a.credentialNames(ctx)
	if err != nil {
		return fmt.Errorf("could not check the run's names for credentials: %w", err)
	}
	if len(hits) == 0 {
		return nil
	}
	shown := hits
	if len(shown) > maxNamedRefusals {
		shown = append(slices.Clone(shown[:maxNamedRefusals]), fmt.Sprintf("%d more", len(hits)-maxNamedRefusals))
	}
	return fmt.Errorf("%d name(s) this run would sign hold a credential (%s); rename them, or allowlist the match in the %s configuration if it is not a secret",
		len(hits), strings.Join(shown, "; "), Name)
}

// credentialNames lists every name the run would sign that holds a
// credential, as "<kind> <n> of <m>" in sorted order.
func (a *Attestor) credentialNames(ctx *attestation.AttestationContext) ([]string, error) {
	if a.detector == nil {
		detector, err := a.initGitleaksDetector()
		if err != nil {
			return nil, err
		}
		a.detector = detector
	}
	a.resetFingerprintKey() // a finding's fingerprint is computed and dropped
	defer a.clearFingerprintKey()
	// A run can sign tens of thousands of names; read the environment once.
	a.envValues = a.envValueCandidates(a.getSensitiveEnvVarsList())
	defer func() { a.envValues = nil }()

	var hits []string
	check := func(kind string, names []string) {
		slices.Sort(names)
		for i, name := range names {
			if a.nameHoldsCredential(name) {
				hits = append(hits, fmt.Sprintf("%s %d of %d", kind, i+1, len(names)))
			}
		}
	}

	check("product", keysOf(ctx.Products()))
	check("material", keysOf(ctx.Materials()))
	for _, completed := range ctx.CompletedAttestors() {
		subjecter, ok := completed.Attestor.(attestation.Subjecter)
		if !ok {
			continue
		}
		check(completed.Attestor.Name()+" subject", keysOf(subjecter.Subjects()))
	}
	return hits, nil
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// nameHoldsCredential reports whether a name, or any part of it a rule could
// be anchored to, holds a credential. A subject or log key carries a kind
// prefix ("file:", "product:", "commit:<sha>:") and a path carries
// directories, so an operator rule anchored at the start of a file name
// (^buildkey_) matches none of the whole: each text after a ':' and each
// segment between ':', '/' and '\' is scanned too. The guard and the log both
// ask this, so the log never prints a name the guard refuses.
func (a *Attestor) nameHoldsCredential(name string) bool {
	for _, part := range nameParts(name) {
		if a.textHoldsCredential(part) {
			return true
		}
	}
	return false
}

// nameParts is name, each suffix after a ':', and each non-empty segment
// between ':', '/' and '\', without repeats.
func nameParts(name string) []string {
	parts := []string{name}
	seen := map[string]bool{name: true}
	add := func(p string) {
		if p != "" && !seen[p] {
			seen[p] = true
			parts = append(parts, p)
		}
	}
	for i := range len(name) {
		if name[i] == ':' {
			add(name[i+1:])
		}
	}
	for _, seg := range strings.FieldsFunc(name, func(r rune) bool { return r == ':' || r == '/' || r == '\\' }) {
		add(seg)
	}
	return parts
}

// textHoldsCredential scans one text with the run's detector. No file path is
// given, so a rule that matches only on a path (pkcs12-file) does not fire:
// the question is whether the characters are a credential. A scan that fails
// counts as a hit.
func (a *Attestor) textHoldsCredential(name string) bool {
	if name == "" || a.detector == nil {
		return false
	}
	if hit, ok := a.nameHits[name]; ok {
		return hit
	}
	findings, err := a.scanBytes([]byte(name), "name", "", a.detector, map[string]struct{}{}, 0)
	hit := err != nil || len(findings) > 0
	if a.nameHits == nil {
		a.nameHits = map[string]bool{}
	}
	a.nameHits[name] = hit
	return hit
}

// withheld follows a read's location in the log when its name holds a
// credential.
const withheld = " (name withheld: it holds a credential)"

// logName is what this attestor's log prints for a read: its key or path, or,
// when that holds a credential, the read's location ("<kind>:<n>",
// location.go), so the log does not publish what the run refuses to sign.
func (a *Attestor) logName(key string) string {
	if !a.nameHoldsCredential(key) {
		return key
	}
	if loc, ok := a.locations()[key]; ok {
		return loc + withheld
	}
	return "a read" + withheld
}

// productScanError is a failed product read as the run reports it. A read
// error names the file (os.PathError), so when the name holds a credential
// only the location is kept.
func (a *Attestor) productScanError(path string, err error) error {
	key := "product:" + path
	if name := a.logName(key); name != key {
		log.Debugf("(attestation/secretscan) error scanning %s", name)
		return fmt.Errorf("scanning %s: the read failed", name)
	}
	log.Debugf("(attestation/secretscan) error scanning file %s: %s", path, err)
	return fmt.Errorf("scanning product %s: %w", path, err)
}
