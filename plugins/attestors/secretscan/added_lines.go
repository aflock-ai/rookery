// Copyright 2026 The Rookery Contributors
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

// This file (added_lines.go) makes a diff scope report only the secrets the
// change ADDS (docs/design/planned/cred-leak-added-lines.md).
package secretscan

import (
	"fmt"
	"io"
	"net/http"
	"slices"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/zricethezav/gitleaks/v8/detect"
)

// LinesAdded is ScanScope.Lines for a diff scan that reported only findings
// no baseline of the same path already carried.
const LinesAdded = "added"

// findingIdentity is what makes two findings the same secret: the rule and the
// keyed fingerprint of the secret's value. Fingerprints are keyed per run, so
// they compare within one Attest, which is all this needs. The line is left
// out on purpose: a secret that moved within a file is still the one the base
// carried.
func findingIdentity(f Finding) string {
	return f.RuleID + "\x00" + f.Fingerprint
}

// countedScan scans content and also returns, per finding identity, how many
// matches the whole read carries: every gitleaks match at every decoding layer
// counted before duplicates collapse (processGitleaksFindings), and never less
// than the number of findings reported with that identity.
func (a *Attestor) countedScan(content []byte, sourceID, path string, detector *detect.Detector) ([]Finding, map[string]int, error) {
	a.occurrenceCounts = map[string]int{}
	findings, err := a.scanBytes(content, sourceID, path, detector, make(map[string]struct{}), 0)
	counts := a.occurrenceCounts
	a.occurrenceCounts = nil
	if err != nil {
		return nil, nil, err
	}
	reported := map[string]int{}
	for _, f := range findings {
		reported[findingIdentity(f)]++
	}
	for id, n := range reported {
		if n > counts[id] {
			counts[id] = n
		}
	}
	return findings, counts, nil
}

// withoutBaselineFindings drops the findings of a secret only when the
// baseline carries that secret, under the same rule, at least as many times as
// the whole read does.
//
// It compares FINDINGS, never lines. Comparing lines let a change reorder old
// lines into a secret no baseline held (a private key assembled from moved PEM
// lines), and made a line-ending conversion look like an added line. And it
// compares COUNTS over the whole read: a change that keeps a token and adds a
// second copy, plain or encoded, adds an exposure the base did not have.
func withoutBaselineFindings(findings []Finding, counts, old map[string]int) []Finding {
	kept := findings[:0]
	for _, f := range findings {
		id := findingIdentity(f)
		if counts[id] > old[id] {
			kept = append(kept, f)
		}
	}
	return kept
}

// diffBaselines is what a diff scan compares the bytes it reads against.
type diffBaselines struct {
	// files maps a working-tree file to the blob its path holds at the base.
	files map[string][]string
	// reader reads and scans baseline blobs, once each.
	reader *baselineReader
}

// baselineBlob is one baseline as this run saw it. findings is nil when the
// blob is not usable.
type baselineBlob struct {
	// findings counts, per finding identity, the copies of that secret.
	findings map[string]int
}

// baselineReader reads the blobs a diff scan compares against, from one `git
// cat-file --batch` started on first use, and scans each one once.
type baselineReader struct {
	ctx      *attestation.AttestationContext
	dir      string
	maxBytes int64
	batch    *catFileBatch
	// cache is keyed by blob id AND path: a custom gitleaks config can match
	// on the path, so one blob can yield different findings under two paths.
	cache map[string]*baselineBlob
}

// load reads and scans oid, once per run. A baseline is usable only when this
// scan could itself have scanned it: one over the size limit or binary was
// never scanned by anyone, so it cannot vouch that a secret is old, and it is
// not used. Not using a baseline only ever reports MORE. An object git cannot
// produce is an error, because a tree this scan trusts named it.
//
// path is the path the baseline held, which a custom gitleaks config may
// match on; every baseline of a path is that path's earlier content.
func (r *baselineReader) load(a *Attestor, oid, path string, detector *detect.Detector) (*baselineBlob, error) {
	cacheKey := oid + "\x00" + path
	if b, ok := r.cache[cacheKey]; ok {
		return b, nil
	}
	if r.batch == nil {
		batch, err := startCatFileBatch(r.ctx, r.dir, nil)
		if err != nil {
			return nil, fmt.Errorf("reading baselines: %w", err)
		}
		r.batch = batch
	}
	content, ok, err := r.batch.blob(oid, r.maxBytes)
	if err != nil {
		// The stream is no longer aligned; nothing more can be read from it.
		r.batch.kill()
		r.batch = nil
		return nil, fmt.Errorf("reading baseline %s: %w", oid, err)
	}
	b := &baselineBlob{}
	if ok && !isBinaryFile(http.DetectContentType(content)) {
		_, counts, err := a.countedScan(content, "baseline:"+oid, path, detector)
		if err != nil {
			return nil, fmt.Errorf("scanning baseline %s: %w", oid, err)
		}
		b.findings = counts
	} else {
		log.Debugf("(attestation/secretscan) baseline %s is binary or over the size limit; not used", oid)
	}
	if r.cache == nil {
		r.cache = map[string]*baselineBlob{}
	}
	r.cache[cacheKey] = b
	return b, nil
}

// compare returns the usable baselines among oids, sorted and without
// duplicates so two reads of one path compare as sets, and how many copies of
// each finding they carry.
func (r *baselineReader) compare(a *Attestor, oids []string, path string, detector *detect.Detector) ([]string, map[string]int, error) {
	var used []string
	old := map[string]int{}
	for _, oid := range oids {
		b, err := r.load(a, oid, path, detector)
		if err != nil {
			return nil, nil, err
		}
		if b.findings == nil {
			continue
		}
		used = append(used, oid)
		for id, n := range b.findings {
			old[id] += n
		}
	}
	slices.Sort(used)
	return slices.Compact(used), old, nil
}

// close reaps the reader's git process, if it started one.
func (r *baselineReader) close() error {
	if r.batch == nil {
		return nil
	}
	return r.batch.close()
}

// blob asks for one blob. ok is false when it is over maxBytes; the bytes are
// discarded so the stream stays aligned.
func (b *catFileBatch) blob(oid string, maxBytes int64) ([]byte, bool, error) {
	if _, err := io.WriteString(b.stdin, oid+"\n"); err != nil {
		return nil, false, fmt.Errorf("git cat-file --batch: requesting %s: %w", oid, err)
	}
	gotOID, kind, size, err := b.headerOf()
	if err != nil {
		return nil, false, err
	}
	if kind != "blob" {
		return nil, false, fmt.Errorf("git cat-file --batch: %s is a %s, not a blob", oid, kind)
	}
	if maxBytes > 0 && size > maxBytes {
		return nil, false, b.discard(size)
	}
	content, err := b.body(gotOID, size)
	if err != nil {
		return nil, false, err
	}
	return content, true, nil
}

// recordBaselines remembers which blobs a subject was compared against, so a
// verifier can recompute exactly what was suppressed.
func (a *Attestor) recordBaselines(key string, oids []string) {
	if len(oids) == 0 {
		return
	}
	if a.baselines == nil {
		a.baselines = map[string][]string{}
	}
	a.baselines[key] = oids
}

// isSubset reports whether every element of sub is in set; both are sorted.
func isSubset(sub, set []string) bool {
	for _, s := range sub {
		if _, found := slices.BinarySearch(set, s); !found {
			return false
		}
	}
	return true
}
