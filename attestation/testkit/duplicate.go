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

package testkit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
)

// WithDuplicateProduct makes a product-mode replay inject a second product
// with the fixture's input bytes plus a newline, under another name. An
// attestor that ranges over the products map and keeps the first valid
// candidate then signs a different report name run to run (#13101).
func WithDuplicateProduct() RunOption {
	return func(c *runConfig) { c.duplicate = true }
}

// duplicateProduct writes base inside dir again as "copy-"+base with one
// trailing newline added, and returns that working-dir-relative name and its
// digest. The newline leaves a JSON, XML, NDJSON or tar input just as valid
// but gives the copy its own digest, so which candidate was signed shows in
// the predicate even where a fixture redacts the report's file name.
func duplicateProduct(t *testing.T, dir, base string, hashes []cryptoutil.DigestValue) (string, cryptoutil.DigestSet) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, base)) //nolint:gosec // G304: the input testkit just materialized
	if err != nil {
		t.Fatalf("testkit: read input to duplicate: %v", err)
	}
	dup := "copy-" + base
	raw = append(raw, '\n')
	if err := os.WriteFile(filepath.Join(dir, dup), raw, 0o600); err != nil {
		t.Fatalf("testkit: write duplicate input: %v", err)
	}
	ds, err := cryptoutil.CalculateDigestSetFromBytes(raw, hashes)
	if err != nil {
		t.Fatalf("testkit: digest duplicate input: %v", err)
	}
	return dup, ds
}

// AssertOneOutcomeWithTwoCandidates replays a product-mode fixture runs times
// with a second candidate (WithDuplicateProduct) and fails unless every run
// had the same outcome: all refused, or all succeeded with the same predicate
// and subjects. A mix, or a predicate that changes between runs, is an
// attestor whose choice depends on Go's map iteration order.
func AssertOneOutcomeWithTwoCandidates(t *testing.T, fx *Fixture, runs int, opts ...RunOption) {
	t.Helper()
	opts = append(slices.Clone(opts), WithDuplicateProduct())
	var first string
	for i := range runs {
		r := RunAttestorWithFixture(t, fx, opts...)
		got := "refused"
		if r.RunErr == nil {
			c, err := canonicalize(r.Predicate, fx.Expect.Redact)
			if err != nil {
				t.Fatalf("canonicalize %q: %v", fx.Attestor, err)
			}
			keys := make([]string, 0, len(r.Subjects))
			for k := range r.Subjects {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			got = string(c) + "\nsubjects: " + strings.Join(keys, ", ")
		}
		if i == 0 {
			first = got
			continue
		}
		if got != first {
			t.Errorf("attestor %q picks between two candidates by map order: run %d differs from run 1\n--- run 1 ---\n%s\n--- run %d ---\n%s",
				fx.Attestor, i+1, truncForDiff([]byte(first)), i+1, truncForDiff([]byte(got)))
			return
		}
	}
}
