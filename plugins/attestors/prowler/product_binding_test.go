// jade:ring local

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

package prowler

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
)

// The report is read once and only those bytes are checked against the
// digest the product attestor recorded (attestation.ReadVerifiedProduct).
// A report rewritten after it was recorded is not signed under that digest.
func TestAttest_RefusesProductRewrittenAfterRecording(t *testing.T) {
	src, err := os.ReadFile("testdata/prowler-v4-ocsf.json")
	if err != nil {
		t.Fatal(err)
	}
	ctx := producttest.Context(t, "application/json", map[string][]byte{"prowler-report.json": src})

	unchanged := New()
	if err := unchanged.Attest(ctx); err != nil {
		t.Fatalf("the recorded report must attest: %v", err)
	}
	if got := unchanged.Summary.ReportFile; got != "prowler-report.json" {
		t.Fatalf("report file = %q, want prowler-report.json", got)
	}

	// Trailing whitespace keeps the report valid, so only the digest
	// binding can refuse it.
	if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "prowler-report.json"), append(src, '\n', ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	rewritten := New()
	if err := rewritten.Attest(ctx); err == nil {
		t.Fatal("a report rewritten after the product attestor recorded it was attested")
	}
	if got := rewritten.Summary.ReportFile; got != "" {
		t.Fatalf("rewritten report recorded as %q", got)
	}
}
