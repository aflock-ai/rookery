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

package oscap

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
)

// TestAttest_ReadsProductsFromWorkingDir (#13101): product keys are relative to
// the working directory and cilock never chdirs into --workingdir, so the
// attestor must join ctx.WorkingDir() rather than open the bare key against
// the process cwd.
func TestAttest_ReadsProductsFromWorkingDir(t *testing.T) {
	body, err := os.ReadFile("testdata/fixtures/almalinux9-standard/oscap-results.xml")
	if err != nil {
		t.Fatal(err)
	}
	ctx := producttest.Context(t, "application/xml", map[string][]byte{"results.xml": body})
	a := New()
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if a.ReportFile != "results.xml" {
		t.Fatalf("ReportFile = %q", a.ReportFile)
	}
}
