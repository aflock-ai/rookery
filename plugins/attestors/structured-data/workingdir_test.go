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

package structureddata

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
)

// TestAttest_ReadsProductsFromWorkingDir (#13101): product keys are relative to
// the working directory and cilock never chdirs into --workingdir, so the
// attestor must join ctx.WorkingDir() rather than open the bare key against
// the process cwd. structured-data has no catalog fixture, so the catalog
// sweep (presets/all/catalogtest) does not reach it; this test does.
func TestAttest_ReadsProductsFromWorkingDir(t *testing.T) {
	ctx := producttest.Context(t, "application/json", map[string][]byte{
		"out/data.json": []byte(`{"items":[{"id":"a"}]}`),
	})
	a := New()
	WithSubjectQuery("$.items[*].id")(a)
	WithDataType("test")(a)
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if a.Predicate.SourceFile != "out/data.json" {
		t.Fatalf("source file = %q, want the working-dir-relative key out/data.json", a.Predicate.SourceFile)
	}
	if len(a.Subjects()) != 1 {
		t.Fatalf("subjects = %v, want one", a.Subjects())
	}
}
