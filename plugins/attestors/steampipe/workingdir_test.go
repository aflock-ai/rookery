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

package steampipe

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
)

// TestAttest_ReadsProductsFromWorkingDir (#13101): product keys are relative to
// the working directory and cilock never chdirs into --workingdir, so the
// attestor must join ctx.WorkingDir() rather than open the bare key against
// the process cwd.
func TestAttest_ReadsProductsFromWorkingDir(t *testing.T) {
	ctx := producttest.Context(t, "application/json", map[string][]byte{"out.json": []byte(`{"rows":[{"name":"a"}]}`)})
	a := New()
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if _, ok := a.Materials()["out.json"]; !ok || len(a.Predicate.Results) != 1 {
		t.Fatalf("out.json not consumed: materials=%v results=%d", a.Materials(), len(a.Predicate.Results))
	}
}

// A query that matched nothing is still a result: steampipe writes
// {"columns": [...], "rows": []}, and an inventory that is empty (no IAM user
// left holding a key) must be signed as empty, not dropped as "no JSON
// products parsed". A JSON product with no rows key at all is not steampipe
// output and stays skipped.
func TestAttest_SignsAnEmptyRowSet(t *testing.T) {
	ctx := producttest.Context(t, "application/json", map[string][]byte{
		"iam-users.json": []byte(`{"columns":[{"name":"arn","data_type":"text"}],"rows":[]}`),
	})
	a := New()
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest: %v", err)
	}
	if len(a.Predicate.Results) != 1 {
		t.Fatalf("results = %d, want the empty row set signed as one result", len(a.Predicate.Results))
	}

	for name, body := range map[string]string{
		"package.json": `{"name":"web","version":"1.0.0"}`,
		"null.json":    `{"rows":null}`,
	} {
		ctx := producttest.Context(t, "application/json", map[string][]byte{name: []byte(body)})
		if err := New().Attest(ctx); err == nil {
			t.Errorf("%s (%s) attested as steampipe output; only a rows array is", name, body)
		}
	}
}
