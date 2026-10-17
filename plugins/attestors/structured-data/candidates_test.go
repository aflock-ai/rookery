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

// TestAttest_PicksFirstJSONProductInPathOrder (#13101): with no data-file
// configured, the attestor used to take whichever JSON product Go's map
// iteration reached first. structured-data has no catalog fixture, so the
// catalog's two-candidate sweep does not reach it; this test does. Every run
// must sign a.json, the first JSON product in sorted path order.
func TestAttest_PicksFirstJSONProductInPathOrder(t *testing.T) {
	for range 16 {
		ctx := producttest.Context(t, "application/json", map[string][]byte{
			"b.json": []byte(`{"items":[{"id":"b"}]}`),
			"a.json": []byte(`{"items":[{"id":"a"}]}`),
		})
		a := New()
		WithSubjectQuery("$.items[*].id")(a)
		if err := a.Attest(ctx); err != nil {
			t.Fatalf("attest: %v", err)
		}
		if a.Predicate.SourceFile != "a.json" {
			t.Fatalf("want the first JSON product in path order (a.json); signed %q", a.Predicate.SourceFile)
		}
	}
}
