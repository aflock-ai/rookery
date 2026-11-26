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
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
)

// The query output is read once and only those bytes are checked against the
// digest the product attestor recorded (attestation.ReadVerifiedProduct).
// Output rewritten after it was recorded is not signed under that digest.
func TestAttest_RefusesProductRewrittenAfterRecording(t *testing.T) {
	body := []byte(`{"rows":[{"name":"a"}]}`)
	ctx := producttest.Context(t, "application/json", map[string][]byte{"out.json": body})

	unchanged := New()
	if err := unchanged.Attest(ctx); err != nil {
		t.Fatalf("the recorded output must attest: %v", err)
	}
	if _, ok := unchanged.Materials()["out.json"]; !ok {
		t.Fatal("out.json not consumed")
	}

	// Trailing whitespace keeps the output valid, so only the digest
	// binding can refuse it.
	if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "out.json"), append(body, '\n', ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	rewritten := New()
	if err := rewritten.Attest(ctx); err == nil {
		t.Fatal("output rewritten after the product attestor recorded it was attested")
	}
	if _, ok := rewritten.Materials()["out.json"]; ok {
		t.Fatal("rewritten out.json recorded as a material")
	}
}
