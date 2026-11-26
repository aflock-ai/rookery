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
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/producttest"
)

// The data file is read once and only those bytes are checked against the
// digest the product attestor recorded (attestation.ReadVerifiedProduct).
// A data file rewritten after it was recorded is refused.
func TestAttest_RefusesProductRewrittenAfterRecording(t *testing.T) {
	body := []byte(`{"items":[{"id":"a"}]}`)
	ctx := producttest.Context(t, "application/json", map[string][]byte{"data.json": body})

	unchanged := New()
	WithSubjectQuery("$.items[*].id")(unchanged)
	WithDataType("test")(unchanged)
	if err := unchanged.Attest(ctx); err != nil {
		t.Fatalf("the recorded data file must attest: %v", err)
	}

	if err := os.WriteFile(filepath.Join(ctx.WorkingDir(), "data.json"), append(body, '\n', ' '), 0o600); err != nil {
		t.Fatal(err)
	}
	rewritten := New()
	WithSubjectQuery("$.items[*].id")(rewritten)
	WithDataType("test")(rewritten)
	err := rewritten.Attest(ctx)
	if !errors.Is(err, attestation.ErrProductChanged) {
		t.Fatalf("err = %v, want ErrProductChanged", err)
	}
	if rewritten.Predicate.SourceFile != "" {
		t.Fatalf("rewritten data file recorded as %q", rewritten.Predicate.SourceFile)
	}
}
