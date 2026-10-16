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

package falco

import (
	"os"
	"testing"

	"github.com/aflock-ai/rookery/attestation/producttest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAttest_ReadsProductsFromWorkingDir (#13101): product keys are relative to
// the working directory and cilock never chdirs into --workingdir, so the
// attestor must join ctx.WorkingDir() rather than open the bare key against
// the process cwd.
func TestAttest_ReadsProductsFromWorkingDir(t *testing.T) {
	body, err := os.ReadFile("testdata/fixtures/runtime-events/falco-events.jsonl")
	require.NoError(t, err)
	ctx := producttest.Context(t, "application/x-ndjson", map[string][]byte{"events.jsonl": body})
	a := New()
	require.NoError(t, a.Attest(ctx))
	assert.Equal(t, "events.jsonl", a.ReportFile)
}
