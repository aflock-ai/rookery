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

package cli

import (
	"encoding/json"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/workflow"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// #15244 end to end: a successful command in a directory that is not a git
// repository. With the default attestor set the run exits zero and the signed
// collection carries no git attestation (so a policy requiring one refuses
// it); when the operator names git with -a, the same run fails.
func TestRunGitOutsideARepository(t *testing.T) {
	t.Run("default attestors: warning, no git evidence, exit zero", func(t *testing.T) {
		ro, signer, _ := inventoryRunFixture(t)
		ro.Attestations = []string{"git"}
		ro.AttestationsDefaulted = true
		_, stderr, err := inventoryCapture(t, func() error { return runRun(t.Context(), ro, []string{"true"}, nil, nil, signer) })
		require.NoError(t, err)
		assert.Contains(t, stderr, "not a git repository")
		st := inventoryStatement(t, ro.OutFilePath, signer)
		require.Contains(t, st.PredicateType, "attestation-collection")
		var col attestation.Collection
		require.NoError(t, json.Unmarshal(st.Predicate, &col))
		for _, a := range col.Attestations {
			assert.NotContains(t, a.Type, "/git/", "no git attestation is recorded")
		}
		assert.NotEmpty(t, col.Attestations, "the collection is still signed with the attestors that ran")
	})

	t.Run("operator named git: fatal", func(t *testing.T) {
		ro, signer, _ := inventoryRunFixture(t)
		ro.Attestations = []string{"git"}
		ro.AttestationsDefaulted = false
		_, _, err := inventoryCapture(t, func() error { return runRun(t.Context(), ro, []string{"true"}, nil, nil, signer) })
		require.Error(t, err)
		// #25423: the attestors that succeeded are not signed into a
		// collection beside the failure; nothing is written.
		var partial *workflow.PartialRunError
		require.ErrorAs(t, err, &partial)
		assert.Equal(t, []string{"git"}, partial.Failed)
		assert.Equal(t, exitFailure, exitCodeFor(err))
		assert.NoFileExists(t, ro.OutFilePath, "no collection is written for a run whose attestor failed")
	})

	t.Run("operator named git, command exits 3: no evidence, the command's code", func(t *testing.T) {
		ro, signer, _ := inventoryRunFixture(t)
		ro.Attestations = []string{"git"}
		ro.AttestationsDefaulted = false
		_, _, err := inventoryCapture(t, func() error {
			return runRun(t.Context(), ro, []string{"sh", "-c", "exit 3"}, nil, nil, signer)
		})
		require.ErrorAs(t, err, new(*workflow.PartialRunError))
		assert.Equal(t, 3, exitCodeFor(err), "CI fails the step the way the build did")
		assert.NoFileExists(t, ro.OutFilePath)
	})
}
