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

package policy

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// A deep copy of an external attestation shares nothing with the original:
// zz_generated.deepcopy.go is controller-gen's output for these types, and a
// pointer field it was not regenerated for (Related was added after the last
// run) is aliased by `*out = *in`, so editing the copy edits the policy.
func TestExternalAttestationDeepCopySharesNothing(t *testing.T) {
	in := ExternalAttestation{
		Related:     &Related{Paths: []string{"repository", "changeId"}, SubjectPrefix: "https://example.invalid/changeid:"},
		SubjectFrom: &SubjectFrom{Step: "build", ServedMain: &EvidencePath{Attestation: "https://aflock.ai/attestations/git/v0.1", Path: "commithash"}},
	}
	out := in.DeepCopy()
	require.Equal(t, &in, out, "the copy holds every value the original does")

	require.NotNil(t, out.Related)
	require.NotSame(t, in.Related, out.Related, "Related is a new value, not the original's pointer")
	out.Related.Paths[0] = "mutated"
	out.Related.SubjectPrefix = "mutated"
	require.Equal(t, "repository", in.Related.Paths[0], "the copy's Paths is its own slice")
	require.Equal(t, "https://example.invalid/changeid:", in.Related.SubjectPrefix)

	require.NotSame(t, in.SubjectFrom, out.SubjectFrom)
	require.NotNil(t, out.SubjectFrom.ServedMain)
	require.NotSame(t, in.SubjectFrom.ServedMain, out.SubjectFrom.ServedMain)
}

// A deep copy of a policy shares none of its pointer sections with the
// original: humanRequest and evidenceCarry were added after a controller-gen
// run, and until regenerated `*out = *in` aliased them.
func TestPolicyDeepCopySharesItsPointerSections(t *testing.T) {
	in := Policy{
		HumanRequest:  &RegoPolicy{Name: "testifysec.rego", Module: []byte("package judge.humanrequest\n"), Checks: map[string]string{"a": "b"}},
		EvidenceCarry: &EvidenceCarry{Protected: []string{"go.sum"}},
	}
	out := in.DeepCopy()
	require.Equal(t, &in, out, "the copy holds every value the original does")

	require.NotSame(t, in.HumanRequest, out.HumanRequest, "HumanRequest is a new value, not the original pointer")
	out.HumanRequest.Name = "mutated"
	out.HumanRequest.Module[0] = 'X'
	out.HumanRequest.Checks["a"] = "mutated"
	require.Equal(t, "testifysec.rego", in.HumanRequest.Name)
	require.Equal(t, byte('p'), in.HumanRequest.Module[0], "the copy has its own module bytes")
	require.Equal(t, "b", in.HumanRequest.Checks["a"], "the copy has its own checks")

	require.NotSame(t, in.EvidenceCarry, out.EvidenceCarry)
	out.EvidenceCarry.Protected[0] = "mutated"
	require.Equal(t, "go.sum", in.EvidenceCarry.Protected[0])
}
