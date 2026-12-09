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

package cigate

import (
	"errors"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/stretchr/testify/require"
)

func answer(state string, rels ...[3]string) policyAnswer {
	a := policyAnswer{State: state}
	for _, r := range rels {
		a.Policies = append(a.Policies, struct {
			Name         string `json:"name"`
			Mode         string `json:"mode"`
			DefinitionID string `json:"definition_id"`
			ReleaseID    string `json:"release_id"`
			PolicyGitoid string `json:"policy_gitoid"`
			PolicyDigest string `json:"policy_digest"`
			Availability string `json:"availability"`
		}{Name: r[0], Mode: r[1], PolicyGitoid: strings.Repeat(r[2], 64), PolicyDigest: "d", Availability: "supported"})
	}
	return a
}

func codeOf(err error) string {
	var ce *cilockd.CIError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return ""
}

// Absence and doubt are different answers: only a verified "not guarded" or
// "nothing enforced" is no gate; any other state could not be read.
func TestGateReleases(t *testing.T) {
	if _, err := gateReleases(answer("disconnected")); codeOf(err) != cilockd.CodeCINoGate {
		t.Errorf("disconnected: %v", err)
	}
	if _, err := gateReleases(answer("unavailable")); err == nil || codeOf(err) != "" {
		t.Errorf("an unreadable state must be a plain error, got %v", err)
	}
	if _, err := gateReleases(answer("available", [3]string{"warn-only", "warn", "a"})); codeOf(err) != cilockd.CodeCINoGate {
		t.Errorf("only warn-mode releases: %v", err)
	}
	got, err := gateReleases(answer("available", [3]string{"a", "block", "a"}, [3]string{"b", "warn", "b"}, [3]string{"c", "block", "c"}))
	if err != nil || len(got) != 2 || got[0].Name != "a" || got[1].Name != "c" {
		t.Errorf("releases %+v, %v", got, err)
	}
	bad := answer("available", [3]string{"a", "block", "a"})
	bad.Policies[0].Availability = "unsupported"
	if _, err := gateReleases(bad); codeOf(err) != cilockd.CodeCIPolicyUnverified {
		t.Errorf("an unenforceable release: %v", err)
	}
	bad = answer("available", [3]string{"a", "block", "z"})
	bad.Policies[0].PolicyGitoid = "../../etc/passwd"
	if _, err := gateReleases(bad); codeOf(err) != cilockd.CodeCIPolicyUnverified {
		t.Errorf("a gitoid that is not a gitoid: %v", err)
	}
}

func TestNameStepsDisambiguatesOnlyCollisions(t *testing.T) {
	in := []cilockd.CIStep{{Name: "unit", Display: "rel-a"}, {Name: "ring", Display: "rel-a"}, {Name: "ring", Display: "rel-b"}}
	got := nameSteps(in)
	names := []string{got[0].Name, got[1].Name, got[2].Name}
	want := []string{"unit", "rel-a:ring", "rel-b:ring"}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("names %v, want %v", names, want)
		}
	}
}

func TestNameStepsStaysUniqueAfterQualifying(t *testing.T) {
	rel := func(id string) cilockd.CIRelease { return cilockd.CIRelease{ReleaseID: id} }
	in := []cilockd.CIStep{
		{Name: "unit", Display: "gate", Release: rel("aaaaaaaa-1")},
		{Name: "unit", Display: "gate", Release: rel("bbbbbbbb-2")}, // two versions of one definition
		{Name: "gate@aaaaaaaa:unit", Display: "x", Release: rel("cccccccc-3")},
		{Name: "lint", Display: "x", Release: rel("cccccccc-3")},
	}
	got := nameSteps(in)
	seen := map[string]bool{}
	for _, s := range got {
		require.False(t, seen[s.Name], "name %q is not unique", s.Name)
		seen[s.Name] = true
	}
	require.Equal(t, "lint", got[3].Name, "a unique name is left alone")
	// A step literally named like a generated name is refused, not guessed.
	clash := nameSteps([]cilockd.CIStep{
		{Name: "unit", Display: "gate", Release: rel("aaaaaaaa-1")},
		{Name: "unit", Display: "gate", Release: rel("bbbbbbbb-2")},
		{Name: "gate@aaaaaaaa:unit", Display: "gate", Release: rel("aaaaaaaa-1")},
	})
	for _, s := range clash {
		if s.NotRunnable != nil {
			require.Equal(t, ReasonDuplicateName, s.NotRunnable.Code)
		}
	}
}
