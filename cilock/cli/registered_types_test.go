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
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/githubaction"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestMultiTypeAttestorIsDescribedByEveryType: github-action registers v0.2
// and v0.1 and picks one from the body it records, so Type() of a fresh
// instance names only v0.1. Every surface that describes the attestor's types
// (attestors list JSON, tools show, the policy catalog) must name both.
func TestMultiTypeAttestorIsDescribedByEveryType(t *testing.T) {
	want := []string{githubaction.Type, githubaction.LegacyV01Type}

	var listed *attestorListEntry
	for _, e := range buildAttestorListEntries() {
		if e.Name == githubaction.Name {
			listed = &e
			break
		}
	}
	require.NotNil(t, listed, "github-action missing from attestors list")
	assert.Equal(t, githubaction.LegacyV01Type, listed.PredicateType, "the table column stays Type() of a fresh instance")
	assert.ElementsMatch(t, want, listed.RegisteredTypes, "attestors list --format json registered_types")

	var tool *toolEntry
	for _, e := range buildToolEntries() {
		if e.Name == githubaction.Name {
			tool = &e
			break
		}
	}
	require.NotNil(t, tool, "github-action missing from tools list")
	assert.ElementsMatch(t, want, tool.PredicateTypes, "tools show predicate_types")

	assert.ElementsMatch(t, want, typesForAttestorName(githubaction.Name), "policy catalog types")
}
