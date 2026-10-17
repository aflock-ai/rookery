// Copyright 2023 The Archivist Contributors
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

package attestation

import (
	"slices"
	"testing"

	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRegistry(t *testing.T) {
	attestors := []dummyAttestor{
		{
			name:          "prerun",
			predicateType: "https://aflock.ai/test/prerun",
			runType:       PreMaterialRunType,
		},
		{
			name:          "execute",
			predicateType: "https://aflock.ai/test/execute",
			runType:       ExecuteRunType,
		},
		{
			name:          "post",
			predicateType: "https://aflock.ai/test/post",
			runType:       PostProductRunType,
		},
	}

	for _, attestor := range attestors {
		RegisterAttestation(attestor.name, attestor.predicateType, attestor.runType, func() Attestor { return &attestor })
	}

	for _, attestor := range attestors {
		factory, ok := FactoryByType(attestor.predicateType)
		require.True(t, ok)
		otherFactory, ok := FactoryByName(attestor.name)
		require.True(t, ok)
		assert.Equal(t, factory(), otherFactory())
	}
}

type dummyAttestor struct {
	name          string
	predicateType string
	runType       RunType
}

func (a *dummyAttestor) Name() string {
	return a.name
}

func (a *dummyAttestor) Type() string {
	return a.predicateType
}

func (a *dummyAttestor) RunType() RunType {
	return a.runType
}

func (a *dummyAttestor) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(&a)
}

func (a *dummyAttestor) Attest(*AttestationContext) error {
	return nil
}

// TestRegisteredTypes covers the by-name type list the attestor catalog
// reads: every type a multi-type registration names, replaced (not merged) on
// re-registration, no legacy alias spellings, and a copy the caller cannot use
// to mutate the registry.
func TestRegisteredTypes(t *testing.T) {
	const name = "registered-types-test"
	factory := func() Attestor {
		return &dummyAttestor{name: name, predicateType: "https://test/rt/v0.1", runType: ExecuteRunType}
	}
	RegisterAttestationWithTypes(name, []string{"https://test/rt/v0.2", "https://test/rt/v0.1"}, ExecuteRunType, factory)
	RegisterLegacyAlias("https://test/rt-legacy/v0.1", "https://test/rt/v0.1")

	got := RegisteredTypes(name)
	require.Equal(t, []string{"https://test/rt/v0.2", "https://test/rt/v0.1"}, got, "legacy aliases are not registered types")
	got[0] = "mutated"
	require.True(t, slices.Contains(RegisteredTypes(name), "https://test/rt/v0.2"), "RegisteredTypes returned the registry's own slice")

	RegisterAttestation(name, "https://test/rt/v0.3", ExecuteRunType, factory)
	require.Equal(t, []string{"https://test/rt/v0.3"}, RegisteredTypes(name), "re-registration replaces the type list")
	require.Nil(t, RegisteredTypes("registered-types-never-registered"))
}
