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

package nodeevidence

import (
	"github.com/invopop/jsonschema"
	orderedmap "github.com/wk8/go-ordered-map/v2"
)

// RegistrationSchema is the JSON Schema of node-registration/v1. Every field
// is required and no other member is allowed.
func RegistrationSchema() *jsonschema.Schema { return jsonschema.Reflect(&NodeRegistration{}) }

// BoundarySchema is the JSON Schema of launch-boundary/v3.
func BoundarySchema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchBoundary{}) }

// JSONSchemaExtend makes Mounts conditional on status: an observed table
// carries real digests, and any other status carries "" digests and empty
// tables, so a producer cannot claim to have read what it never read.
func (Mounts) JSONSchemaExtend(s *jsonschema.Schema) {
	type member struct {
		name   string
		schema *jsonschema.Schema
	}
	props := func(members ...member) *orderedmap.OrderedMap[string, *jsonschema.Schema] {
		m := jsonschema.NewProperties()
		for _, mb := range members {
			m.Set(mb.name, mb.schema)
		}
		return m
	}
	none := uint64(0)
	digest := &jsonschema.Schema{Pattern: "^[0-9a-f]{64}$"}
	empty := func() *jsonschema.Schema { return &jsonschema.Schema{MaxItems: &none} }
	s.If = &jsonschema.Schema{Properties: props(member{"status", &jsonschema.Schema{Const: "observed"}}), Required: []string{"status"}}
	s.Then = &jsonschema.Schema{Properties: props(member{"agent_sha256", digest}, member{"host_sha256", digest})}
	s.Else = &jsonschema.Schema{Properties: props(
		member{"agent_sha256", &jsonschema.Schema{Const: ""}}, member{"host_sha256", &jsonschema.Schema{Const: ""}},
		member{"agent", empty()}, member{"host_cover", empty()}, member{"denied_real", empty()})}
}
