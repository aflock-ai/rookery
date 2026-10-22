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

import "github.com/invopop/jsonschema"

// RegistrationSchema is the JSON Schema of node-registration/v2. Every field
// is required and no other member is allowed.
func RegistrationSchema() *jsonschema.Schema { return jsonschema.Reflect(&NodeRegistration{}) }

// BoundarySchema is the JSON Schema of launch-boundary/v4.
func BoundarySchema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchBoundary{}) }

// JSONSchemaExtend makes Mounts conditional on status: an observed table
// carries real digests, and any other status carries "" digests and empty
// tables, so a producer cannot claim to have read what it never read.
func (Mounts) JSONSchemaExtend(s *jsonschema.Schema) {
	none := uint64(0)
	digest := &jsonschema.Schema{Pattern: "^[0-9a-f]{64}$"}
	empty := func() *jsonschema.Schema { return &jsonschema.Schema{MaxItems: &none} }
	s.If = obj(member{statusMember, &jsonschema.Schema{Const: "observed"}})
	s.If.Required = []string{statusMember}
	s.Then = obj(member{"agent_sha256", digest}, member{"host_sha256", digest})
	s.Else = obj(
		member{"agent_sha256", &jsonschema.Schema{Const: ""}}, member{"host_sha256", &jsonschema.Schema{Const: ""}},
		member{"agent", empty()}, member{"host_cover", empty()}, member{"denied_real", empty()})
}

// statusMember is the member every status-conditional schema keys on.
const statusMember = "status"

type member struct {
	name   string
	schema *jsonschema.Schema
}

// obj builds an object schema without naming the properties map's type:
// jsonschema v0.13 backs it with wk8/go-ordered-map and v0.14 with
// pb33f/ordered-map, and judge-api resolves v0.14, so spelling either
// type here breaks every consumer on the other version.
func obj(members ...member) *jsonschema.Schema {
	o := &jsonschema.Schema{Properties: jsonschema.NewProperties()}
	for _, mb := range members {
		o.Properties.Set(mb.name, mb.schema)
	}
	return o
}
