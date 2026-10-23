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

// RegistrationSchema is the JSON Schema of node-registration/v4. Every field
// is required, the format decides which conditional members are (see
// NodeRegistration.JSONSchemaExtend), and no other member is allowed.
func RegistrationSchema() *jsonschema.Schema { return jsonschema.Reflect(&NodeRegistration{}) }

// JSONSchemaExtend holds each format to its own members: a TPM registration
// carries ak, ek and the key's tpm_name and attributes and no apple or
// top-level approval; an Apple one carries apple and approval and none of the
// TPM members; any other format carries none of them.
func (NodeRegistration) JSONSchemaExtend(s *jsonschema.Schema) {
	anyPresent := func(names ...string) *jsonschema.Schema {
		alts := make([]*jsonschema.Schema, len(names))
		for i, n := range names {
			alts[i] = &jsonschema.Schema{Required: []string{n}}
		}
		return &jsonschema.Schema{AnyOf: alts}
	}
	format := func(v string) *jsonschema.Schema {
		x := obj(member{"attestation_format", &jsonschema.Schema{Const: v}})
		x.Required = []string{"attestation_format"}
		return x
	}
	tpmThen := obj(member{"key", &jsonschema.Schema{Required: []string{"tpm_name", "attributes"}}})
	tpmThen.Required = []string{"ak", "ek"}
	tpmThen.Not = anyPresent("apple", "approval")
	tpmElse := obj(member{"key", &jsonschema.Schema{Not: anyPresent("tpm_name", "attributes")}})
	tpmElse.Not = anyPresent("ak", "ek")
	apple := &jsonschema.Schema{If: format(FormatAppleAppAttest),
		Then: &jsonschema.Schema{Required: []string{"apple", "approval"}},
		Else: &jsonschema.Schema{Not: anyPresent("apple", "approval")}}
	s.AllOf = append(s.AllOf, &jsonschema.Schema{If: format(FormatTPM), Then: tpmThen, Else: tpmElse}, apple)
}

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
