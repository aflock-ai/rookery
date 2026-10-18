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

// RegistrationSchema is the JSON Schema of node-registration/v1. Every field
// is required and no other member is allowed.
func RegistrationSchema() *jsonschema.Schema { return jsonschema.Reflect(&NodeRegistration{}) }

// BoundarySchema is the JSON Schema of launch-boundary/v1.
func BoundarySchema() *jsonschema.Schema { return jsonschema.Reflect(&LaunchBoundary{}) }
