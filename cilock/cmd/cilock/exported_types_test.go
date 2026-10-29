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

package main

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/cilock/internal/exportedtypes"
	"github.com/stretchr/testify/assert"
)

// Every attestor the shipped binary carries that implements Exporter must be
// classified, or a policy author whose step requires its type gets no hint
// (testifysec/judge#15933). One that leaves the collection under some switch
// other than an "export" option fails here until exportedtypes learns it.
func TestEveryShippedExporterIsClassified(t *testing.T) {
	kinds := exportedtypes.Types()
	exporters := 0
	for _, entry := range attestation.RegistrationEntries() {
		a, err := attestation.GetAttestor(entry.Name)
		if err != nil {
			continue
		}
		if _, ok := a.(attestation.Exporter); !ok {
			continue
		}
		exporters++
		for _, typ := range attestation.RegisteredTypes(entry.Name) {
			assert.NotEqual(t, exportedtypes.Never, kinds[typ], "attestor %q implements Exporter but %s is classified as never exported", entry.Name, typ)
		}
	}
	assert.GreaterOrEqual(t, exporters, 5, "structured-data, sbom, slsa, link and steampipe ship in the default binary")
}
