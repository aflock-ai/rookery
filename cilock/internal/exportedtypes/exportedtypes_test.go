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

package exportedtypes

import (
	"testing"

	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/link"
	"github.com/aflock-ai/rookery/plugins/attestors/sbom"
	"github.com/aflock-ai/rookery/plugins/attestors/slsa"
	"github.com/aflock-ai/rookery/plugins/attestors/steampipe"
	structureddata "github.com/aflock-ai/rookery/plugins/attestors/structured-data"
	"github.com/stretchr/testify/assert"
)

func TestTypesReadTheRegistry(t *testing.T) {
	kinds := Types()
	assert.Equal(t, Always, kinds[structureddata.Type])
	for _, typ := range []string{sbom.Type, sbom.SPDXPredicateType, sbom.CycloneDxPredicateType, slsa.Type, link.Type, steampipe.Type} {
		assert.Equal(t, May, kinds[typ], typ)
	}
	assert.Equal(t, Never, kinds[commandrun.Type])
	assert.Equal(t, Always, Lookup(kinds, structureddata.Type))
	assert.Equal(t, Never, Lookup(kinds, commandrun.Type))
}

func TestFixSaysWhereItBelongs(t *testing.T) {
	always := Fix(structureddata.Type, Always)
	assert.Contains(t, always, structureddata.Type+" is always exported to its own envelope")
	assert.Contains(t, always, "externalAttestations")
	assert.Contains(t, always, "with -a")
	assert.Contains(t, always, "a step cannot require it")
	may := Fix(sbom.Type, May)
	assert.Contains(t, may, "may be exported")
	// A conditional exporter stays in the collection unless its export is on,
	// so requiring it in a step is a valid policy then (#16239).
	assert.NotContains(t, may, "cannot require")
	assert.Contains(t, may, "only when")
}
