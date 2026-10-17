// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"testing"

	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/detection/detectiontest"
	"github.com/stretchr/testify/require"
)

func TestDetectorYAMLParses(t *testing.T) {
	detectiontest.AssertParses(t, Name, detectorYAML)
}

// The contract describes the live attestor: the type it signs and the one
// companion it emits when a trace is split off. It must never grow a detection
// gate, which would re-add command-run after the operator dropped it.
func TestDetectorContractDescribesTheLiveAttestor(t *testing.T) {
	d, err := detection.ParseDetectorYAML(detectorYAML)
	require.NoError(t, err)
	require.True(t, d.AlwaysOn)
	require.Nil(t, d.Pre)
	require.Nil(t, d.Post)
	c := d.Contract
	require.NotNil(t, c)
	a := New()
	require.Equal(t, a.Type(), c.PredicateType)
	require.Equal(t, string(a.RunType()), c.RunType)
	require.Equal(t, a.CompanionTypes(), c.Companions)
	require.True(t, c.SchemaRequired)
}
