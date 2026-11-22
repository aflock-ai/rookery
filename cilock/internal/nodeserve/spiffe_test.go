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

// jade:ring local

package nodeserve

import (
	"context"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeleaf"
	"github.com/stretchr/testify/require"
)

// Unset, or anything but "1", wires nothing: a node that was not told to use
// node SPIFFE launches as it did, and never asks the platform for a leaf.
func TestSPIFFEWiringIsOffUnlessSet(t *testing.T) {
	src := &nodeleaf.Source{BaseURL: "http://platform.invalid"}
	for _, v := range []string{"", "0", "true", "yes"} {
		leaf, identity := SPIFFEWiring(func(string) string { return v }, src)
		require.Nil(t, leaf, v)
		require.Nil(t, identity, v)
	}
	leaf, identity := SPIFFEWiring(func(k string) string {
		require.Equal(t, EnvNodeSPIFFE, k)
		return "1"
	}, src)
	require.NotNil(t, leaf)
	require.NotNil(t, identity)
	// The check is the source's own: a source that cannot reach a platform refuses.
	require.Error(t, identity(context.Background()))
}
