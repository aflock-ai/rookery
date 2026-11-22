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
		leaf, identity, err := SPIFFEWiring(func(string) string { return v }, src)
		require.NoError(t, err, v)
		require.Nil(t, leaf, v)
		require.Nil(t, identity, v)
	}
	leaf, identity, err := spiffeWiring("linux", func(k string) string {
		require.Equal(t, EnvNodeSPIFFE, k)
		return "1"
	}, src)
	require.NoError(t, err)
	require.NotNil(t, leaf)
	require.NotNil(t, identity)
	// The check is the source's own: a source that cannot reach a platform refuses.
	require.Error(t, identity(context.Background()))
}

// Set with no source is a wiring bug, not a node without node SPIFFE: it is
// refused, never read as "off", so a node told to require a leaf cannot
// quietly launch without one.
func TestSPIFFEWiringRefusesANilSourceWhenSet(t *testing.T) {
	leaf, identity, err := spiffeWiring("linux", func(string) string { return "1" }, nil)
	require.ErrorContains(t, err, "no node leaf source")
	require.Nil(t, leaf)
	require.Nil(t, identity)
	// Unset, a nil source is fine: nothing reads it.
	leaf, identity, err = SPIFFEWiring(func(string) string { return "" }, nil)
	require.NoError(t, err)
	require.Nil(t, leaf)
	require.Nil(t, identity)
}

// Node SPIFFE is Linux TPM only (alps2-node-spiffe.md section 0 item 1, Decided
// 8): a Mac has no EK and so no node ID. Set anywhere else, it is refused, so
// no node told to require a leaf launches without one.
func TestSPIFFEWiringRefusesOffLinux(t *testing.T) {
	src := &nodeleaf.Source{BaseURL: "https://platform.invalid"}
	set := func(string) string { return "1" }
	for _, goos := range []string{"darwin", "windows", "freebsd"} {
		leaf, identity, err := spiffeWiring(goos, set, src)
		require.ErrorContains(t, err, "Linux", goos)
		require.Nil(t, leaf, goos)
		require.Nil(t, identity, goos)
		// Unset, nothing is refused: the node launches as it did.
		_, _, err = spiffeWiring(goos, func(string) string { return "" }, src)
		require.NoError(t, err, goos)
	}
	_, _, err := spiffeWiring("linux", set, src)
	require.NoError(t, err)
}
