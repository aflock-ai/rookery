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

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

const mcpSurfaceFile = "mcp_surface.json"

// TestMCPSurfaceSnapshotIsCurrent holds mcp_surface.json equal to what the
// cilockd go-sdk server sends for tools/list. Regenerate with
// CILOCK_MCP_SURFACE_REGEN=1 go test ./cli -run TestMCPSurfaceSnapshotIsCurrent
func TestMCPSurfaceSnapshotIsCurrent(t *testing.T) {
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "")
	got, err := mcpSurface()
	require.NoError(t, err)
	if os.Getenv("CILOCK_MCP_SURFACE_REGEN") == "1" {
		require.NoError(t, os.WriteFile(mcpSurfaceFile, got, 0o644)) //nolint:gosec // G306: committed source file
		return
	}
	want, err := os.ReadFile(mcpSurfaceFile)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got),
		"mcp_surface.json is stale: regenerate with CILOCK_MCP_SURFACE_REGEN=1 and rebuild formal/cilock-cli")
}

// TestMCPSurfaceShape pins what the model relies on: the structural tools are
// present, every command tool is too, each carries _meta.class, and two
// renders are byte-identical (the listing is deterministic).
func TestMCPSurfaceShape(t *testing.T) {
	t.Setenv("CILOCK_EXPERIMENTAL_NODE", "")
	a, err := mcpSurface()
	require.NoError(t, err)
	b, err := mcpSurface()
	require.NoError(t, err)
	require.True(t, bytes.Equal(a, b), "two renders must be identical")

	var doc struct {
		Header struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"header"`
		Tools []struct {
			Name        string         `json:"name"`
			InputSchema map[string]any `json:"inputSchema"`
			Meta        map[string]any `json:"_meta"`
		} `json:"tools"`
	}
	require.NoError(t, json.Unmarshal(a, &doc))
	require.Equal(t, mcpSurfaceProtocol, doc.Header.ProtocolVersion)
	names := map[string]bool{}
	for _, tl := range doc.Tools {
		names[tl.Name] = true
		require.Equal(t, "object", tl.InputSchema["type"], "%s: inputSchema type", tl.Name)
	}
	require.True(t, names["status"] && names["identity"], "the structural tools are listed")
	reg, err := daemonMCPRegistry()
	require.NoError(t, err)
	for _, tl := range reg.Tools() {
		require.True(t, names[tl.Name], "command tool %s is served", tl.Name)
	}
	for _, tl := range doc.Tools {
		if tl.Name == "status" || tl.Name == "identity" {
			continue
		}
		require.Contains(t, []any{"live", "deferred"}, tl.Meta["class"], "%s: _meta.class", tl.Name)
	}
}
