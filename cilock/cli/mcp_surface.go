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

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/config"
)

// The MCP surface is the cilockd tools/list answer as clients receive it: the
// go-sdk server's own serialization, built from the same Config the daemon
// builds (daemonConfig) and read through cilockd.ListToolsAsServed, so the
// structural tools and their shadowing appear exactly as served. It is the
// data formal/cilock-cli checks the MCP-* rules against
// (docs/design/planned/cilock-cli-coherence.md §9).

// mcpSurfaceVersion is a fixed implementation version, so a release bump does
// not change the snapshot.
const mcpSurfaceVersion = "snapshot"

// mcpSurfaceProtocol is the revision ListToolsAsServed asks for today
// (internal/cilockd/mcpserver.go). The snapshot records it, so nobody reads
// this listing as the newest revision's.
const mcpSurfaceProtocol = "2025-06-18"

// mcpSurface renders the listing: a header line with every top-level member
// except tools, then one tool per line in name order, so a change to one tool
// is a one-line diff.
func mcpSurface() ([]byte, error) {
	cfg, err := daemonConfig(nil, config.DefaultPlatformURL, mcpSurfaceVersion)
	if err != nil {
		return nil, err
	}
	raw, err := cilockd.ListToolsAsServed(cfg)
	if err != nil {
		return nil, err
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("mcp surface: tools/list result: %w", err)
	}
	var tools []map[string]json.RawMessage
	if err := json.Unmarshal(result["tools"], &tools); err != nil {
		return nil, fmt.Errorf("mcp surface: tools: %w", err)
	}
	name := func(t map[string]json.RawMessage) string {
		var n string
		_ = json.Unmarshal(t["name"], &n)
		return n
	}
	sort.SliceStable(tools, func(i, j int) bool { return name(tools[i]) < name(tools[j]) })
	delete(result, "tools")
	header := map[string]any{"protocolVersion": mcpSurfaceProtocol, "result": result}
	hb, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("{\"header\":")
	b.Write(hb)
	b.WriteString(",\n\"tools\":[\n")
	for i, t := range tools {
		tb, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		b.Write(tb)
		if i < len(tools)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("]}\n")
	return b.Bytes(), nil
}
