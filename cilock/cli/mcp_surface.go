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
// builds (daemonConfig) and read through cilockd.ListToolsAsServedAt, so the
// structural tools and their shadowing appear exactly as served. It is the
// data formal/cilock-cli checks the MCP-* rules against
// (docs/design/planned/cilock-cli-coherence.md §9).

// mcpSurfaceVersion is a fixed implementation version, so a release bump does
// not change the snapshot.
const mcpSurfaceVersion = "snapshot"

// mcpSurfaceEras are the protocol revisions the listing is recorded at: the
// newest go-sdk v1.7.0 negotiates, whose tools the MCP-* rules read, and the
// oldest cilockd answers. Both eras are served the same tools today and
// differ only in the result's other members, so the snapshot keeps one tool
// list and each era's other members; mcpSurface refuses if the tools diverge.
var mcpSurfaceEras = []string{"2026-07-28", "2025-06-18"}

// mcpSurface renders the listing: a header line holding, per era, every
// top-level result member except tools, then one tool per line in name order,
// so a change to one tool is a one-line diff.
func mcpSurface() ([]byte, error) {
	cfg, err := daemonConfig(nil, config.DefaultPlatformURL, mcpSurfaceVersion)
	if err != nil {
		return nil, err
	}
	header := map[string]map[string]json.RawMessage{}
	var tools []json.RawMessage
	for i, era := range mcpSurfaceEras {
		result, eraTools, err := mcpListingAt(cfg, era)
		if err != nil {
			return nil, err
		}
		header[era] = result
		if i == 0 {
			tools = eraTools
			continue
		}
		if !sameJSONList(tools, eraTools) {
			return nil, fmt.Errorf("mcp surface: %s and %s are served different tools; record each era's tools separately", mcpSurfaceEras[0], era)
		}
	}
	hb, err := json.Marshal(map[string]any{"eras": header})
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString("{\"header\":")
	b.Write(hb)
	b.WriteString(",\n\"tools\":[\n")
	for i, t := range tools {
		b.Write(t)
		if i < len(tools)-1 {
			b.WriteString(",")
		}
		b.WriteString("\n")
	}
	b.WriteString("]}\n")
	return b.Bytes(), nil
}

// mcpListingAt returns the tools/list result a client of protocol receives,
// split into its non-tool members and its tools, each tool re-marshalled with
// sorted keys and the tools sorted by name.
func mcpListingAt(cfg cilockd.Config, protocol string) (map[string]json.RawMessage, []json.RawMessage, error) {
	raw, err := cilockd.ListToolsAsServedAt(cfg, protocol)
	if err != nil {
		return nil, nil, err
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, nil, fmt.Errorf("mcp surface: %s tools/list result: %w", protocol, err)
	}
	var tools []map[string]any
	if err := json.Unmarshal(result["tools"], &tools); err != nil {
		return nil, nil, fmt.Errorf("mcp surface: %s tools: %w", protocol, err)
	}
	delete(result, "tools")
	name := func(t map[string]any) string { n, _ := t["name"].(string); return n }
	sort.SliceStable(tools, func(i, j int) bool { return name(tools[i]) < name(tools[j]) })
	out := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		tb, err := json.Marshal(t)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, tb)
	}
	return result, out, nil
}

func sameJSONList(a, b []json.RawMessage) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}
