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

package cilockd

// The structural set: what an unregistered uid is answered (cilockd.md §3.3,
// "uid not in the registration table"; test 7). This file is the one place
// it is defined. Everything else is routeOther and needs a registration entry.

// The daemon's own tool names and the one method that names a tool.
const (
	toolStatus      = "status"
	toolIdentity    = "identity"
	methodToolsCall = "tools/call"
)

// structuralMethods are the JSON-RPC methods a client sends before it can
// know whether it is enrolled. A notification name is listed because a
// client sends it right after initialize.
var structuralMethods = map[string]bool{
	"initialize":                true,
	"notifications/initialized": true,
	"server/discover":           true,
	"tools/list":                true,
	"ping":                      true,
}

// structuralTools are the tools answered to any identified uid: identity says
// "not enrolled" structurally. status has its own route class, because it is
// also the one answer while the self-test has failed.
var structuralTools = map[string]bool{
	toolIdentity: true,
}

// classifyMCP returns the route of one JSON-RPC request. liveTool reports the
// MCP tools that only read (mcptools' live class), which join the structural
// set; nil means none do.
func classifyMCP(method, tool string, liveTool func(string) bool) route {
	switch {
	case method == methodToolsCall && tool == toolStatus:
		return routeStatus
	case structuralMethods[method]:
		return routeStructural
	case method == methodToolsCall && (structuralTools[tool] || (liveTool != nil && tool != "" && liveTool(tool))):
		return routeStructural
	}
	return routeOther
}
