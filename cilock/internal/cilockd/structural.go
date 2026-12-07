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
//
// routeStatus is the part of it a daemon whose self-test failed still
// answers (ACC-2, the model's status route): the handshake a client must
// complete before it can call anything, status, and identity. Without the
// handshake no real client reaches status, and the developer reads
// daemon-unreachable instead of the cause (§3.2). No answer on it reads the
// caller: the handshake names only the server, and status and identity
// answer the self-test refusal alone while it fails.

// The daemon's own tool names and the one method that names a tool.
const (
	toolStatus      = "status"
	toolIdentity    = "identity"
	methodToolsCall = "tools/call"
	methodToolsList = "tools/list"
	jsonrpcVersion  = "2.0"
)

// handshakeMethods are the JSON-RPC methods a client sends before it can
// know whether it is enrolled. A notification name is listed because a
// client sends it right after initialize.
var handshakeMethods = map[string]bool{
	"initialize":                true,
	"notifications/initialized": true,
	"server/discover":           true,
	methodToolsList:             true,
	"ping":                      true,
}

// classifyMCP returns the route of one JSON-RPC request. liveTool reports the
// MCP tools that only read (mcptools' live class), which join the structural
// set; nil means none do.
func classifyMCP(method, tool string, liveTool func(string) bool) route {
	switch {
	case handshakeMethods[method]:
		return routeStatus
	case method == methodToolsCall && (tool == toolStatus || tool == toolIdentity):
		return routeStatus
	case method == methodToolsCall && liveTool != nil && tool != "" && liveTool(tool):
		return routeStructural
	}
	return routeOther
}
