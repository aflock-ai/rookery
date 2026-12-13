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

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// maxMCPBody bounds what the stub reads of a POST that passed the guard.
const maxMCPBody = 1 << 20

// Config is what the handler decides with. Identity and Registry are
// required; LiveTool is mcptools' live class, which joins the structural set.
// Tools, when set, are served beside status and identity.
type Config struct {
	Identity *Identity
	Registry Registry
	LiveTool func(name string) bool
	Tools    ToolSource
	// CI serves the ci_* tools (docs/design/planned/cilockd-mcp-ci.md). Nil serves none.
	CI          *CITools
	PlatformURL string
	Version     string
	// Hosted, when set, serves the hosted platform MCP's tools for the
	// caller's own agent token under RoutedPrefix (relay.go).
	Hosted *Relay
	// Listener is what status reports as the address clients reach the
	// daemon on: "unix:<path>" for the owner-only socket. Empty means the
	// loopback address.
	Listener string
}

func (cfg Config) listenerURL() string {
	if cfg.Listener != "" {
		return cfg.Listener
	}
	return "http://" + ListenAddr + mcpPath
}

// structuralTool is a tools/call a verified caller may make without
// enrolling: a live command tool, or a routed hosted tool, whose authority
// is the caller's own token, judged by the hosted MCP (cilockd-mcp-routing.md
// D5).
func (cfg Config) structuralTool(name string) bool {
	return (cfg.LiveTool != nil && cfg.LiveTool(name)) || cfg.Hosted.Routes(name)
}

// MintsHeader is on every MCP answer of this build: "1" where the daemon mints
// the enrolled agent's hosted token itself (cilockd-mcp-token.md), "0" where it
// cannot (no platform, or a daemon wired without a minter). `cilock mcp` sends
// no token, so a running older daemon, which sets no header and only relays a
// token the caller sends, would list no hosted tool and say nothing; the shim
// names the restart for that one only, since restarting a current daemon that
// cannot mint changes nothing.
const MintsHeader = "Cilockd-Mints"

// Handler is the daemon's whole HTTP surface in this phase: Guard in front of
// every route, then the per-request half of the accept decision (admit), then
// the MCP endpoint. Paths are matched exactly, never through http.ServeMux,
// whose path cleaning would answer "//mcp" with a redirect.
func Handler(cfg Config) (http.Handler, error) {
	mcpSrv, err := newMCPServer(cfg)
	if err != nil {
		return nil, err
	}
	return Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != mcpPath {
			if cfg.admit(w, r, routeOther) {
				http.NotFound(w, r)
			}
			return
		}
		mints := "0"
		if cfg.Hosted != nil && cfg.Hosted.Mint != nil {
			mints = "1"
		}
		w.Header().Set(MintsHeader, mints) // a shim built to send no token can tell an older daemon from this build
		serveMCP(w, r, cfg, mcpSrv)
	})), nil
}

// admit applies routeVerdict to one request and writes the refusal when there
// is one. The caller comes only from the connection's context (ConnContext),
// never from anything the request carries.
func (cfg Config) admit(w http.ResponseWriter, r *http.Request, rt route) bool {
	ref, _ := cfg.verdict(r, rt)
	if ref == nil {
		return true
	}
	status := http.StatusServiceUnavailable
	if ref.Code == CodeCallerUnregistered {
		status = http.StatusForbidden
	}
	writeRefusal(w, status, ref)
	return false
}

// verdict is routeVerdict for one request, and the verified caller it judged
// (nil when the connection carries none).
func (cfg Config) verdict(r *http.Request, rt route) (*Refusal, *Caller) {
	var caller *Caller
	registered := false
	if c, ok := mcptools.CallerFrom(r.Context()); ok {
		caller = &c
		registered = cfg.Registry != nil && cfg.Registry.Registered(c)
	}
	return routeVerdict(cfg.Identity.Passed(), caller, registered, rt), caller
}

// writeToolRefusal answers a refused tools/call as the tool's own result:
// HTTP 200, isError true, the refusal as structuredContent, and the verified
// caller in _meta when there is one. An HTTP 4xx or 5xx is a dead transport
// to an MCP client (the go-sdk closes the session), so the agent never saw the
// code or the remedy; cilockd.md §4 ("isError: true on MCP") and MCP-3 want the
// refusal where the model reads it (cilock-d-ux.md F4).
func writeToolRefusal(w http.ResponseWriter, resp map[string]any, ref *Refusal, caller *Caller) {
	line, _ := json.Marshal(ref)
	result := &mcp.CallToolResult{
		Content: []mcp.Content{
			&mcp.TextContent{Text: ref.Why},
			&mcp.TextContent{Text: "cilockd-refusal: " + string(line)},
		},
		StructuredContent: ref,
		IsError:           true,
	}
	if caller != nil {
		result.Meta = mcp.Meta{"caller": caller}
	}
	resp["result"] = result
	writeJSON(w, resp)
}

// serveMCP answers GET, DELETE and every other non-POST 405: the stateless
// server opens no stream in either era (cilockd.md §4.1, "Eras"). That 405 is
// on the status route, answered to any caller the guard let through: a client
// opens its stream right after initialize, and the TypeScript SDK (Gemini CLI)
// disconnects on any other answer, so a 403 or 503 there would undo the
// handshake. A POST is parsed and classified here, admitted, and then served
// by the go-sdk server from the same bytes, which runs only what was
// classified (sameDispatch).
func serveMCP(w http.ResponseWriter, r *http.Request, cfg Config, mcpSrv http.Handler) {
	if r.Method != http.MethodPost {
		if cfg.admit(w, r, routeStatus) {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "cilockd serves no stream; POST only", http.StatusMethodNotAllowed)
		}
		return
	}
	var req struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	resp := map[string]any{"jsonrpc": "2.0"}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMCPBody))
	// Exactly one JSON value: a second decode must hit EOF, so a valid request
	// followed by garbage or by another object is malformed, not served.
	dec := json.NewDecoder(bytes.NewReader(body))
	if err == nil {
		err = dec.Decode(&req)
	}
	if err == nil {
		if trailing := dec.Decode(&json.RawMessage{}); trailing != io.EOF {
			err = errors.New("trailing data after the request")
		}
	}
	if err != nil || req.JSONRPC != jsonrpcVersion {
		if !cfg.admit(w, r, routeOther) {
			return
		}
		resp["id"] = nil
		resp["error"] = map[string]any{"code": -32700, "message": "not a JSON-RPC 2.0 request"}
		writeJSON(w, resp)
		return
	}
	resp["id"] = req.ID
	rt := classifyMCP(req.Method, req.Params.Name, cfg.structuralTool)
	if req.Method == methodToolsCall {
		if ref, caller := cfg.verdict(r, rt); ref != nil {
			writeToolRefusal(w, resp, ref, caller)
			return
		}
	} else if !cfg.admit(w, r, rt) {
		return
	}
	// Only initialize may omit MCP-Protocol-Version: cilockd serves no
	// client older than 2025-06-18, which defined the header (§4.1).
	if req.Method != methodInitialize && r.Header.Get("MCP-Protocol-Version") == "" {
		http.Error(w, "cilockd: MCP-Protocol-Version is required after initialize", http.StatusBadRequest)
		return
	}
	d := dispatch{method: req.Method}
	if req.Method == methodToolsCall {
		d.tool = req.Params.Name
	}
	r = r.WithContext(context.WithValue(r.Context(), dispatchKey{}, d))
	r.Body = io.NopCloser(bytes.NewReader(body))
	r = r.WithContext(cfg.workspaceFromRequest(r))
	mcpSrv.ServeHTTP(w, r)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(v)
}
