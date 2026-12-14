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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// SessionNotVisible is what the daemon says about a caller's platform
// session: it reads no other uid's credential store, so it does not know.
// `cilock whoami` under the daemon says the same.
const SessionNotVisible = "not-visible-to-daemon"

const identityHint = "the daemon never reads another uid's credential store; run `cilock agent status` in your own shell to check your session and enrolled agent"

// ToolSource is the cilock command tools: mcptools' registry and dispatcher.
// Call returns ok false for a tool it does not know.
type ToolSource interface {
	ListTools() map[string]any
	Call(ctx context.Context, name string, args json.RawMessage) (result map[string]any, ok bool)
}

// IdentityReply is the identity tool's answer. Its first four fields are
// `cilock whoami`'s under the daemon, by name and meaning.
type IdentityReply struct {
	PlatformURL string          `json:"platform_url"`
	Caller      mcptools.Caller `json:"caller"`
	Session     string          `json:"session"`
	Hint        string          `json:"hint"`
	Registered  bool            `json:"registered"`
	Protocol    int             `json:"protocol"`
}

// dispatchKey carries what admit decided on: the method and tool the
// request was classified as. The server refuses to run anything else.
type dispatchKey struct{}

type dispatch struct{ method, tool string }

var noArguments = map[string]any{jsonType: "object", "properties": map[string]any{}, "additionalProperties": false}

// newMCPServer is the go-sdk server behind /mcp, stateless as cilockd.md
// §4.1 mandates: no session, no GET stream, each POST its own temporary
// session whose context is that request's, so a tool sees its own caller.
func newMCPServer(cfg Config) (http.Handler, error) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "cilockd", Version: cfg.Version}, nil)
	tools, err := cfg.commandTools()
	if err != nil {
		return nil, err
	}
	served := map[string]bool{toolStatus: true, toolIdentity: true}
	// Added first, so it runs last: after sameDispatch and the hosted router
	// have judged the request (go-sdk runs the last-added middleware first).
	srv.AddReceivingMiddleware(cfg.unlistedCall(served))
	srv.AddReceivingMiddleware(sameDispatch)
	if cfg.Hosted != nil {
		srv.AddReceivingMiddleware(routeHosted(cfg.Hosted))
	}
	ro := &mcp.ToolAnnotations{ReadOnlyHint: true}
	srv.AddTool(&mcp.Tool{Name: toolStatus, Description: "Whether cilockd is up and its caller-identity self-test passes. Declared by the daemon.", InputSchema: noArguments, Annotations: ro}, cfg.status)
	srv.AddTool(&mcp.Tool{Name: toolIdentity, Description: "Who cilockd verified you to be from the kernel's connection table, and whether you are enrolled on this machine.", InputSchema: noArguments, Annotations: ro}, cfg.identity)
	if cfg.CI != nil {
		cfg.CI.register(srv)
	}
	for _, t := range tools {
		if t.Name != toolStatus && t.Name != toolIdentity && !(cfg.CI != nil && isCITool(t.Name)) {
			served[t.Name] = true
			srv.AddTool(t, cfg.command(t.Name))
		}
	}
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true, PropagateRequestCancellation: true, JSONResponse: true}), nil
}

// commandTools is cfg.Tools' listing as MCP tools, none of them in the
// routed namespace; nil when cfg serves no command tools.
func (cfg Config) commandTools() ([]*mcp.Tool, error) {
	if cfg.Tools == nil {
		return nil, nil
	}
	raw, err := json.Marshal(cfg.Tools.ListTools()["tools"])
	if err != nil {
		return nil, err
	}
	var tools []*mcp.Tool
	if err := json.Unmarshal(raw, &tools); err != nil {
		return nil, fmt.Errorf("cilockd: command tools: %w", err)
	}
	if err := cfg.Hosted.disjoint(tools); err != nil {
		return nil, err
	}
	return tools, nil
}

// ListToolsAsServed is the tools/list result the daemon's MCP server answers
// for cfg, produced by that server rather than read from cfg.Tools, so the
// daemon's own tools and their shadowing are exactly what a client is sent.
// It opens no listener and reads no caller: the listing does not depend on
// who asks, and admit refuses tools/list only while no verified caller can
// be named, which is no part of what it lists.
func ListToolsAsServed(cfg Config) (json.RawMessage, error) {
	return ListToolsAsServedAt(cfg, "2025-06-18")
}

// ListToolsAsServedAt is ListToolsAsServed for a client of protocolVersion.
// A 2026-07-28 request carries its version and capabilities in _meta and the
// Mcp-Method header, as that era requires, so the listing is the one such a
// client receives.
func ListToolsAsServedAt(cfg Config, protocolVersion string) (json.RawMessage, error) {
	h, err := newMCPServer(cfg)
	if err != nil {
		return nil, err
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	modern := protocolVersion >= "2026-07-28"
	if modern {
		meta, _ := json.Marshal(map[string]any{"io.modelcontextprotocol/protocolVersion": protocolVersion, "io.modelcontextprotocol/clientCapabilities": map[string]any{}})
		body = `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":` + string(meta) + `}}`
	}
	r := httptest.NewRequest(http.MethodPost, mcpPath, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	r.Header.Set("MCP-Protocol-Version", protocolVersion)
	if modern {
		r.Header.Set("Mcp-Method", methodToolsList)
	}
	r = r.WithContext(context.WithValue(r.Context(), dispatchKey{}, dispatch{method: methodToolsList}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		return nil, fmt.Errorf("cilockd: tools/list: %d %w", w.Code, err)
	}
	if resp.Error != nil || len(resp.Result) == 0 {
		return nil, errors.New("cilockd: tools/list answered no result: " + w.Body.String())
	}
	return resp.Result, nil
}

// sameDispatch refuses a request the server would dispatch as something
// other than what admit classified. The daemon and the library parse the
// body separately; this binds the decision to the library's reading.
func sameDispatch(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		want, _ := ctx.Value(dispatchKey{}).(dispatch)
		got := dispatch{method: method}
		if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok {
			got.tool = p.Name
		}
		if got != want {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidRequest, Message: "cilockd: the request reads differently to the daemon and to the MCP server; send unambiguous JSON"}
		}
		return next(ctx, method, req)
	}
}

func (cfg Config) status(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// status re-runs the self-test (§11.3); on failure the reply is the
	// refusal alone.
	if !cfg.Identity.Check(ctx) {
		return structured(selfTestRefusal(), "cilockd: the caller-identity self-test failed", true), nil
	}
	out := map[string]any{"daemon": "cilockd", "protocol": ProtocolVersion, "identity_selftest": statusPass, "listener": cfg.listenerURL()}
	return structured(out, "cilockd is up; caller-identity self-test "+statusPass, false), nil
}

func (cfg Config) identity(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// A failed self-test leaves no uid to trust, even one read before it
	// failed, so identity answers the refusal alone (§3.2).
	if !cfg.Identity.Passed() {
		return structured(selfTestRefusal(), "cilockd: the caller-identity self-test failed", true), nil
	}
	c, ok := mcptools.CallerFrom(ctx)
	if !ok { // admit lets no request without a caller this far
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "cilockd: no verified caller"}
	}
	r := IdentityReply{PlatformURL: cfg.PlatformURL, Caller: c, Session: SessionNotVisible, Hint: identityHint,
		Registered: cfg.Registry != nil && cfg.Registry.Registered(c), Protocol: ProtocolVersion}
	text := fmt.Sprintf("caller:   %s (%s, verified by %s)\nplatform: %s\nsession:  %s\nenrolled: %t\n%s",
		c.DisplayName(), c.Key(), c.VerifiedBy, r.PlatformURL, r.Session, r.Registered, r.Hint)
	return structured(r, text, false), nil
}

// unlistedCall answers a tools/call for a command tool the server does not
// list: the tool source lists only what a caller can run (a deferred tool is
// left out, cilock-d-ux.md F16), and a call naming one still gets that tool's
// own refusal from the source rather than "unknown tool". A name the source
// does not know, a CI tool and a routed tool pass through unchanged.
func (cfg Config) unlistedCall(served map[string]bool) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			p, ok := req.GetParams().(*mcp.CallToolParamsRaw)
			if !ok || method != methodToolsCall || cfg.Tools == nil || served[p.Name] || (cfg.CI != nil && isCITool(p.Name)) {
				return next(ctx, method, req)
			}
			if res, known := cfg.Tools.Call(ctx, p.Name, p.Arguments); known {
				out, err := callResult(res)
				if err != nil {
					return nil, err
				}
				return out, nil
			}
			return next(ctx, method, req)
		}
	}
}

// command runs one cilock command tool for the caller on ctx.
func (cfg Config) command(name string) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		res, ok := cfg.Tools.Call(ctx, name, req.Params.Arguments)
		if !ok {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown tool %q", name)}
		}
		return callResult(res)
	}
}

func structured(v any, text string, isError bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, StructuredContent: v, IsError: isError}
}

// callResult is a tool source's answer as the MCP result the server sends.
func callResult(res map[string]any) (*mcp.CallToolResult, error) {
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, err
	}
	var out mcp.CallToolResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}
