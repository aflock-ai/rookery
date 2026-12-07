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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// RoutedPrefix names every hosted tool cilockd relays: the hosted tool
// "pushgate_preflight" is served here as "platform_pushgate_preflight". The
// prefix keeps the hosted names apart from cilock's own command tools
// (whoami, pushgate ...), which they would otherwise collide with.
// docs/design/planned/cilockd-mcp-routing.md D2.
const RoutedPrefix = "platform_"

// relayProtocol is the MCP version the relay speaks to the hosted server,
// the one cilockd's own legacy era serves.
const relayProtocol = "2025-06-18"

const (
	maxRelayBody  = 4 << 20 // bound on one hosted answer
	maxRelayPages = 16      // bound on tools/list cursors
	relayTimeout  = 60 * time.Second
)

// Relay forwards tools/list and tools/call to the hosted platform MCP with
// the caller's own agent MCP token. It holds no credential of its own: the
// only Authorization it ever sends is the one the caller sent it (D1, D4).
type Relay struct {
	// Endpoint is the installed platform's /mcp, never a caller's choice.
	Endpoint string
	// Client is the HTTP client; nil means a client that follows no
	// redirect, so the token never reaches another URL.
	Client *http.Client
}

func (r *Relay) client() *http.Client {
	if r.Client != nil {
		return r.Client
	}
	return &http.Client{Timeout: relayTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// Routes reports whether name is in the routed namespace. Whether the hosted
// catalog serves it is decided per call, with the caller's token.
func (r *Relay) Routes(name string) bool {
	return r != nil && strings.HasPrefix(name, RoutedPrefix) && len(name) > len(RoutedPrefix)
}

// disjoint refuses a command tool in the routed namespace, so a cilock
// command is never shadowed by a hosted tool or the reverse.
func (r *Relay) disjoint(tools []*mcp.Tool) error {
	for _, t := range tools {
		if r.Routes(t.Name) {
			return fmt.Errorf("cilockd: command tool %q is in the routed namespace %q", t.Name, RoutedPrefix)
		}
	}
	return nil
}

// agentBearer is the caller's agent MCP token from the request headers: one
// Authorization header, scheme Bearer, a JWT whose claims say
// principal_kind "agent" and agent_purpose "mcp" (mcp-agent-tokens.md §1).
// The claims are read, not verified: the hosted MCP verifies. Reading them
// keeps the daemon from relaying a person's connection token or an upload
// bearer, which would make it a relay for a credential wider than the
// agent's own (D1).
func agentBearer(h http.Header) (string, error) {
	vals := h.Values("Authorization")
	if len(vals) != 1 {
		return "", errors.New("send exactly one Authorization: Bearer header carrying your enrolled agent's MCP token (`cilock agent bearer --resource <platform>/mcp`)")
	}
	scheme, tok, ok := strings.Cut(vals[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || tok == "" || strings.ContainsAny(tok, " \t") {
		return "", errors.New("the Authorization header is not a Bearer token")
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", errors.New("the bearer is not an agent MCP token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("the bearer is not an agent MCP token")
	}
	var c struct {
		Kind    string `json:"principal_kind"`
		Purpose string `json:"agent_purpose"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Kind != "agent" || c.Purpose != "mcp" {
		return "", errors.New("the bearer is not an enrolled agent's MCP token; cilockd relays only `cilock agent bearer --resource <platform>/mcp`, never a person's connection token or an upload bearer")
	}
	return tok, nil
}

// hostedReply is one hosted answer: the JSON-RPC result or error, or, when
// the hosted server refused at the HTTP layer, its status and challenge.
type hostedReply struct {
	result    json.RawMessage
	rpcErr    *jsonrpc.Error
	status    int
	challenge string
	body      string
}

// refusedError is a hosted HTTP-level refusal (401, 403, 503 ...).
type refusedError struct{ rep *hostedReply }

func (e *refusedError) Error() string {
	return fmt.Sprintf("cilockd: the hosted MCP refused the request (status %d)", e.rep.status)
}

func (r *Relay) post(ctx context.Context, bearer, method string, params any) (*hostedReply, error) {
	body, err := json.Marshal(map[string]any{"jsonrpc": jsonrpcVersion, "id": 1, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.Endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", relayProtocol)
	req.Header.Set("Authorization", "Bearer "+bearer)
	resp, err := r.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("cilockd: the hosted MCP did not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRelayBody+1))
	if err != nil {
		return nil, fmt.Errorf("cilockd: reading the hosted MCP: %w", err)
	}
	if len(raw) > maxRelayBody {
		return nil, fmt.Errorf("cilockd: the hosted MCP answered more than %d bytes", maxRelayBody)
	}
	if resp.StatusCode != http.StatusOK {
		return &hostedReply{status: resp.StatusCode, challenge: resp.Header.Get("WWW-Authenticate"), body: string(raw)}, nil
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		raw = lastSSEData(raw)
	}
	var rpc struct {
		Result json.RawMessage `json:"result"`
		Error  *jsonrpc.Error  `json:"error"`
	}
	if err := json.Unmarshal(raw, &rpc); err != nil {
		return nil, fmt.Errorf("cilockd: the hosted MCP answered no JSON-RPC response: %w", err)
	}
	if rpc.Error == nil && len(rpc.Result) == 0 {
		return nil, errors.New("cilockd: the hosted MCP answered neither a result nor an error")
	}
	return &hostedReply{result: rpc.Result, rpcErr: rpc.Error, status: resp.StatusCode}, nil
}

// lastSSEData is the last data line of an event stream: the response to the
// one request sent.
func lastSSEData(raw []byte) []byte {
	var out []byte
	for _, line := range strings.Split(string(raw), "\n") {
		if d, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "data: "); ok {
			out = []byte(d)
		}
	}
	return out
}

// List is the hosted catalog for bearer, every page, in hosted order. Any
// failure is an error: a partial catalog is never served (UNBOUND_EXACT).
func (r *Relay) List(ctx context.Context, bearer string) ([]*mcp.Tool, error) {
	var all []*mcp.Tool
	cursor := ""
	for page := 0; page < maxRelayPages; page++ {
		params := map[string]any{}
		if cursor != "" {
			params["cursor"] = cursor
		}
		rep, err := r.post(ctx, bearer, methodToolsList, params)
		if err != nil {
			return nil, err
		}
		if rep.status != http.StatusOK {
			return nil, &refusedError{rep: rep}
		}
		if rep.rpcErr != nil {
			return nil, fmt.Errorf("cilockd: the hosted MCP refused tools/list: %w", rep.rpcErr)
		}
		var lr mcp.ListToolsResult
		if err := json.Unmarshal(rep.result, &lr); err != nil {
			return nil, fmt.Errorf("cilockd: hosted tools/list: %w", err)
		}
		all = append(all, lr.Tools...)
		if lr.NextCursor == "" {
			return all, nil
		}
		cursor = lr.NextCursor
	}
	return nil, fmt.Errorf("cilockd: the hosted tools/list did not end within %d pages", maxRelayPages)
}

// Call relays one tools/call of the hosted tool name (without the prefix),
// after checking that the hosted catalog lists it for bearer. The hosted
// result or JSON-RPC error is returned as the hosted server wrote it; an
// HTTP-level refusal becomes a tool error carrying the hosted status and
// WWW-Authenticate challenge unchanged (D3).
func (r *Relay) Call(ctx context.Context, bearer, name string, args json.RawMessage) (*mcp.CallToolResult, error) {
	tools, err := r.List(ctx, bearer)
	var refused *refusedError
	if errors.As(err, &refused) {
		return hostedRefusal(refused.rep), nil
	}
	if err != nil {
		return relayFailure(err), nil
	}
	listed := false
	for _, t := range tools {
		listed = listed || t.Name == name
	}
	if !listed {
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("unknown tool %q", RoutedPrefix+name)}
	}
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	rep, err := r.post(ctx, bearer, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return relayFailure(err), nil
	}
	if rep.status != http.StatusOK {
		return hostedRefusal(rep), nil
	}
	if rep.rpcErr != nil {
		return nil, rep.rpcErr
	}
	var out mcp.CallToolResult
	if err := json.Unmarshal(rep.result, &out); err != nil {
		return relayFailure(fmt.Errorf("cilockd: hosted tools/call result: %w", err)), nil
	}
	return &out, nil
}

func hostedRefusal(rep *hostedReply) *mcp.CallToolResult {
	sc := map[string]any{"hosted_status": rep.status, "www_authenticate": rep.challenge, "hosted_body": rep.body}
	text := fmt.Sprintf("the hosted MCP refused this token (HTTP %d %s); mint a fresh one with `cilock agent bearer --resource <platform>/mcp`", rep.status, rep.challenge)
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: text}}, StructuredContent: sc}
}

func relayFailure(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
		StructuredContent: map[string]any{"error": "hosted_unreachable", "detail": err.Error()}}
}

func relayRefusal(err error) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: err.Error()}},
		StructuredContent: map[string]any{"error": "no_agent_token", "detail": err.Error()}}
}

// routeHosted is the receiving middleware that serves the routed namespace:
// tools/list gains the hosted catalog for the caller's agent token, and a
// tools/call in the namespace is relayed with that token. Without an agent
// token nothing is listed and every routed call is refused in the daemon,
// before any request leaves it.
func routeHosted(relay *Relay) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			switch method {
			case methodToolsList:
				res, err := next(ctx, method, req)
				if lr, ok := res.(*mcp.ListToolsResult); ok && err == nil {
					relay.appendHosted(ctx, requestHeader(req), lr)
				}
				return res, err
			case methodToolsCall:
				if p, ok := req.GetParams().(*mcp.CallToolParamsRaw); ok && relay.Routes(p.Name) {
					return relay.callRouted(ctx, requestHeader(req), p)
				}
			}
			return next(ctx, method, req)
		}
	}
}

func requestHeader(req mcp.Request) http.Header {
	if ex := req.GetExtra(); ex != nil {
		return ex.Header
	}
	return nil
}

// appendHosted adds the hosted catalog for the caller's agent token to lr,
// renamed into the routed namespace. With no agent token, or a catalog the
// hosted server did not answer in full, it adds nothing: listing fewer tools
// grants nothing, and every call is checked again on its own.
func (r *Relay) appendHosted(ctx context.Context, hdr http.Header, lr *mcp.ListToolsResult) {
	bearer, err := agentBearer(hdr)
	if err != nil {
		return
	}
	hosted, err := r.List(ctx, bearer)
	if err != nil {
		return
	}
	for _, t := range hosted {
		c := *t
		c.Name = RoutedPrefix + t.Name
		lr.Tools = append(lr.Tools, &c)
	}
}

func (r *Relay) callRouted(ctx context.Context, hdr http.Header, p *mcp.CallToolParamsRaw) (mcp.Result, error) {
	bearer, err := agentBearer(hdr)
	if err != nil {
		return relayRefusal(err), nil
	}
	return r.Call(ctx, bearer, strings.TrimPrefix(p.Name, RoutedPrefix), p.Arguments)
}
