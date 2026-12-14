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

package mcptools

import (
	"strings"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/catalog"
)

// ListTools is the tools/list result: every live tool, with its schema, its
// class and reason in _meta, and the hints an MCP client shows a user. A
// deferred tool is not listed (cilock-d-ux.md F16: a caller shown tools it can
// never run gave up); a call naming one still gets its refusal, and
// `cilock daemon mcp-parity` lists every tool with its class.
func (r *Registry) ListTools() map[string]any {
	tools := make([]map[string]any, 0, len(r.tools))
	for _, t := range r.Tools() {
		if t.Class != Live {
			continue
		}
		desc := strings.TrimSpace(t.Description)
		tools = append(tools, map[string]any{
			"name":        t.Name,
			keyDesc:       strings.TrimSpace(desc),
			"inputSchema": t.InputSchema,
			"annotations": map[string]any{
				"title":        "cilock " + t.Path,
				"readOnlyHint": t.Class == Live,
				// A live tool may fetch from a caller-named URL (doctor,
				// verify), so none is a closed world.
				"openWorldHint": true,
			},
			"_meta": map[string]any{"class": t.Class, "reason": t.Reason, "command": "cilock " + t.Path},
		})
	}
	return map[string]any{"tools": tools}
}

// refusalContent is the catalog's rendering of r: its plain first line, the
// specific reason, and the cilockd-refusal: line, plus the §4.5 object that
// line carries. The reason travels as detail.reason.
func refusalContent(r *Refusal) (lines []string, obj map[string]any) {
	rendered, err := catalog.Render(r.Code, map[string]string{"reason": r.Why})
	first, line, _ := strings.Cut(rendered, "\n")
	obj, ok := catalog.ParseLine(line)
	if err != nil || !ok {
		// Unreachable for this package's codes (TestEveryCodeIsCatalogued);
		// still a refusal, never a run.
		return []string{r.Why}, map[string]any{"code": r.Code, "decision": "REFUSED", "why": r.Why}
	}
	return []string{first, r.Why, line}, obj
}

// CallToolResult is the tools/call result for an outcome, with the verified
// caller in _meta.caller on every answer that had one. ok is false for an
// unknown tool, which the listener answers with JSON-RPC -32602 instead.
func (o Outcome) CallToolResult() (result map[string]any, ok bool) {
	if o.UnknownTool {
		return nil, false
	}
	res := map[string]any{}
	if o.Caller != nil {
		res["_meta"] = map[string]any{"caller": o.Caller}
	}
	text := func(s string) map[string]any { return map[string]any{keyType: "text", "text": s} }
	if o.Refusal != nil {
		lines, obj := refusalContent(o.Refusal)
		content := make([]map[string]any, 0, len(lines))
		for _, l := range lines {
			content = append(content, text(l))
		}
		res["isError"] = true
		res["structuredContent"] = obj
		res["content"] = content
		return res, true
	}
	content := []map[string]any{text(o.Stdout)}
	if o.Stderr != "" {
		content = append(content, text(o.Stderr))
	}
	if o.Err != "" {
		content = append(content, text("error: "+o.Err))
	}
	res["content"] = content
	res["isError"] = o.Err != ""
	if o.Structured != nil {
		res["structuredContent"] = o.Structured
	}
	return res, true
}
