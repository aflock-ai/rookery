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
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

// maxMCPBody bounds what the stub reads of a POST that passed the guard.
const maxMCPBody = 1 << 20

// Handler is the daemon's whole HTTP surface in this phase: Guard in front of
// every route, then the MCP endpoint. Paths are matched exactly, never through
// http.ServeMux, whose path cleaning would answer "//mcp" with a redirect.
// While id's self-test has failed, everything but the status tool is refused
// with the self-test-failed reply (cilockd.md §3.2).
func Handler(id *Identity) http.Handler {
	return Guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != mcpPath {
			if !id.Passed() {
				writeRefusal(w, http.StatusServiceUnavailable, selfTestRefusal())
				return
			}
			http.NotFound(w, r)
			return
		}
		serveMCP(w, r, id)
	}))
}

// serveMCP answers GET, DELETE and every other non-POST 405: the stateless
// server opens no stream in either era (cilockd.md §4.1, "Eras"). A POST gets
// the status stub until the go-sdk server replaces it (phase1-pr-plan.md P07).
func serveMCP(w http.ResponseWriter, r *http.Request, id *Identity) {
	if r.Method != http.MethodPost {
		if !id.Passed() {
			writeRefusal(w, http.StatusServiceUnavailable, selfTestRefusal())
			return
		}
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "cilockd serves no stream; POST only", http.StatusMethodNotAllowed)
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
	// Exactly one JSON value: a second decode must hit EOF, so a valid request
	// followed by garbage or by another object is malformed, not served.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxMCPBody))
	err := dec.Decode(&req)
	if err == nil {
		if trailing := dec.Decode(&json.RawMessage{}); trailing != io.EOF {
			err = errors.New("trailing data after the request")
		}
	}
	if err != nil || req.JSONRPC != "2.0" {
		resp["id"] = nil
		resp["error"] = map[string]any{"code": -32700, "message": "not a JSON-RPC 2.0 request"}
		writeJSON(w, resp)
		return
	}
	resp["id"] = req.ID
	if req.Method != "tools/call" || req.Params.Name != "status" {
		if !id.Passed() {
			writeRefusal(w, http.StatusServiceUnavailable, selfTestRefusal())
			return
		}
		resp["error"] = map[string]any{"code": -32601, "message": "this cilockd skeleton serves only the status tool"}
		writeJSON(w, resp)
		return
	}
	// status re-runs the self-test (§11.3); on failure the reply is the
	// refusal alone. The stub names no caller, principal, workspace or
	// credential: nothing here reads the peer's identity yet (P06).
	var out any = selfTestRefusal()
	isError := true
	if id.Check(r.Context()) {
		out = map[string]any{"daemon": "cilockd", "protocol": ProtocolVersion, "phase": "skeleton", "identity_selftest": statusPass}
		isError = false
	}
	text, _ := json.Marshal(out)
	resp["result"] = map[string]any{
		"content":           []map[string]string{{"type": "text", "text": string(text)}},
		"structuredContent": out,
		"isError":           isError,
	}
	writeJSON(w, resp)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(v)
}
