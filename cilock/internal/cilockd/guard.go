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

// Package cilockd is the experimental cilockd daemon skeleton: the loopback
// listener, the request guard in front of every route, and the systemd unit
// it renders. Design: docs/design/cilockd/cilockd.md (§4.1, §4.5, §11.2).
// Only `cilock daemon`, registered when CILOCK_EXPERIMENTAL_DAEMON=1, reaches
// it. The kernel connection-table lookup (§3.1, peer*.go) runs only in the
// boot and status self-test (selftest.go); the accept wrapper that refuses
// callers by it is a later Phase 1 change (P06).
package cilockd

import (
	"encoding/json"
	"mime"
	"net/http"
	"strconv"
	"strings"
)

const (
	// ListenAddr is the one address the daemon binds (§11.2).
	ListenAddr = "127.0.0.1:7717"
	// ProtocolHeader carries the client/daemon protocol on every non-MCP
	// route, request and response (§4.1).
	ProtocolHeader = "Cilockd-Protocol"
	// ProtocolVersion is n. The supported range is [n-1, n] (§4.1) and n-1
	// is 0, which no client ever spoke, so only "1" is served.
	ProtocolVersion = 1

	// The MCP endpoint speaks MCP-Protocol-Version, not Cilockd-Protocol
	// (§4.1: "Every non-MCP route carries a Cilockd-Protocol"). Exact path:
	// "/mcp/" or "//mcp" are non-MCP routes and must carry the header.
	mcpPath = "/mcp"
)

// Exact bytes only. §4.1 rule 3 says "a loopback literal or localhost with our
// port"; this is the stricter reading: no other 127/8 address, no trailing
// dot, no case folding, no port-less form, no alternate spelling of ::1.
var allowedHosts = map[string]bool{
	"127.0.0.1:7717": true,
	"localhost:7717": true,
	"[::1]:7717":     true,
}

// §4.1 rule 2 lists http://127.0.0.1[:7717] and friends. The port-less form
// is a port-80 origin, a different local service, so it is refused here: the
// stricter reading.
var allowedOrigins = map[string]bool{
	"http://127.0.0.1:7717": true,
	"http://localhost:7717": true,
	"http://[::1]:7717":     true,
}

// Guard refuses, before next ever sees the request: a Host that is not ours
// (DNS rebinding, T17), an Origin that is present and not ours (§4.1 rule 2),
// a body-bearing request that is not application/json (rule 4, the CORS
// simple-request bypass), and a missing or unsupported Cilockd-Protocol.
// It never emits a CORS header and never reads the body.
func Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ProtocolHeader, strconv.Itoa(ProtocolVersion))
		if status, ref := check(r); ref != nil {
			writeRefusal(w, status, ref)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func check(r *http.Request) (int, *Refusal) {
	if !allowedHosts[r.Host] {
		return http.StatusForbidden, newRefusal(CodeHostRefused, "host", ActorAgent,
			"the Host header is not a loopback name with port 7717; point the client at http://127.0.0.1:7717",
			map[string]string{"host": r.Host})
	}
	if origins := r.Header.Values("Origin"); len(origins) > 1 || (len(origins) == 1 && !allowedOrigins[origins[0]]) {
		return http.StatusForbidden, newRefusal(CodeOriginRefused, "origin", ActorHuman,
			"a request carrying a foreign Origin is a browser page talking to cilockd; close the page, or fix the client's Origin",
			map[string]string{"origin": strings.Join(origins, ", ")})
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !isJSON(r.Header.Values("Content-Type")) {
		return http.StatusUnsupportedMediaType, newRefusal(CodeContentTypeRefused, "content-type", ActorAgent,
			"a request with a body must be Content-Type: application/json",
			map[string]string{"content_type": strings.Join(r.Header.Values("Content-Type"), ", ")})
	}
	if r.URL.Path != mcpPath {
		got := r.Header.Values(ProtocolHeader)
		if len(got) != 1 || got[0] != strconv.Itoa(ProtocolVersion) {
			client := "absent"
			if len(got) > 0 {
				client = strings.Join(got, ", ")
			}
			return http.StatusBadRequest, newRefusal(CodeClientVersion, "protocol", ActorHuman,
				"this client does not speak the daemon's protocol; upgrade the client or the daemon so both speak "+ProtocolHeader+": 1",
				map[string]string{"client_protocol": client, "daemon_protocol": strconv.Itoa(ProtocolVersion)})
		}
	}
	return 0, nil
}

// isJSON admits exactly one Content-Type whose media type is
// application/json, with no parameter but charset=utf-8.
func isJSON(values []string) bool {
	if len(values) != 1 {
		return false
	}
	mt, params, err := mime.ParseMediaType(values[0])
	if err != nil || mt != "application/json" {
		return false
	}
	for k, v := range params {
		if k != "charset" || !strings.EqualFold(v, "utf-8") {
			return false
		}
	}
	return true
}

func writeRefusal(w http.ResponseWriter, status int, ref *Refusal) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ref)
}
