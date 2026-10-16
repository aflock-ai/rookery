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

// jade:ring local

package cilockd

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
)

type reqMod func(*http.Request)

func setHost(h string) reqMod { return func(r *http.Request) { r.Host = h } }
func setHdr(k string, v ...string) reqMod {
	return func(r *http.Request) { r.Header.Del(k); r.Header[k] = v }
}
func delHdr(k string) reqMod    { return func(r *http.Request) { r.Header.Del(k) } }
func setMethod(m string) reqMod { return func(r *http.Request) { r.Method = m } }
func setPath(p string) reqMod   { return func(r *http.Request) { r.URL.Path = p } }

// serve runs one request through Guard. The base request is the one a
// correctly configured client sends; each case changes one dimension.
func serve(t *testing.T, mods ...reqMod) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/git/sign-commit", strings.NewReader(`{}`))
	r.Host = ListenAddr
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(ProtocolHeader, "1")
	for _, m := range mods {
		m(r)
	}
	reached := false
	w := httptest.NewRecorder()
	Guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })).ServeHTTP(w, r)
	return w, reached
}

func requireRefused(t *testing.T, w *httptest.ResponseRecorder, reached bool, status int, code string) {
	t.Helper()
	if reached {
		t.Fatalf("handler reached; want %s", code)
	}
	if w.Code != status {
		t.Fatalf("status %d, want %d (body %s)", w.Code, status, w.Body)
	}
	var ref Refusal
	if err := json.Unmarshal(w.Body.Bytes(), &ref); err != nil {
		t.Fatalf("body is not a refusal object: %v: %s", err, w.Body)
	}
	if ref.Code != code || ref.Decision != "REFUSED" || ref.RetryWithoutChanges || ref.Remediation.Command != nil || ref.Protocol != 1 {
		t.Fatalf("refusal %+v, want code %s, REFUSED, retry false, command null, protocol 1", ref, code)
	}
	requireNoCORS(t, w.Header())
}

func requireNoCORS(t *testing.T, h http.Header) {
	t.Helper()
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Fatalf("response carries CORS header %s", k)
		}
	}
	if h.Get(ProtocolHeader) != "1" {
		t.Fatalf("response lacks %s: 1", ProtocolHeader)
	}
}

func TestCD27_GuardAdmitsTheConfiguredClient(t *testing.T) {
	for _, mods := range [][]reqMod{
		nil,
		{setHost("localhost:7717")},
		{setHost("[::1]:7717")},
		{setHdr("Origin", "http://127.0.0.1:7717")},
		{setHdr("Origin", "http://localhost:7717")},
		{setHdr("Origin", "http://[::1]:7717")},
		{setHdr("Content-Type", "application/json; charset=utf-8")},
		{setHdr("Content-Type", "Application/JSON;charset=UTF-8")},
		{setMethod(http.MethodGet), delHdr("Content-Type")},
		{setPath("/mcp"), delHdr(ProtocolHeader)}, // MCP speaks MCP-Protocol-Version
	} {
		w, reached := serve(t, mods...)
		if !reached || w.Code != http.StatusOK {
			t.Fatalf("refused a correct request: %d %s", w.Code, w.Body)
		}
		requireNoCORS(t, w.Header())
	}
}

// DNS rebinding: the page's name resolves to 127.0.0.1, so only Host says
// whose name the browser thinks it is talking to.
func TestCD27_GuardRefusesForeignHost(t *testing.T) {
	for _, h := range []string{
		"evil.example:7717", "evil.example", "", "127.0.0.1", "localhost", "[::1]",
		"localhost.:7717", "LOCALHOST:7717", "Localhost:7717", "127.0.0.2:7717", "127.1:7717",
		"[0:0:0:0:0:0:0:1]:7717", "[::ffff:127.0.0.1]:7717", "0.0.0.0:7717", "127.0.0.1:7718",
		"127.0.0.1:07717", "127.0.0.1:7717.evil.example", "localhost:7717.", "2130706433:7717",
	} {
		t.Run(h, func(t *testing.T) {
			w, reached := serve(t, setHost(h), setMethod(http.MethodGet))
			requireRefused(t, w, reached, http.StatusForbidden, CodeHostRefused)
		})
	}
}

func TestCD27_GuardRefusesForeignOrigin(t *testing.T) {
	for _, o := range [][]string{
		{"https://evil.example"}, {"http://evil.example:7717"}, {"null"}, {""},
		{"https://127.0.0.1:7717"}, {"http://127.0.0.1"}, {"http://localhost"}, {"http://[::1]"},
		{"http://LOCALHOST:7717"}, {"http://127.0.0.1:7717/"}, {"http://localhost.:7717"},
		{"http://127.0.0.1:7717.evil.example"}, {"http://127.0.0.2:7717"}, {"http://127.0.0.1:80"},
		{"http://127.0.0.1:7717", "https://evil.example"}, {"http://127.0.0.1:7717", "http://127.0.0.1:7717"},
	} {
		t.Run(strings.Join(o, "|"), func(t *testing.T) {
			for _, m := range []string{http.MethodPost, http.MethodGet} { // §4.1 rule 5: GET too
				w, reached := serve(t, setHdr("Origin", o...), setMethod(m))
				requireRefused(t, w, reached, http.StatusForbidden, CodeOriginRefused)
			}
		})
	}
}

// The CORS simple-request content types are exactly what a cross-site page
// can POST without a preflight; none may reach a handler.
func TestCD27_GuardRefusesNonJSONBody(t *testing.T) {
	for _, ct := range [][]string{
		{"text/plain"}, {"text/plain;charset=UTF-8"}, {"application/x-www-form-urlencoded"},
		{"multipart/form-data; boundary=x"}, {}, {""}, {"application/jsonx"}, {"application/json-seq"},
		{"application/merge-patch+json"}, {"application/json; charset=latin1"}, {"application/json; x=y"},
		{"text/plain; application/json"}, {"application/json", "application/json"},
	} {
		t.Run(strings.Join(ct, "|"), func(t *testing.T) {
			for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
				mods := []reqMod{setMethod(m), delHdr("Content-Type")}
				if len(ct) > 0 {
					mods = append(mods, setHdr("Content-Type", ct...))
				}
				w, reached := serve(t, mods...)
				requireRefused(t, w, reached, http.StatusUnsupportedMediaType, CodeContentTypeRefused)
			}
		})
	}
}

func TestCD20_GuardRefusesMissingOrWrongProtocol(t *testing.T) {
	for _, v := range [][]string{nil, {""}, {"0"}, {"2"}, {"01"}, {"1.0"}, {"1, 1"}, {"1", "1"}, {"1", "2"}} {
		t.Run(strings.Join(v, "|"), func(t *testing.T) {
			for _, p := range []string{"/git/sign-commit", "/", "/mcp/", "//mcp", "/MCP", "/enroll/begin"} {
				mods := []reqMod{setPath(p), delHdr(ProtocolHeader)}
				if v != nil {
					mods = append(mods, setHdr(ProtocolHeader, v...))
				}
				w, reached := serve(t, mods...)
				requireRefused(t, w, reached, http.StatusBadRequest, CodeClientVersion)
			}
		})
	}
}

// Over a real socket: an absolute-form request line names the rebinding
// host even when the Host header is ours, and Go's server takes the request
// line's authority. The guard must see that one.
func TestCD27_GuardRefusesAbsoluteFormRebinding(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cilockd is linux and darwin only; bind refuses other platforms")
	}
	ln, err := bind(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: Guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler reached")
	}))}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = conn.Write([]byte("POST http://evil.example:7717/git/x HTTP/1.1\r\nHost: 127.0.0.1:7717\r\n" +
		"Content-Type: application/json\r\nCilockd-Protocol: 1\r\nContent-Length: 2\r\n\r\n{}"))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var ref Refusal
	if err := json.NewDecoder(resp.Body).Decode(&ref); err != nil || resp.StatusCode != http.StatusForbidden || ref.Code != CodeHostRefused {
		t.Fatalf("got %d %+v %v, want 403 %s", resp.StatusCode, ref, err, CodeHostRefused)
	}
}
