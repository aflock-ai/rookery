// jade:ring local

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

package nodeevidence

import (
	"fmt"
	"strings"
	"testing"
)

// Golden digests computed independently with shasum -a 256 over the bytes.
const (
	goldenAllowlistOne = "770bdee8f07665ce425ebc7a60a202af709ec1c9f1efb4d85aa7f8654a0f5dc2" // "api.anthropic.com:443\n"
	goldenAllowlistTwo = "a085f41f00fd998b62310677041b09aa9022e51b102d7ed3127bc2ca69fa82fc" // + "api.openai.com:443\n"
)

func TestParseAllowlistAcceptsOnlyCanonicalBytes(t *testing.T) {
	got, err := ParseAllowlist([]byte("api.anthropic.com:443\napi.openai.com:443\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []Endpoint{{"api.anthropic.com", 443}, {"api.openai.com", 443}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if d := AllowlistSHA256(got); d != goldenAllowlistTwo {
		t.Fatalf("digest %s, want %s", d, goldenAllowlistTwo)
	}
	if d := AllowlistSHA256([]Endpoint{{"api.anthropic.com", 443}}); d != goldenAllowlistOne {
		t.Fatalf("digest %s, want %s", d, goldenAllowlistOne)
	}

	long := strings.Repeat("a", 63)
	ok := []string{
		"a.b:1\n",
		"x-1.example.com:65535\n",
		long + "." + long + ".com:443\n",
		"api.example.com:443\napi.example.com:8443\n", // same host, ports in order
	}
	for _, s := range ok {
		if _, err := ParseAllowlist([]byte(s)); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}

	var many strings.Builder
	for i := 0; i <= MaxAllowlist; i++ {
		fmt.Fprintf(&many, "h%03d.example.com:443\n", i)
	}
	refused := map[string]string{
		"empty":               "",
		"no trailing LF":      "api.anthropic.com:443",
		"CRLF":                "api.anthropic.com:443\r\n",
		"blank line":          "api.anthropic.com:443\n\n",
		"comment":             "# hosts\napi.anthropic.com:443\n",
		"leading space":       " api.anthropic.com:443\n",
		"uppercase":           "API.anthropic.com:443\n",
		"trailing dot":        "api.anthropic.com.:443\n",
		"single label":        "localhost:443\n",
		"wildcard":            "*.anthropic.com:443\n",
		"ipv4 literal":        "1.2.3.4:443\n",
		"numeric tld":         "a.123:443\n",
		"ipv6 literal":        "[::1]:443\n",
		"no port":             "api.anthropic.com\n",
		"port zero":           "api.anthropic.com:0\n",
		"port too big":        "api.anthropic.com:65536\n",
		"port leading zero":   "api.anthropic.com:0443\n",
		"port sign":           "api.anthropic.com:+443\n",
		"label leading dash":  "-api.anthropic.com:443\n",
		"label trailing dash": "api-.anthropic.com:443\n",
		"empty label":         "api..anthropic.com:443\n",
		"label too long":      strings.Repeat("a", 64) + ".com:443\n",
		"name too long":       strings.Repeat(long+".", 4) + "com:443\n",
		"underscore":          "a_b.example.com:443\n",
		"non-ascii":           "äpi.example.com:443\n",
		"userinfo":            "u@api.example.com:443\n",
		"unsorted":            "api.openai.com:443\napi.anthropic.com:443\n",
		"duplicate":           "api.anthropic.com:443\napi.anthropic.com:443\n",
		"ports out of order":  "api.example.com:8443\napi.example.com:443\n",
		"too many entries":    many.String(),
		"nul":                 "api.anthropic.com:443\x00\n",
		"two colons":          "api.anthropic.com:443:1\n",
		"space before port":   "api.anthropic.com: 443\n",
	}
	for name, s := range refused {
		if eps, err := ParseAllowlist([]byte(s)); err == nil {
			t.Errorf("%s: %q accepted as %v", name, s, eps)
		}
	}
}

func TestRenderAllowlistRoundTrips(t *testing.T) {
	in := []byte("api.anthropic.com:443\napi.openai.com:443\n")
	eps, err := ParseAllowlist(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := RenderAllowlist(eps); string(got) != string(in) {
		t.Fatalf("render %q, want %q", got, in)
	}
}

func exampleEgressLog() LaunchEgress {
	return LaunchEgress{
		LaunchID: "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50", ReceiptGitoid: "gitoid:blob:sha256:" + hex64("a"),
		Status: StatusObserved, ListenerInode: 88231, ProxyAllowlistSHA256: goldenAllowlistOne,
		StartedAt: ts("2026-10-20T11:00:00Z"), EndedAt: ts("2026-10-20T11:30:00Z"),
		Endpoints: []EgressEndpoint{{Host: "api.anthropic.com", Port: 443, Connections: 1, BytesUp: 10, BytesDown: 20,
			FirstAt: ts("2026-10-20T11:00:05Z"), LastAt: ts("2026-10-20T11:10:05Z"), OpenMS: 600000}},
		Connections: []EgressConnection{{Host: "api.anthropic.com", Port: 443, ALPN: []string{ALPNH2, ALPNHTTP11},
			OpenedAt: ts("2026-10-20T11:00:05Z"), ClosedAt: ts("2026-10-20T11:10:05Z"), BytesUp: 10, BytesDown: 20}},
		ConnectionsOmitted: 0,
		Refused:            []EgressRefusal{{Reason: RefusedNotAllowlisted, Count: 2}},
	}
}

func TestEgressLogSchema(t *testing.T) {
	s := compile(t, EgressLogSchema())
	set := func(path string, v any) func(map[string]any) {
		return func(m map[string]any) {
			keys := strings.Split(path, ".")
			for _, k := range keys[:len(keys)-1] {
				m = m[k].(map[string]any)
			}
			m[keys[len(keys)-1]] = v
		}
	}
	firstConn := func(key string, v any) func(map[string]any) {
		return func(m map[string]any) { m["connections"].([]any)[0].(map[string]any)[key] = v }
	}
	failed := func(m map[string]any) {
		m["status"] = StatusFailed
		m["proxy_allowlist_sha256"] = ""
		m["endpoints"], m["connections"], m["refused"] = []any{}, []any{}, []any{}
	}
	cases := []struct {
		name string
		mut  func(map[string]any)
		ok   bool
	}{
		{"example", func(map[string]any) {}, true},
		{"failed with empty tables", failed, true},
		{"failed but carries rows", func(m map[string]any) {
			failed(m)
			m["refused"] = []any{map[string]any{"reason": RefusedNotAllowlisted, "count": 1}}
		}, false},
		{"failed but carries a digest", func(m map[string]any) { failed(m); m["proxy_allowlist_sha256"] = goldenAllowlistOne }, false},
		{"observed without a digest", set("proxy_allowlist_sha256", ""), false},
		{"unknown status", set("status", "partial"), false},
		{"agent-chosen alpn", firstConn("alpn", []any{"exfil-bytes"}), false},
		{"alpn other is allowed", firstConn("alpn", []any{ALPNOther}), true},
		{"refusal reason not in the closed set", set("refused", []any{map[string]any{"reason": "evil.example.com", "count": 1}}), false},
		{"refusal carries a host", set("refused", []any{map[string]any{"reason": RefusedNotAllowlisted, "count": 1, "host": "x"}}), false},
		{"port zero", firstConn("port", 0), false},
		{"negative bytes", firstConn("bytes_up", -1), false},
		{"connections past the cap", set("connections", func() []any {
			c := asMap(t, exampleEgressLog())["connections"].([]any)[0]
			out := make([]any, MaxEgressConnections+1)
			for i := range out {
				out[i] = c
			}
			return out
		}()), false},
		{"extra member", set("note", "x"), false},
	}
	for _, c := range cases {
		m := asMap(t, exampleEgressLog())
		c.mut(m)
		err := s.Validate(m)
		if (err == nil) != c.ok {
			t.Errorf("%s: valid=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}
