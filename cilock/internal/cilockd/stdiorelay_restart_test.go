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

package cilockd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// The upgrade sequence the review named: cilock is upgraded while an older
// cilockd keeps running. The shim sends no token, the old daemon lists no
// hosted tool, and without this the agent is told nothing.
func TestShimNamesTheRestartWhenTheDaemonDoesNotMint(t *testing.T) {
	list := `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"status","inputSchema":{"type":"object"}}]}}`
	q := relayRequest{Method: methodToolsList}
	for _, tc := range []struct {
		name   string
		header string
		bearer bool
		want   bool
	}{
		{"older daemon, no token sent", "", false, true},
		{"daemon that mints", "1", false, false},
		{"current daemon that cannot mint", "0", false, false},
		{"shim that sends its own token (windows pipe)", "", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := &StdioRelay{Platform: "https://platform.example"}
			if tc.bearer {
				rr.Bearer = func(context.Context) (string, error) { return "", nil }
			}
			rec := httptest.NewRecorder()
			if tc.header != "" {
				rec.Header().Set(MintsHeader, tc.header)
			}
			rec.Header().Set("Content-Type", "application/json")
			_, _ = rec.WriteString(list)
			var out strings.Builder
			rr.deliver(&out, q, rec.Result())
			got := out.String()
			if has := strings.Contains(got, RestartNoticeTool); has != tc.want {
				t.Fatalf("restart notice present=%v want %v: %s", has, tc.want, got)
			}
			var m struct {
				Result struct {
					Tools []struct{ Name string } `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(got), &m); err != nil || len(m.Result.Tools) == 0 || m.Result.Tools[0].Name != "status" {
				t.Fatalf("the daemon's own tools were altered: %v %s", err, got)
			}
		})
	}
}

// The notice is only a hint: an answer that is not a tools/list result is
// passed through byte for byte.
func TestRestartNoticeNeverAltersWhatItCannotRead(t *testing.T) {
	for _, in := range []string{`{"jsonrpc":"2.0","id":1,"result":{"content":[]}}`, `{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}`, `[1]`} {
		if got, listed := withRestartNotice([]byte(in), "n"); string(got) != in || listed {
			t.Errorf("%s was altered to %s (listed %v)", in, got, listed)
		}
	}
}

// A daemon wired to mint says 1 on every MCP answer, and one of this build
// wired without a minter says 0; only an older build says nothing, and that
// difference is what the shim reads.
func TestMintsHeaderFollowsTheDaemonsMinter(t *testing.T) {
	for _, tc := range []struct {
		name string
		mint TokenSource
		want string
	}{{"minting daemon", &fakeMint{tok: agentToken}, "1"}, {"daemon with no minter", nil, "0"}} {
		t.Run(tc.name, func(t *testing.T) {
			addr := mintDaemon(t, newFakeHosted(t), tc.mint, ownerCaller)
			req, err := http.NewRequest(http.MethodPost, "http://"+addr+mcpPath, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Host = ListenAddr
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			req.Header.Set("MCP-Protocol-Version", legacyEra)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if got := resp.Header.Get(MintsHeader); got != tc.want {
				t.Fatalf("%s: %s = %q, want %q", tc.name, MintsHeader, got, tc.want)
			}
		})
	}
}

// The sequence the review named: a client lists tools beside an older
// cilockd, sees the restart tool, and calls it. The shim answers that call
// itself with the notice; the older daemon, which has no such tool, is never
// asked.
func TestShimAnswersTheRestartToolItListed(t *testing.T) {
	var calls atomic.Int32
	old := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var q relayRequest
		_ = json.NewDecoder(req.Body).Decode(&q)
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + string(q.ID) + `,"result":{"tools":[{"name":"status","inputSchema":{"type":"object"}}]}}`))
	}))
	t.Cleanup(old.Close)
	rr := &StdioRelay{Platform: "https://platform.example"}
	var out strings.Builder
	listMsg := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	var list relayRequest
	if err := json.Unmarshal([]byte(listMsg), &list); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, old.URL, strings.NewReader(listMsg))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := old.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rr.deliver(&out, list, resp)
	_ = resp.Body.Close()
	if !strings.Contains(out.String(), RestartNoticeTool) {
		t.Fatalf("the older daemon's list carried no restart tool: %s", out.String())
	}
	out.Reset()
	rr.handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"`+RestartNoticeTool+`","arguments":{}}}`), &out)
	var got struct {
		ID     int `json:"id"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &got); err != nil {
		t.Fatalf("the restart call got no JSON-RPC answer: %v %q", err, out.String())
	}
	if got.ID != 2 || !got.Result.IsError || len(got.Result.Content) != 1 || got.Result.Content[0].Text != restartNotice {
		t.Fatalf("the restart call did not answer the notice: %s", out.String())
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the daemon was asked %d times; only the list should reach it", n)
	}
}

// deliverJSON hands rr a daemon's JSON answer to q, with the Cilockd-Mints
// header mints ("" for an older daemon that sends none), and returns what the
// shim wrote.
func deliverJSON(rr *StdioRelay, q relayRequest, mints, body string) string {
	rec := httptest.NewRecorder()
	if mints != "" {
		rec.Header().Set(MintsHeader, mints)
	}
	rec.Header().Set("Content-Type", "application/json")
	_, _ = rec.WriteString(body)
	var out strings.Builder
	rr.deliver(&out, q, rec.Result())
	return out.String()
}

// A paged tools/list from an older daemon names the restart tool once, on its
// last page (#25738): a page with a nextCursor is passed through as it came.
func TestRestartToolIsListedOnlyOnTheLastPage(t *testing.T) {
	q := relayRequest{Method: methodToolsList}
	for _, tc := range []struct {
		name, cursor string
		want         bool
	}{
		{"a page with more to come", `,"nextCursor":"p2"`, false},
		{"the last page, no cursor", ``, true},
		{"the last page, an empty cursor", `,"nextCursor":""`, true},
		{"the last page, a null cursor", `,"nextCursor":null`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rr := &StdioRelay{Platform: "https://platform.example"}
			body := `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"status","inputSchema":{"type":"object"}}]` + tc.cursor + `}}`
			got := deliverJSON(rr, q, "", body)
			if has := strings.Contains(got, RestartNoticeTool); has != tc.want {
				t.Fatalf("restart tool listed=%v want %v: %s", has, tc.want, got)
			}
			if !tc.want && strings.TrimSpace(got) != body {
				t.Fatalf("a page with more to come was altered: %s", got)
			}
		})
	}
}

// The shim answers the restart tool only while its latest list carried it
// (#25738). A client that kept the tool from a list before the daemon was
// restarted, or from another session, is not told to restart a daemon that
// now says it mints: the call is relayed, and the shim does not answer it.
func TestShimAnswersTheRestartToolOnlyWhileItsListCarriesIt(t *testing.T) {
	list := relayRequest{Method: methodToolsList}
	oldList := `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"status","inputSchema":{"type":"object"}}]}}`
	call := []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + RestartNoticeTool + `","arguments":{}}}`)
	answered := func(rr *StdioRelay) bool {
		var out strings.Builder
		rr.handle(context.Background(), call, &out)
		return strings.Contains(out.String(), restartNotice)
	}
	t.Run("no list yet", func(t *testing.T) {
		rr := &StdioRelay{Platform: "https://platform.example"}
		if answered(rr) {
			t.Fatal("the shim answered a restart tool it never listed")
		}
	})
	for _, mints := range []string{"1", "0"} {
		t.Run("daemon restarted, mints="+mints, func(t *testing.T) {
			rr := &StdioRelay{Platform: "https://platform.example"}
			if !strings.Contains(deliverJSON(rr, list, "", oldList), RestartNoticeTool) {
				t.Fatal("the older daemon's list carried no restart tool")
			}
			if !answered(rr) {
				t.Fatal("the shim did not answer the restart tool it listed")
			}
			deliverJSON(rr, relayRequest{Method: "ping"}, mints, `{"jsonrpc":"2.0","id":3,"result":{}}`)
			if answered(rr) {
				t.Fatal("the shim told the client to restart a daemon that now says whether it mints")
			}
		})
	}
}
