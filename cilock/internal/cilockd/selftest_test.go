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
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// state.json goes to the public directory the OS's own unit creates: the
// systemd RuntimeDirectory on Linux, the layout's DarwinPublicDir on macOS.
// /run does not exist on macOS, so one Linux constant for both left every Mac
// daemon logging "state.json not written" (cilock-d-ux.md F9).
func TestPublicStateDirIsTheOSUnitsDir(t *testing.T) {
	if got := publicStateDirFor(goosDarwin); got != DarwinPublicDir {
		t.Errorf("darwin: %q, want DarwinPublicDir %q", got, DarwinPublicDir)
	}
	if got := publicStateDirFor("linux"); got != "/run/cilockd-public" || !strings.Contains(SystemdUnit, "RuntimeDirectory=cilockd-public\n") {
		t.Errorf("linux: %q, want /run/cilockd-public, the unit's RuntimeDirectory", got)
	}
	if runtime.GOOS != "windows" {
		if got, err := PublicStateDir(); err != nil || got != publicStateDirFor(runtime.GOOS) {
			t.Errorf("PublicStateDir() = %q, %v on %s", got, err, runtime.GOOS)
		}
	}
}

// checkFailedReply asserts body is the self-test-failed refusal and nothing
// else: its detail is the OS build alone and it names no uid, principal,
// workspace, credential or entry (cilockd.md §16 test 26, formal-basis §2).
func checkFailedReply(t *testing.T, body []byte) {
	t.Helper()
	var ref Refusal
	if err := json.Unmarshal(body, &ref); err != nil || ref.Code != CodeIdentitySelfTestFailed {
		t.Fatalf("not the self-test-failed refusal: %s", body)
	}
	if _, ok := ref.Detail["os_build"]; !ok || len(ref.Detail) != 1 || ref.Remediation.Actor != ActorOperator {
		t.Fatalf("refusal carries %v, want detail {os_build} and actor operator", ref)
	}
	for _, w := range []string{"uid", "principal", "workspace", "credential", "entry", "spiffe"} {
		if strings.Contains(strings.ToLower(string(body)), w) {
			t.Fatalf("the self-test-failed reply names %q: %s", w, body)
		}
	}
}

// TestCD26_FailedSelfTestServesOnlyStatus: with the self-test failed, the
// status tool answers the refusal alone, every request outside the status
// route (the handshake, status and identity; selftest_handshake_test.go) on
// every path gets the same refusal, and the guard still runs first.
func TestCD26_FailedSelfTestServesOnlyStatus(t *testing.T) {
	addr := serveIdentity(t, stubIdentity(t, errors.New("lookup named the wrong inode")))
	h := map[string]string{"Host": ListenAddr, ProtocolHeader: "1", "Content-Type": "application/json"}
	got := roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall)
	var rpc struct {
		Result struct {
			IsError           bool            `json:"isError"`
			StructuredContent json.RawMessage `json:"structuredContent"`
		} `json:"result"`
	}
	if err := json.Unmarshal(got.body, &rpc); err != nil || got.status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("status call: %d %s", got.status, got.body)
	}
	checkFailedReply(t, rpc.Result.StructuredContent)
	// Any other tool gets the same refusal as its own isError result.
	got = roundTrip(t, addr, http.MethodPost, "/mcp", h, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"attest_run"}}`)
	if err := json.Unmarshal(got.body, &rpc); err != nil || got.status != http.StatusOK || !rpc.Result.IsError {
		t.Fatalf("attest_run call: %d %s", got.status, got.body)
	}
	checkFailedReply(t, rpc.Result.StructuredContent)
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/mcp", `{"jsonrpc":"2.0","id":1,"method":"resources/list"}`},
		{http.MethodPost, "/git/sign-commit", `{}`},
		{http.MethodGet, "/enroll/begin", ""},
	} {
		got := roundTrip(t, addr, c.method, c.path, h, c.body)
		if got.status != http.StatusServiceUnavailable {
			t.Fatalf("%s %s: %d, want 503 (%s)", c.method, c.path, got.status, got.body)
		}
		checkFailedReply(t, got.body)
	}
	// GET and DELETE /mcp serve nothing on any route, and a client reads
	// anything but 405 there as a dead server, so they are not refused.
	for _, m := range []string{http.MethodGet, http.MethodDelete} {
		if got := roundTrip(t, addr, m, "/mcp", h, ""); got.status != http.StatusMethodNotAllowed {
			t.Fatalf("%s /mcp under a failed self-test: %d (%s)", m, got.status, got.body)
		}
	}
	h["Host"] = "attacker.example:7717"
	if got := roundTrip(t, addr, http.MethodPost, "/mcp", h, statusCall); refusalCode(t, got) != CodeHostRefused {
		t.Fatalf("a foreign Host reached the status reply: %s", got.body)
	}
}

// A status request that is gone before its check ends cannot fail the
// daemon: the verdict is daemon-wide, so the caller's cancellation must not
// reach the run that decides it.
func TestCD26_CanceledCheckDoesNotFailTheDaemon(t *testing.T) {
	id := &Identity{run: func(ctx context.Context) error { return ctx.Err() }, statePath: filepath.Join(t.TempDir(), "state.json")}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !id.Check(ctx) || !id.Passed() {
		t.Fatal("a canceled status request failed the daemon's self-test")
	}
}

// An Identity that was never checked serves nothing but status.
func TestIdentityUncheckedIsNotPassed(t *testing.T) {
	if (&Identity{}).Passed() {
		t.Fatal("an unchecked Identity passed")
	}
}

// TestCD26_StateJSONRecordsTransitions: state.json is written whole, 0644,
// at the first check and on every change of result, and carries the same
// reply the listener serves.
func TestCD26_StateJSONRecordsTransitions(t *testing.T) {
	fail := errors.New("sources-disagree")
	dir := t.TempDir()
	var log strings.Builder
	id := &Identity{run: func(context.Context) error { return fail }, statePath: filepath.Join(dir, "state.json"), log: &log}
	read := func() map[string]json.RawMessage {
		t.Helper()
		fi, err := os.Stat(id.statePath)
		// Windows has no Unix mode bits (os.Chmod sets only read-only), so
		// the 0644 rule is asserted where it exists.
		if err != nil || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o644) {
			t.Fatalf("state.json: %v %v, want mode 0644", fi, err)
		}
		b, _ := os.ReadFile(id.statePath)
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if id.Check(context.Background()) {
		t.Fatal("a failing self-test passed")
	}
	m := read()
	if string(m["identity_selftest"]) != `"fail"` || string(m["state"]) != `"serving-status-only"` {
		t.Fatalf("state.json after a failure: %v", m)
	}
	checkFailedReply(t, m["refusal"])
	fail = nil
	if !id.Check(context.Background()) || string(read()["identity_selftest"]) != `"pass"` {
		t.Fatal("state.json did not record the pass")
	}
	if _, ok := read()["refusal"]; ok {
		t.Fatal("a passing state.json still carries the refusal")
	}
	if !strings.Contains(log.String(), "selftest: fail: sources-disagree") || !strings.Contains(log.String(), "selftest: pass") {
		t.Fatalf("log: %q", log.String())
	}
}

// An ambiguous self-test is retried on fresh pairs and passes if a later pair
// is unambiguous; it fails if every attempt is ambiguous, and any other
// failure is never retried.
func TestCD26_AmbiguousSelfTestIsRetriedOnAFreshPair(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cilockd is linux and darwin only")
	}
	ambiguous := peerErr(reasonPeerAmbiguous, "2 procfs rows")
	for _, c := range []struct {
		name    string
		answers []error
		calls   int
		pass    bool
	}{
		{"ambiguous once", []error{ambiguous, nil}, 2, true},
		{"ambiguous every time", []error{ambiguous, ambiguous, ambiguous, nil}, selfTestAttempts, false},
		{"a wrong uid", []error{errors.New("lookup named uid 0"), nil}, 1, false},
		{"a closed peer", []error{peerErr(reasonPeerNotEstablished, "state 6"), nil}, 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			// Keyed on the conn, not its address: once a pair closes the
			// kernel may hand its ephemeral port to the next pair, so two
			// fresh pairs can share a LocalAddr. The map holds the pointers,
			// so distinct pairs never compare equal.
			pairs := map[*net.TCPConn]bool{}
			err := selfTestSettled(context.Background(), func(client, _ *net.TCPConn) error {
				pairs[client] = true
				calls++
				return c.answers[calls-1]
			})
			if calls != c.calls || (err == nil) != c.pass || len(pairs) != calls {
				t.Fatalf("%d calls on %d pairs, err %v; want %d calls, pass %t", calls, len(pairs), err, c.calls, c.pass)
			}
		})
	}
}
