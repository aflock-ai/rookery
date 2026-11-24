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
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestWireShapes pins every member name the node, the shim and judge-api
// exchange: lanes B, C and D build against these bytes, not the Go names.
func TestWireShapes(t *testing.T) {
	cases := []struct {
		v    any
		want string
	}{
		{AttestBeginRequest{"ek", "", "ak", "key"},
			`{"ek_public_der_b64":"ek","ak_public_b64":"ak","key_public_b64":"key"}`},
		{AttestBeginResponse{"a", "c", "s", "n"},
			`{"attempt_id":"a","credential_blob_b64":"c","encrypted_seed_b64":"s","certify_nonce_b64":"n"}`},
		{AttestActivateRequest{"a", "s", "at", "sig"},
			`{"attempt_id":"a","secret_b64":"s","certify_attest_b64":"at","certify_sig_b64":"sig"}`},
		{AttestActivateResponse{"r", "g"}, `{"registration_id":"r","registration_gitoid":"g"}`},
		{BoundaryResponse{"g"}, `{"receipt_gitoid":"g"}`},
		{ErrorResponse{Error: ErrNotFound}, `{"error":"not_found"}`},
		{LaunchRequest{MsgLaunchRequest, "agent1", []string{"claude", "-p"}, "/srv/ws", false},
			`{"type":"launch.request","user":"agent1","argv":["claude","-p"],"workspace":"/srv/ws"}`},
		{LaunchResult{Type: MsgLaunchResult, LaunchID: "l", ReceiptGitoid: "g", ReceiptDSSEB64: "e", NodeKeySPKIDERB64: "k"},
			`{"type":"launch.result","launch_id":"l","receipt_gitoid":"g","receipt_dsse_b64":"e","node_key_spki_der_b64":"k"}`},
		{LaunchRequest{MsgLaunchRequest, "agent1", []string{"claude"}, "", true},
			`{"type":"launch.request","user":"agent1","argv":["claude"],"workspace":"","wait":true}`},
		{LaunchEnded{MsgLaunchEnded, "l", time.Date(2026, 10, 18, 20, 0, 0, 0, time.UTC), 137, []string{}},
			`{"type":"launch.ended","launch_id":"l","ended_at":"2026-10-18T20:00:00Z","exit_status":137,"collections":[]}`},
		{LaunchEnded{MsgLaunchEnded, "l", time.Date(2026, 10, 18, 20, 0, 0, 0, time.UTC), 0, []string{"g"}},
			`{"type":"launch.ended","launch_id":"l","ended_at":"2026-10-18T20:00:00Z","exit_status":0,"collections":["g"]}`},
		{NodeStatus{MsgNodeStatusRes, 812, time.Date(2026, 10, 21, 10, 0, 0, 0, time.UTC), "https://p", "https://p/tsa", "k",
			[]StatusLaunch{{"l", "agent1", "cilock-agent@agent1.service", "0123", 4242, "g", time.Date(2026, 10, 21, 11, 0, 0, 0, time.UTC)}}, ProcViewFull},
			`{"type":"node.status.result","pid":812,"started_at":"2026-10-21T10:00:00Z","platform_url":"https://p","tsa_url":"https://p/tsa",` +
				`"node_key_sha256":"k","launches":[{"launch_id":"l","user":"agent1","unit":"cilock-agent@agent1.service",` +
				`"invocation_id":"0123","main_pid":4242,"receipt_gitoid":"g","started_at":"2026-10-21T11:00:00Z"}],"proc_view":"full"}`},
		{LaunchResult{Type: MsgLaunchResult, LaunchID: "l", Refusal: &Refusal{Code: "uid-shared"}},
			`{"type":"launch.result","launch_id":"l","refusal":{"code":"uid-shared"}}`},
		{Hello{MsgHello, "a", "c", "e", nil},
			`{"type":"hello","agent_exe_sha256":"a","cilock_exe_sha256":"c","env_names_sha256":"e","interpreters":[]}`},
		{Hello{MsgHello, "a", "c", "e", []InterpreterDigest{{"/usr/bin/env", "9"}, {"/usr/local/bin/node", "b"}}},
			`{"type":"hello","agent_exe_sha256":"a","cilock_exe_sha256":"c","env_names_sha256":"e",` +
				`"interpreters":[{"path":"/usr/bin/env","sha256":"9"},{"path":"/usr/local/bin/node","sha256":"b"}]}`},
		{Verdict{Type: MsgGo}, `{"type":"go"}`},
		{Verdict{Type: MsgRefuse, Code: "late"}, `{"type":"refuse","code":"late"}`},
	}
	for _, c := range cases {
		got, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("%T:\n got %s\nwant %s", c.v, got, c.want)
		}
	}
}

// TestCheckInterpreters: what the node accepts from a Hello's chain. A
// missing or null member decodes to nil and is refused; [] is a native agent.
func TestCheckInterpreters(t *testing.T) {
	d := func(c byte) string { return strings.Repeat(string(c), 64) }
	for _, c := range []struct {
		name  string
		hello string
		ok    bool
	}{
		{"native", `{"interpreters":[]}`, true},
		{"env node chain", `{"interpreters":[{"path":"/usr/bin/env","sha256":"` + d('9') + `"},{"path":"/usr/local/bin/node","sha256":"` + d('b') + `"}]}`, true},
		{"absent", `{}`, false},
		{"null", `{"interpreters":null}`, false},
		{"relative path", `{"interpreters":[{"path":"usr/bin/env","sha256":"` + d('9') + `"}]}`, false},
		{"empty path", `{"interpreters":[{"path":"","sha256":"` + d('9') + `"}]}`, false},
		{"upper-case digest", `{"interpreters":[{"path":"/usr/bin/env","sha256":"` + d('A') + `"}]}`, false},
		{"short digest", `{"interpreters":[{"path":"/usr/bin/env","sha256":"abc"}]}`, false},
	} {
		var h Hello
		if err := json.Unmarshal([]byte(c.hello), &h); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if err := CheckInterpreters(h.Interpreters); (err == nil) != c.ok {
			t.Errorf("%s: accepted=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}

// TestCheckTenantScope: ?tenant_id= narrows, never grants. A wrong tenant is
// refused with the not-found error, so it reads exactly like a miss.
func TestCheckTenantScope(t *testing.T) {
	const a, b = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a", "1a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d"
	for _, c := range []struct {
		name             string
		requested, found string
		ok               bool
	}{
		{"absent", "", a, true},
		{"absent, no tenant found", "", "", true},
		{"same tenant", a, a, true},
		{"wrong tenant", b, a, false},
		{"found tenant empty", a, "", false},
		{"case differs", strings.ToUpper(a), a, false},
	} {
		err := CheckTenantScope(c.requested, c.found)
		if (err == nil) != c.ok {
			t.Errorf("%s: accepted=%v, want %v", c.name, err == nil, c.ok)
		}
		if err != nil && (!errors.Is(err, ErrTenantScope) || err.Error() != ErrNotFound) {
			t.Errorf("%s: refusal %q must read as %q", c.name, err, ErrNotFound)
		}
	}
}
