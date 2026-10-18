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
	"testing"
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
		{AttestActivateResponse{"g"}, `{"registration_gitoid":"g"}`},
		{BoundaryResponse{"g"}, `{"receipt_gitoid":"g"}`},
		{ErrorResponse{Error: ErrNotFound}, `{"error":"not_found"}`},
		{LaunchRequest{MsgLaunchRequest, "agent1", []string{"claude", "-p"}, "/srv/ws"},
			`{"type":"launch.request","user":"agent1","argv":["claude","-p"],"workspace":"/srv/ws"}`},
		{LaunchResult{Type: MsgLaunchResult, LaunchID: "l", ReceiptGitoid: "g"},
			`{"type":"launch.result","launch_id":"l","receipt_gitoid":"g"}`},
		{LaunchResult{Type: MsgLaunchResult, LaunchID: "l", Refusal: &Refusal{Code: "uid-shared"}},
			`{"type":"launch.result","launch_id":"l","refusal":{"code":"uid-shared"}}`},
		{Hello{MsgHello, "a", "c", "e", "k"},
			`{"type":"hello","agent_exe_sha256":"a","cilock_exe_sha256":"c","env_names_sha256":"e","session_pub_der_b64":"k"}`},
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
