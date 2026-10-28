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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/dsse"
)

// TestSignerWireShapes pins the sign.sock member names (alps2-node-signer.md
// section 2): the node and `cilock run` build against these bytes.
func TestSignerWireShapes(t *testing.T) {
	for _, c := range []struct {
		v    any
		want string
	}{
		{SignRequest{Type: MsgSignInfo}, `{"type":"sign.info"}`},
		{SignRequest{MsgSignRequest, "l", "gitoid:blob:sha256:aa", "application/vnd.in-toto+json", "e30="},
			`{"type":"sign.request","launch_id":"l","receipt_gitoid":"gitoid:blob:sha256:aa","payload_type":"application/vnd.in-toto+json","payload_b64":"e30="}`},
		{SignInfo{MsgSignInfoResult, "l", "g", "p", 4194304, "application/vnd.in-toto+json", []string{"a", "b"}},
			`{"type":"sign.info.result","launch_id":"l","receipt_gitoid":"g","principal":"p","max_statement_bytes":4194304,` +
				`"payload_type":"application/vnd.in-toto+json","predicate_types":["a","b"]}`},
		{SignResult{Type: MsgSignResult, EnvelopeB64: "e", Gitoid: "g"}, `{"type":"sign.result","envelope_b64":"e","gitoid":"g"}`},
		{SignResult{Type: MsgSignResult, Refusal: &Refusal{Code: RefuseSignerBinding, Message: "m"}},
			`{"type":"sign.result","refusal":{"code":"node-signer-binding","message":"m"}}`},
	} {
		got, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("%T:\n got %s\nwant %s", c.v, got, c.want)
		}
	}
	if got := fmt.Sprintf(SignerSocketPathFormat, "agent1"); got != "/run/cilock-launch/agent1/sign.sock" {
		t.Errorf("sign socket %s: it must sit beside ctl.sock in the directory the unit already bind-mounts", got)
	}
	if fmt.Sprintf(SignerSocketPathFormat, "a")[:len("/run/cilock-launch/a/")] != fmt.Sprintf(ShimSocketPathFormat, "a")[:len("/run/cilock-launch/a/")] {
		t.Error("the sign socket and the ctl socket are not in one directory")
	}
}

// statementCap is the node's default, options.DefaultMaxAttestationBytes.
const statementCap = 4 << 20

// TestSignRequestLineCap: the request cap holds a base64 payload of the
// statement cap plus the request's other members, and no more.
func TestSignRequestLineCap(t *testing.T) {
	for _, c := range []struct{ max, want int }{
		{0, 4096}, {1, 4100}, {3, 4100}, {4, 4104}, {statementCap, (statementCap+2)/3*4 + 4096},
	} {
		if got := SignRequestLineCap(c.max); got != c.want {
			t.Errorf("SignRequestLineCap(%d) = %d, want %d", c.max, got, c.want)
		}
	}
	line, err := json.Marshal(SignRequest{MsgSignRequest, "0e9d6b1c-4a0f-4c2e-9a51-6f1d2c3b4a50", "gitoid:blob:sha256:" + strings.Repeat("a", 64),
		"application/vnd.in-toto+json", b64(strings.Repeat("x", statementCap))})
	if err != nil {
		t.Fatal(err)
	}
	var req SignRequest
	if err := ReadSignLine(strings.NewReader(string(line)+"\n"), SignRequestLineCap(statementCap), &req); err != nil {
		t.Fatalf("a request at the statement cap does not read back: %v", err)
	}
}

// signedResultLine is a sign.result line for a statement of n bytes, its
// envelope carrying a leaf, intermediates and a timestamp of overhead bytes
// in all: the payload is base64 inside the envelope and the envelope is
// base64 again on the wire, so the statement grows twice.
func signedResultLine(t *testing.T, n, overhead int) string {
	t.Helper()
	part := overhead / 4
	env := dsse.Envelope{
		PayloadType: "application/vnd.in-toto+json",
		Payload:     []byte(strings.Repeat("x", n)),
		Signatures: []dsse.Signature{{
			KeyID:         strings.Repeat("k", 64),
			Signature:     []byte(strings.Repeat("s", 72)),
			Certificate:   []byte(strings.Repeat("c", part)),
			Intermediates: [][]byte{[]byte(strings.Repeat("i", part)), []byte(strings.Repeat("j", part))},
			Timestamps:    []dsse.SignatureTimestamp{{Type: dsse.TimestampRFC3161, Data: []byte(strings.Repeat("t", part))}},
		}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	line, err := json.Marshal(SignResult{Type: MsgSignResult, EnvelopeB64: base64.StdEncoding.EncodeToString(raw),
		Gitoid: "gitoid:blob:sha256:" + strings.Repeat("a", 64)})
	if err != nil {
		t.Fatal(err)
	}
	return string(line) + "\n"
}

// TestSignResultRoundTripsAtTheCap: a result for a statement at the cap,
// with a realistic chain and timestamp, reads back under the result cap; one
// whose envelope overhead is past the budget does not.
func TestSignResultRoundTripsAtTheCap(t *testing.T) {
	limit := SignResultLineCap(statementCap)
	if limit <= SignRequestLineCap(statementCap) {
		t.Fatalf("result cap %d is not above the request cap %d: the envelope is base64 twice", limit, SignRequestLineCap(statementCap))
	}
	var res SignResult
	if err := ReadSignLine(strings.NewReader(signedResultLine(t, statementCap, 32<<10)), limit, &res); err != nil {
		t.Fatalf("a result for a statement at the cap does not read back: %v", err)
	}
	if err := res.Check(); err != nil {
		t.Fatal(err)
	}
	if err := ReadSignLine(strings.NewReader(signedResultLine(t, statementCap, 2*MaxEnvelopeOverheadBytes)), limit, &res); err == nil {
		t.Fatal("a result whose envelope overhead is past the budget read back")
	}
}

// TestReadSignLine: exactly one line under the cap, no unknown member, no
// trailing data, and a line over the cap refused before it is decoded.
func TestReadSignLine(t *testing.T) {
	const lineCap = 128
	for _, c := range []struct {
		name, line string
		ok         bool
	}{
		{"info", `{"type":"sign.info"}` + "\n", true},
		{"request", `{"type":"sign.request","launch_id":"l","receipt_gitoid":"g","payload_type":"t","payload_b64":"e30="}` + "\n", true},
		{"unknown member", `{"type":"sign.info","signer":"tpm"}` + "\n", false},
		{"trailing object", `{"type":"sign.info"}{"type":"sign.info"}` + "\n", false},
		{"trailing brace", `{"type":"sign.info"}}` + "\n", false},
		{"no newline", `{"type":"sign.info"}`, false},
		{"empty", "", false},
		{"not json", "sign.info\n", false},
		{"over the cap", `{"type":"sign.info","launch_id":"` + strings.Repeat("a", lineCap) + `"}` + "\n", false},
		{"over the cap, malformed past it", `{"type":"sign.info"` + strings.Repeat(" ", lineCap) + "\n", false},
		// Go keeps the last of two keys and other readers the first: one line
		// that is a request to one reader and an info to another.
		{"duplicate type", `{"type":"sign.request","type":"sign.info"}` + "\n", false},
		{"duplicate payload", `{"type":"sign.request","payload_b64":"YQ==","payload_b64":"Yg=="}` + "\n", false},
		{"duplicate after escaping", `{"type":"sign.info","t\u0079pe":"sign.info"}` + "\n", false},
	} {
		var req SignRequest
		err := ReadSignLine(strings.NewReader(c.line), lineCap, &req)
		if (err == nil) != c.ok {
			t.Errorf("%s: accepted=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
	var res SignResult
	if err := ReadSignLine(strings.NewReader(`{"type":"sign.result","refusal":{"code":"node-signer-quota","code":"node-signer-busy"}}`+"\n"), lineCap, &res); err == nil {
		t.Error("a duplicate key inside a nested object was decoded")
	}
	// An agent-written line of nested brackets is refused, not walked down
	// until the node's stack runs out; the real messages nest twice.
	deep := `{"type":"sign.info","x":` + strings.Repeat("[", 100000) + strings.Repeat("]", 100000) + "}\n"
	if err := ReadSignLine(strings.NewReader(deep), len(deep)+1, &res); err == nil || !strings.Contains(err.Error(), "nested deeper") {
		t.Errorf("a deeply nested line was not refused for its depth: %v", err)
	}
	var req SignRequest
	err := ReadSignLine(strings.NewReader(`{"type":"sign.info","x":"`+strings.Repeat("a", lineCap)+`"}`+"\n"), lineCap, &req)
	if !errors.Is(err, ErrSignLineTooLong) {
		t.Errorf("an oversize line with an unknown member was decoded (%v); the cap must refuse it first", err)
	}
}

// TestSignRequestCheck: an info carries nothing but its type, a request
// carries every member, and no other type is a request.
func TestSignRequestCheck(t *testing.T) {
	full := SignRequest{MsgSignRequest, "l", "g", "t", "e30="}
	for _, c := range []struct {
		name string
		mut  func(*SignRequest)
		ok   bool
	}{
		{"request", func(*SignRequest) {}, true},
		{"info", func(r *SignRequest) { *r = SignRequest{Type: MsgSignInfo} }, true},
		{"info naming a launch", func(r *SignRequest) { *r = SignRequest{Type: MsgSignInfo, LaunchID: "l"} }, false},
		{"info carrying a payload", func(r *SignRequest) { *r = SignRequest{Type: MsgSignInfo, PayloadB64: "e30="} }, false},
		{"no launch id", func(r *SignRequest) { r.LaunchID = "" }, false},
		{"no receipt gitoid", func(r *SignRequest) { r.ReceiptGitoid = "" }, false},
		{"no payload type", func(r *SignRequest) { r.PayloadType = "" }, false},
		{"no payload", func(r *SignRequest) { r.PayloadB64 = "" }, false},
		{"a result posing as a request", func(r *SignRequest) { r.Type = MsgSignResult }, false},
		{"no type", func(r *SignRequest) { r.Type = "" }, false},
	} {
		r := full
		c.mut(&r)
		if err := r.Check(); (err == nil) != c.ok {
			t.Errorf("%s: accepted=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}

// TestSignResultCheck: a result is an envelope with its gitoid, or a
// refusal with a catalogued code, never both and never neither.
func TestSignResultCheck(t *testing.T) {
	for _, c := range []struct {
		name string
		r    SignResult
		ok   bool
	}{
		{"envelope", SignResult{Type: MsgSignResult, EnvelopeB64: "e", Gitoid: "g"}, true},
		{"refusal", SignResult{Type: MsgSignResult, Refusal: &Refusal{Code: RefuseSignerQuota}}, true},
		{"envelope without gitoid", SignResult{Type: MsgSignResult, EnvelopeB64: "e"}, false},
		{"gitoid without envelope", SignResult{Type: MsgSignResult, Gitoid: "g"}, false},
		{"both", SignResult{Type: MsgSignResult, EnvelopeB64: "e", Gitoid: "g", Refusal: &Refusal{Code: RefuseSignerQuota}}, false},
		{"neither", SignResult{Type: MsgSignResult}, false},
		{"uncatalogued code", SignResult{Type: MsgSignResult, Refusal: &Refusal{Code: "node-signer-maybe"}}, false},
		{"throttle with its wait", SignResult{Type: MsgSignResult, Refusal: &Refusal{Code: RefuseSignerThrottled, RetryAfterSeconds: 30}}, true},
		{"throttle without a wait", SignResult{Type: MsgSignResult, Refusal: &Refusal{Code: RefuseSignerThrottled}}, false},
		{"a wait on another refusal", SignResult{Type: MsgSignResult, Refusal: &Refusal{Code: RefuseSignerQuota, RetryAfterSeconds: 30}}, false},
		{"wrong type", SignResult{Type: MsgSignInfoResult, EnvelopeB64: "e", Gitoid: "g"}, false},
	} {
		if err := c.r.Check(); (err == nil) != c.ok {
			t.Errorf("%s: accepted=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// TestSignerRefusalCodesAreDistinct: every code is spelled node-signer-*,
// and none is listed twice.
func TestSignerRefusalCodesAreDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range SignerRefusalCodes {
		if !strings.HasPrefix(c, "node-signer-") || seen[c] {
			t.Errorf("%q: not a node-signer code, or listed twice", c)
		}
		seen[c] = true
	}
	if len(seen) != 15 {
		t.Errorf("%d codes, want the 15 of alps2-node-signer.md section 8", len(seen))
	}
}
