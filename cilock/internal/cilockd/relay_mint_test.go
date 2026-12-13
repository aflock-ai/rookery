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
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
)

// nodeToken is a token for the node's own identity, which the relay must
// never carry (alps2-contract.md A2: the MCP role and the node role are one
// process, and the MCP role does not borrow the node's).
var nodeToken = unsignedJWT(map[string]any{"principal_kind": "node", "sub": "node-1"})

// fakeMint is the enrolled agent's token source: it answers tok or err and
// counts how often the daemon asked.
type fakeMint struct {
	tok   string
	err   error
	calls atomic.Int32
}

func (m *fakeMint) MCPToken(context.Context) (string, error) {
	m.calls.Add(1)
	return m.tok, m.err
}

// ownerCaller is what the owner-only socket's accept names: the daemon's own
// uid, verified from the kernel's peer credential.
var ownerCaller = Caller{OS: "linux", UID: "1000", Username: "agent", VerifiedBy: mcptools.VerifiedBySoPeer, Cookie: "7"}

// mintDaemon serves cilockd with hosted routing to f and minting from m, for
// caller. The daemon's own uid is 1000.
func mintDaemon(t *testing.T, f *fakeHosted, m TokenSource, caller Caller) string {
	t.Helper()
	return serveWith(t, Config{Identity: stubIdentity(t, nil), Registry: fixedRegistry(false), Tools: fakeTools{},
		PlatformURL: "https://platform.example", Hosted: &Relay{Endpoint: f.srv.URL + "/mcp", Mint: m, MintUID: "1000"}}, &caller)
}

const noHeader = ""

// TestOwnerSocketCallerWithoutATokenGetsTheEnrolledAgents: no Authorization
// header, on the owner socket, lists and calls the hosted tools with the token
// the enrollment minted, and the answer is the direct answer.
func TestOwnerSocketCallerWithoutATokenGetsTheEnrolledAgents(t *testing.T) {
	// Linux names the owner by SO_PEERCRED and macOS by LOCAL_PEERCRED; both
	// must mint.
	for name, by := range map[string]string{"linux": mcptools.VerifiedBySoPeer, "darwin": mcptools.VerifiedByLocalPeer} {
		t.Run(name, func(t *testing.T) {
			c := ownerCaller
			c.OS, c.VerifiedBy = name, by
			ownerSocketMints(t, c)
		})
	}
}

func ownerSocketMints(t *testing.T, caller Caller) {
	f := newFakeHosted(t)
	m := &fakeMint{tok: agentToken}
	addr := mintDaemon(t, f, m, caller)
	_, resp := mcpPost(t, addr, legacy(noHeader), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	got := listedNames(t, resp)
	if got[RoutedPrefix+"pushgate_preflight"] == nil {
		t.Fatalf("hosted tools not listed with a minted token: %v", got)
	}
	args := map[string]any{"repo": "acme/app", "commit": "abc123"}
	_, direct := directPost(t, f, agentToken, callArgs(9, "pushgate_preflight", args))
	_, routed := mcpPost(t, addr, legacy(noHeader), callArgs(9, RoutedPrefix+"pushgate_preflight", args))
	if !reflect.DeepEqual(routed, direct) {
		t.Fatalf("routed %v\ndirect %v", routed, direct)
	}
	for _, r := range f.requests() {
		if a := r.Header.Get("Authorization"); a != "Bearer "+agentToken {
			t.Fatalf("hosted request carried %q", a)
		}
	}
	if m.calls.Load() == 0 {
		t.Fatal("the enrollment was never asked for a token")
	}
}

// TestMintedTokenOfAnotherPrincipalIsNeverForwarded: whatever the token
// source returns, only an agent MCP token leaves the daemon. A node's token,
// a person's, an upload bearer or junk is refused with nothing sent.
func TestMintedTokenOfAnotherPrincipalIsNeverForwarded(t *testing.T) {
	for name, tok := range map[string]string{"node": nodeToken, "person": personToken, "upload": uploadToken, "junk": "x", "empty": ""} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHosted(t)
			addr := mintDaemon(t, f, &fakeMint{tok: tok}, ownerCaller)
			_, resp := mcpPost(t, addr, legacy(noHeader), callArgs(1, RoutedPrefix+"whoami", map[string]any{}))
			if r := result(t, resp); r["isError"] != true {
				t.Fatalf("a %s token was served: %v", name, resp)
			}
			mcpPost(t, addr, legacy(noHeader), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			if n := len(f.requests()); n != 0 {
				t.Fatalf("the hosted MCP received %d requests carrying a %s token", n, name)
			}
		})
	}
}

// TestOnlyTheOwnerSocketCanCauseAMint: a loopback TCP caller, another uid, or
// a daemon wired with no minter mints nothing and sends nothing. On a daemon
// that mints, such a caller's own valid agent token is not relayed either.
func TestOnlyTheOwnerSocketCanCauseAMint(t *testing.T) {
	tcp := ownerCaller
	tcp.VerifiedBy = mcptools.VerifiedBySockDiag
	other := ownerCaller
	other.UID = "2000"
	for name, c := range map[string]Caller{"loopback tcp": tcp, "another uid": other} {
		t.Run(name, func(t *testing.T) {
			f := newFakeHosted(t)
			m := &fakeMint{tok: agentToken}
			addr := mintDaemon(t, f, m, c)
			_, resp := mcpPost(t, addr, legacy(noHeader), callArgs(1, RoutedPrefix+"whoami", map[string]any{}))
			if r := result(t, resp); r["isError"] != true {
				t.Fatalf("served without a token: %v", resp)
			}
			mcpPost(t, addr, legacy(noHeader), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
			_, resp = mcpPost(t, addr, withBearer(agentToken), callArgs(3, RoutedPrefix+"whoami", map[string]any{}))
			if r := result(t, resp); r["isError"] != true {
				t.Fatalf("relayed the caller's own token on a daemon that mints: %v", resp)
			}
			mcpPost(t, addr, withBearer(agentToken), `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)
			if m.calls.Load() != 0 || len(f.requests()) != 0 {
				t.Fatalf("minted %d tokens and sent %d requests for a caller off the owner socket", m.calls.Load(), len(f.requests()))
			}
		})
	}
	t.Run("daemon without a minter", func(t *testing.T) {
		f := newFakeHosted(t)
		addr := routedDaemon(t, f)
		_, resp := mcpPost(t, addr, legacy(noHeader), callArgs(1, RoutedPrefix+"whoami", map[string]any{}))
		if r := result(t, resp); r["isError"] != true || len(f.requests()) != 0 {
			t.Fatalf("a daemon with no minter served a call: %v", resp)
		}
	})
}

// TestACallersTokenIsRefusedNotRelayed: where cilockd mints, a token the
// caller sends is never accepted or transited, even a valid agent token: the
// call is refused and nothing is minted or sent.
func TestACallersTokenIsRefusedNotRelayed(t *testing.T) {
	// Each header alone, so dropping either check from bearerFor turns this red.
	headers := map[string]func(string) map[string]string{
		"Authorization": withBearer,
		AgentTokenHeader: func(tok string) map[string]string {
			return map[string]string{"MCP-Protocol-Version": legacyEra, AgentTokenHeader: tok}
		},
	}
	for hname, with := range headers {
		for tname, tok := range map[string]string{"person": personToken, "agent": agentToken} {
			name, send := hname+"/"+tname, with
			t.Run(name, func(t *testing.T) {
				callersTokenRefused(t, name, tok, send)
			})
		}
	}
}

func callersTokenRefused(t *testing.T, name, tok string, send func(string) map[string]string) {
	t.Helper()
	f := newFakeHosted(t)
	m := &fakeMint{tok: agentToken}
	addr := mintDaemon(t, f, m, ownerCaller)
	hdr := send(tok)
	if _, ok := hdr[AgentTokenHeader]; ok {
		// that header must name its platform, or the platform check refuses it first
		hdr[ExpectPlatformHeader] = f.srv.URL
	}
	_, resp := mcpPost(t, addr, hdr, callArgs(1, RoutedPrefix+"whoami", map[string]any{}))
	r := result(t, resp)
	if r["isError"] != true || !strings.Contains(fmt.Sprint(r["content"]), "does not accept a token") {
		t.Fatalf("a caller's %s token was served: %v", name, resp)
	}
	_, resp = mcpPost(t, addr, hdr, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if tool := listedNames(t, resp)[AgentSetupTool]; tool == nil || !strings.Contains(fmt.Sprint(tool["description"]), "does not accept a token") {
		t.Fatalf("tools/list did not say why the hosted tools are missing: %v", listedNames(t, resp))
	}
	if m.calls.Load() != 0 || len(f.requests()) != 0 {
		t.Fatalf("minted %d, sent %d", m.calls.Load(), len(f.requests()))
	}
}

// TestNoTokenIsEverReturnedToTheCaller: the minted token appears in no answer
// the daemon gives, on success or on any failure path, and the daemon's own
// tools and the setup tool take no credential argument.
func TestNoTokenIsEverReturnedToTheCaller(t *testing.T) {
	f := newFakeHosted(t)
	addr := mintDaemon(t, f, &fakeMint{tok: agentToken}, ownerCaller)
	bodies := []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		callArgs(2, RoutedPrefix+"whoami", map[string]any{}), callArgs(3, RoutedPrefix+"pushgate_preflight", map[string]any{"repo": 7}),
		callArgs(4, RoutedPrefix+"pushgate_needs_status", map[string]any{}), callArgs(5, RoutedPrefix+"pushgate_unlisted", map[string]any{}),
		callArgs(6, "identity", map[string]any{}), callArgs(7, "status", map[string]any{})}
	for _, b := range bodies {
		_, resp := mcpPost(t, addr, legacy(noHeader), b)
		raw, _ := json.Marshal(resp)
		if strings.Contains(string(raw), agentToken) || strings.Contains(string(raw), strings.Split(agentToken, ".")[1]) {
			t.Fatalf("the minted token reached the caller in %s: %s", b, raw)
		}
	}
	// A hosted refusal and a failed mint also carry no token.
	const quoted = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCd"
	for _, m := range []*fakeMint{{tok: expiredAgent}, {err: errors.New("exchange refused")}, {err: errors.New("exchange refused for credential " + quoted)}} {
		a := mintDaemon(t, newFakeHosted(t), m, ownerCaller)
		_, resp := mcpPost(t, a, legacy(noHeader), callArgs(1, RoutedPrefix+"whoami", map[string]any{}))
		raw, _ := json.Marshal(resp)
		if strings.Contains(string(raw), m.tok) && m.tok != "" {
			t.Fatalf("a refused token was echoed: %s", raw)
		}
		if strings.Contains(string(raw), quoted) {
			t.Fatalf("a credential quoted in an exchange error reached the caller: %s", raw)
		}
	}
	_, resp := mcpPost(t, mintDaemon(t, f, &fakeMint{err: ErrNotEnrolled}, ownerCaller), legacy(noHeader), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	setup := listedNames(t, resp)[AgentSetupTool]
	schema, _ := json.Marshal(setup["inputSchema"])
	if !strings.Contains(string(schema), `"properties":{}`) {
		t.Fatalf("the setup tool takes arguments: %s", schema)
	}
}

// TestUnenrolledAgentGetsTheInstruction: with no enrollment the listing is not
// silently empty. It carries one tool whose description is the instruction, and
// every routed call answers the same instruction as a tool error. Nothing is
// sent to the hosted MCP.
func TestUnenrolledAgentGetsTheInstruction(t *testing.T) {
	f := newFakeHosted(t)
	instruction := "no agent is enrolled; run `cilock enroll agent --platform-url https://platform.example`"
	m := &fakeMint{err: &NotEnrolled{Instruction: instruction}}
	addr := mintDaemon(t, f, m, ownerCaller)
	_, resp := mcpPost(t, addr, legacy(noHeader), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	tool := listedNames(t, resp)[AgentSetupTool]
	if tool == nil || !strings.Contains(fmt.Sprint(tool["description"]), "cilock enroll agent --platform-url https://platform.example") {
		t.Fatalf("no actionable setup tool in %v", listedNames(t, resp))
	}
	for _, name := range []string{AgentSetupTool, RoutedPrefix + "pushgate_preflight"} {
		_, resp = mcpPost(t, addr, legacy(noHeader), callArgs(2, name, map[string]any{}))
		r := result(t, resp)
		sc, _ := r["structuredContent"].(map[string]any)
		if r["isError"] != true || sc["error"] != "agent_not_enrolled" || !strings.Contains(fmt.Sprint(r["content"]), "cilock enroll agent") {
			t.Fatalf("%s: %v", name, resp)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Fatalf("the hosted MCP received %d requests for an unenrolled agent", n)
	}
}

// TestAnyOtherMintFailureIsAlsoSaid: an enrolled agent whose credential
// expired or whose exchange failed is told why, never given an empty list.
func TestAnyOtherMintFailureIsAlsoSaid(t *testing.T) {
	f := newFakeHosted(t)
	addr := mintDaemon(t, f, &fakeMint{err: errors.New("agent a-1 cannot be used: credential expired")}, ownerCaller)
	_, resp := mcpPost(t, addr, legacy(noHeader), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if listedNames(t, resp)[AgentSetupTool] == nil {
		t.Fatalf("a failed mint listed nothing to say so: %v", listedNames(t, resp))
	}
	_, resp = mcpPost(t, addr, legacy(noHeader), callArgs(2, RoutedPrefix+"whoami", map[string]any{}))
	r := result(t, resp)
	sc, _ := r["structuredContent"].(map[string]any)
	if r["isError"] != true || sc["error"] != "agent_token_unavailable" || !strings.Contains(fmt.Sprint(r["content"]), "credential expired") {
		t.Fatalf("%v", resp)
	}
}

// TestTheEnrollInstructionIsShownWhole: the not-enrolled instruction comes from
// the daemon's own configuration and reaches the agent unredacted, even for a
// platform host whose label is as long as a credential; any other mint failure
// has a credential-shaped run removed.
func TestTheEnrollInstructionIsShownWhole(t *testing.T) {
	host := "https://0f8fad5b-d9cb-469f-a165-70867728950e.platform.example"
	instruction := "no agent is enrolled; run `cilock enroll agent --platform-url " + host + "`"
	if got := (&mintError{err: fmt.Errorf("mint: %w", &NotEnrolled{Instruction: instruction})}).Error(); got != instruction {
		t.Fatalf("the instruction was not shown whole: %q", got)
	}
	// Only the instruction field is trusted: diagnostic text wrapped around a
	// bare ErrNotEnrolled is redacted like any other mint failure.
	if got := (&mintError{err: fmt.Errorf("%w: store said %s", ErrNotEnrolled, agentToken)}).Error(); strings.Contains(got, agentToken) {
		t.Fatalf("diagnostics beside ErrNotEnrolled reached the agent: %q", got)
	}
	secret := agentToken
	got := (&mintError{err: fmt.Errorf("exchange refused credential %s", secret)}).Error()
	if strings.Contains(got, secret) || !strings.Contains(got, "[redacted]") {
		t.Fatalf("a credential in a mint failure reached the agent: %q", got)
	}
}
