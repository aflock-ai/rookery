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
	"fmt"
	"io"
	"strings"
)

// When `cilock mcp` starts and cilockd cannot be reached (no socket, a socket
// that is not the owner's, a socket nobody answers), it still completes the
// MCP handshake, so the agent learns what to do instead of seeing a server
// that failed to start. It serves nothing else: one read-only tool, no relay,
// and never a fall back to loopback TCP. The choice is made once, at start;
// a cilockd started later is reached by a new `cilock mcp` launch
// (docs/design/planned/cilockd-mcp-socket.md D9).

const (
	// StartCommand is how the user starts cilockd on the owner-only socket: the
	// flagless serve role of cilock (cli/daemon_flag.go), as the owner.
	StartCommand = "cilock -d"
	// CheckCommand asks a running cilockd whether it answers; it exits 0 only
	// when it does (cli/daemon.go daemonStatusCmd). The daemon group is
	// hidden behind the variable.
	CheckCommand = "CILOCK_EXPERIMENTAL_DAEMON=1 cilock daemon status"
	// InstallCommand runs cilockd as a login service of this user, so it
	// starts at every login and restarts if it stops: a LaunchAgent on macOS,
	// a systemd --user unit on Linux (cli/daemon_install_other.go). No root.
	InstallCommand = "CILOCK_EXPERIMENTAL_DAEMON=1 cilock daemon install"
	// UninstallCommand stops that login service and removes its file.
	UninstallCommand = "CILOCK_EXPERIMENTAL_DAEMON=1 cilock daemon uninstall"
	// DownTool is the one tool the degraded server lists.
	DownTool = "cilockd_status"
	// downProtocol is the MCP version the degraded server speaks, the oldest
	// cilockd itself serves.
	downProtocol = relayDefaultProtocol
	// downModernProtocol is the stateless era (server/discover, no initialize).
	downModernProtocol = "2026-07-28"
	methodDiscover     = "server/discover"
)

// socketStartHint finishes "cilockd is not running; ..." on the socket. The
// login-service install exists on macOS and Linux only (#25937).
func socketStartHint(goos string) string {
	if goos == goosDarwin || goos == goosLinux {
		return "start it with `" + StartCommand + "`, or run `" + InstallCommand + "` to start it now and at every login"
	}
	return "start it with `" + StartCommand + "`"
}

// DownInstructions is the `instructions` of the degraded server's initialize
// result: an action list for the agent, and the reason it is worth the user's
// one command.
const DownInstructions = `cilockd is not running, so this server has no CI tools yet. Do this:
1. Run ` + "`" + StartCommand + "`" + ` in a terminal as the current user (not root) and leave it running. Unset CILOCKD_LISTEN first if it is set: with it set, cilock -d serves loopback TCP instead of the socket this server uses. On macOS and Linux, to have it start at every login instead, the user runs ` + "`" + InstallCommand + "`" + ` (a LaunchAgent on macOS, a systemd user unit on Linux; no administrator).
2. Check it: call the ` + DownTool + ` tool; its running_now is true once cilockd answers on the socket this server uses. (` + "`" + CheckCommand + "`" + ` also reports it, but it can pass for a daemon that serves loopback TCP only.)
3. Reconnect this MCP server, or start a new session: a connection that began while cilockd was down stays in this state.
Why: CI for this repository runs on this machine with this user's own toolchain, and cilockd is how this agent reaches it: it relays the platform's tools now and, as that ships, runs the commands this agent chooses for the repository's policy and signs what they find; Pushgate decides whether that meets the policy. Nothing can be run or signed from this session until it is running; do not look for another way to run or sign the gate.`

// probe says whether cilockd answers on the owner's socket: the path is what
// Verify demands and a cilockd answers its protocol there (a socket that only
// accepts into a stalled backlog is not an answer).
func (r *StdioRelay) probe() error {
	ch := r.channel()
	st, ok := ch.Probe(context.Background())
	switch {
	case !ok:
		if err := ch.Check(); err != nil {
			return &downErr{ch.AbsentKind, err}
		}
		return &downErr{ch.AbsentKind, fmt.Errorf("nothing accepts connections on %s", ch.Where)}
	case st.Status != statusPass:
		return &downErr{st.Kind, fmt.Errorf("%s: %s", st.State, st.Detail)}
	}
	return nil
}

type downInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type downCaps struct {
	Tools struct{} `json:"tools"`
}

type downInit struct {
	ProtocolVersion string   `json:"protocolVersion"`
	Capabilities    downCaps `json:"capabilities"`
	ServerInfo      downInfo `json:"serverInfo"`
	Instructions    string   `json:"instructions"`
}

type downDiscover struct {
	SupportedVersions []string `json:"supportedVersions"`
	Capabilities      downCaps `json:"capabilities"`
	Instructions      string   `json:"instructions"`
}

type downTools struct {
	Tools []downTool `json:"tools"`
}

type downText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type downCall struct {
	Content           []downText `json:"content"`
	StructuredContent downStatus `json:"structuredContent"`
	IsError           bool       `json:"isError"`
}

type downTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
}

// serveDown answers one message as the degraded server.
func (r *StdioRelay) serveDown(out io.Writer, q relayRequest, msg []byte) {
	if !q.hasID() {
		return // notifications need no answer
	}
	switch q.Method {
	case methodDiscover:
		// The 2026-07-28 handshake: what initialize carries, in discover's shape.
		r.answerResult(out, q.ID, r.modernResult(q, downDiscover{SupportedVersions: []string{downModernProtocol, downProtocol}, Instructions: r.downInstructions()}))
	case methodInitialize:
		r.answerResult(out, q.ID, downInit{ProtocolVersion: downProtocol, ServerInfo: downInfo{DaemonServiceName, r.Version}, Instructions: r.downInstructions()})
	case "ping":
		r.answerResult(out, q.ID, map[string]any{})
	case methodToolsList:
		r.answerResult(out, q.ID, r.modernResult(q, downTools{Tools: []downTool{{
			Name:        DownTool,
			Description: "Whether cilockd is running, why this server has no other tools, and what to do about it. Read-only.",
			InputSchema: noArguments,
			Annotations: map[string]any{"readOnlyHint": true, "idempotentHint": true, "openWorldHint": false, "title": DownTool},
		}}}))
	case methodToolsCall:
		r.serveDownCall(out, q, msg)
	default:
		r.answerRPCError(out, q.ID, -32601, "method not found: cilockd is not running, so this server answers only initialize, ping, tools/list and "+DownTool)
	}
}

func (r *StdioRelay) serveDownCall(out io.Writer, q relayRequest, msg []byte) {
	var c struct {
		Params struct {
			Name string `json:"name"`
		} `json:"params"`
	}
	_ = json.Unmarshal(msg, &c)
	if c.Params.Name != DownTool {
		r.answerRPCError(out, q.ID, -32602, fmt.Sprintf("unknown tool %q: cilockd is not running, so the only tool is %s", c.Params.Name, DownTool))
		return
	}
	// The probe is read again: the answer should be true when it is asked.
	now := r.probe()
	text := r.downExplanation(now)
	ch := r.channel()
	state, start := downKindOf(now), ""
	if now == nil {
		state = "running"
	} else {
		_, start = ch.guide(state)
	}
	r.answerResult(out, q.ID, r.modernResult(q, downCall{
		Content: []downText{{Type: "text", Text: text}},
		StructuredContent: downStatus{Daemon: DaemonServiceName, RunningNow: now == nil, Socket: ch.Where,
			Error: errString(r.down), StartCommand: start, CheckCommand: ch.CheckCommand, State: state},
	}))
}

// downInstructions is the action list for why this session started without a
// cilockd (the kind the probe at start found).
func (r *StdioRelay) downInstructions() string {
	ins, _ := r.channel().guide(downKindOf(r.down))
	return ins
}

// downStatus is the structured content of cilockd_status.
type downStatus struct {
	Daemon       string `json:"daemon"`
	Running      bool   `json:"running"`
	RunningNow   bool   `json:"running_now"`
	Socket       string `json:"socket"`
	Error        string `json:"error"`
	StartCommand string `json:"start_command"`
	CheckCommand string `json:"check_command"`
	// State is why cilockd is out of reach now: a Down* kind, or "running".
	State string `json:"state"`
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// downExplanation is the tool's text: the instructions, what was tried and
// the error, and whether cilockd has come up since this connection began.
func (r *StdioRelay) downExplanation(now error) string {
	var b strings.Builder
	ch := r.channel()
	if now == nil {
		// It came up while this connection was down: the steps no longer apply.
		b.WriteString("cilockd answers now. This connection began before it did, so reconnect this MCP server or start a new session to use it. Do not install or start anything.\n")
		fmt.Fprintf(&b, "\nWhen this connection began: %s\n", errString(r.down))
		return b.String()
	}
	// The steps for the state now: a service installed by another account
	// since this connection began is not the state it started in.
	ins, _ := ch.guide(downKindOf(now))
	if downKindOf(now) == downKindUnknown {
		ins = r.downInstructions()
	}
	b.WriteString(ins)
	if ch.Where == "" {
		fmt.Fprintf(&b, "\n\nTried: no socket (no per-user runtime directory)\nError: %s\n", errString(r.down))
	} else {
		fmt.Fprintf(&b, "\n\nTried: %s\nError: %s\n", ch.Where, errString(r.down))
	}
	fmt.Fprintf(&b, "\nStill not reachable: %s\n", now)
	return b.String()
}

func (r *StdioRelay) answerResult(out io.Writer, id json.RawMessage, result any) {
	b, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  any             `json:"result"`
	}{jsonrpcVersion, id, result})
	if err != nil {
		r.answerError(out, id, err.Error())
		return
	}
	r.write(out, b)
}

func (r *StdioRelay) answerRPCError(out io.Writer, id json.RawMessage, code int, why string) {
	f := jsonrpcFailure{JSONRPC: jsonrpcVersion, ID: id}
	f.Error.Code, f.Error.Message = code, why
	b, _ := json.Marshal(f)
	r.write(out, b)
}

// modernResult adds what a 2026-07-28 result carries beyond the legacy one:
// its type, cache hints, and for discovery the server's identity. A legacy
// request's result is returned as it is.
func (r *StdioRelay) modernResult(q relayRequest, v any) any {
	if _, modern := q.Params.Meta[relayModernMeta]; !modern && q.Method != methodDiscover {
		return v
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	res := map[string]any{}
	if json.Unmarshal(b, &res) != nil {
		return v
	}
	res["resultType"], res["ttlMs"], res["cacheScope"] = "complete", 0, "public"
	if q.Method == methodDiscover {
		res["_meta"] = struct {
			ServerInfo downInfo `json:"io.modelcontextprotocol/serverInfo"`
		}{downInfo{DaemonServiceName, r.Version}}
	}
	return res
}
