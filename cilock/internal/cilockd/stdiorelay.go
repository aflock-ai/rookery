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
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// StdioRelay is the core of `cilock mcp`, the stdio MCP server an agent's
// client launches as a command (docs/design/planned/cilockd-mcp-socket.md D7).
// It copies each JSON-RPC message from stdin to the daemon's owner-only socket
// and the answer back to stdout, and adds the one thing a command-style server
// can add that the client cannot: the agent's own hosted-MCP token, on the
// calls the daemon relays. It parses only what routing needs (method, id,
// protocol version); it reads no tool result and holds no credential beyond
// the token's lifetime in memory.

const (
	// maxRelayLine bounds one client message; the daemon refuses more than
	// 1 MiB anyway (maxMCPBody).
	maxRelayLine = 2 << 20
	// maxRelayAnswer bounds one daemon answer (its own hosted bound is 4 MiB).
	maxRelayAnswer = 8 << 20
	// maxRelayInFlight bounds the requests a session has outstanding.
	maxRelayInFlight = 16
	relayHTTPLimit   = 120 * time.Second
	// relayDefaultProtocol is what a request before initialize carries; the
	// daemon serves nothing older.
	relayDefaultProtocol = "2025-06-18"
	// relayModernMeta is where a 2026-07-28 client puts its protocol version.
	relayModernMeta = "io.modelcontextprotocol/protocolVersion"
	// jsonrpcServerError is the JSON-RPC code of an error the relay itself raises.
	jsonrpcServerError = -32603
	methodInitialize   = "initialize"
)

// StdioRelay is one stdio session. Every field is set by the caller; the zero
// value of Bearer means no token is ever sent.
type StdioRelay struct {
	Socket OwnerSocket
	UID    int
	// Channel, when set, is the owner-only door instead of Socket and UID:
	// the named pipe of the cilockd service on Windows.
	Channel *OwnerChannel
	// Bearer returns the agent's MCP token for the platform, or an error
	// when none can be had (no enrolled agent).
	Bearer func(context.Context) (string, error)
	// Log need not be safe for concurrent use: every write goes through logf.
	Log io.Writer
	// Version is the cilock version the degraded server reports.
	Version string
	// Platform is the canonical platform the Bearer's token is minted for. It
	// is sent with the token on every request (ExpectPlatformHeader), and
	// with no Platform no token is sent.
	Platform string
	// Unreachable, when set, is why there is no socket to try (no per-user
	// runtime directory): the relay serves the degraded server without probing.
	Unreachable error

	// down is why cilockd could not be reached when the session started; when
	// set, the relay serves only the degraded server (stdiorelay_down.go).
	down error

	client *http.Client
	// dials, when set, is told the network and address of each connection the
	// client opens (a test's way to see that every one is the owner's socket).
	dials    func(network, addr string)
	protocol atomic.Value // the negotiated protocol version, a string
	// restartListed says the latest tools/list answer carried the restart
	// tool: only then does the shim answer a call of it. An answer from a
	// daemon that says whether it mints clears it (#25738).
	restartListed atomic.Bool
	warnOnce      sync.Once
	out           sync.Mutex
	logMu         sync.Mutex
}

// channel is the door this session uses.
func (r *StdioRelay) channel() OwnerChannel {
	if r.Channel != nil {
		return *r.Channel
	}
	return SocketChannel(r.Socket, r.UID)
}

func (r *StdioRelay) httpClient() *http.Client {
	if r.client == nil {
		ch := r.channel()
		r.client = &http.Client{Timeout: relayHTTPLimit, Transport: &http.Transport{
			DisableKeepAlives: true,
			// Every connection re-verifies the far end first (the socket's
			// path, the pipe's server), so a door that was replaced after the
			// last request never receives a token.
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if r.dials != nil {
					r.dials(network, addr)
				}
				return ch.Dial(ctx)
			}}}
	}
	return r.client
}

// relayRequest is the part of one client message the relay reads.
type relayRequest struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Name string                     `json:"name"`
		Meta map[string]json.RawMessage `json:"_meta"`
	} `json:"params"`
}

func (q relayRequest) hasID() bool { return len(q.ID) > 0 && string(q.ID) != "null" }

// needsToken is the methods the daemon relays to the hosted MCP with the
// caller's agent token (relay.go routeHosted); the rest never carry it.
func (q relayRequest) needsToken() bool {
	return q.Method == methodToolsList || (q.Method == methodToolsCall && strings.HasPrefix(q.Params.Name, RoutedPrefix))
}

// Run reads newline-delimited messages from in until EOF and answers each on
// out. Requests are served concurrently; answers are written whole.
func (r *StdioRelay) Run(ctx context.Context, in io.Reader, out io.Writer) error {
	if r.Unreachable != nil {
		r.down = r.Unreachable
	} else {
		r.down = r.probe()
	}
	_ = r.httpClient() // built once, before any handler reads it
	br := bufio.NewReaderSize(in, 64<<10)
	var wg sync.WaitGroup
	defer wg.Wait()
	// At most maxRelayInFlight requests at once: a burst of slow calls makes
	// stdin wait rather than pile up bodies and open sockets.
	slots := make(chan struct{}, maxRelayInFlight)
	for {
		line, err := readLimitedLine(br, maxRelayLine)
		if errors.Is(err, errRelayLineTooLong) {
			return fmt.Errorf("a client message is over %d bytes", maxRelayLine)
		}
		if msg := bytes.TrimSpace(line); len(msg) > 0 {
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-slots }()
				r.handle(ctx, msg, out)
			}()
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// logf writes one line to Log. Requests are served on their own goroutines,
// so the writes are serialized here (#25918).
func (r *StdioRelay) logf(format string, args ...any) {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	_, _ = fmt.Fprintf(r.Log, "cilock mcp: "+format+"\n", args...)
}

func (r *StdioRelay) write(out io.Writer, b []byte) {
	r.out.Lock()
	defer r.out.Unlock()
	_, _ = out.Write(append(bytes.TrimRight(b, "\r\n"), '\n'))
}

// jsonrpcFailure is an error answer the relay writes for a message it could
// not carry.
type jsonrpcFailure struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Error   struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// fail answers a request the relay could not carry. A notification has no one
// to answer to, so its failure goes to the log.
func (r *StdioRelay) fail(out io.Writer, q relayRequest, why string) {
	if !q.hasID() {
		r.logf("%s", why)
		return
	}
	r.answerError(out, q.ID, why)
}

func (r *StdioRelay) answerError(out io.Writer, id json.RawMessage, why string) {
	f := jsonrpcFailure{JSONRPC: jsonrpcVersion, ID: id}
	f.Error.Code, f.Error.Message = jsonrpcServerError, why
	b, _ := json.Marshal(f)
	r.write(out, b)
}

func (r *StdioRelay) handle(ctx context.Context, msg []byte, out io.Writer) {
	var q relayRequest
	if msg[0] != '{' || json.Unmarshal(msg, &q) != nil {
		// A JSON-RPC parse error answers with a null id, since none can be read.
		r.answerError(out, json.RawMessage("null"), "a client message is not a JSON-RPC object; batches are not supported")
		return
	}
	if r.down != nil {
		r.serveDown(out, q, msg)
		return
	}
	// The restart tool is the shim's own (withRestartNotice lists it beside
	// an older cilockd, which knows no such tool), so the shim answers it
	// while its latest list carried it. A client that kept the tool from a
	// list before the daemon was restarted is relayed like any other call.
	// The daemon may have been restarted since that list, with no request in
	// between to show it, so the shim asks it first (#25753).
	if r.Bearer == nil && q.Method == methodToolsCall && q.Params.Name == RestartNoticeTool && r.restartListed.Load() {
		if !r.daemonSaysWhetherItMints(ctx) {
			if q.hasID() {
				r.answerResult(out, q.ID, restartNoticeResult())
			}
			return
		}
		r.restartListed.Store(false)
	}
	// Before the token is fetched, let alone sent: a path that is not the
	// owner's own socket gets nothing.
	ch := r.channel()
	if err := ch.Check(); err != nil {
		r.fail(out, q, ch.unreachable(err))
		return
	}
	req, err := r.newRequest(ctx, q, msg)
	if err != nil {
		r.fail(out, q, err.Error())
		return
	}
	resp, err := r.httpClient().Do(req)
	if err != nil {
		// The door may have gone since the check (a service stopped after the
		// handshake): read it again, so the step fits the state now. The
		// request may have reached cilockd before it failed, so the answer
		// keeps the transport error and claims nothing about what was sent.
		if cerr := ch.Check(); cerr != nil {
			r.fail(out, q, "cilockd did not answer on its owner-only "+ch.Noun+" ("+socketReason(err)+"); "+ch.stateNow(cerr))
			return
		}
		r.fail(out, q, "cilockd did not answer on its owner-only "+ch.Noun+" ("+socketReason(err)+"); if it is not running, "+ch.StartHint)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	r.deliver(out, q, resp)
}

// restartCheck is the ping the shim sends to learn whether the daemon now
// answering is of this build; its answer is read for MintsHeader and dropped.
var restartCheck = []byte(`{"jsonrpc":"2.0","id":"cilock-mcp-restart-check","method":"ping"}`)

// daemonSaysWhetherItMints pings the daemon on its owner channel and reports
// whether the answer carries MintsHeader, which only a daemon of this build
// sets (on every /mcp answer, an error included). A daemon that cannot be
// reached, or an older one, is a no: the shim keeps the restart notice.
func (r *StdioRelay) daemonSaysWhetherItMints(ctx context.Context) bool {
	if r.channel().Check() != nil {
		return false
	}
	var q relayRequest
	if json.Unmarshal(restartCheck, &q) != nil {
		return false
	}
	req, err := r.newRequest(ctx, q, restartCheck)
	if err != nil {
		return false
	}
	resp, err := r.httpClient().Do(req)
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxRelayAnswer))
	return resp.Header.Get(MintsHeader) != ""
}

// newRequest is the POST for one message: the daemon's Host and protocol
// headers, and the agent's token where the daemon relays it.
func (r *StdioRelay) newRequest(ctx context.Context, q relayRequest, msg []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ListenAddr+mcpPath, bytes.NewReader(msg))
	if err != nil {
		return nil, err
	}
	// The daemon's Host guard admits only its loopback names (guard.go); the
	// name carries no meaning on a Unix socket.
	req.Host = ListenAddr
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	r.setProtocol(req, q)
	if wd, err := os.Getwd(); err == nil && validWorkspacePath(wd) { // a path Go would refuse as a header value breaks the whole request
		req.Header.Set(WorkspaceHeader, wd)
	}
	if q.needsToken() && r.Platform != "" {
		// The daemon says which platform it relays to and mints its own token
		// for it (cilockd-mcp-token.md D9); naming the platform lets a daemon
		// for another one refuse instead of answering as if it were this one.
		req.Header.Set(ExpectPlatformHeader, r.Platform)
	}
	if q.needsToken() && r.Bearer != nil && r.Platform != "" {
		if tok, err := r.Bearer(ctx); err != nil {
			r.warnOnce.Do(func() {
				r.logf("no agent token (%v); the platform's tools are unavailable until an agent is enrolled", err)
			})
		} else {
			req.Header.Set(AgentTokenHeader, tok)
			req.Header.Set(ExpectPlatformHeader, r.Platform)
		}
	}
	return req, nil
}

// setProtocol sets the MCP protocol headers: a 2026-07-28 client's own, from
// _meta; otherwise the version initialize negotiated, or the oldest the
// daemon serves before there is one.
func (r *StdioRelay) setProtocol(req *http.Request, q relayRequest) {
	var ver string
	if v, ok := q.Params.Meta[relayModernMeta]; ok && json.Unmarshal(v, &ver) == nil && ver != "" {
		req.Header.Set("MCP-Protocol-Version", ver)
		req.Header.Set("Mcp-Method", q.Method)
		if q.Method == methodToolsCall && q.Params.Name != "" {
			req.Header.Set("Mcp-Name", q.Params.Name)
		}
		return
	}
	if q.Method == methodInitialize {
		return
	}
	ver, _ = r.protocol.Load().(string)
	if ver == "" {
		ver = relayDefaultProtocol
	}
	req.Header.Set("MCP-Protocol-Version", ver)
}

// deliver writes the daemon's answer to out: a JSON body whole, an event
// stream as one line per event, a notification's empty 2xx not at all, and any
// other status as an error for the request.
func (r *StdioRelay) deliver(out io.Writer, q relayRequest, resp *http.Response) {
	if resp.Header.Get(MintsHeader) != "" {
		r.restartListed.Store(false) // a daemon of this build, restarted or not
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		r.deliverEvents(out, q, resp.Body)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxRelayAnswer+1))
	if err != nil || len(raw) > maxRelayAnswer {
		r.fail(out, q, "cilockd's answer could not be read in full")
		return
	}
	switch {
	case len(bytes.TrimSpace(raw)) == 0 && resp.StatusCode < 300:
		if q.hasID() {
			r.fail(out, q, "cilockd answered this request with nothing")
		}
		return // a notification's 202: nothing to say
	case resp.StatusCode != http.StatusOK:
		r.fail(out, q, fmt.Sprintf("cilockd refused the request (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		return
	}
	var one bytes.Buffer
	if json.Compact(&one, raw) != nil {
		r.fail(out, q, "cilockd's answer is not JSON")
		return
	}
	r.noteInitialize(q, one.Bytes())
	answer := one.Bytes()
	if r.Bearer == nil && q.Method == methodToolsList && resp.Header.Get(MintsHeader) == "" {
		var listed bool
		answer, listed = withRestartNotice(answer, restartNotice)
		r.restartListed.Store(listed)
	}
	r.write(out, answer)
}

// RestartNoticeTool is the one tool the shim itself lists, and only beside an
// older cilockd.
const RestartNoticeTool = "cilockd_restart_needed"

// restartNotice is what the agent reads when cilock was upgraded under a
// cilockd that is still the older build: that daemon relays only a token the
// caller sends, which this shim no longer does, so no hosted tool is listed.
const restartNotice = "cilockd is older than this cilock and cannot reach the platform's tools for you. Restart it: stop the running `cilock -d` and start it again with `" + StartCommand + "`, then list tools again."

// restartNoticeResult is the answer to a call of the restart tool: the notice,
// as an error result, since nothing the agent asked for was done.
func restartNoticeResult() *mcp.CallToolResult {
	return toolError(RestartNoticeTool, noticeText(restartNotice))
}

// noticeText carries prose for the agent, full sentences included, through
// toolError's error parameter.
type noticeText string

func (n noticeText) Error() string { return string(n) }

// withRestartNotice adds one read-only tool, whose description is the notice,
// to a tools/list answer, and says whether it did. It adds it only to the last
// page (no nextCursor), so a paged list names it once (#25738). An answer it
// cannot read as a tools/list result is returned unchanged: it adds a hint and
// never alters or drops a tool.
func withRestartNotice(answer []byte, notice string) ([]byte, bool) {
	var msg map[string]json.RawMessage
	if json.Unmarshal(answer, &msg) != nil {
		return answer, false
	}
	var res map[string]json.RawMessage
	if json.Unmarshal(msg["result"], &res) != nil {
		return answer, false
	}
	var tools []json.RawMessage
	if json.Unmarshal(res["tools"], &tools) != nil {
		return answer, false
	}
	var cursor *string
	if c, ok := res["nextCursor"]; ok && (json.Unmarshal(c, &cursor) != nil || cursor != nil && *cursor != "") {
		return answer, false
	}
	tool, err := json.Marshal(map[string]any{
		"name": RestartNoticeTool, "description": notice,
		"inputSchema": noArguments,
		"annotations": map[string]any{"readOnlyHint": true},
	})
	if err != nil {
		return answer, false
	}
	res["tools"], err = json.Marshal(append(tools, tool))
	if err != nil {
		return answer, false
	}
	if msg["result"], err = json.Marshal(res); err != nil {
		return answer, false
	}
	out, err := json.Marshal(msg)
	if err != nil {
		return answer, false
	}
	return out, true
}

// socketReason is the part of a dial failure worth showing: it never carries
// a token, because none has been sent when a dial fails.
func socketReason(err error) string {
	var op *net.OpError
	if errors.As(err, &op) && op.Err != nil {
		return op.Err.Error()
	}
	return err.Error()
}

var errRelayLineTooLong = errors.New("line too long")

// readLimitedLine reads one line, refusing as soon as it passes limit rather
// than after the whole of it is in memory.
func readLimitedLine(br *bufio.Reader, limit int) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > limit {
			return nil, errRelayLineTooLong
		}
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, err
		}
	}
}

// noteInitialize remembers the protocol version an initialize answer chose,
// whatever format it came in.
func (r *StdioRelay) noteInitialize(q relayRequest, raw []byte) {
	if q.Method != methodInitialize {
		return
	}
	var ir struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
		} `json:"result"`
	}
	if json.Unmarshal(raw, &ir) == nil && ir.Result.ProtocolVersion != "" {
		r.protocol.Store(ir.Result.ProtocolVersion)
	}
}

// deliverEvents forwards a server-sent event stream one complete event at a
// time, as it arrives, so a client sees progress while a call still runs and
// keeps what arrived if the stream is cut. An event is its data lines, joined
// by newlines and compacted onto one line for stdio; the stream is bounded.
func (r *StdioRelay) deliverEvents(out io.Writer, q relayRequest, body io.Reader) {
	sc := bufio.NewScanner(&boundedReader{r: body, left: maxRelayAnswer})
	sc.Buffer(make([]byte, 0, 64<<10), maxRelayAnswer)
	var data []string
	answered := false
	flush := func() {
		if len(data) == 0 {
			return
		}
		ev := strings.Join(data, "\n")
		data = nil
		var buf bytes.Buffer
		if json.Compact(&buf, []byte(ev)) != nil {
			return // not a JSON-RPC message: nothing a client could read
		}
		r.noteInitialize(q, buf.Bytes())
		r.write(out, buf.Bytes())
		answered = answered || answersRequest(q, buf.Bytes())
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			flush()
			continue
		}
		if d, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(d, " "))
		}
	}
	// Data still buffered here ended without its blank line: a truncated event
	// is not an answer, whatever it parses as.
	if err := sc.Err(); err != nil {
		if !answered {
			r.fail(out, q, "cilockd's event stream ended early: "+err.Error())
		}
		return
	}
	if !answered {
		r.fail(out, q, "cilockd's event stream ended before it answered this request")
	}
}

var errStreamTooLong = errors.New("the event stream is over the size limit")

// boundedReader reads at most left bytes, then fails, so a stream cut at the
// limit is reported and not mistaken for a stream that ended.
type boundedReader struct {
	r    io.Reader
	left int
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errStreamTooLong
	}
	if len(p) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= n
	return n, err
}

// answersRequest is whether msg is the result or error for q's id.
func answersRequest(q relayRequest, msg []byte) bool {
	if !q.hasID() {
		return true
	}
	var m struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  json.RawMessage `json:"error"`
	}
	return json.Unmarshal(msg, &m) == nil && sameJSONValue(m.ID, q.ID) && (len(m.Result) > 0 || len(m.Error) > 0)
}

// sameJSONValue is whether a and b are the same JSON value, however each is
// spelled ("/" and "\/" are one string).
func sameJSONValue(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}
