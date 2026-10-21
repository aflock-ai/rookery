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

package mcptools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/catalog"
	"github.com/spf13/cobra"
)

// Refusal codes this package answers with (cilockd.md §4.5 spelling). Each
// is catalogued, and its actor and binding are read from the catalog, never
// spelled here.
const (
	CodeToolDeferred  = "daemon-tool-deferred-custody"
	CodePeerIdentity  = "daemon-peer-identity-unavailable"
	CodeRequestSchema = "daemon-request-schema"
	CodePlatformURL   = "daemon-platform-url-refused"
	// CodeOutputIncomplete and CodeCallDeadline answer a command that ran
	// but has no complete answer: a refusal, so a client never reads
	// partial output as the result.
	CodeOutputIncomplete = "daemon-output-incomplete"
	CodeCallDeadline     = "daemon-call-deadline"
	maxOutputBytes       = 4 << 20
)

// liveCallTimeout is the deadline on a live call's context. Commands run in
// process, so it bounds what they do through ctx (every platform request);
// it cannot pre-empt a loop that never looks.
var liveCallTimeout = 5 * time.Minute

// drainWait bounds how long a call waits, once its command has returned,
// for the output pipe to close. A process the command started can inherit
// the write end and keep it open; waiting for that with sandboxMu held
// would stop every later live call.
var drainWait = 2 * time.Second

// Refusal is a call the daemon answered without running anything. The
// listener renders it in the cilockd.md §4.5 envelope.
type Refusal struct {
	Code          string `json:"code"`
	FailedBinding string `json:"failed_binding"`
	Actor         string `json:"actor"`
	Why           string `json:"why"`
}

// refuse builds the refusal for a catalogued code. Every code above is
// catalogued (TestEveryCodeIsCatalogued); an uncatalogued one still refuses,
// with the actor and binding left empty rather than invented.
// deferredWhy is the reason a deferred tool or flag gives, and what the agent
// can do instead today: the same command in its own shell, where it runs
// in-process (cilock-d-ux.md F17). A hidden verb (a path segment starting
// "_", like the serve role) is never a command an agent runs, so it gets no
// such hint.
func deferredWhy(cmd, reason string) string {
	why := fmt.Sprintf("`%s` arrives with daemon custody: %s", cmd, reason)
	for _, seg := range strings.Fields(cmd) {
		if strings.HasPrefix(seg, "_") {
			return why
		}
	}
	return why + ". cilockd cannot run it yet; run `" + cmd + "` in your own shell, where it works today"
}

func refuse(code, why string) *Refusal {
	e, _ := catalog.Lookup(code)
	return &Refusal{Code: code, FailedBinding: e.Binding, Actor: e.Actor, Why: why}
}

// Outcome is one tools/call answer. Exactly one of Refusal or a run (Stdout,
// Stderr, Err) is meaningful. Caller is set on every outcome that had one.
type Outcome struct {
	Tool string `json:"tool"`
	// UnknownTool is a name no tool has. cilockd.md §4.5 makes that a
	// JSON-RPC protocol error (-32602), never a refusal code.
	UnknownTool bool           `json:"unknown_tool,omitempty"`
	Caller      *Caller        `json:"caller,omitempty"`
	Refusal     *Refusal       `json:"refusal,omitempty"`
	Stdout      string         `json:"stdout,omitempty"`
	Stderr      string         `json:"stderr,omitempty"`
	Structured  map[string]any `json:"structured,omitempty"`
	Err         string         `json:"error,omitempty"`
}

// Factory returns a fresh command tree configured for the daemon: the same
// commands and RunE functions the CLI runs, with the root's process hooks
// replaced by the daemon's (cli/daemon_mcp.go). A fresh tree per call means
// no flag value survives from one caller to the next.
type Factory func() *cobra.Command

// EnvFunc returns the whole environment of one live call, given a fresh
// private directory that exists only for that call. The cli package points
// HOME, the config and cache roots and CILOCK_STATE_DIR into it, so a call
// reads no store the daemon has and anything it writes dies with the call.
type EnvFunc func(dir string) ([]string, error)

// Dispatcher runs tool calls against a registry.
type Dispatcher struct {
	reg     *Registry
	factory Factory
	env     EnvFunc
	// platform is the canonical installed platform URL every live tool's
	// PlatformURLFlag is pinned to (WithInstalledPlatform).
	platform string
}

// sandboxMu serialises live runs across every Dispatcher in the process. A
// run replaces the process environment and os.Stdout for its duration, and
// the cli package keeps process-wide state (the attestation logger, policy
// hardening), so two runs at once would share all of it, whichever
// dispatcher started them.
var sandboxMu sync.Mutex

// NewDispatcher returns a dispatcher over reg whose live calls run on trees
// from factory, each in the environment env builds.
func NewDispatcher(reg *Registry, factory Factory, env EnvFunc) *Dispatcher {
	return &Dispatcher{reg: reg, factory: factory, env: env, platform: defaultInstalledPlatform()}
}

// Call answers one tools/call. The caller comes from ctx and nowhere else; a
// call without a verified caller is refused before the tool is even looked
// up, so nothing is ever served anonymously.
func (d *Dispatcher) Call(ctx context.Context, name string, args json.RawMessage) Outcome {
	out := Outcome{Tool: name}
	caller, ok := CallerFrom(ctx)
	if !ok {
		out.Refusal = refuse(CodePeerIdentity, "the daemon has no verified identity for this connection, so it serves nothing on it")
		return out
	}
	out.Caller = &caller
	t, ok := d.reg.Tool(name)
	if !ok {
		out.UnknownTool = true
		return out
	}
	if t.Class != Live {
		out.Refusal = refuse(CodeToolDeferred, deferredWhy("cilock "+t.Path, t.Reason))
		return out
	}
	// One parse feeds both the argv and the review, so the review can never
	// see different arguments than the command receives.
	in, err := parseArgs(args)
	if err == nil {
		_, err = argvFrom(t, in)
	}
	if err != nil {
		out.Refusal = refuse(CodeRequestSchema, err.Error())
		return out
	}
	if r := reviewArgs(t, in); r != nil {
		out.Refusal = r
		return out
	}
	// The review read the caller's own arguments; the pin then replaces the
	// platform URL with the installed one, or refuses another before any run.
	if r := d.pinPlatform(t, in); r != nil {
		out.Refusal = r
		return out
	}
	argv, err := argvFrom(t, in)
	if err != nil {
		out.Refusal = refuse(CodeRequestSchema, err.Error())
		return out
	}
	sandboxMu.Lock()
	defer sandboxMu.Unlock()
	return d.run(WithCaller(ctx, caller), t, argv, out)
}

func (d *Dispatcher) run(ctx context.Context, t *Tool, argv []string, out Outcome) (result Outcome) {
	ctx, cancel := context.WithTimeout(ctx, liveCallTimeout)
	defer cancel()
	// A command that panics answers this call with an error; it never takes
	// the daemon down. Registered first, so the sandbox is left before it runs.
	defer func() {
		if r := recover(); r != nil {
			out.Err = fmt.Sprintf("`cilock %s` panicked: %v", t.Path, r)
			result = out
		}
	}()
	sb, err := enterSandbox(d.env)
	if err != nil {
		out.Err = "cilockd could not prepare the call: " + err.Error()
		return out
	}
	defer sb.leave()
	root := d.factory()
	full := append(strings.Fields(t.Path), argv...)
	// Resolve before running: a positional that names a subcommand must never
	// reach a different command than the tool names. Argv puts positionals
	// after "--", which ends cobra's subcommand search, so this holds by
	// construction; the check makes a regression loud instead of silent.
	if found, _, err := root.Find(full); err != nil || commandPath(found) != t.Path {
		out.Refusal = refuse(CodeRequestSchema, fmt.Sprintf("the arguments do not resolve to `cilock %s`", t.Path))
		return out
	}
	stderr := &capped{max: maxOutputBytes}
	root.SetArgs(full)
	// One file is both os.Stdout and the command's Out, so a command that
	// prints with fmt.Print is captured too, in order with the rest.
	root.SetOut(sb.stdout)
	root.SetErr(stderr)
	root.SetIn(bytes.NewReader(nil))
	root.SilenceUsage = true
	root.SilenceErrors = true
	ran, err := root.ExecuteContextC(ctx)
	if ran == nil || commandPath(ran) != t.Path {
		err = errors.Join(err, fmt.Errorf("mcptools: ran %v, not %q", ran, t.Path))
	}
	stdoutText, stdoutOver, held := sb.readStdout()
	out.Stdout, out.Stderr = stdoutText, stderr.String()
	if stdoutOver || stderr.cut() {
		err = errors.Join(err, fmt.Errorf("output exceeded %d bytes and was cut", maxOutputBytes))
	}
	switch {
	case held:
		out.Refusal = refuse(CodeOutputIncomplete, fmt.Sprintf("a process `cilock %s` started still held its output %s after the command returned", t.Path, drainWait))
		out.Stdout, out.Stderr = "", ""
		return out
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		out.Refusal = refuse(CodeCallDeadline, fmt.Sprintf("`cilock %s` ran past %s", t.Path, liveCallTimeout))
		out.Stdout, out.Stderr = "", ""
		return out
	}
	if err != nil {
		out.Err = err.Error()
	}
	var obj map[string]any
	if json.Unmarshal(bytes.TrimSpace([]byte(out.Stdout)), &obj) == nil {
		out.Structured = obj
	}
	return out
}

// Argv turns a tool call's arguments into the command line the CLI would
// have parsed: every flag as one "--name=value" token, so no value is ever
// read as a flag, then "--" and the positionals, so no positional is ever
// read as a flag or a subcommand. An argument the schema does not name, or a
// value of the wrong JSON type, is refused.
func Argv(t *Tool, raw json.RawMessage) ([]string, error) {
	in, err := parseArgs(raw)
	if err != nil {
		return nil, err
	}
	return argvFrom(t, in)
}

// parseArgs reads a tool call's arguments: exactly one JSON object, or
// nothing. Data after the object is refused rather than ignored, so no
// reader of these bytes can see more arguments than another.
func parseArgs(raw json.RawMessage) (map[string]json.RawMessage, error) {
	in := map[string]json.RawMessage{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return in, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("arguments are not a JSON object: %v", err)
	}
	if err := dec.Decode(&json.RawMessage{}); err != io.EOF {
		return nil, fmt.Errorf("arguments carry data after the JSON object")
	}
	return in, nil
}

func argvFrom(t *Tool, in map[string]json.RawMessage) ([]string, error) {
	names := make([]string, 0, len(in))
	for k := range in {
		names = append(names, k)
	}
	sort.Strings(names)
	var argv, positional []string
	for _, name := range names {
		v := in[name]
		if name == ArgsProperty && takesArgsSchema(t) {
			var ok bool
			if positional, ok = stringList(v); !ok {
				return nil, fmt.Errorf("%q must be an array of strings", ArgsProperty)
			}
			continue
		}
		f, ok := t.flags[name]
		if !ok {
			return nil, fmt.Errorf("`cilock %s` has no argument %q", t.Path, name)
		}
		toks, err := flagTokens(name, f.Value.Type(), v)
		if err != nil {
			return nil, err
		}
		argv = append(argv, toks...)
	}
	if len(positional) > 0 {
		argv = append(append(argv, "--"), positional...)
	}
	return argv, nil
}

func takesArgsSchema(t *Tool) bool {
	props, _ := t.InputSchema["properties"].(map[string]any)
	_, ok := props[ArgsProperty]
	return ok
}

func flagTokens(name, pflagType string, v json.RawMessage) ([]string, error) {
	tok := func(s string) string { return "--" + name + "=" + s }
	switch t := JSONType(pflagType); t {
	case TypeBoolean:
		var b bool
		if jsonKind(v) != kindBool || decodeArg(v, &b) != nil {
			return nil, badArg(name, "a boolean")
		}
		return []string{tok(strconv.FormatBool(b))}, nil
	case TypeInteger, TypeNumber:
		var n json.Number
		if jsonKind(v) != kindNumber || decodeArg(v, &n) != nil {
			return nil, badArg(name, "a number")
		}
		if _, err := n.Int64(); t == TypeInteger && err != nil {
			return nil, badArg(name, "an integer")
		}
		return []string{tok(n.String())}, nil
	case TypeArray:
		return arrayTokens(name, pflagType, v, tok)
	case TypeObject:
		return objectTokens(name, v, tok)
	default:
		var s string
		if jsonKind(v) != kindString || decodeArg(v, &s) != nil {
			return nil, badArg(name, "a string")
		}
		return []string{tok(s)}, nil
	}
}

// JSON value kinds, read from the first byte of one well-formed value.
const (
	kindNull   = "null"
	kindBool   = "boolean"
	kindNumber = "number"
	kindString = "string"
	kindArray  = "array"
	kindObject = "object"
)

// jsonKind names the kind of the single JSON value v. encoding/json would
// turn null into a zero value and a quoted "3" into a json.Number, so every
// typed argument checks its kind before it is decoded.
func jsonKind(v json.RawMessage) string {
	t := bytes.TrimSpace(v)
	if len(t) == 0 {
		return ""
	}
	switch t[0] {
	case 'n':
		return kindNull
	case 't', 'f':
		return kindBool
	case '"':
		return kindString
	case '[':
		return kindArray
	case '{':
		return kindObject
	default:
		return kindNumber
	}
}

// stringList reads v as an array whose every element is a JSON string.
func stringList(v json.RawMessage) ([]string, bool) {
	var raw []json.RawMessage
	if jsonKind(v) != kindArray || json.Unmarshal(v, &raw) != nil {
		return nil, false
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		var s string
		if jsonKind(r) != kindString || json.Unmarshal(r, &s) != nil {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func decodeArg(v json.RawMessage, dst any) error {
	d := json.NewDecoder(bytes.NewReader(v))
	d.UseNumber()
	return d.Decode(dst)
}

func badArg(name, want string) error { return fmt.Errorf("argument %q must be %s", name, want) }

// arrayTokens repeats the flag once per item. A *Slice flag splits each
// token as CSV, so an item holding a comma or a quote would arrive as a
// different list than was sent; it is refused.
func arrayTokens(name, pflagType string, v json.RawMessage, tok func(string) string) ([]string, error) {
	items, ok := stringList(v)
	if !ok {
		return nil, badArg(name, "an array of strings")
	}
	out := make([]string, 0, len(items))
	for _, it := range items {
		if strings.HasSuffix(pflagType, "Slice") && strings.ContainsAny(it, ",\"") {
			return nil, fmt.Errorf("argument %q: item %q holds a comma or quote; send one item per value", name, it)
		}
		out = append(out, tok(it))
	}
	return out, nil
}

// objectTokens passes a map flag as one key=value token per entry, in key
// order; an entry the flag's own CSV parse would change is refused.
func objectTokens(name string, v json.RawMessage, tok func(string) string) ([]string, error) {
	var raw map[string]json.RawMessage
	if jsonKind(v) != kindObject || json.Unmarshal(v, &raw) != nil {
		return nil, badArg(name, "an object of strings")
	}
	m := make(map[string]string, len(raw))
	for k, r := range raw {
		var s string
		if jsonKind(r) != kindString || json.Unmarshal(r, &s) != nil {
			return nil, badArg(name, "an object of strings")
		}
		m[k] = s
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(m))
	for _, k := range keys {
		if k == "" || strings.ContainsAny(k, ",=\"") || strings.ContainsAny(m[k], ",\"") {
			return nil, fmt.Errorf("argument %q: entry %q cannot be passed through unchanged", name, k)
		}
		out = append(out, tok(k+"="+m[k]))
	}
	return out, nil
}

// capped is a writer that keeps the first max bytes and records overflow.
// It is safe to read while a drain still writes to it.
type capped struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	max  int
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.buf.Len(); room < len(p) {
		c.over = true
		if room > 0 {
			c.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *capped) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *capped) cut() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.over
}

var _ io.Writer = (*capped)(nil)

// reviewArgs holds a live call to its tool's reviewed arguments: one the
// review refused answers with the custody refusal and its reason, and one the
// review never saw is refused outright. in is the one parse argvFrom read.
func reviewArgs(t *Tool, in map[string]json.RawMessage) *Refusal {
	names := make([]string, 0, len(in))
	for k := range in {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		if why, ok := t.refuse[name]; ok {
			return refuse(CodeToolDeferred, deferredWhy("cilock "+t.Path+" --"+name, why))
		}
		if !t.allow[name] {
			return refuse(CodeRequestSchema, fmt.Sprintf("argument %q of `cilock %s` has not been reviewed for the daemon, so it is not passed", name, t.Path))
		}
	}
	return nil
}

// sandbox is the process state one live call runs in.
type sandbox struct {
	dir        string
	savedEnv   []string
	savedOut   *os.File
	stdout     *os.File // the write end of a pipe drained into captured
	captured   *capped
	drained    chan struct{}
	leaveFuncs []func()
}

// enterSandbox gives the call a private directory, an environment built from
// nothing but env(dir), and a pipe for os.Stdout whose reader drains into a
// capped buffer, so output past the cap is discarded as it is written, never
// held in memory or on disk. leave puts every one of them back, whatever the
// command did to them.
func enterSandbox(env EnvFunc) (*sandbox, error) {
	dir, err := os.MkdirTemp("", "cilockd-call-")
	if err != nil {
		return nil, err
	}
	sb := &sandbox{dir: dir}
	sb.leaveFuncs = append(sb.leaveFuncs, func() { _ = os.RemoveAll(dir) })
	fail := func(err error) (*sandbox, error) { sb.leave(); return nil, err }
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return fail(err)
	}
	sb.dir = dir
	if err := os.Chmod(dir, 0o700); err != nil { // #nosec G302 -- a directory needs its search bit; 0700 is owner-only
		return fail(err)
	}
	kv, err := env(dir)
	if err != nil {
		return fail(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		return fail(err)
	}
	sb.stdout, sb.captured, sb.drained = w, &capped{max: maxOutputBytes}, make(chan struct{})
	go func() {
		_, _ = io.Copy(sb.captured, r) // capped never refuses a write, so this reads to EOF
		_ = r.Close()
		close(sb.drained)
	}()
	// The drain ends on its own once the last holder of the write end
	// closes it; leave never waits for that.
	sb.leaveFuncs = append(sb.leaveFuncs, func() { _ = w.Close() })
	sb.savedEnv = os.Environ()
	sb.leaveFuncs = append(sb.leaveFuncs, func() { _ = setEnv(sb.savedEnv) })
	if err := setEnv(kv); err != nil {
		return fail(err)
	}
	sb.savedOut = os.Stdout
	os.Stdout = sb.stdout
	sb.leaveFuncs = append(sb.leaveFuncs, func() { os.Stdout = sb.savedOut })
	return sb, nil
}

// leave undoes enterSandbox in reverse order.
func (sb *sandbox) leave() {
	for i := len(sb.leaveFuncs) - 1; i >= 0; i-- {
		sb.leaveFuncs[i]()
	}
	sb.leaveFuncs = nil
}

// readStdout closes the write end and waits for the drain, so every byte
// the command wrote is counted before the answer is read. It waits at most
// drainWait: held reports a process that kept the pipe open past that.
func (sb *sandbox) readStdout() (text string, over, held bool) {
	_ = sb.stdout.Close()
	select {
	case <-sb.drained:
	case <-time.After(drainWait):
		held = true
	}
	return sb.captured.String(), sb.captured.cut(), held
}

// setEnv replaces the whole process environment with kv ("NAME=value").
// Windows keeps per-drive entries whose names begin with "="; os.Setenv
// refuses those, and they are not configuration, so they are skipped.
func setEnv(kv []string) error {
	os.Clearenv()
	for _, e := range kv {
		k, v, ok := strings.Cut(e, "=")
		if !ok || k == "" {
			continue
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return nil
}
