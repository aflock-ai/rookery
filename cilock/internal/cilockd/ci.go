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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The CI tools (docs/design/planned/cilockd-mcp-ci.md, #25347). The agent
// names a step of the repository's assigned gate; everything else, the
// command, its attestors, the tree and who signs, comes from the verified
// policy through GateSource and from the Runner. No field of a request can
// carry any of it: a request holds a step name and a wait, nothing more.
const (
	toolCISteps  = "ci_steps"
	toolCIRun    = "ci_run"
	toolCIResult = "ci_result"

	maxCIWaitMS     = 30000
	maxCIStepName   = 128
	maxCILogLines   = 200
	maxCILogLine    = 512
	maxCIFailing    = 50
	maxCIEvidence   = 64
	maxCIRetained   = 512
	maxCINames      = 20
	ciLivePerCaller = 2
	ciPoll          = 50 * time.Millisecond

	jsonType     = "type"
	fieldWaitMS  = "wait_ms"
	stateRunning = "running"
)

// CIToolNames are the tools Config.CI adds, for the Lean differential test.
var CIToolNames = []string{toolCISteps, toolCIRun, toolCIResult}

// Refusal codes (design doc section 6).
const (
	CodeCIRequestSchema    = "daemon-request-schema"
	CodeCIWorkspace        = "ci-workspace"
	CodeCIGateUnreadable   = "ci-gate-unreadable"
	CodeCINoGate           = "ci-no-gate"
	CodeCIPolicyUnverified = "ci-policy-unverified"
	CodeCIStepUnknown      = "ci-step-unknown"
	CodeCIStepNotRunnable  = "ci-step-not-runnable"
	CodeCITreeDirty        = "ci-tree-dirty"
	CodeCINoRunner         = "ci-no-runner"
	CodeCIBusy             = "ci-busy"
	CodeCIRunUnknown       = "ci-run-unknown"
	CodeCIStartFailed      = "ci-start-failed"
)

// CIError is a refusal a GateSource or the step table names itself. Its Why
// is constant text the source measured; the agent's input is never in it.
type CIError struct{ Code, Why string }

func (e *CIError) Error() string { return e.Code + ": " + e.Why }

// CIRelease names the verified release a gate came from.
type CIRelease struct {
	Gitoid       string `json:"gitoid"`
	Digest       string `json:"digest"`
	DefinitionID string `json:"definition_id,omitempty"`
	ReleaseID    string `json:"release_id,omitempty"`
}

// CIReason says why a step is not runnable. It is not an error: a step the
// resolver could not prove is a fact about the policy, not a failure.
type CIReason struct{ Code, Why string }

// CIStep is one step of the verified release. Argv and Attestors are the
// release's, resolved by the GateSource; NotRunnable is non-nil when the
// resolver could not prove them, and then they are not used.
type CIStep struct {
	Name        string    `json:"name"`
	Argv        []string  `json:"argv,omitempty"`
	Attestors   []string  `json:"attestors,omitempty"`
	ToolDigest  string    `json:"tool_digest,omitempty"` // the policy pin on argv[0] SHA-256; empty when it has none
	NotRunnable *CIReason `json:"-"`
}

// CIGate is what the caller's repository's assigned, verified policy yields.
// Clean is the registered workspace's fact that the tree equals Commit.
type CIGate struct {
	Repo    string
	Commit  string
	Workdir string // the registered workspace's checkout root, never a request's
	Clean   bool
	Release CIRelease
	Steps   []CIStep
}

// GateSource reads the gate for the caller's workspace from the trusted,
// signed, assigned policy. An error that is not a *CIError means the gate
// could not be read, which is a refusal, never "no gate".
type GateSource interface {
	Gate(ctx context.Context, caller mcptools.Caller) (CIGate, error)
}

// CIJob is what a Runner is told to run: the release's step, nothing the
// agent sent.
type CIJob struct {
	RunID   string
	Caller  mcptools.Caller
	Repo    string
	Commit  string
	Workdir string
	Release CIRelease
	Step    CIStep
}

// CIFailingTest is one failing test from the signed test-results attestation.
type CIFailingTest struct {
	Name    string `json:"name"`
	Package string `json:"package,omitempty"`
	Message string `json:"message,omitempty"`
}

// CIEvidence is one collection the run signed and stored.
type CIEvidence struct {
	Gitoid      string `json:"gitoid"`
	SignerID    string `json:"signer_spiffe"`
	ALPSLevel   string `json:"alps_level,omitempty"`
	ReceiptOfID string `json:"receipt_gitoid,omitempty"`
}

// CIOutcome is a finished run's observations.
type CIOutcome struct {
	CommandStatus string // exited-0, exited-nonzero, killed, timed-out
	TestsStatus   string // passed, failed, not-reported
	ExitCode      *int
	FailingTests  []CIFailingTest
	Log           []string
	TotalLines    int
	Evidence      []CIEvidence
	Executable    *CIExecutable // the file the step ran, with its digest
	StartedAt     time.Time
	EndedAt       time.Time
}

// Runner executes a job under the daemon's own process and node identity.
// Start returns once the run is accepted; Poll reports whether it finished.
type Runner interface {
	Start(ctx context.Context, job CIJob) error
	Poll(ctx context.Context, runID string) (CIOutcome, bool, error)
}

// CITools is the CI tool surface. The zero value serves nothing: Config.CI is
// nil until an operator wires a GateSource and a Runner.
type CITools struct {
	Gates   GateSource
	Runner  Runner
	MaxLive int // live runs per caller; 0 means ciLivePerCaller

	mu       sync.Mutex
	runs     map[string]*ciRun // by run id
	live     map[string]string // dedup key to run id, while the run is live
	last     map[string]string // dedup key to the latest run id
	liveN    map[string]int    // live runs per caller
	finished []string          // finished run ids, oldest first
}

type ciRun struct {
	id, owner, key, step string
	state                string
	started              time.Time
	outcome              *CIOutcome
	job                  CIJob
}

// NewCITools returns the tools for a gate source and a runner. A nil runner
// is allowed: every ci_run then answers ci-no-runner.
func NewCITools(g GateSource, r Runner) *CITools {
	return &CITools{Gates: g, Runner: r, runs: map[string]*ciRun{}, live: map[string]string{}, last: map[string]string{}, liveN: map[string]int{}}
}

func isCITool(name string) bool {
	return name == toolCISteps || name == toolCIRun || name == toolCIResult
}

// intRange is the schema of an integer from 0 to max.
func intRange(max int) map[string]any {
	return map[string]any{jsonType: "integer", "minimum": 0, "maximum": max}
}

func ciSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{jsonType: "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func (c *CITools) register(srv *mcp.Server) {
	no := false
	srv.AddTool(&mcp.Tool{Name: toolCISteps, Description: "The steps of this repository's assigned gate that cilockd can run here, from the signed, assigned policy, with the command and attestors each would use. Read only.",
		InputSchema: noArguments, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, c.steps)
	srv.AddTool(&mcp.Tool{Name: toolCIRun, Description: "Run one step of the assigned gate on this machine. You name the step; cilockd takes its command, attestors and tree from the signed policy and signs the evidence itself. Returns a run id; poll ci_result.",
		InputSchema: ciSchema(map[string]any{
			"step":      map[string]any{jsonType: "string", "minLength": 1, "maxLength": maxCIStepName, "description": "A step name from ci_steps."},
			fieldWaitMS: intRange(maxCIWaitMS),
		}, "step"),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, DestructiveHint: &no, IdempotentHint: false, OpenWorldHint: &no}}, c.run)
	srv.AddTool(&mcp.Tool{Name: toolCIResult, Description: "The state and structured result of a run you started: command and test status, failing tests, a bounded log excerpt and the evidence signed. The policy verdict is not evaluated here; Pushgate judges the full step.",
		InputSchema: ciSchema(map[string]any{
			"run_id":    map[string]any{jsonType: "string", "minLength": 1, "maxLength": 64},
			fieldWaitMS: intRange(maxCIWaitMS),
			"log_lines": intRange(maxCILogLines),
		}, "run_id"),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, c.result)
}

// ciRefusal builds the refusal for code. Each case spells its code, binding
// and actor as constants, which is what the catalog join reads.
func ciRefusal(code, why string, detail map[string]string) *mcp.CallToolResult {
	var r *Refusal
	switch code {
	case CodeCIWorkspace:
		r = newRefusal(CodeCIWorkspace, "workspace", ActorOperator, why, detail)
	case CodeCINoGate:
		r = newRefusal(CodeCINoGate, "policy", ActorHuman, why, detail)
	case CodeCIPolicyUnverified:
		r = newRefusal(CodeCIPolicyUnverified, "policy", ActorHuman, why, detail)
	case CodeCIStepUnknown:
		r = newRefusal(CodeCIStepUnknown, "step", ActorAgent, why, detail)
	case CodeCIStepNotRunnable:
		r = newRefusal(CodeCIStepNotRunnable, "step", ActorHuman, why, detail)
	case CodeCITreeDirty:
		r = newRefusal(CodeCITreeDirty, "tree", ActorAgent, why, detail)
	case CodeCINoRunner:
		r = newRefusal(CodeCINoRunner, "runner", ActorOperator, why, detail)
	case CodeCIBusy:
		r = newRefusal(CodeCIBusy, "runner", ActorAgent, why, detail)
	case CodeCIRunUnknown:
		r = newRefusal(CodeCIRunUnknown, "run", ActorAgent, why, detail)
	case CodeCIStartFailed:
		r = newRefusal(CodeCIStartFailed, "runner", ActorOperator, why, detail)
	case CodeCIRequestSchema:
		r = newRefusal(CodeCIRequestSchema, "request", ActorAgent, why, detail)
	default:
		r = newRefusal(CodeCIGateUnreadable, "policy", ActorOperator, why, detail)
	}
	return structured(r, "cilockd: "+r.Code+": "+why, true)
}

// decodeCIArgs reads exactly one JSON object whose member names are exactly
// the keys of fields (case-sensitive, each at most once) and decodes each
// value into the pointer fields names. encoding/json alone matches names
// case-insensitively and keeps the last of a duplicate, so a hand-written
// walk holds a request to the documented spelling. The schema is advisory to
// a client; this is what the daemon holds a request to.
func decodeCIArgs(raw json.RawMessage, fields map[string]any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return errors.New("not an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		tok, err := dec.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return errors.New("bad member name")
		}
		dst, known := fields[name]
		if !known || seen[name] {
			return errors.New("unknown or repeated member")
		}
		seen[name] = true
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return err
		}
		if bytes.Equal(bytes.TrimSpace(v), []byte("null")) {
			return errors.New("null is not a value")
		}
		if err := json.Unmarshal(v, dst); err != nil {
			return err
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return errors.New("unterminated object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func schemaRefusal(tool string) *mcp.CallToolResult {
	return ciRefusal(CodeCIRequestSchema,
		tool+" takes only its documented fields; the command, directory, environment, attestors, signer and repository come from the signed policy and cannot be sent", nil)
}

func ciCaller(ctx context.Context) (mcptools.Caller, error) {
	c, ok := mcptools.CallerFrom(ctx)
	if !ok {
		return c, errors.New("cilockd: no verified caller")
	}
	return c, nil
}

// gate reads the gate and turns every failure into a refusal.
func (c *CITools) gate(ctx context.Context, caller mcptools.Caller) (CIGate, *mcp.CallToolResult) {
	if c.Gates == nil {
		return CIGate{}, ciRefusal(CodeCIGateUnreadable, "cilockd has no gate source configured", nil)
	}
	g, err := c.Gates.Gate(ctx, caller)
	var ce *CIError
	switch {
	case errors.As(err, &ce):
		switch ce.Code {
		case CodeCINoGate, CodeCIPolicyUnverified, CodeCIWorkspace:
			return CIGate{}, ciRefusal(ce.Code, ce.Why, nil)
		}
		return CIGate{}, ciRefusal(CodeCIGateUnreadable, "the assigned gate could not be read; nothing was run", nil)
	case err != nil:
		return CIGate{}, ciRefusal(CodeCIGateUnreadable, "the assigned gate could not be read; nothing was run", nil)
	}
	return g, nil
}

func stepNames(g CIGate) string {
	names := make([]string, 0, len(g.Steps))
	for i, s := range g.Steps {
		if i == maxCINames {
			break
		}
		names = append(names, s.Name)
	}
	return strings.Join(names, ",")
}

// findStep matches the step name exactly: no case folding, no trimming.
func findStep(g CIGate, name string) (CIStep, bool) {
	for _, s := range g.Steps {
		if s.Name == name {
			return s, true
		}
	}
	return CIStep{}, false
}

func runKey(caller mcptools.Caller, g CIGate, step string) string {
	return strings.Join([]string{caller.Key(), g.Repo, step, g.Commit, g.Release.Gitoid}, "\x00")
}

type ciStepView struct {
	Name      string   `json:"name"`
	Runnable  bool     `json:"runnable"`
	Argv      []string `json:"argv,omitempty"`
	Attestors []string `json:"attestors,omitempty"`
	Refusal   string   `json:"refusal,omitempty"`
	Why       string   `json:"why,omitempty"`
	LastRun   *struct {
		RunID string `json:"run_id"`
		State string `json:"state"`
	} `json:"last_run,omitempty"`
}

func (c *CITools) steps(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	if !noArgs(req.Params.Arguments) {
		return schemaRefusal(toolCISteps), nil
	}
	caller, err := ciCaller(ctx)
	if err != nil {
		return nil, err
	}
	g, ref := c.gate(ctx, caller)
	if ref != nil {
		return ref, nil
	}
	c.reconcile(ctx, caller)
	views := make([]ciStepView, 0, len(g.Steps))
	c.mu.Lock()
	for _, s := range g.Steps {
		v := ciStepView{Name: s.Name, Runnable: s.NotRunnable == nil}
		if s.NotRunnable != nil {
			v.Refusal, v.Why = s.NotRunnable.Code, s.NotRunnable.Why
		} else {
			v.Argv, v.Attestors = s.Argv, s.Attestors
		}
		if r := c.runs[c.last[runKey(caller, g, s.Name)]]; r != nil {
			v.LastRun = &struct {
				RunID string `json:"run_id"`
				State string `json:"state"`
			}{r.id, r.state}
		}
		views = append(views, v)
	}
	c.mu.Unlock()
	out := map[string]any{"repo": g.Repo, "commit": g.Commit, "clean": g.Clean, "release": g.Release, "argv_source": "assigned-policy", "steps": views}
	return structured(out, "gate of "+g.Repo+" at "+g.Commit+": "+stepNames(g), false), nil
}

func newRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// noArgs reports whether raw is an empty argument object (or none).
func noArgs(raw json.RawMessage) bool {
	return decodeCIArgs(raw, map[string]any{}) == nil
}

// runArgs parses ci_run's two members and holds them to their bounds.
func runArgs(raw json.RawMessage) (step string, wait int, ok bool) {
	var s *string
	var w *int
	if decodeCIArgs(raw, map[string]any{"step": &s, fieldWaitMS: &w}) != nil || s == nil ||
		*s == "" || len(*s) > maxCIStepName || strings.ContainsRune(*s, 0) || !utf8.ValidString(*s) {
		return "", 0, false
	}
	if w != nil {
		if *w < 0 || *w > maxCIWaitMS {
			return "", 0, false
		}
		wait = *w
	}
	return *s, wait, true
}

// resultArgs parses ci_result's members and holds them to their bounds.
func resultArgs(raw json.RawMessage) (id string, wait, lines int, ok bool) {
	var r *string
	var w, l *int
	if decodeCIArgs(raw, map[string]any{"run_id": &r, fieldWaitMS: &w, "log_lines": &l}) != nil || r == nil || *r == "" || len(*r) > 64 {
		return "", 0, 0, false
	}
	wait, lines = 0, maxCILogLines/5
	if w != nil {
		if *w < 0 || *w > maxCIWaitMS {
			return "", 0, 0, false
		}
		wait = *w
	}
	if l != nil {
		if *l < 0 || *l > maxCILogLines {
			return "", 0, 0, false
		}
		lines = *l
	}
	return *r, wait, lines, true
}

func (c *CITools) run(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	stepName, wait, ok := runArgs(req.Params.Arguments)
	if !ok {
		return schemaRefusal(toolCIRun), nil
	}
	caller, err := ciCaller(ctx)
	if err != nil {
		return nil, err
	}
	if c.Runner == nil {
		return ciRefusal(CodeCINoRunner, "cilockd has no run backend configured on this machine; nothing was run", nil), nil
	}
	g, ref := c.gate(ctx, caller)
	if ref != nil {
		return ref, nil
	}
	st, ok := findStep(g, stepName)
	if !ok {
		return ciRefusal(CodeCIStepUnknown, "the assigned gate has no step by that name; ci_steps lists them",
			map[string]string{"steps": stepNames(g)}), nil
	}
	if st.NotRunnable != nil {
		return ciRefusal(CodeCIStepNotRunnable, "the policy's pin for this step could not be proved: "+st.NotRunnable.Why,
			map[string]string{"reason": st.NotRunnable.Code}), nil
	}
	if !g.Clean {
		return ciRefusal(CodeCITreeDirty, "the working tree is not the committed tree; a dirty run cannot satisfy the gate. Commit or discard the changes", nil), nil
	}
	c.reconcile(ctx, caller)
	id, ref := c.admit(ctx, caller, g, st)
	if ref != nil {
		return ref, nil
	}
	return c.answerRun(ctx, id, wait, maxCILogLines/5)
}

// admit returns the live run for this key, or reserves a slot and starts one.
// The reservation is made under the lock and the backend is started outside
// it, so a slow start blocks no other caller's reads; a failed start rolls the
// reservation back.
func (c *CITools) admit(ctx context.Context, caller mcptools.Caller, g CIGate, step CIStep) (string, *mcp.CallToolResult) {
	key := runKey(caller, g, step.Name)
	c.mu.Lock()
	if id, ok := c.live[key]; ok {
		c.mu.Unlock()
		return id, nil
	}
	max := c.MaxLive
	if max <= 0 {
		max = ciLivePerCaller
	}
	if c.liveN[caller.Key()] >= max {
		c.mu.Unlock()
		return "", ciRefusal(CodeCIBusy, "too many of your runs are live; wait for one to finish with ci_result", nil)
	}
	id, err := newRunID()
	if err != nil {
		c.mu.Unlock()
		return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run", nil)
	}
	job := CIJob{RunID: id, Caller: caller, Repo: g.Repo, Commit: g.Commit, Workdir: g.Workdir, Release: g.Release, Step: step}
	c.runs[id] = &ciRun{id: id, owner: caller.Key(), key: key, step: step.Name, state: stateRunning, started: time.Now(), job: job}
	c.live[key], c.last[key] = id, id
	c.liveN[caller.Key()]++
	c.mu.Unlock()
	if err := c.Runner.Start(ctx, job); err != nil {
		c.mu.Lock()
		delete(c.runs, id)
		delete(c.live, key)
		if c.last[key] == id {
			delete(c.last, key)
		}
		c.liveN[caller.Key()]--
		c.mu.Unlock()
		return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run", nil)
	}
	return id, nil
}

type ciResultView struct {
	RunID         string          `json:"run_id"`
	Repo          string          `json:"repo"`
	Commit        string          `json:"commit"`
	Step          string          `json:"step"`
	State         string          `json:"state"`
	CommandStatus string          `json:"command_status,omitempty"`
	TestsStatus   string          `json:"tests_status,omitempty"`
	PolicyVerdict string          `json:"policy_verdict"`
	ExitCode      *int            `json:"exit_code,omitempty"`
	StartedAt     *time.Time      `json:"started_at,omitempty"`
	EndedAt       *time.Time      `json:"ended_at,omitempty"`
	Policy        CIRelease       `json:"policy"`
	ArgvSource    string          `json:"argv_source"`
	ArgvDisplay   []string        `json:"argv_display"`
	FailingTests  []CIFailingTest `json:"failing_tests,omitempty"`
	Log           *ciLogView      `json:"log,omitempty"`
	Evidence      []CIEvidence    `json:"evidence,omitempty"`
	Executable    *CIExecutable   `json:"executable,omitempty"`
}

type ciLogView struct {
	Lines      []string `json:"lines"`
	Truncated  bool     `json:"truncated"`
	TotalLines int      `json:"total_lines"`
}

func clipLine(s string) string {
	if len(s) <= maxCILogLine {
		return strings.Clone(s)
	}
	return strings.Clone(strings.ToValidUTF8(s[:maxCILogLine], ""))
}

func (c *CITools) view(r *ciRun, logLines int) ciResultView {
	v := ciResultView{RunID: r.id, Repo: r.job.Repo, Commit: r.job.Commit, Step: r.step, State: r.state, PolicyVerdict: "not-evaluated",
		Policy: r.job.Release, ArgvSource: "assigned-policy", ArgvDisplay: r.job.Step.Argv}
	st := r.started
	v.StartedAt = &st
	o := r.outcome
	if o == nil {
		return v
	}
	v.CommandStatus, v.TestsStatus, v.ExitCode, v.Evidence, v.Executable = o.CommandStatus, o.TestsStatus, o.ExitCode, o.Evidence, o.Executable
	if !o.EndedAt.IsZero() {
		e := o.EndedAt
		v.EndedAt = &e
	}
	v.FailingTests = o.FailingTests
	if len(v.FailingTests) > maxCIFailing {
		v.FailingTests = v.FailingTests[:maxCIFailing]
	}
	lines := o.Log
	if logLines < len(lines) {
		lines = lines[len(lines)-logLines:]
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = clipLine(l)
	}
	total := o.TotalLines
	if total < len(o.Log) {
		total = len(o.Log)
	}
	v.Log = &ciLogView{Lines: out, Truncated: total > len(out), TotalLines: total}
	return v
}

// refresh polls the runner once for a live run. A polling error is an
// observation failure, never a verdict: the run stays live and the next poll
// tries again, so a cancelled request cannot free a slot under a job that is
// still running. The terminal transition is committed once, under the lock,
// against the state read there.
func (c *CITools) refresh(ctx context.Context, id string) {
	c.mu.Lock()
	r := c.runs[id]
	live := r != nil && r.state == stateRunning
	c.mu.Unlock()
	if !live || c.Runner == nil {
		return
	}
	o, done, err := c.Runner.Poll(ctx, id)
	if err != nil || !done {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.state != stateRunning {
		return
	}
	o = boundOutcome(o)
	r.state, r.outcome = "finished", &o
	if c.live[r.key] == id {
		delete(c.live, r.key)
	}
	c.liveN[r.owner]--
	c.finished = append(c.finished, id)
	for len(c.finished) > maxCIRetained {
		old := c.finished[0]
		c.finished = c.finished[1:]
		if o := c.runs[old]; o != nil {
			if c.last[o.key] == old {
				delete(c.last, o.key)
			}
			delete(c.runs, old)
		}
	}
}

// boundOutcome keeps what a response can show: the last maxCILogLines lines,
// each clipped, and capped lists. A run is retained at this size, not at the
// size the backend reported.
func boundOutcome(o CIOutcome) CIOutcome {
	if o.TotalLines < len(o.Log) {
		o.TotalLines = len(o.Log)
	}
	if len(o.Log) > maxCILogLines {
		o.Log = o.Log[len(o.Log)-maxCILogLines:]
	}
	log := make([]string, len(o.Log))
	for i, l := range o.Log {
		log[i] = clipLine(l)
	}
	o.Log = log
	n := len(o.FailingTests)
	if n > maxCIFailing {
		n = maxCIFailing
	}
	failing := make([]CIFailingTest, n)
	for i := range failing {
		f := o.FailingTests[i]
		failing[i] = CIFailingTest{Name: clipLine(f.Name), Package: clipLine(f.Package), Message: clipLine(f.Message)}
	}
	o.FailingTests = failing
	n = len(o.Evidence)
	if n > maxCIEvidence {
		n = maxCIEvidence
	}
	o.Evidence = append([]CIEvidence(nil), o.Evidence[:n]...)
	return o
}

// reconcile polls every live run the caller owns, so a job that finished
// since the last request is seen before deduplication and the quota decide.
func (c *CITools) reconcile(ctx context.Context, caller mcptools.Caller) {
	c.mu.Lock()
	var ids []string
	for id, r := range c.runs {
		if r.owner == caller.Key() && r.state == stateRunning {
			ids = append(ids, id)
		}
	}
	c.mu.Unlock()
	for _, id := range ids {
		c.refresh(ctx, id)
	}
}

// answerRun waits up to waitMS for the run to leave "running", then answers.
func (c *CITools) answerRun(ctx context.Context, id string, waitMS, logLines int) (*mcp.CallToolResult, error) {
	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	for {
		c.refresh(ctx, id)
		c.mu.Lock()
		r := c.runs[id]
		if r == nil {
			c.mu.Unlock()
			return ciRefusal(CodeCIRunUnknown, "no run by that id belongs to you", nil), nil
		}
		done := r.state != stateRunning
		var v ciResultView
		if done || !time.Now().Before(deadline) {
			v = c.view(r, logLines)
			c.mu.Unlock()
			return structured(v, "run "+v.RunID+" of step "+v.Step+": "+v.State, false), nil
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(ciPoll):
		}
	}
}

func (c *CITools) result(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	runID, wait, lines, ok := resultArgs(req.Params.Arguments)
	if !ok {
		return schemaRefusal(toolCIResult), nil
	}
	caller, err := ciCaller(ctx)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	r := c.runs[runID]
	owned := r != nil && r.owner == caller.Key()
	c.mu.Unlock()
	if !owned { // a missing id and another caller's id answer the same
		return ciRefusal(CodeCIRunUnknown, "no run by that id belongs to you", nil), nil
	}
	return c.answerRun(ctx, runID, wait, lines)
}
