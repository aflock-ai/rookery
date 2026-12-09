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
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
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
	// ciPollFloor is the bound on one Runner.Poll when the caller asked for no
	// wait: a wait_ms of 0 is still one fair look. A positive wait bounds each
	// look by what is left of it, never more than ciPollCeiling.
	ciPollFloor   = 250 * time.Millisecond
	ciPollCeiling = 5 * time.Second
	// ciStartTimeout bounds Runner.Start. It is not tied to the request that
	// asked: a request that gives up must not leave the backend half started.
	ciStartTimeout = 30 * time.Second
	// ciMaxPollFailures is how many looks in a row must fail, over
	// ciObservationWindow, before a result says the backend cannot be observed.
	// Failed looks never end a run or free its slot: only the backend saying
	// the job is lost (ErrCIRunLost) does, so a read outage cannot make a retry
	// start a second run beside one that is still going.
	ciMaxPollFailures = 5

	jsonType      = "type"
	fieldWaitMS   = "wait_ms"
	stateRunning  = "running"
	stateStarting = "starting"
	stateErrored  = "errored"
)

// ErrCIRunLost is what a Runner's Poll returns when the backend no longer has
// the job (it restarted, or reaped it). It is a verdict about the backend, not
// a failed look: the run is reported errored and its slot is freed.
// ciObservationWindow is how long failed looks must have lasted. A variable so
// a test can shorten it.
var ciObservationWindow = 30 * time.Second

var ErrCIRunLost = errors.New("cilockd: the run backend lost this job")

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
	Name       string   `json:"name"`
	Argv       []string `json:"argv,omitempty"`
	Attestors  []string `json:"attestors,omitempty"`
	ToolDigest string   `json:"tool_digest,omitempty"` // the policy pin on argv[0] SHA-256; empty when it has none
	// Release is the verified release this step belongs to, when the gate holds
	// more than one; empty means CIGate.Release (design doc D22).
	Release     CIRelease `json:"-"`
	Display     string    `json:"-"` // the release name, to tell two steps of one name apart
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
	Clipped bool   `json:"clipped,omitempty"` // a field above was cut to its byte bound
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
	Clipped       bool          // set by boundOutcome: a log line or test field was cut to its byte bound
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
	// Log receives the operator-side cause of a refusal the agent is told only
	// in constant text (an unreadable gate, a failed start). Nil logs nothing.
	Log io.Writer

	mu         sync.Mutex
	runs       map[string]*ciRun // by run id
	live       map[string]string // dedup key to run id, while the run is live
	last       map[string]string // dedup key to the latest run id
	liveN      map[string]int    // live runs per caller
	finished   []string          // finished run ids, oldest first
	dupWaiters atomic.Int32      // duplicates parked on a start, for the tests
}

type ciRun struct {
	id, owner, key, step string
	state                string
	started              time.Time
	outcome              *CIOutcome
	job                  CIJob
	failStreak           int
	failSince            time.Time
	// ready closes when Runner.Start has answered; startErr is its failure. A
	// duplicate request waits on it and shares the answer, so an id is never
	// handed out for a run the backend did not accept.
	ready    chan struct{}
	startErr error
}

// NewCITools returns the tools for a gate source and a runner. A nil runner
// is allowed: every ci_run then answers ci-no-runner.
func NewCITools(g GateSource, r Runner) *CITools {
	return &CITools{Gates: g, Runner: r, runs: map[string]*ciRun{}, live: map[string]string{}, last: map[string]string{}, liveN: map[string]int{}}
}

func (c *CITools) logf(format string, a ...any) {
	if c.Log != nil {
		_, _ = fmt.Fprintf(c.Log, format+"\n", a...)
	}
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
		c.logf("cilockd: ci: the gate could not be read: %v", err)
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

// releaseOf is the release a step runs under.
func (g CIGate) releaseOf(s CIStep) CIRelease {
	if s.Release.Gitoid != "" {
		return s.Release
	}
	return g.Release
}

func runKey(caller mcptools.Caller, g CIGate, step CIStep) string {
	return strings.Join([]string{caller.Key(), g.Repo, step.Name, g.Commit, g.releaseOf(step).Gitoid}, "\x00")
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
		if r := c.runs[c.last[runKey(caller, g, s)]]; r != nil {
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
// The reservation (state starting) is made under the lock and the backend is
// started outside it, so a slow start blocks no other caller's reads. A
// duplicate request for the key waits for that start and shares its answer:
// it gets the id only if the backend accepted the run, and the failure
// otherwise. The step's last_run is updated only once the run is accepted, so a
// failed start never displaces the previous run.
func (c *CITools) admit(ctx context.Context, caller mcptools.Caller, g CIGate, step CIStep) (string, *mcp.CallToolResult) {
	key := runKey(caller, g, step)
	c.mu.Lock()
	if id, ok := c.live[key]; ok {
		r := c.runs[id]
		c.mu.Unlock()
		c.dupWaiters.Add(1)
		defer c.dupWaiters.Add(-1)
		select {
		case <-r.ready:
		case <-ctx.Done():
			return "", ciRefusal(CodeCIStartFailed, "the request ended before the run started; call ci_run again", nil)
		}
		if r.startErr != nil {
			return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run", nil)
		}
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
	job := CIJob{RunID: id, Caller: caller, Repo: g.Repo, Commit: g.Commit, Workdir: g.Workdir, Release: g.releaseOf(step), Step: step}
	r := &ciRun{id: id, owner: caller.Key(), key: key, step: step.Name, state: stateStarting, started: time.Now(), job: job, ready: make(chan struct{})}
	c.runs[id] = r
	c.live[key] = id
	c.liveN[caller.Key()]++
	c.mu.Unlock()
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ciStartTimeout)
	err = c.Runner.Start(sctx, job)
	cancel()
	if err != nil {
		c.logf("cilockd: ci: step %q did not start: %v", step.Name, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(r.ready)
	if err != nil {
		r.startErr = err
		delete(c.runs, id)
		delete(c.live, key)
		c.liveN[caller.Key()]--
		return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run", nil)
	}
	r.state = stateRunning
	c.last[key] = id
	return id, nil
}

type ciResultView struct {
	RunID         string     `json:"run_id"`
	Repo          string     `json:"repo"`
	Commit        string     `json:"commit"`
	Step          string     `json:"step"`
	State         string     `json:"state"`
	CommandStatus string     `json:"command_status,omitempty"`
	TestsStatus   string     `json:"tests_status,omitempty"`
	PolicyVerdict string     `json:"policy_verdict"`
	ExitCode      *int       `json:"exit_code,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	Policy        CIRelease  `json:"policy"`
	ArgvSource    string     `json:"argv_source"`
	ArgvDisplay   []string   `json:"argv_display"`
	Error         string     `json:"error,omitempty"`
	// ObservationUnavailable says looks at a running job have kept failing for
	// ciObservationWindow: the job may be fine, and cilockd cannot tell.
	ObservationUnavailable bool            `json:"observation_unavailable,omitempty"`
	FailingTests           []CIFailingTest `json:"failing_tests,omitempty"`
	Log                    *ciLogView      `json:"log,omitempty"`
	Evidence               []CIEvidence    `json:"evidence,omitempty"`
	Executable             *CIExecutable   `json:"executable,omitempty"`
}

type ciLogView struct {
	Lines      []string `json:"lines"`
	Truncated  bool     `json:"truncated"`
	TotalLines int      `json:"total_lines"`
}

// clipLine bounds s to maxCILogLine bytes and says whether it cut anything.
func clipLine(s string) (string, bool) {
	if len(s) <= maxCILogLine {
		return strings.Clone(s), false
	}
	return strings.Clone(strings.ToValidUTF8(s[:maxCILogLine], "")), true
}

func (c *CITools) view(r *ciRun, logLines int) ciResultView {
	v := ciResultView{RunID: r.id, Repo: r.job.Repo, Commit: r.job.Commit, Step: r.step, State: r.state, PolicyVerdict: "not-evaluated",
		Policy: r.job.Release, ArgvSource: "assigned-policy", ArgvDisplay: r.job.Step.Argv}
	st := r.started
	v.StartedAt = &st
	v.ObservationUnavailable = r.state == stateRunning && r.failStreak >= ciMaxPollFailures && time.Since(r.failSince) >= ciObservationWindow
	o := r.outcome
	if o == nil {
		if r.state == stateErrored {
			v.Error = "the run backend lost this job or could not be read; it left no result. Run the step again"
		}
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
	out := append([]string{}, lines...) // an empty excerpt is [], never null
	total := o.TotalLines
	if total < len(o.Log) {
		total = len(o.Log)
	}
	v.Log = &ciLogView{Lines: out, Truncated: total > len(out) || o.Clipped, TotalLines: total}
	return v
}

// refresh polls the runner once for a live run. A failed look is not a
// verdict: the run stays live and keeps its slot, however many fail, so a read
// outage can never free a slot under a job that is still running. Only the
// backend's own ErrCIRunLost ends a run that did not finish. A streak of
// failures is recorded so the result can say the backend cannot be observed.
// The terminal transition is committed once, under the lock, against the state
// read there.
func (c *CITools) refresh(ctx context.Context, id string, bound time.Duration, fair bool) {
	c.mu.Lock()
	r := c.runs[id]
	live := r != nil && r.state == stateRunning
	c.mu.Unlock()
	if !live || c.Runner == nil {
		return
	}
	pctx, cancel := context.WithTimeout(ctx, bound)
	o, done, err := c.Runner.Poll(pctx, id)
	cut := pctx.Err() != nil // our own bound, or the caller leaving, ended the look
	cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.state != stateRunning {
		return
	}
	switch {
	case errors.Is(err, ErrCIRunLost):
		c.end(r, stateErrored, nil)
	case err != nil:
		if ctx.Err() != nil {
			return // our caller left; that says nothing about the backend
		}
		if cut && !fair {
			return // a wait too short to be a fair look says nothing about the backend
		}
		if r.failStreak == 0 {
			r.failSince = time.Now()
		}
		r.failStreak++
	case done:
		r.failStreak = 0
		o = boundOutcome(o)
		c.end(r, "finished", &o)
	default:
		r.failStreak = 0
	}
}

// end commits a run's terminal state and frees its slot. c.mu is held.
func (c *CITools) end(r *ciRun, state string, o *CIOutcome) {
	r.state, r.outcome = state, o
	if c.live[r.key] == r.id {
		delete(c.live, r.key)
	}
	c.liveN[r.owner]--
	c.finished = append(c.finished, r.id)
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
		var cut bool
		log[i], cut = clipLine(l)
		o.Clipped = o.Clipped || cut
	}
	o.Log = log
	n := len(o.FailingTests)
	if n > maxCIFailing {
		n = maxCIFailing
	}
	failing := make([]CIFailingTest, n)
	for i := range failing {
		f := o.FailingTests[i]
		var a, b, m bool
		failing[i].Name, a = clipLine(f.Name)
		failing[i].Package, b = clipLine(f.Package)
		failing[i].Message, m = clipLine(f.Message)
		failing[i].Clipped = f.Clipped || a || b || m
		o.Clipped = o.Clipped || failing[i].Clipped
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
		c.refresh(ctx, id, ciPollFloor, true)
	}
}

// fairWait says whether a caller asked for enough time for a look to be a fair
// test of the backend: no wait (one look at the floor) or at least the floor.
// It is judged on what was asked, not on the time left when the look starts, so
// a caller that always asks for exactly the floor is never discarded by setup time.
func fairWait(waitMS int) bool {
	return waitMS == 0 || time.Duration(waitMS)*time.Millisecond >= ciPollFloor
}

// pollBound is the context bound for one Runner.Poll: ciPollFloor for an
// explicit wait_ms of 0, and otherwise what is left of the caller's wait (at
// least 1 ms, never more than ciPollCeiling). A request for 1 ms gives the
// backend about 1 ms, even when the request was slow to arrive.
func pollBound(waitMS int, left time.Duration) time.Duration {
	if waitMS == 0 {
		return ciPollFloor
	}
	return min(max(left, time.Millisecond), ciPollCeiling)
}

// answerRun waits up to waitMS for the run to leave "running", then answers.
func (c *CITools) answerRun(ctx context.Context, id string, waitMS, logLines int) (*mcp.CallToolResult, error) {
	deadline := time.Now().Add(time.Duration(waitMS) * time.Millisecond)
	first := true
	for {
		if first || time.Now().Before(deadline) { // a wait that has run out polls no further
			c.refresh(ctx, id, pollBound(waitMS, time.Until(deadline)), fairWait(waitMS))
		}
		first = false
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
		pause := min(ciPoll, time.Until(deadline))
		if pause <= 0 {
			v = c.view(r, logLines)
			c.mu.Unlock()
			return structured(v, "run "+v.RunID+" of step "+v.Step+": "+v.State, false), nil
		}
		c.mu.Unlock()
		t := time.NewTimer(pause)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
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
