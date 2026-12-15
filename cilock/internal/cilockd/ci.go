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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd/mcptools"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The CI tools (docs/design/planned/cilockd-agent-led-gates.md, #25540,
// #25347). cilockd runs and attests what the agent asks: the agent reads the
// assigned policy, decides the command, the attestors and their options, and
// Pushgate grades the push. cilockd checks only safety. Who signs, the
// directory and the repository are never the request's: the signer is the
// enrolled agent's and the checkout is the registered workspace's.
const (
	toolCIRun    = "ci_run"
	toolCIResult = "ci_result"

	maxCIWaitMS     = 30000
	maxCIStepName   = 128
	maxCIArgv       = 256
	maxCIArg        = 4096
	maxCIAttestors  = 32
	maxCIOptions    = 16
	maxCIEnv        = 32
	maxCILogLines   = 200
	maxCILogLine    = 512
	maxCIFailing    = 50
	maxCIEvidence   = 64
	maxCIRetained   = 512
	ciLivePerCaller = 2
	ciPoll          = 50 * time.Millisecond

	// maxCIRetainedArgv bounds the argv bytes all finished runs keep together.
	// One request's argv is at most maxCIArgv*maxCIArg bytes (1 MiB), so the
	// newest run always fits and at least eight maximal runs stay readable.
	maxCIRetainedArgv = 8 * maxCIArgv * maxCIArg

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
	jsonAddProps  = "additionalProperties"
	jsonObject    = "object"
	jsonString    = "string"
	jsonMaxLen    = "maxLength"
	jsonDesc      = "description"
	fieldName     = "name"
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
var CIToolNames = []string{toolCIRun, toolCIResult}

// Refusal codes (design doc section 6).
const (
	CodeCIRequestSchema = "daemon-request-schema"
	CodeCIWorkspace     = "ci-workspace"
	CodeCITreeDirty     = "ci-tree-dirty"
	CodeCINoRunner      = "ci-no-runner"
	CodeCIBusy          = "ci-busy"
	CodeCIRunUnknown    = "ci-run-unknown"
	CodeCIStartFailed   = "ci-start-failed"
)

// AttestorRegistry is cilock's attestor registry as ci_run reads it: whether
// it registers attestor, and, when option is not empty, whether it registers
// that option for that attestor.
type AttestorRegistry func(attestor, option string) bool

// CIError is a refusal a WorkspaceSource names itself. Its Why is constant
// text the source measured; the agent's input is never in it.
type CIError struct{ Code, Why string }

func (e *CIError) Error() string { return e.Code + ": " + e.Why }

// CIAttestor is one attestor the agent asks `cilock run` for, with that
// attestor's own options.
type CIAttestor struct {
	Name    string            `json:"name"`
	Options map[string]string `json:"options,omitempty"`
}

// CIRequest is what the agent asks cilockd to run and attest, held to the
// bounds and shapes of design section 3 (ci_request.go). Step, when set, names
// the policy step the evidence is for (`cilock run --step`); cilockd does not
// judge it.
type CIRequest struct {
	Argv      []string          `json:"argv"`
	Attestors []CIAttestor      `json:"attestors,omitempty"`
	Step      string            `json:"step,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// CICheckout is the caller's registered checkout as the daemon read it.
// Clean is the fact that the tree equals Commit.
type CICheckout struct {
	Commit  string
	Workdir string // the registered workspace's checkout root, never a request's
	Clean   bool
}

// WorkspaceSource reads the caller's registered checkout. An error that is
// not a *CIError means it could not be read, which is a refusal.
type WorkspaceSource interface {
	Checkout(ctx context.Context, caller mcptools.Caller) (CICheckout, error)
}

// CIJob is what a Runner is told to run: the agent's checked request, in the
// registered checkout, for the verified caller.
type CIJob struct {
	RunID   string
	Caller  mcptools.Caller
	Commit  string
	Workdir string
	Request CIRequest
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
	CommandStatus string // exited-0, exited-nonzero, killed, timed-out, unknown (cilock run failed and no signed record says why)
	TestsStatus   string // passed, failed, not-reported
	ExitCode      *int
	FailingTests  []CIFailingTest
	Log           []string
	TotalLines    int
	Evidence      []CIEvidence
	// EvidenceNotRecorded says why the run offers no evidence (a signing or
	// upload failure, a collection the platform does not hold), apart from
	// CommandStatus, which it never changes. Set, it withholds Evidence.
	EvidenceNotRecorded string
	Clipped             bool          // set by boundOutcome: a log line or test field was cut to its byte bound
	Executable          *CIExecutable // argv[0] observed before and after the run, not the bytes executed (#25463)
	StartedAt           time.Time
	EndedAt             time.Time
}

// Runner executes a job under the daemon's own process and node identity.
// Start returns once the run is accepted; Poll reports whether it finished.
type Runner interface {
	Start(ctx context.Context, job CIJob) error
	Poll(ctx context.Context, runID string) (CIOutcome, bool, error)
}

// CITools is the CI tool surface. The zero value serves nothing: Config.CI is
// nil until an operator wires a WorkspaceSource and a Runner.
type CITools struct {
	Workspaces WorkspaceSource
	Runner     Runner
	MaxLive    int // live runs per caller; 0 means ciLivePerCaller
	// Attestors is cilock's attestor registry; a request naming an attestor or
	// option it lacks is refused. Nil refuses every request naming an attestor.
	Attestors AttestorRegistry
	// Log receives the operator-side cause of a refusal the agent is told only
	// in constant text (an unreadable workspace, a failed start). Nil logs nothing.
	Log io.Writer

	mu         sync.Mutex
	runs       map[string]*ciRun // by run id
	live       map[string]string // dedup key to run id, while the run is live
	liveN      map[string]int    // live runs per caller
	finished   []string          // finished run ids, oldest first
	argvBytes  int               // argv bytes the finished runs retain (argvSize)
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

// NewCITools returns the tools for a workspace source and a runner. A nil
// runner is allowed: every ci_run then answers ci-no-runner.
func NewCITools(w WorkspaceSource, r Runner) *CITools {
	return &CITools{Workspaces: w, Runner: r, runs: map[string]*ciRun{}, live: map[string]string{}, liveN: map[string]int{}}
}

func (c *CITools) logf(format string, a ...any) {
	if c.Log != nil {
		_, _ = fmt.Fprintf(c.Log, format+"\n", a...)
	}
}

func isCITool(name string) bool {
	return name == toolCIRun || name == toolCIResult
}

// intRange is the schema of an integer from 0 to max.
func intRange(max int) map[string]any {
	return map[string]any{jsonType: "integer", "minimum": 0, "maximum": max}
}

func ciSchema(props map[string]any, required ...string) map[string]any {
	s := map[string]any{jsonType: jsonObject, "properties": props, jsonAddProps: false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

// register serves the CI tools. JSON Schema's maxLength counts characters and
// the daemon counts bytes, so a bounded string states its bound in bytes in its
// description; maxLength appears only beside a pattern that holds the string
// to ASCII, where the two agree (#25802).
func (c *CITools) register(srv *mcp.Server) {
	str := func(max int, desc string) map[string]any {
		return map[string]any{jsonType: jsonString, jsonDesc: desc + " At most " + strconv.Itoa(max) + " bytes of UTF-8, no NUL."}
	}
	nonEmpty := func(m map[string]any) map[string]any { m["minLength"] = 1; return m }
	strMap := func(max int) map[string]any {
		return map[string]any{jsonType: jsonObject, "maxProperties": max, jsonAddProps: str(maxCIArg, "A value.")}
	}
	srv.AddTool(&mcp.Tool{Name: toolCIRun, Description: "Run a command you choose under `cilock run` in this checkout and sign its evidence as your enrolled agent. You read the assigned policy and decide what satisfies it; Pushgate grades the push, not this run. Returns a run id; poll ci_result.",
		InputSchema: ciSchema(map[string]any{
			"argv": map[string]any{jsonType: "array", "minItems": 1, "maxItems": maxCIArgv, "items": str(maxCIArg, "One argument."),
				jsonDesc: "The command and its arguments. argv[0] is a name found on the operator's PATH or an absolute path."},
			"attestors": map[string]any{jsonType: "array", "maxItems": maxCIAttestors, "items": ciSchema(map[string]any{
				fieldName: map[string]any{jsonType: jsonString, jsonMaxLen: 64, "pattern": ciName.String(), jsonDesc: "An attestor `cilock run` registers, such as command-run, git or sarif."},
				"options": strMap(maxCIOptions),
			}, fieldName)},
			"step":      nonEmpty(str(maxCIStepName, "Optional: the policy step this evidence is for, passed as `cilock run --step`.")),
			"env":       strMap(maxCIEnv),
			fieldWaitMS: intRange(maxCIWaitMS),
		}, "argv"),
		// The command is the agent's: it may delete files or reach the network,
		// so the destructive and open-world hints keep their true defaults.
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false, IdempotentHint: false}}, c.run)
	srv.AddTool(&mcp.Tool{Name: toolCIResult, Description: "The state and structured result of a run you started: command and test status, failing tests, a bounded log excerpt and the evidence signed. " +
		"command_status is what the command did; evidence_status says apart whether its signed evidence was stored on the platform. " +
		"evidence_status not-recorded (evidence_reason says why: signing or upload failed, or the platform holds other bytes) means Pushgate has no evidence from this run; " +
		"it does not mean the build failed, so fix the reason and run again rather than debugging the build. " +
		"The policy verdict is not evaluated here; Pushgate judges the full step.",
		InputSchema: ciSchema(map[string]any{
			"run_id":    nonEmpty(str(64, "The run id ci_run returned.")),
			fieldWaitMS: intRange(maxCIWaitMS),
			"log_lines": intRange(maxCILogLines),
		}, "run_id"),
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}, c.result)
}

// ciRefusal builds the refusal for code. Each case spells its code, binding
// and actor as constants, which is what the catalog join reads.
func ciRefusal(code, why string) *mcp.CallToolResult {
	var r *Refusal
	switch code {
	case CodeCITreeDirty:
		r = newRefusal(CodeCITreeDirty, "tree", ActorAgent, why, nil)
	case CodeCINoRunner:
		r = newRefusal(CodeCINoRunner, "runner", ActorOperator, why, nil)
	case CodeCIBusy:
		r = newRefusal(CodeCIBusy, "runner", ActorAgent, why, nil)
	case CodeCIRunUnknown:
		r = newRefusal(CodeCIRunUnknown, "run", ActorAgent, why, nil)
	case CodeCIStartFailed:
		r = newRefusal(CodeCIStartFailed, "runner", ActorOperator, why, nil)
	case CodeCIRequestSchema:
		r = newRefusal(CodeCIRequestSchema, "request", ActorAgent, why, nil)
	default: // CodeCIWorkspace
		r = newRefusal(CodeCIWorkspace, "workspace", ActorOperator, why, nil)
	}
	return structured(r, "cilockd: "+r.Code+": "+why, true)
}

// decodeCIArgs reads exactly one JSON object whose member names are exactly
// the keys of fields (case-sensitive, each at most once) and decodes each
// value into the pointer fields names. encoding/json alone matches names
// case-insensitively and keeps the last of a duplicate, so a hand-written
// walk holds a request to the documented spelling, and the raw bytes are
// refused first when any string would not decode to exactly what was sent
// (exactJSONText). The schema is advisory to
// a client; this is what the daemon holds a request to.
func decodeCIArgs(raw json.RawMessage, fields map[string]any) error {
	if !exactJSONText(raw) {
		return errors.New("a string is not exact UTF-8")
	}
	return decodeCIMembers(raw, fields)
}

// decodeCIMembers is decodeCIArgs's walk over raw that exactJSONText passed.
func decodeCIMembers(raw json.RawMessage, fields map[string]any) error {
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
		tool+" takes only its documented fields, within their bounds; the signer, directory and repository are cilockd's and cannot be sent")
}

func ciCaller(ctx context.Context) (mcptools.Caller, error) {
	c, ok := mcptools.CallerFrom(ctx)
	if !ok {
		return c, errors.New("cilockd: no verified caller")
	}
	return c, nil
}

// checkout reads the caller's registered checkout and turns every failure into
// a refusal.
func (c *CITools) checkout(ctx context.Context, caller mcptools.Caller) (CICheckout, *mcp.CallToolResult) {
	if c.Workspaces == nil {
		return CICheckout{}, ciRefusal(CodeCIWorkspace, "cilockd has no workspace source configured")
	}
	w, err := c.Workspaces.Checkout(ctx, caller)
	var ce *CIError
	switch {
	case errors.As(err, &ce):
		return CICheckout{}, ciRefusal(CodeCIWorkspace, ce.Why)
	case err != nil:
		c.logf("cilockd: ci: the workspace could not be read: %v", err)
		return CICheckout{}, ciRefusal(CodeCIWorkspace, "the registered workspace could not be read; nothing was run")
	}
	return w, nil
}

// runKey is every input of a run: two requests that differ in any field the
// run is told are two runs (design section 6). encoding/json writes map keys
// sorted, so equal requests key equally; the key is their digest, so a
// retained run does not keep a second copy of its request.
func runKey(caller mcptools.Caller, w CICheckout, req CIRequest) string {
	b, _ := json.Marshal(req) // strings and string maps always marshal
	sum := sha256.Sum256([]byte(strings.Join([]string{caller.Key(), w.Workdir, w.Commit, string(b)}, "\x00")))
	return hex.EncodeToString(sum[:])
}

func newRunID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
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
	request, wait, ok := runArgs(req.Params.Arguments)
	if !ok {
		return schemaRefusal(toolCIRun), nil
	}
	if !registered(c.Attestors, request.Attestors) {
		return ciRefusal(CodeCIRequestSchema, "an attestor this request names, or an option given to one, is not in this cilock's registry; "+
			"name each attestor as `cilock attestors list` prints it, and each option as its --attestor-<name>-<option> flag in `cilock run --help`"), nil
	}
	caller, err := ciCaller(ctx)
	if err != nil {
		return nil, err
	}
	if c.Runner == nil {
		return ciRefusal(CodeCINoRunner, "cilockd has no run backend configured on this machine; nothing was run"), nil
	}
	w, ref := c.checkout(ctx, caller)
	if ref != nil {
		return ref, nil
	}
	// Refused until build step 3 shows the signed collection records the tree
	// itself; design D-A5 reverts to this refusal otherwise.
	if !w.Clean {
		return ciRefusal(CodeCITreeDirty, "the working tree is not the committed tree, so evidence from it is not the commit's. Commit or discard the changes"), nil
	}
	c.reconcile(ctx, caller)
	id, ref := c.admit(ctx, caller, w, request)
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
// otherwise.
func (c *CITools) admit(ctx context.Context, caller mcptools.Caller, w CICheckout, req CIRequest) (string, *mcp.CallToolResult) {
	key := runKey(caller, w, req)
	c.mu.Lock()
	if id, ok := c.live[key]; ok {
		r := c.runs[id]
		c.mu.Unlock()
		c.dupWaiters.Add(1)
		defer c.dupWaiters.Add(-1)
		select {
		case <-r.ready:
		case <-ctx.Done():
			return "", ciRefusal(CodeCIStartFailed, "the request ended before the run started; call ci_run again")
		}
		if r.startErr != nil {
			return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run")
		}
		return id, nil
	}
	max := c.MaxLive
	if max <= 0 {
		max = ciLivePerCaller
	}
	if c.liveN[caller.Key()] >= max {
		c.mu.Unlock()
		return "", ciRefusal(CodeCIBusy, "too many of your runs are live; wait for one to finish with ci_result")
	}
	id, err := newRunID()
	if err != nil {
		c.mu.Unlock()
		return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run")
	}
	job := CIJob{RunID: id, Caller: caller, Commit: w.Commit, Workdir: w.Workdir, Request: req}
	r := &ciRun{id: id, owner: caller.Key(), key: key, step: req.Step, state: stateStarting, started: time.Now(), job: job, ready: make(chan struct{})}
	c.runs[id] = r
	c.live[key] = id
	c.liveN[caller.Key()]++
	c.mu.Unlock()
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ciStartTimeout)
	err = c.Runner.Start(sctx, job)
	cancel()
	if err != nil {
		c.logf("cilockd: ci: run %s did not start: %v", id, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	defer close(r.ready)
	if err != nil {
		r.startErr = err
		delete(c.runs, id)
		delete(c.live, key)
		c.liveN[caller.Key()]--
		return "", ciRefusal(CodeCIStartFailed, "cilockd could not start the run")
	}
	r.state = stateRunning
	return id, nil
}

type ciResultView struct {
	RunID         string     `json:"run_id"`
	Commit        string     `json:"commit"`
	Step          string     `json:"step,omitempty"`
	State         string     `json:"state"`
	CommandStatus string     `json:"command_status,omitempty"`
	TestsStatus   string     `json:"tests_status,omitempty"`
	ExitCode      *int       `json:"exit_code,omitempty"`
	StartedAt     *time.Time `json:"started_at,omitempty"`
	EndedAt       *time.Time `json:"ended_at,omitempty"`
	Argv          []string   `json:"argv"`
	Error         string     `json:"error,omitempty"`
	// ObservationUnavailable says looks at a running job have kept failing for
	// ciObservationWindow: the job may be fine, and cilockd cannot tell.
	ObservationUnavailable bool            `json:"observation_unavailable,omitempty"`
	FailingTests           []CIFailingTest `json:"failing_tests,omitempty"`
	Log                    *ciLogView      `json:"log,omitempty"`
	Evidence               []CIEvidence    `json:"evidence,omitempty"`
	// EvidenceStatus is recorded when Evidence lists the run's own stored
	// collection and not-recorded otherwise, with EvidenceReason saying why.
	// It never changes CommandStatus: a build that passed and whose evidence
	// was not stored is not a failed build.
	EvidenceStatus string        `json:"evidence_status,omitempty"`
	EvidenceReason string        `json:"evidence_reason,omitempty"`
	Executable     *CIExecutable `json:"executable,omitempty"`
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
	v := ciResultView{RunID: r.id, Commit: r.job.Commit, Step: r.step, State: r.state, Argv: r.job.Request.Argv}
	st := r.started
	v.StartedAt = &st
	v.ObservationUnavailable = r.state == stateRunning && r.failStreak >= ciMaxPollFailures && time.Since(r.failSince) >= ciObservationWindow
	o := r.outcome
	if o == nil {
		if r.state == stateErrored {
			v.Error = "the run backend lost this job or could not be read; it left no result. Run it again"
		}
		return v
	}
	v.CommandStatus, v.TestsStatus, v.ExitCode, v.Evidence, v.Executable = o.CommandStatus, o.TestsStatus, o.ExitCode, o.Evidence, o.Executable
	v.EvidenceStatus = "recorded"
	if len(o.Evidence) == 0 || o.EvidenceNotRecorded != "" {
		// Fail closed: no evidence, or a backend that says it was not
		// recorded, is not-recorded, and nothing is offered beside it.
		v.EvidenceStatus, v.EvidenceReason, v.Evidence = "not-recorded", o.EvidenceNotRecorded, nil
		if v.EvidenceReason == "" {
			v.EvidenceReason = "not-reported"
		}
	}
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

// end commits a run's terminal state and frees its slot. c.mu is held. A
// finished run keeps only what ci_result shows, its argv and step: the
// attestors and env (up to about 2 MiB of option values) are dropped. The
// oldest finished runs are forgotten until both the count and the argv bytes
// retained are within their bounds.
func (c *CITools) end(r *ciRun, state string, o *CIOutcome) {
	r.state, r.outcome = state, o
	if c.live[r.key] == r.id {
		delete(c.live, r.key)
	}
	c.liveN[r.owner]--
	r.job.Request = CIRequest{Argv: r.job.Request.Argv, Step: r.job.Request.Step}
	c.finished = append(c.finished, r.id)
	c.argvBytes += argvSize(r.job.Request.Argv)
	for len(c.finished) > maxCIRetained || (len(c.finished) > 1 && c.argvBytes > maxCIRetainedArgv) {
		gone := c.finished[0]
		c.finished = c.finished[1:]
		if g := c.runs[gone]; g != nil {
			c.argvBytes -= argvSize(g.job.Request.Argv)
		}
		delete(c.runs, gone)
	}
}

// argvSize is what a retained argv costs: its bytes plus one per element, so
// many empty arguments are not free.
func argvSize(argv []string) int {
	n := 0
	for _, a := range argv {
		n += len(a) + 1
	}
	return n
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
			return ciRefusal(CodeCIRunUnknown, "no run by that id belongs to you"), nil
		}
		done := r.state != stateRunning
		var v ciResultView
		if done || !time.Now().Before(deadline) {
			v = c.view(r, logLines)
			c.mu.Unlock()
			return structured(v, "run "+v.RunID+": "+v.State, false), nil
		}
		pause := min(ciPoll, time.Until(deadline))
		if pause <= 0 {
			v = c.view(r, logLines)
			c.mu.Unlock()
			return structured(v, "run "+v.RunID+": "+v.State, false), nil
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
		return ciRefusal(CodeCIRunUnknown, "no run by that id belongs to you"), nil
	}
	return c.answerRun(ctx, runID, wait, lines)
}
