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

// Package cirun is cilockd's run backend for ci_run: it runs the agent's
// request under `cilock run` as the enrolled agent, in the registered
// checkout, with an environment the daemon built
// (docs/design/planned/cilockd-agent-led-gates.md section 9.1, slice R3).
// The evidence is read from the collection the run left (evidence.go, R4).
package cirun

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aflock-ai/rookery/cilock/internal/cilockd"
	"github.com/aflock-ai/rookery/cilock/internal/cilockd/cievidence"
)

const (
	maxKeptLines = 4000
	maxLine      = 64 << 10 // bytes of one output line kept
	maxLogBytes  = 4 << 20  // bytes of output kept per run
	maxKept      = 128      // finished runs kept for polling

	// unnamedStep names the collection of a request that named no step.
	unnamedStep = "ci-run"
)

// The run's bounds; variables so a test can shorten them.
var (
	runDeadline = 45 * time.Minute
	// drainDelay is how long after cilock run exits the daemon waits for its
	// output pipe to close: a background process the command started can
	// inherit the pipe and hold it open.
	drainDelay = 5 * time.Second
)

// Runner starts `cilock run` for a job and reports its outcome.
type Runner struct {
	// Cilock is the absolute path of the cilock binary the run executes. A
	// relative one would be found from the checkout, which the change under
	// test writes, so it starts no run, and neither does an empty one.
	Cilock string
	// Platform is the installed platform, passed to the run.
	Platform string
	// Profile is the operator environment the run's is built from.
	Profile map[string]string
	// Signer is the enrolled agent identity the evidence must be signed by,
	// read when the run starts and fixed for it. Nil starts no run.
	Signer func() (string, error)
	// Verify says whether a collection is this run's (cievidence.Verify with
	// the platform's trust). Nil offers no evidence.
	Verify func(raw []byte, want cievidence.Want) error
	// Collections lists the gitoids of every stored collection carrying the
	// run's nonce subject. Nil offers no evidence.
	Collections func(ctx context.Context, nonce string) ([]string, error)
	// Stored says whether the platform holds exactly these bytes under this
	// gitoid: the file can be rewritten after cilock uploaded it. Nil offers no
	// evidence.
	Stored func(ctx context.Context, gitoid string, raw []byte) error

	mu   sync.Mutex
	runs map[string]*run
	done []string
}

type run struct {
	mu       sync.Mutex
	lines    []string
	total    int
	clipped  bool
	logBytes int
	finished bool
	outcome  cilockd.CIOutcome
	started  time.Time
	readDone chan struct{}
	outDir   string                             // the daemon's private directory the collection is written to
	want     cievidence.Want                    // what the collection must be: signer, step, nonce, commit, argv
	before   *cilockd.CIToolFile                // argv[0] as resolved before the run; nil when nothing resolved
	resolve  func() (cilockd.CIToolFile, error) // resolves argv[0] again, the same way
}

var _ cilockd.Runner = (*Runner)(nil)

var (
	errNoCilock = errors.New("no absolute cilock binary is configured for runs")
	errNoSigner = errors.New("the enrolled agent identity is not known, so a run could not be checked against it")
)

// RunArgs is the cilock run command line for a job: the request's step (or
// unnamedStep), the collection written where the daemon says, the run's nonce
// recorded and given as a subject, each requested attestor with its own
// options as --attestor-<name>-<option>, and the three every run carries
// (git, alps-evidence, environment). Options are written in name order so a
// request has one command line. The request's shapes were checked by ci_run
// (ci_request.go): no name or value here can read as another flag.
func RunArgs(job cilockd.CIJob, platform, outFile, nonce string) []string {
	args := []string{"run", "--step", stepOf(job), "--platform-url", platform, "--outfile", outFile,
		"--env-capture-allowlist", cievidence.NonceVariable, "--subjects", cievidence.NonceSubject(nonce)}
	seen := map[string]bool{}
	var opts []string
	for _, a := range job.Request.Attestors {
		seen[a.Name] = true
		args = append(args, "-a", a.Name)
		names := make([]string, 0, len(a.Options))
		for k := range a.Options {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			opts = append(opts, "--attestor-"+a.Name+"-"+k+"="+a.Options[k])
		}
	}
	for _, need := range []string{"git", "alps-evidence", "environment"} {
		if !seen[need] {
			args = append(args, "-a", need)
		}
	}
	args = append(args, opts...)
	args = append(args, "--")
	return append(args, job.Request.Argv...)
}

// absolutePath keeps the absolute entries of a PATH, cleaned, in order. A
// relative or empty entry names the current directory, which is the checkout
// under test: it must never decide which tool runs.
func absolutePath(path string) string {
	var keep []string
	for _, d := range filepath.SplitList(path) {
		if filepath.IsAbs(d) {
			keep = append(keep, filepath.Clean(d))
		}
	}
	return strings.Join(keep, string(os.PathListSeparator))
}

// CommandEnvVariable is how `cilock run` is given variables for the measured
// command alone (cli/run_command_env.go): a JSON object it removes from its
// own environment before any attestor runs.
const CommandEnvVariable = "CILOCK_COMMAND_ENV"

// env is the environment `cilock run` itself gets: the operator's profile
// names with an absolute-only PATH, and the nonce. The request's checked env
// is not in it, so it cannot change what the signer or an attestor reads (an
// XDG_CONFIG_HOME redirecting the git attestor's `git status`, #25802); it
// rides in CommandEnvVariable to the measured command only.
func (r *Runner) env(job cilockd.CIJob, nonce string) ([]string, error) {
	profile := make(map[string]string, len(r.Profile))
	for k, v := range r.Profile {
		profile[k] = v
	}
	profile["PATH"] = absolutePath(profile["PATH"])
	env, err := cilockd.CIStepEnv(profile, nil)
	if err != nil {
		return nil, err
	}
	env = append(env, "CILOCK_SKIP_VERSION_CHECK=1", cievidence.NonceVariable+"="+nonce)
	if len(job.Request.Env) == 0 {
		return env, nil
	}
	if _, err := cilockd.CIStepEnv(nil, job.Request.Env); err != nil {
		return nil, err
	}
	carried, err := json.Marshal(job.Request.Env)
	if err != nil {
		return nil, err
	}
	return append(env, CommandEnvVariable+"="+string(carried)), nil
}

// Start launches the run and returns once the process has started; the
// outcome arrives through Poll.
func (r *Runner) Start(_ context.Context, job cilockd.CIJob) error {
	if !filepath.IsAbs(r.Cilock) {
		return errNoCilock
	}
	signer, nonce, err := r.identity()
	if err != nil {
		return err
	}
	env, err := r.env(job, nonce)
	if err != nil {
		return err
	}
	resolve := r.resolver(job)
	var before *cilockd.CIToolFile
	if f, err := resolve(); err == nil {
		before = &f
	}
	outDir, err := os.MkdirTemp("", "cilockd-run-")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), runDeadline)
	cmd := exec.CommandContext(ctx, r.Cilock, RunArgs(job, r.Platform, filepath.Join(outDir, "collection.json"), nonce)...) // #nosec G204 -- the request was checked by ci_run; the binary is the operator's
	cmd.Dir = job.Workdir
	cmd.Env = env
	setProcessGroup(cmd)
	// The deadline is judged by whether it stopped the process, not by the
	// clock after the output drained: a run that exited in time while a
	// background child held the pipe past the deadline did not time out.
	var cut atomic.Bool
	if kill := cmd.Cancel; kill != nil {
		cmd.Cancel = func() error { cut.Store(true); return kill() }
	} else {
		cmd.Cancel = func() error { cut.Store(true); return cmd.Process.Kill() }
	}
	cmd.WaitDelay = drainDelay
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	rn := &run{started: time.Now(), readDone: make(chan struct{}), outDir: outDir, before: before, resolve: resolve,
		want: cievidence.Want{Signer: signer, Step: stepOf(job), Nonce: nonce, Commit: job.Commit, Argv: job.Request.Argv}}
	if err := cmd.Start(); err != nil {
		cancel()
		_ = os.RemoveAll(outDir)
		return err
	}
	r.mu.Lock()
	if r.runs == nil {
		r.runs = map[string]*run{}
	}
	r.runs[job.RunID] = rn
	r.mu.Unlock()
	go func() {
		rn.read(pr)
		close(rn.readDone)
	}()
	go func() {
		_ = cmd.Wait() // returns within drainDelay of the process exiting
		killGroup(cmd)
		_ = pw.Close()
		cancel()
		<-rn.readDone // every line the run printed is in before the outcome is published
		rn.finish(r, cut.Load(), cmd.ProcessState)
		r.retire(job.RunID)
	}()
	return nil
}

// read keeps the last maxKeptLines lines of the run's output, at most
// maxLogBytes in all, each cut to maxLine bytes. A signed envelope printed to
// the output is evidence, not output, and is never kept.
func (rn *run) read(pr io.Reader) {
	br := bufio.NewReaderSize(pr, 64<<10)
	var line []byte
	over := false
	flush := func() {
		text := string(line)
		line = line[:0]
		if isEnvelope(text) {
			over = false
			return
		}
		rn.mu.Lock()
		rn.total++
		rn.lines = append(rn.lines, text)
		rn.logBytes += len(text)
		for len(rn.lines) > maxKeptLines || (rn.logBytes > maxLogBytes && len(rn.lines) > 1) {
			rn.logBytes -= len(rn.lines[0])
			rn.lines[0] = ""
			rn.lines = rn.lines[1:]
			over = true
		}
		rn.clipped = rn.clipped || over
		rn.mu.Unlock()
		over = false
	}
	for {
		chunk, isPrefix, err := br.ReadLine()
		if room := maxLine - len(line); len(chunk) > room {
			chunk, over = chunk[:max(room, 0)], true
		}
		line = append(line, chunk...)
		if err != nil {
			if len(line) > 0 {
				flush()
			}
			return
		}
		if !isPrefix {
			flush()
		}
	}
}

// isEnvelope reports a line that is a DSSE envelope: a JSON object with a
// payload type, a payload and at least one signature. An ordinary JSON log
// line that merely has a "payload" key is output and is kept.
func isEnvelope(line string) bool {
	if !strings.HasPrefix(line, "{") {
		return false
	}
	var env struct {
		PayloadType string            `json:"payloadType"`
		Payload     []byte            `json:"payload"`
		Signatures  []json.RawMessage `json:"signatures"`
	}
	return json.Unmarshal([]byte(line), &env) == nil && env.PayloadType != "" && len(env.Payload) > 0 && len(env.Signatures) > 0
}

// finish publishes the outcome. The command's status and the evidence come
// from the collection cilock run wrote, read and confirmed before the run's
// directory is removed (readEvidence), never from what the command printed.
func (rn *run) finish(r *Runner, stopped bool, ps *os.ProcessState) {
	wrapper := -1
	if ps != nil {
		wrapper = ps.ExitCode()
	}
	er := rn.readEvidence(r, wrapper, stopped)
	exe := rn.executable()
	_ = os.RemoveAll(rn.outDir)
	rn.mu.Lock()
	defer rn.mu.Unlock()
	o := &rn.outcome
	o.StartedAt, o.EndedAt = rn.started, time.Now()
	o.Log, o.TotalLines, o.Clipped = rn.lines, rn.total, rn.clipped
	o.TestsStatus = "not-reported"
	if er.tests != nil {
		o.TestsStatus, o.FailingTests = er.tests.Status, er.tests.Failing
	}
	o.CommandStatus, o.ExitCode = commandStatus(wrapper, stopped, er.kind, er.code)
	if er.ev != nil {
		o.Evidence = append(o.Evidence, *er.ev)
	} else {
		o.EvidenceNotRecorded = er.refusal // apart from the command's status, which it never changes (#25625)
	}
	o.Executable = exe
	rn.finished = true
}

// resolver finds the request's argv[0] the way cilock run will: on the run's
// PATH (the operator's, absolute entries only) or under the checkout. Who
// could replace the file refuses nothing (D-A8); it is recorded.
func (r *Runner) resolver(job cilockd.CIJob) func() (cilockd.CIToolFile, error) {
	dirs := filepath.SplitList(absolutePath(r.Profile["PATH"]))
	return func() (cilockd.CIToolFile, error) {
		if len(job.Request.Argv) == 0 {
			return cilockd.CIToolFile{}, errors.New("no command")
		}
		return cilockd.ResolveCIExecutable(job.Request.Argv[0], job.Workdir, dirs)
	}
}

// executable is the record of argv[0]: the file it resolved to before the
// run, the file it resolves to now the run has ended, and whether they differ
// (a symlink retargeted, a file rewritten in place or removed). These are two
// observations of a name, not the bytes executed: a swap put back before the
// run ended is not seen, and binding the execution to the hashed bytes is
// #25463.
//
// Each observation is taken on its own, so a tool that resolved only once the
// run had started is recorded too. Changed is false only when both name the
// same file with the same known digest; nil means neither resolved.
func (rn *run) executable() *cilockd.CIExecutable {
	exe := &cilockd.CIExecutable{Before: rn.before}
	if now, err := rn.resolve(); err == nil {
		exe.After = &now
	}
	if exe.Before == nil && exe.After == nil {
		return nil
	}
	exe.Changed = exe.Before == nil || exe.After == nil || *exe.After != *exe.Before || exe.Before.SHA256 == ""
	return exe
}

// stepOf is the step the run's collection is named for.
func stepOf(job cilockd.CIJob) string {
	if job.Request.Step == "" {
		return unnamedStep
	}
	return job.Request.Step
}

func (r *Runner) retire(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.done = append(r.done, id)
	for len(r.done) > maxKept {
		delete(r.runs, r.done[0])
		r.done = r.done[1:]
	}
}

// Poll reports a run's outcome once it finished. A run this process never
// started, or one aged out, is ErrCIRunLost.
func (r *Runner) Poll(_ context.Context, id string) (cilockd.CIOutcome, bool, error) {
	r.mu.Lock()
	rn := r.runs[id]
	r.mu.Unlock()
	if rn == nil {
		return cilockd.CIOutcome{}, false, cilockd.ErrCIRunLost
	}
	rn.mu.Lock()
	defer rn.mu.Unlock()
	if !rn.finished {
		return cilockd.CIOutcome{}, false, nil
	}
	return rn.outcome, true, nil
}

// identity is the signer the run's evidence must carry, read once at the
// start, and the nonce only this run has.
func (r *Runner) identity() (signer, nonce string, err error) {
	if r.Signer == nil {
		return "", "", errNoSigner
	}
	if signer, err = r.Signer(); err != nil || signer == "" {
		return "", "", errNoSigner
	}
	if nonce, err = newNonce(); err != nil {
		return "", "", err
	}
	return signer, nonce, nil
}

// newNonce is a value no other run has: 128 random bits.
func newNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "run-" + hex.EncodeToString(b[:]), nil
}
