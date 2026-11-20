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

//go:build linux || darwin

package sandbox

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
	"os"
	"os/exec"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Config configures a Sandbox.
type Config struct {
	// Exe and Args re-exec the worker. Exe defaults to os.Executable(); Args
	// is the worker-mode argument list (cilock: the hidden subcommand).
	Exe  string
	Args []string
	// Env for the child. nil inherits the parent's environment; either way
	// GOMEMLIMIT is lowered to 85% of Cap unless already lower, so the child's
	// GC works before the cap does.
	Env []string
	// Cap is the child's memory cap in bytes (required). In a pod, the parent
	// and the child share the pod's cgroup, so Cap must sit below the pod
	// limit minus the parent's own footprint and the poll overshoot (see
	// Poll). The caller owns that arithmetic; PR #19626 reads the limit.
	Cap uint64
	// Timeout bounds one evaluation's wall clock. 0 means only ctx bounds it.
	Timeout time.Duration
	// Poll is the polling interval when no cgroup is available. The child can
	// allocate (Cap-independent) tens of MiB per millisecond, so the overshoot
	// before SIGKILL is about alloc-rate x Poll. Default 5ms.
	Poll time.Duration
	// DisableChildGuard turns off the in-child memory guard (worker.go
	// guardMemory). For measuring the parent's poll alone; leave it off.
	DisableChildGuard bool
	// ForcePolling skips the cgroup path (tests, and hosts where it misleads).
	ForcePolling bool
	// Logf receives one line when the sandbox degrades (no cgroup).
	Logf func(format string, args ...any)
}

// Stats describes one run, for the benchmark harness.
type Stats struct {
	Mode           string        // "cgroup" or "poll"
	MaxSample      time.Duration // longest single poll sample
	ChildPeakRSS   uint64        // bytes; cgroup memory.peak when available, else the highest poll
	Wall           time.Duration
	ExitDesc       string
	StderrTail     string
	SpawnToVerdict time.Duration
}

// Sandbox runs evaluations in re-exec'd child processes.
type Sandbox struct{ cfg Config }

var _ Runner = (*Sandbox)(nil)

// Supported reports whether this platform can sandbox. Windows and other
// platforms cannot; callers fall back to the in-process guard and log loudly.
func Supported() bool { return true }

// New validates cfg.
func New(cfg Config) (*Sandbox, error) {
	if cfg.Cap == 0 {
		return nil, errors.New("sandbox: Config.Cap is required")
	}
	if cfg.Exe == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("sandbox: locate own binary: %w", err)
		}
		cfg.Exe = exe
	}
	if cfg.Poll <= 0 {
		cfg.Poll = 5 * time.Millisecond
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Sandbox{cfg: cfg}, nil
}

// Run implements Runner.
func (s *Sandbox) Run(ctx context.Context, req Request) (Result, error) {
	res, _, err := s.RunWithStats(ctx, req)
	return res, err
}

type waitResult struct{ err error }
type readResult struct {
	v   *verdictFrame
	err error
}

// RunWithStats runs one evaluation. The error is a *Refusal, or an *EvalError
// (the child evaluated and reported an ordinary error), or nil. A Result comes
// back only with a nil error: a complete, authenticated verdict from a child
// that exited 0 inside its cap.
func (s *Sandbox) RunWithStats(ctx context.Context, req Request) (Result, Stats, error) {
	start := time.Now()
	res, st, err := s.run(ctx, req)
	st.Wall = time.Since(start)
	return res, st, err
}

func (s *Sandbox) run(ctx context.Context, req Request) (Result, Stats, error) {
	var st Stats
	if err := ctx.Err(); err != nil {
		return Result{}, st, refuse(ctxCode(err), err, "before start")
	}
	nonce, reqBytes, rf := encodeRequest(req)
	if rf != nil {
		return Result{}, st, rf
	}
	runCtx := ctx
	if s.cfg.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(ctx, s.cfg.Timeout)
		defer cancel()
	}

	ch, rf := s.spawn(nonce, reqBytes)
	if rf != nil {
		return Result{}, st, rf
	}
	defer ch.release()
	st.Mode = ch.mode()
	spawned := time.Now()

	var breached atomic.Bool
	var peak atomic.Uint64
	var maxSample atomic.Int64
	stopMon := make(chan struct{})
	var monWG sync.WaitGroup
	if ch.cg == nil {
		monWG.Add(1)
		go func() {
			defer monWG.Done()
			monitor(ch.pid, s.cfg, &breached, &peak, &maxSample, stopMon)
		}()
	}

	var wr waitResult
	select {
	case wr = <-ch.waitCh:
	case <-runCtx.Done():
		killGroup(ch.pid, ch.cg)
		wr = <-ch.waitCh
	}
	killGroup(ch.pid, ch.cg) // reap forked strays still holding the verdict pipe
	close(stopMon)
	monWG.Wait()

	rr := awaitVerdict(ch.readCh, ch.verdictR)
	st.SpawnToVerdict = time.Since(spawned)
	st.StderrTail = ch.tail.String()
	st.ExitDesc = describeExit(wr.err)
	st.ChildPeakRSS = peak.Load()
	st.MaxSample = time.Duration(maxSample.Load())
	if ch.cg != nil {
		st.ChildPeakRSS = ch.cg.peak()
	}
	oom := breached.Load() || (ch.cg != nil && ch.cg.oomKilled())
	res, err := s.classify(runCtx, st, oom, wr, rr)
	return res, st, err
}

// child is a started worker and the parent's ends of its pipes.
type child struct {
	pid      int
	cg       *cgroupCap
	verdictR *os.File
	stdinW   *os.File
	tail     *tailBuffer
	waitCh   chan waitResult
	readCh   chan readResult
}

func (c *child) mode() string {
	if c.cg != nil {
		return "cgroup"
	}
	return "poll"
}

// release closes the parent's pipe ends (stdin EOF is also the worker's
// parent-gone signal) and removes the cgroup.
func (c *child) release() {
	closeQuiet(c.verdictR)
	closeQuiet(c.stdinW)
	if c.cg != nil {
		c.cg.cleanup()
	}
}

// spawn starts the worker with the request on stdin and the verdict pipe on
// fd 3, and starts the goroutines that wait for it and read its verdict.
func (s *Sandbox) spawn(nonce, reqBytes []byte) (*child, *Refusal) {
	verdictR, verdictW, err := os.Pipe()
	if err != nil {
		return nil, refuse(CodeSandbox, err, "verdict pipe")
	}
	stdinR, stdinW, err := os.Pipe()
	if err != nil {
		closeQuiet(verdictR)
		closeQuiet(verdictW)
		return nil, refuse(CodeSandbox, err, "stdin pipe")
	}
	cmd := exec.Command(s.cfg.Exe, s.cfg.Args...) //nolint:gosec // Exe and Args are the operator's own binary and worker flag, never policy or evidence input
	cmd.Env = childEnv(s.cfg)
	cmd.Stdin = stdinR
	cmd.ExtraFiles = []*os.File{verdictW}
	tail := &tailBuffer{max: 4096}
	cmd.Stderr = tail
	cmd.WaitDelay = time.Second
	cg := prepareCap(cmd, s.cfg)

	startErr := cmd.Start()
	closeQuiet(verdictW) // only the child holds the write end now
	closeQuiet(stdinR)
	if startErr != nil {
		closeQuiet(verdictR)
		closeQuiet(stdinW)
		if cg != nil {
			cg.cleanup()
		}
		return nil, refuse(CodeSandbox, startErr, "start worker")
	}
	c := &child{pid: cmd.Process.Pid, cg: cg, verdictR: verdictR, stdinW: stdinW, tail: tail,
		waitCh: make(chan waitResult, 1), readCh: make(chan readResult, 1)}
	go func() { c.waitCh <- waitResult{cmd.Wait()} }()
	go func() {
		v, err := readVerdict(verdictR, nonce)
		c.readCh <- readResult{v, err}
	}()
	go func() { _, _ = stdinW.Write(frameBytes(reqBytes)) }()
	return c, nil
}

// classify turns what happened into a verdict or a refusal. The order matters:
// each earlier cause explains the later symptoms, and none of them may be read
// as a verdict.
func (s *Sandbox) classify(runCtx context.Context, st Stats, overCap bool, wr waitResult, rr readResult) (Result, error) {
	switch {
	case overCap:
		return Result{}, refuse(CodeMemory, nil, "child passed its %d byte cap (%s mode)", s.cfg.Cap, st.Mode)
	case runCtx.Err() != nil:
		return Result{}, refuse(ctxCode(runCtx.Err()), runCtx.Err(), "evaluation interrupted")
	case wr.err != nil:
		return Result{}, refuse(CodeSandbox, wr.err, "worker %s; stderr: %q", st.ExitDesc, st.StderrTail)
	case rr.err != nil:
		return Result{}, refuse(CodeSandbox, rr.err, "no verdict: %v; stderr: %q", rr.err, st.StderrTail)
	}
	v := rr.v
	switch v.Status {
	case statusOK:
		return *v.Result, nil
	case statusRefuse:
		code := v.Code
		switch code {
		case CodeMemory, CodeTimeout, CodeCancelled:
		default:
			code = CodeSandbox
		}
		return Result{}, refuse(code, nil, "worker refused: %s", v.Msg)
	default:
		return Result{}, &EvalError{Msg: v.Msg}
	}
}

// closeQuiet closes a pipe end whose close error carries no information here.
func closeQuiet(c io.Closer) { _ = c.Close() }

// encodeRequest makes the nonce and the request frame payload.
func encodeRequest(req Request) (nonce, payload []byte, _ *Refusal) {
	nonce = make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, refuse(CodeSandbox, err, "nonce")
	}
	payload, err := json.Marshal(requestFrame{Nonce: nonce, Request: req})
	if err != nil || len(payload) > maxRequest {
		return nil, nil, refuse(CodeSandbox, err, "request not encodable or over %d bytes", maxRequest)
	}
	return nonce, payload, nil
}

// awaitVerdict collects the reader goroutine. The child is already dead and
// its group swept, so the pipe should be at EOF; if a straggler still holds
// it, close our end rather than hang.
func awaitVerdict(readCh <-chan readResult, verdictR *os.File) readResult {
	select {
	case rr := <-readCh:
		return rr
	case <-time.After(2 * time.Second):
		closeQuiet(verdictR)
		rr := <-readCh
		if rr.err == nil {
			rr.err = errors.New("verdict pipe did not close")
		}
		return rr
	}
}

func frameBytes(payload []byte) []byte {
	var b bytes.Buffer
	_ = writeFrame(&b, payload, nil)
	return b.Bytes()
}

func ctxCode(err error) string {
	if errors.Is(err, context.Canceled) {
		return CodeCancelled
	}
	return CodeTimeout
}

func childEnv(cfg Config) []string {
	env := cfg.Env
	if env == nil {
		env = os.Environ()
	}
	lim := cfg.Cap / 100 * 85
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if len(e) > 11 && e[:11] == "GOMEMLIMIT=" {
			if n, err := strconv.ParseUint(e[11:], 10, 64); err == nil && n < lim {
				lim = n // already lower than ours: keep it
			}
			continue
		}
		out = append(out, e)
	}
	out = append(out, "GOMEMLIMIT="+strconv.FormatUint(lim, 10), capEnv+"="+strconv.FormatUint(cfg.Cap, 10))
	if cfg.DisableChildGuard {
		out = append(out, noGuardEnv+"=1")
	}
	return out
}

// fullScanEvery: a tick reads only the child itself (one file); every Nth tick
// walks the whole process table for descendants. The child is our own binary
// and does not fork, so descendants are the unusual case; the cost of a full
// scan (every /proc/*/stat) is what makes the common tick slow on a busy host.
const fullScanEvery = 8

func monitor(pid int, cfg Config, breached *atomic.Bool, peak *atomic.Uint64, maxSample *atomic.Int64, stop <-chan struct{}) {
	t := time.NewTicker(cfg.Poll)
	defer t.Stop()
	fails := 0
	for tick := 0; ; tick++ {
		select {
		case <-stop:
			return
		case <-t.C:
			read := fastRSS
			if tick%fullScanEvery == 0 {
				read = groupRSS
			}
			begin := time.Now()
			rss, err := read(pid)
			if d := int64(time.Since(begin)); d > maxSample.Load() {
				maxSample.Store(d)
			}
			if over := sampleOver(pid, cfg.Cap, rss, err, &fails, peak); over {
				breached.Store(true)
				killGroup(pid, nil)
				return
			}
		}
	}
}

// sampleOver folds one reading into the peak and reports a breach. A live
// child we cannot measure is not allowed to run unmeasured: three misses in a
// row count as a breach (fail closed).
func sampleOver(pid int, capBytes, rss uint64, err error, fails *int, peak *atomic.Uint64) bool {
	if err != nil {
		*fails++
		return *fails >= 3 && processAlive(pid)
	}
	*fails = 0
	if rss > peak.Load() {
		peak.Store(rss)
	}
	return rss > capBytes
}

func processAlive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func killGroup(pid int, cg *cgroupCap) {
	if cg != nil {
		cg.kill()
	}
	// Sweep until stable: the child is no group leader, so descendants are
	// found through parent links, and one forked mid-sweep needs another pass.
	// Once the child is reaped its orphans are unreachable this way; only the
	// cgroup path kills those.
	for i := 0; i < 3; i++ {
		// Snapshot first: killing the child reaps it, which reparents its
		// descendants out of reach of the walk.
		pids := treePids(pid)
		_ = syscall.Kill(pid, syscall.SIGKILL)
		for _, p := range pids {
			if p != os.Getpid() {
				_ = syscall.Kill(p, syscall.SIGKILL)
			}
		}
		if len(pids) <= 1 {
			return
		}
	}
}

func describeExit(err error) string {
	if err == nil {
		return "exit 0"
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return "killed by " + ws.Signal().String()
		}
		return ee.Error()
	}
	return err.Error()
}

type tailBuffer struct {
	mu  sync.Mutex
	max int
	b   []byte
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.b = append(t.b, p...)
	if len(t.b) > t.max {
		t.b = t.b[len(t.b)-t.max:]
	}
	return len(p), nil
}
func (t *tailBuffer) String() string { t.mu.Lock(); defer t.mu.Unlock(); return string(t.b) }

// ReadInput reads req.InputPath and checks it against req.InputSHA256. The
// child calls it; a mismatch is an error the worker reports, never data the
// policy sees.
func ReadInput(req Request) ([]byte, error) {
	f, err := os.Open(req.InputPath)
	if err != nil {
		return nil, err
	}
	defer closeQuiet(f)
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(data)
	if hex.EncodeToString(h[:]) != req.InputSHA256 {
		return nil, errors.New("input bytes do not match the verified digest")
	}
	return data, nil
}
