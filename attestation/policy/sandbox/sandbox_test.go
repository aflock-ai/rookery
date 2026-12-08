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

//go:build linux || darwin

package sandbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The test binary is its own worker: SBX_ROLE=worker re-enters WorkerMain with
// misbehave, which does what req.Spec says. Each mode is one attacker
// capability from the brief.
func TestMain(m *testing.M) {
	switch os.Getenv("SBX_ROLE") {
	case "worker":
		WorkerMain(misbehave)
	case "grandchild":
		grandchild()
	case "runner":
		runnerProc()
	}
	os.Exit(m.Run())
}

// sink keeps the attack's allocations reachable.
var (
	sink   [][]byte
	sinkMu sync.Mutex
)

// sink2 keeps the fast attackers' chunks reachable.
var sink2 atomic.Pointer[[]byte]

func openProgress(path string) *os.File {
	if path == "" {
		return nil
	}
	f, _ := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	return f
}

var progressMax atomic.Uint64

func noteProgress(f *os.File, n uint64) {
	if f == nil {
		return
	}
	for {
		old := progressMax.Load()
		if n <= old || progressMax.CompareAndSwap(old, n) {
			break
		}
	}
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], progressMax.Load())
	_, _ = f.WriteAt(b[:], 0)
}

type spec struct {
	Mode    string `json:"mode"`
	PidFile string `json:"pidFile,omitempty"`
	// Progress is a file the attacker pwrites its touched-byte count to, so a
	// test can recover how far it got before it was killed.
	Progress string `json:"progress,omitempty"`
}

func misbehave(_ context.Context, req Request) (Result, error) {
	var sp spec
	_ = json.Unmarshal(req.Spec, &sp)
	if sp.PidFile != "" {
		_ = os.WriteFile(sp.PidFile, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	// A dup, not a second os.NewFile on fd 3: the unused wrapper would be
	// garbage collected and its finalizer would close the real verdict fd.
	dupFD, _ := syscall.Dup(verdictFD)
	fd3 := os.NewFile(uintptr(dupFD), "v")
	switch sp.Mode {
	case "ok":
		return Result{Deny: []string{"b: second", "a: first"}, Missing: nil}, nil
	case "read-input":
		data, err := ReadInput(req)
		if err != nil {
			return Result{}, err
		}
		return Result{Deny: []string{string(data)}}, nil
	case "evalerr":
		return Result{}, errors.New("rego policy evaluation error: boom")
	case "childrefuse":
		return Result{}, &Refusal{Code: CodeTimeout, Detail: "child guard"}
	case "childrefuse-bogus":
		return Result{}, &Refusal{Code: "admit", Detail: "x"}
	case "alloc":
		for {
			b := make([]byte, 16<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			sink = append(sink, b)
		}
	case "alloc-fast":
		// Every CPU allocating and touching pages as fast as it can.
		pf := openProgress(sp.Progress)
		var total atomic.Uint64
		for i := 0; i < runtime.GOMAXPROCS(0); i++ {
			go func() {
				for {
					b := make([]byte, 8<<20)
					for j := 0; j < len(b); j += 4096 {
						b[j] = 1
					}
					sinkMu.Lock()
					sink = append(sink, b) // retained: live data, not churn
					sinkMu.Unlock()
					noteProgress(pf, total.Add(uint64(len(b))))
				}
			}()
		}
		select {}
	case "alloc-huge":
		// One 4 GiB allocation touched page by page: a single "step" far
		// bigger than any headroom.
		pf := openProgress(sp.Progress)
		b := make([]byte, 4<<30)
		for j := 0; j < len(b); j += 4096 {
			b[j] = 1
			if j%(16<<20) == 0 {
				noteProgress(pf, uint64(j))
			}
		}
		sink2.Store(&b)
		select {}
	case "spin":
		n := 0
		for {
			n++
		}
	case "sleep":
		time.Sleep(time.Hour)
	case "garbage":
		_, _ = fd3.Write([]byte("this is not a verdict"))
		os.Exit(0)
	case "exit0":
		os.Exit(0)
	case "crash":
		os.Exit(7)
	case "truncated":
		v, _ := okFrame(req, Result{Deny: []string{}})
		_, _ = fd3.Write(v[:len(v)-10])
		os.Exit(0)
	case "badhash":
		v, _ := okFrame(req, Result{Deny: []string{}})
		v[len(v)-1] ^= 1
		_, _ = fd3.Write(v)
		os.Exit(0)
	case "double":
		v, _ := okFrame(req, Result{Deny: []string{}})
		_, _ = fd3.Write(append(append([]byte{}, v...), v...))
		os.Exit(0)
	case "closeearly":
		fd3.Close()
		time.Sleep(time.Hour)
	case "wrongnonce":
		b, _ := json.Marshal(verdictFrame{Status: statusOK, Result: &Result{Deny: []string{}, Missing: []string{}}})
		var out bytes.Buffer
		_ = writeFrame(&out, b, sum(make([]byte, nonceLen), b))
		_, _ = fd3.Write(out.Bytes())
		os.Exit(0)
	case "ok-but-exit1":
		v, _ := okFrame(req, Result{Deny: []string{}})
		_, _ = fd3.Write(v)
		os.Exit(1)
	case "fork-straggler":
		// Valid verdict, exit 0, but a grandchild keeps the verdict pipe open.
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "SBX_ROLE=grandchild", "SBX_GC=sleep", "SBX_GCPID="+gcPid(sp))
		c.ExtraFiles = []*os.File{fd3}
		if err := c.Start(); err != nil {
			return Result{}, err
		}
		return Result{Deny: []string{"ok"}}, nil
	case "fork-alloc":
		// The memory is in a grandchild that outlives nothing: the child waits.
		c := exec.Command(os.Args[0])
		c.Env = append(os.Environ(), "SBX_ROLE=grandchild", "SBX_GC=alloc", "SBX_GCPID="+gcPid(sp))
		c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := c.Start(); err != nil {
			return Result{}, err
		}
		time.Sleep(time.Hour)
	}
	return Result{}, errors.New("unknown mode " + sp.Mode)
}

// okFrame builds a well-formed verdict for req by reading the nonce the way
// the real worker does, so tests can corrupt a correct frame.
func okFrame(_ Request, res Result) ([]byte, error) {
	b, _ := json.Marshal(verdictFrame{Status: statusOK, Result: &res})
	var out bytes.Buffer
	err := writeFrame(&out, b, sum(workerNonce, b))
	return out.Bytes(), err
}

func gcPid(sp spec) string {
	if sp.PidFile == "" {
		return ""
	}
	return sp.PidFile + ".gc"
}

func grandchild() {
	if f := os.Getenv("SBX_GCPID"); f != "" {
		_ = os.WriteFile(f, []byte(strconv.Itoa(os.Getpid())), 0o600)
	}
	if os.Getenv("SBX_GC") == "alloc" {
		for {
			b := make([]byte, 16<<20)
			for i := 0; i < len(b); i += 4096 {
				b[i] = 1
			}
			sink = append(sink, b)
			time.Sleep(time.Millisecond)
		}
	}
	time.Sleep(5 * time.Second)
}

func runnerProc() {
	sb, _ := New(Config{Exe: os.Args[0], Env: []string{"SBX_ROLE=worker"}, Cap: 1 << 30})
	_, _ = sb.Run(context.Background(), Request{Spec: json.RawMessage(`{"mode":"sleep","pidFile":"` + os.Getenv("SBX_PIDFILE") + `"}`)})
	os.Exit(0)
}

func newSB(t *testing.T, capBytes uint64, timeout time.Duration) *Sandbox {
	t.Helper()
	sb, err := New(Config{
		Exe: os.Args[0], Env: []string{"SBX_ROLE=worker"},
		Cap: capBytes, Timeout: timeout, Poll: 2 * time.Millisecond,
		ForcePolling: os.Getenv("SBX_TEST_CGROUP") != "1",
		Logf:         t.Logf,
	})
	if err != nil {
		t.Fatal(err)
	}
	return sb
}

func run(t *testing.T, sb *Sandbox, mode string) (Result, Stats, error) {
	t.Helper()
	return runCtx(t, context.Background(), sb, Request{Spec: json.RawMessage(`{"mode":"` + mode + `"}`)})
}

func runCtx(t *testing.T, ctx context.Context, sb *Sandbox, req Request) (Result, Stats, error) {
	t.Helper()
	res, st, err := sb.RunWithStats(ctx, req)
	if err != nil && (len(res.Deny) != 0 || len(res.Missing) != 0) {
		t.Fatalf("error %v came with a non-empty result %+v: a refusal must carry no verdict", err, res)
	}
	return res, st, err
}

func wantRefusal(t *testing.T, err error, code string) {
	t.Helper()
	r, ok := IsRefusal(err)
	if !ok {
		t.Fatalf("want Refusal %q, got %T %v", code, err, err)
	}
	if r.Code != code {
		t.Fatalf("want code %q, got %q (%v)", code, r.Code, r)
	}
}

func noChildrenLeft(t *testing.T) {
	t.Helper()
	var ws syscall.WaitStatus
	pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
	if pid > 0 {
		t.Fatalf("zombie or unreaped child %d", pid)
	}
	if err != nil && !errors.Is(err, syscall.ECHILD) {
		t.Fatalf("wait4: %v", err)
	}
}

func TestVerdictRoundTripAndOrder(t *testing.T) {
	sb := newSB(t, 512<<20, 20*time.Second)
	res, st, err := run(t, sb, "ok")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(res.Deny, "|"); got != "b: second|a: first" {
		t.Fatalf("deny order changed: %q", got)
	}
	if res.Missing == nil {
		t.Fatal("missing should decode as empty, not nil, so JSON stays [] ")
	}
	t.Logf("stats (not a result): %+v", st)
	noChildrenLeft(t)
}

func TestWorkerErrorClassesSurvive(t *testing.T) {
	sb := newSB(t, 512<<20, 20*time.Second)
	_, _, err := run(t, sb, "evalerr")
	var ee *EvalError
	if !errors.As(err, &ee) || !strings.Contains(ee.Msg, "boom") {
		t.Fatalf("want EvalError(boom), got %T %v", err, err)
	}
	if _, ok := IsRefusal(err); ok {
		t.Fatal("an ordinary evaluation error must not become a refusal")
	}
	_, _, err = run(t, sb, "childrefuse")
	wantRefusal(t, err, CodeTimeout)
	_, _, err = run(t, sb, "childrefuse-bogus")
	wantRefusal(t, err, CodeSandbox) // unknown codes never pass through
}

func TestInputDigestBinding(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "evidence")
	if err := os.WriteFile(p, []byte("signed bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte("signed bytes"))
	req := Request{InputPath: p, InputSHA256: hex.EncodeToString(h[:]), Spec: json.RawMessage(`{"mode":"read-input"}`)}
	sb := newSB(t, 512<<20, 20*time.Second)
	res, _, err := runCtx(t, context.Background(), sb, req)
	if err != nil || len(res.Deny) != 1 || res.Deny[0] != "signed bytes" {
		t.Fatalf("matching digest: %+v %v", res, err)
	}
	// Swap the file after "verification": the child must not evaluate it.
	if err := os.WriteFile(p, []byte("swapped bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = runCtx(t, context.Background(), sb, req)
	var ee *EvalError
	if !errors.As(err, &ee) || !strings.Contains(ee.Msg, "verified digest") {
		t.Fatalf("swapped input must be an error, got %v", err)
	}
}

func TestChildAllocatesUnbounded(t *testing.T) {
	const capBytes = 192 << 20
	sb := newSB(t, capBytes, 30*time.Second)
	_, st, err := run(t, sb, "alloc")
	wantRefusal(t, err, CodeMemory)
	t.Logf("peak %d MiB for cap %d MiB, mode %s (not a result)", st.ChildPeakRSS>>20, capBytes>>20, st.Mode)
	if st.ChildPeakRSS > 4*capBytes {
		t.Fatalf("overshoot too large: %d", st.ChildPeakRSS)
	}
	noChildrenLeft(t)
}

func TestChildSpins(t *testing.T) {
	sb := newSB(t, 512<<20, 300*time.Millisecond)
	_, _, err := run(t, sb, "spin")
	wantRefusal(t, err, CodeTimeout)
	noChildrenLeft(t)
}

func TestMalformedVerdictsAreRefusals(t *testing.T) {
	sb := newSB(t, 512<<20, 20*time.Second)
	for _, mode := range []string{"garbage", "exit0", "crash", "truncated", "badhash", "double", "closeearly-exit", "wrongnonce", "ok-but-exit1"} {
		t.Run(mode, func(t *testing.T) {
			if mode == "closeearly-exit" {
				t.Skip("covered by closeearly with timeout")
			}
			s := sb
			if mode == "closeearly" {
				s = newSB(t, 512<<20, 500*time.Millisecond)
			}
			res, _, err := run(t, s, mode)
			if err == nil {
				t.Fatalf("%s produced a verdict: %+v", mode, res)
			}
			wantRefusal(t, err, CodeSandbox)
		})
	}
	t.Run("closeearly", func(t *testing.T) {
		s := newSB(t, 512<<20, 500*time.Millisecond)
		_, _, err := run(t, s, "closeearly")
		if _, ok := IsRefusal(err); !ok {
			t.Fatalf("want refusal, got %v", err)
		}
	})
	noChildrenLeft(t)
}

// A grandchild that holds the verdict pipe keeps it from reaching EOF. Run
// must not hang on it, and must not call the verdict clean: no EOF, no pass.
// (In cgroup mode the whole group is killed, so there is no straggler.)
func TestForkedStragglerHoldingPipe(t *testing.T) {
	sb := newSB(t, 512<<20, 20*time.Second)
	done := make(chan error, 1)
	go func() {
		_, _, err := run(t, sb, "fork-straggler")
		done <- err
	}()
	select {
	case err := <-done:
		if os.Getenv("SBX_TEST_CGROUP") == "1" {
			return
		}
		wantRefusal(t, err, CodeSandbox)
	case <-time.After(15 * time.Second):
		t.Fatal("Run hung on a grandchild holding the verdict pipe")
	}
}

func TestForkedMemoryIsCounted(t *testing.T) {
	sb := newSB(t, 192<<20, 30*time.Second)
	pf := filepath.Join(t.TempDir(), "pid")
	_, _, err := runCtx(t, context.Background(), sb, Request{Spec: json.RawMessage(`{"mode":"fork-alloc","pidFile":"` + pf + `"}`)}) // grandchild setsid()s and allocates
	wantRefusal(t, err, CodeMemory)
	assertDead(t, pf)
	assertDead(t, pf+".gc") // the setsid()ed grandchild must not outlive the refusal
}

func TestParentCanceledMidFlightKillsChild(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "pid")
	sb := newSB(t, 512<<20, 0)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for i := 0; i < 500; i++ {
			if _, err := os.Stat(pidFile); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
	}()
	_, _, err := runCtx(t, ctx, sb, Request{Spec: json.RawMessage(`{"mode":"sleep","pidFile":"` + pidFile + `"}`)})
	wantRefusal(t, err, CodeCancelled)
	assertDead(t, pidFile)
	noChildrenLeft(t)
}

func TestAlreadyCanceled(t *testing.T) {
	sb := newSB(t, 512<<20, 0)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := runCtx(t, ctx, sb, Request{Spec: json.RawMessage(`{"mode":"ok"}`)})
	wantRefusal(t, err, CodeCancelled)
}

// If the verifier itself is SIGKILLed, the worker must not run on holding the
// evidence: it sees stdin EOF and exits.
func TestParentKilledChildExits(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "SBX_ROLE=runner", "SBX_PIDFILE="+pidFile)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(pidFile); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal("worker never started")
	}
	pid, _ := strconv.Atoi(string(b))
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	for i := 0; i < 300; i++ {
		if !alive(pid) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	t.Fatalf("worker %d outlived its parent", pid)
}

func alive(pid int) bool {
	if syscall.Kill(pid, 0) != nil {
		return false
	}
	// A zombie still answers kill(0); an orphan waits for init to reap it.
	if b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil {
		if i := bytes.LastIndexByte(b, ')'); i >= 0 && len(b) > i+2 && b[i+2] == 'Z' {
			return false
		}
	}
	return true
}

func assertDead(t *testing.T, pidFile string) {
	t.Helper()
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatal("no pid recorded")
	}
	pid, _ := strconv.Atoi(string(b))
	for i := 0; i < 200 && alive(pid); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !alive(pid) {
		return
	}
	// Still here two seconds on. That is an escape only if nothing killed it:
	// a process the sandbox did SIGKILL can take longer than that to finish
	// exiting on a loaded worker (#25266), and widening the wait for every
	// case would hide a real escape. The kernel records the kill, so ask it.
	// A thread takes SIGKILL off its pending set a moment before it sets
	// PF_EXITING, so one sample can land between the two: only a run of
	// negative samples is an escape.
	dying := false
	for i := 0; i < 10 && !dying; i++ {
		d, ok := killedOrExiting(pid)
		if !ok && !alive(pid) {
			return // exited between reads
		}
		dying = d
		if !dying {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !dying && !alive(pid) {
		return
	}
	if !dying {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Fatalf("process %d still alive after Run returned, with no SIGKILL pending and no exit under way in 10 /proc samples (or /proc unreadable): treated as an escape from the sandbox", pid)
	}
	for i := 0; i < 3000 && alive(pid); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if alive(pid) {
		t.Fatalf("process %d showed SIGKILL pending or an exit under way but still had not exited 32s after Run returned", pid)
	}
	t.Logf("process %d was killed but took over 2s to exit (a loaded host)", pid)
}

// sigkillBit is SIGKILL in a /proc/<pid>/status pending mask (bit n-1 holds
// signal n).
const sigkillBit = 1 << (9 - 1)

// pfExiting is the kernel's PF_EXITING task flag, set once exit has begun.
const pfExiting = 0x4

// killedOrExiting reports whether pid has been killed: SIGKILL pending, or its
// exit already under way. ok is false when /proc has no record of pid (it
// exited, or this OS has no /proc).
func killedOrExiting(pid int) (dying, ok bool) {
	dir := "/proc/" + strconv.Itoa(pid)
	stat, err := os.ReadFile(dir + "/stat")
	if err != nil {
		return false, false
	}
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return false, false
	}
	return procDying(stat, status), true
}

// procDying reads the kill record out of a /proc/<pid>/stat line and the
// matching /proc/<pid>/status text: SIGKILL in the thread's (SigPnd) or the
// process's (ShdPnd) pending set, or PF_EXITING in the stat flags field. A
// fatal SIGKILL stays pending until a thread takes it, and that thread sets
// PF_EXITING as its exit begins, so a killed process shows one or the other.
// Anything it cannot parse is "not dying": the caller then fails the test.
func procDying(stat, status []byte) bool {
	if i := bytes.LastIndexByte(stat, ')'); i >= 0 {
		// After the command name: state ppid pgrp session tty_nr tpgid flags.
		if f := strings.Fields(string(stat[i+1:])); len(f) > 6 {
			if flags, err := strconv.ParseUint(f[6], 10, 64); err == nil && flags&pfExiting != 0 {
				return true
			}
		}
	}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, found := strings.Cut(line, ":")
		if !found || (k != "SigPnd" && k != "ShdPnd") {
			continue
		}
		if mask, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64); err == nil && mask&sigkillBit != 0 {
			return true
		}
	}
	return false
}

func TestConfigValidation(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("zero Cap must be rejected: an uncapped sandbox is no sandbox")
	}
}

func TestFrameParserRejects(t *testing.T) {
	nonce := make([]byte, nonceLen)
	good := func() []byte {
		b, _ := json.Marshal(verdictFrame{Status: statusOK, Result: &Result{}})
		var o bytes.Buffer
		_ = writeFrame(&o, b, sum(nonce, b))
		return o.Bytes()
	}
	if _, err := readVerdict(bytes.NewReader(good()), nonce); err != nil {
		t.Fatalf("good frame rejected: %v", err)
	}
	cases := map[string][]byte{
		"empty":       nil,
		"bad magic":   append([]byte("XXXX"), good()[4:]...),
		"huge length": append([]byte("RSB1\xff\xff\xff\xff"), make([]byte, 40)...),
		"trailing":    append(good(), 'x'),
	}
	for name, in := range cases {
		if _, err := readVerdict(bytes.NewReader(in), nonce); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Unknown field and status/result mismatch.
	for name, v := range map[string]string{
		"unknown field": `{"status":"ok","result":{"deny":[],"missing":[]},"extra":1}`,
		"ok no result":  `{"status":"ok"}`,
		"err w result":  `{"status":"error","result":{"deny":[],"missing":[]}}`,
		"bad status":    `{"status":"pass"}`,
	} {
		var o bytes.Buffer
		_ = writeFrame(&o, []byte(v), sum(nonce, []byte(v)))
		if _, err := readVerdict(&o, nonce); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestPollOvershoot measures how far past its cap a fast allocator gets before
// the parent's poll kills it (and how far with the in-child guard on). The
// attacker reports how much it had touched; that is a lower bound on its true
// peak. It asserts only that the breach was caught; the numbers go to the log
// and to the design doc.
func TestPollOvershoot(t *testing.T) {
	const capBytes = 1 << 30
	for _, mode := range []string{"alloc-fast", "alloc-huge"} {
		for _, guardOff := range []bool{true, false} {
			for _, poll := range []time.Duration{time.Millisecond, 5 * time.Millisecond} {
				name := mode + "/guard=" + strconv.FormatBool(!guardOff) + "/poll=" + poll.String()
				t.Run(name, func(t *testing.T) {
					prog := filepath.Join(t.TempDir(), "progress")
					sb, err := New(Config{Exe: os.Args[0], Env: []string{"SBX_ROLE=worker"}, Cap: capBytes, Timeout: 20 * time.Second,
						Poll: poll, ForcePolling: true, DisableChildGuard: guardOff, Logf: t.Logf})
					if err != nil {
						t.Fatal(err)
					}
					_, st, err := runCtx(t, context.Background(), sb, Request{Spec: json.RawMessage(`{"mode":"` + mode + `","progress":"` + prog + `"}`)})
					wantRefusal(t, err, CodeMemory)
					var touched uint64
					if b, rerr := os.ReadFile(prog); rerr == nil && len(b) == 8 {
						touched = binary.LittleEndian.Uint64(b)
					}
					t.Logf("OVERSHOOT %-44s attacker touched %5d MiB (cap %d MiB), parent saw peak %5d MiB, max poll sample %s, wall %s (microbenchmark, not a result)",
						name, touched>>20, capBytes>>20, st.ChildPeakRSS>>20, st.MaxSample, st.Wall)
				})
			}
		}
	}
}

func TestCapForLeavesRoomForParentAndOvershoot(t *testing.T) {
	const gib = 1 << 30
	c, ok := CapFor(4*gib, 512<<20)
	if !ok || c+512<<20+OvershootMargin(c) > 4*gib {
		t.Fatalf("cap %d does not fit: ok=%v", c, ok)
	}
	if c < 2*gib {
		t.Fatalf("cap %d MiB implausibly small for a 4 GiB pod", c>>20)
	}
	if _, ok := CapFor(512<<20, 512<<20); ok {
		t.Fatal("a parent that fills the pod leaves no room; must not sandbox")
	}
	if _, ok := CapFor(0, 0); ok {
		t.Fatal("zero pod limit")
	}
}

// TestSecondWrapperOfFD3NeedsADup pins the hazard WorkerMain warns about: two
// os.File wrappers over one fd, one dropped and collected, close the fd under
// the other. A dup'd wrapper survives.
func TestSecondWrapperOfFD3NeedsADup(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer closeQuiet(r)
	fd := int(w.Fd())
	dup, err := syscall.Dup(fd)
	if err != nil {
		t.Fatal(err)
	}
	dupFile := os.NewFile(uintptr(dup), "dup")
	func() { _ = os.NewFile(uintptr(fd), "stray") }() // second wrapper, dropped
	runtime.GC()
	runtime.GC()
	time.Sleep(50 * time.Millisecond) // finalizers run on their own goroutine
	if _, err := dupFile.Write([]byte("x")); err != nil {
		t.Fatalf("dup'd wrapper died with the stray one: %v", err)
	}
	if _, err := w.Write([]byte("x")); err == nil {
		t.Log("stray wrapper not yet finalized on this runtime; hazard not reproduced (not a failure)")
	}
	closeQuiet(dupFile)
}

// Every way Run can fail to produce a verdict returns a *Refusal or an
// *EvalError, never some other error type and never a nil error with an empty
// result. The seam converts Refusal to ErrRegoEvaluationRefused; an error of
// any other type would be read there as an ordinary failure (a denial), not a
// no-verdict, so this is the property that must not regress.
func TestEveryFailureIsARefusalOrEvalError(t *testing.T) {
	sb := newSB(t, 512<<20, 500*time.Millisecond)
	for _, mode := range []string{"garbage", "exit0", "crash", "truncated", "badhash", "double", "wrongnonce", "ok-but-exit1", "closeearly", "spin", "childrefuse", "childrefuse-bogus", "evalerr"} {
		_, _, err := run(t, sb, mode)
		if err == nil {
			t.Fatalf("%s: no error", mode)
		}
		var ee *EvalError
		if _, ok := IsRefusal(err); !ok && !errors.As(err, &ee) {
			t.Fatalf("%s: %T is neither Refusal nor EvalError", mode, err)
		}
	}
	// Plus the non-child paths: bad exe, canceled context.
	bad, _ := New(Config{Exe: "/nonexistent/worker", Cap: 1 << 30})
	_, _, err := runCtx(t, context.Background(), bad, Request{})
	wantRefusal(t, err, CodeSandbox)
}
