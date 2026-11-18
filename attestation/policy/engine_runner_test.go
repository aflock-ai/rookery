// jade:ring local

package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/evidenceindex"
	"github.com/aflock-ai/rookery/attestation/policy/regoc"
)

// The engine runner: topdown (the oracle, with a long deadline and no memory
// budget), the compiled interpreter over a decoded map, over an evidence tape,
// and the real entry point (EvaluateRegoPolicy) with the compiled switch off and
// on, each over the SAME policy-view bytes, each in a fresh process so peak RSS
// is its own. Test-only: nothing here changes production code.
//
// Skipped unless the untracked file testdata/engine_request.txt exists:
//
//	view=/abs/path/policy-view.json      the bytes json.Marshal(typed attestor) / PolicyView() gives
//	policies=/abs/dir                    holds the module files below (final Rego, placeholders replaced)
//	modules=build.rego,build_trace.rego,build_commands.rego
//	out=/abs/path/prefix                 writes <out>.<engine>.<run>.denies and <out>.summary
//	engines=topdown,compiled,tape,entry-off,entry-on     (default: all)
//	runs=3
//	timeout=45m                          topdown/entry deadline (default 45m)
//	memlimit=4GiB                        debug.SetMemoryLimit in the child (soft: peak RSS is still reported)
//
// Run: jade remote test --tests-only --service rookery --packages ./policy --run TestEngineRunner -v --count=1 --timeout 300m
// Output format: <prefix>.<engine>.<run>.denies is the sorted deny messages, one
// JSON string per line (so a message with a newline stays on one line); the
// summary line per run is `RESULT engine=... run=... peakRSS=...MiB wall=...ms
// denies=N sha256=<of the .denies file> verdict=<admit|deny|refuse> err=...`.

type runnerRequest struct {
	view, dir, out string
	modules        []string
	engines        []string
	runs           int
	timeout        time.Duration
	memLimit       int64
}

func readRunnerRequest(path string) (runnerRequest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return runnerRequest{}, err
	}
	r := runnerRequest{runs: 3, timeout: 45 * time.Minute, memLimit: 4 << 30,
		engines: []string{"topdown", "compiled", "tape", "entry-off", "entry-on"}}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "view":
			r.view = v
		case "policies":
			r.dir = v
		case "modules":
			r.modules = strings.Split(v, ",")
		case "out":
			r.out = v
		case "engines":
			r.engines = strings.Split(v, ",")
		case "runs":
			r.runs, _ = strconv.Atoi(v)
		case "timeout":
			if d, err := time.ParseDuration(v); err == nil {
				r.timeout = d
			}
		case "memlimit":
			if v == "4GiB" {
				r.memLimit = 4 << 30
			} else if n, err := strconv.ParseInt(v, 10, 64); err == nil {
				r.memLimit = n
			}
		}
	}
	if r.view == "" || r.dir == "" || len(r.modules) == 0 || r.out == "" {
		return r, errors.New("view, policies, modules and out are required")
	}
	return r, nil
}

func runnerPolicies(r runnerRequest) ([]RegoPolicy, []regoc.Module, []regoc.Entrypoint, error) {
	var ps []RegoPolicy
	var ms []regoc.Module
	var eps []regoc.Entrypoint
	for _, n := range r.modules {
		b, err := os.ReadFile(r.dir + "/" + n)
		if err != nil {
			return nil, nil, nil, err
		}
		ps = append(ps, RegoPolicy{Name: n, Module: b})
		ms = append(ms, regoc.Module{Name: n, Source: string(b)})
		pkg := ""
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "package ") {
				pkg = strings.TrimSpace(strings.TrimPrefix(l, "package "))
				break
			}
		}
		eps = append(eps, regoc.Entrypoint{Package: pkg, Rule: "deny"})
	}
	return ps, ms, eps, nil
}

func runnerRSSMiB() uint64 {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	if runtime.GOOS == "darwin" {
		return uint64(ru.Maxrss) >> 20
	}
	return uint64(ru.Maxrss) >> 10
}

// engineChild runs one engine once in this process and prints its RESULT line.
func engineChild(t *testing.T, r runnerRequest, engine string, run int) {
	debug.SetMemoryLimit(r.memLimit)
	ps, ms, eps, err := runnerPolicies(r)
	if err != nil {
		t.Fatal(err)
	}
	readView := func() []byte {
		b, err := os.ReadFile(r.view)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	started := time.Now()
	var denies []string
	verdict, errText := "admit", ""
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()
	note := func(err error) {
		var den ErrPolicyDenied
		switch {
		case err == nil:
		case errors.As(err, &den):
			verdict, denies = "deny", den.Reasons
		default:
			verdict, errText = "refuse", err.Error()
		}
	}
	switch engine {
	case "topdown":
		note(evaluateRegoInput(ctx, runnerDecode(t, readView()), ps, "runner", ""))
	case "compiled", "tape":
		prog, err := regoc.Compile(ctx, ms, eps, nil)
		if err != nil || !prog.Supports() {
			t.Fatalf("compile: %v", err)
		}
		var node regoc.Node
		if engine == "compiled" {
			node = regoc.MapInput(runnerDecode(t, readView()))
		} else {
			in, err := evidenceindex.NewTapeInputWith(readView(), evidenceindex.Options{ChunkMinElems: tapeChunkMinElems})
			if err != nil {
				t.Fatal(err)
			}
			node = regoc.TapeInput(in.Tape())
		}
		res, err := prog.Eval(ctx, node, regoc.Options{Strict: true})
		if err != nil {
			verdict, errText = "refuse", err.Error()
			break
		}
		for _, v := range res.Values {
			if l, ok := v.([]any); ok {
				for _, m := range l {
					denies = append(denies, fmt.Sprint(m))
				}
			}
		}
		if len(denies) > 0 {
			verdict = "deny"
		}
	case "entry-off", "entry-on":
		withCompiledSwitch(t, engine == "entry-on")
		regoEvalTimeoutSaved := regoEvalTimeout
		regoEvalTimeout = r.timeout
		defer func() { regoEvalTimeout = regoEvalTimeoutSaved }()
		note(EvaluateRegoPolicy(newViewer(string(readView())), ps))
	default:
		t.Fatalf("unknown engine %q", engine)
	}
	wall := time.Since(started)
	sort.Strings(denies)
	var buf bytes.Buffer
	for _, d := range denies {
		b, _ := json.Marshal(d)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	file := fmt.Sprintf("%s.%s.%d.denies", r.out, engine, run)
	if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	fmt.Fprintf(os.Stderr, "RESULT engine=%s run=%d peakRSS=%dMiB wall=%dms denies=%d sha256=%s verdict=%s err=%.200q\n",
		engine, run, runnerRSSMiB(), wall.Milliseconds(), len(denies), hex.EncodeToString(sum[:]), verdict, errText)
}

func runnerDecode(t *testing.T, b []byte) any {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

// TestEngineRunnerChild is the per-process half; it only runs when the parent set the mode.
func TestEngineRunnerChild(t *testing.T) {
	engine := os.Getenv("ENGINE_RUNNER_ENGINE")
	if engine == "" {
		t.Skip("child only")
	}
	r, err := readRunnerRequest("testdata/engine_request.txt")
	if err != nil {
		t.Fatal(err)
	}
	run, _ := strconv.Atoi(os.Getenv("ENGINE_RUNNER_RUN"))
	engineChild(t, r, engine, run)
}

func TestEngineRunner(t *testing.T) {
	r, err := readRunnerRequest("testdata/engine_request.txt")
	if err != nil {
		t.Skip("no testdata/engine_request.txt: ", err)
	}
	var summary []string
	for _, engine := range r.engines {
		for run := 1; run <= r.runs; run++ {
			cmd := exec.Command(os.Args[0], "-test.run=^TestEngineRunnerChild$", "-test.timeout=240m")
			cmd.Env = append(os.Environ(), "ENGINE_RUNNER_ENGINE="+engine, "ENGINE_RUNNER_RUN="+strconv.Itoa(run))
			out, err := cmd.CombinedOutput()
			line, ok := runnerResultLine(engine, run, out, err)
			if !ok {
				t.Errorf("engine runner child failed: %s", line)
			}
			summary = append(summary, line)
			t.Log(line)
		}
	}
	if err := os.WriteFile(r.out+".summary", []byte(strings.Join(summary, "\n")+"\n"), 0o600); err != nil {
		t.Errorf("write engine runner summary: %v", err)
	}
}

// runnerResultLine picks the child's RESULT line out of its output. ok is
// false when the child failed (non-zero exit) or printed no RESULT line, so a
// harness whose every child failed cannot pass (#20649).
func runnerResultLine(engine string, run int, out []byte, err error) (line string, ok bool) {
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "RESULT ") {
			line = l
		}
	}
	if line == "" {
		return fmt.Sprintf("RESULT engine=%s run=%d FAILED err=%v output=%.300q", engine, run, err, out), false
	}
	return line, err == nil
}

func TestRunnerResultLineFlagsAFailedChild(t *testing.T) {
	good := []byte("noise\nRESULT engine=x run=1 verdict=ok\n")
	if line, ok := runnerResultLine("x", 1, good, nil); !ok || !strings.HasPrefix(line, "RESULT engine=x") {
		t.Errorf("clean child: %q ok=%v", line, ok)
	}
	if _, ok := runnerResultLine("x", 1, good, errors.New("exit status 1")); ok {
		t.Error("a child that printed RESULT and then exited non-zero must fail the harness")
	}
	line, ok := runnerResultLine("x", 2, []byte("panic: boom"), errors.New("exit status 2"))
	if ok || !strings.Contains(line, "FAILED") {
		t.Errorf("child with no RESULT line: %q ok=%v", line, ok)
	}
}
