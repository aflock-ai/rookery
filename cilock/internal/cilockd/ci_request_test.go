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

package cilockd

import (
	"reflect"
	"strings"
	"testing"
)

// ci_run takes the agent's own request (docs/design/planned/cilockd-agent-led-gates.md
// section 3): the command, the attestors with their options, an optional step
// name and extra environment. cilockd checks safety, never what a gate means.

func unitReq() map[string]any {
	return map[string]any{"argv": []string{"go", "test", "./..."}, "attestors": []any{map[string]any{"name": "command-run"}}, "step": "unit"}
}

func lintReq() map[string]any {
	return map[string]any{"argv": []string{"golangci-lint", "run"}, "attestors": []any{map[string]any{"name": "command-run"}}, "step": "lint"}
}

func with(base map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	for bk, bv := range base {
		out[bk] = bv
	}
	if v == nil {
		delete(out, k)
	} else {
		out[k] = v
	}
	return out
}

func TestCIRunTakesTheAgentsRequest(t *testing.T) {
	w, r := newFakeWorkspace(), &recRunner{}
	addr := serveCI(t, NewCITools(w, r), callerA)
	args := with(unitReq(), "attestors", []any{map[string]any{"name": "command-run"}, map[string]any{"name": "sarif", "options": map[string]any{"report-path": "out/report.sarif"}}})
	args["env"] = map[string]any{"CI": "true", "GOFLAGS": "-mod=readonly"}
	res := callCI(t, addr, toolCIRun, args)
	if res["isError"] == true {
		t.Fatalf("refused: %v", res)
	}
	if r.count() != 1 {
		t.Fatalf("started %d runs, want 1", r.count())
	}
	j := r.started[0]
	want := CIRequest{Argv: []string{"go", "test", "./..."}, Step: "unit",
		Attestors: []CIAttestor{{Name: "command-run"}, {Name: "sarif", Options: map[string]string{"report-path": "out/report.sarif"}}},
		Env:       map[string]string{"CI": "true", "GOFLAGS": "-mod=readonly"}}
	if !reflect.DeepEqual(j.Request, want) {
		t.Errorf("job request %+v, want %+v", j.Request, want)
	}
	if j.Caller.UID != "1000" || j.Repo != "acme/api" || j.Commit != "c0ffee" || j.Workdir != "/srv/ws/acme-api" {
		t.Errorf("job %+v does not carry the verified caller and the registered checkout", j)
	}
	sc := res["structuredContent"].(map[string]any)
	if sc["state"] != "running" || sc["step"] != "unit" || !reflect.DeepEqual(sc["argv"], []any{"go", "test", "./..."}) {
		t.Errorf("result %v", sc)
	}
	for _, gone := range []string{"policy", "policy_verdict", "argv_source"} {
		if _, ok := sc[gone]; ok {
			t.Errorf("the result still carries %q; only Pushgate grades a gate", gone)
		}
	}
	// No step is needed: the agent may run something no step names.
	if res := callCI(t, addr, toolCIRun, with(lintReq(), "step", nil)); res["isError"] == true {
		t.Fatalf("a request with no step was refused: %v", res)
	}
}

// A request cannot name who signs, with what, under which policy, for which
// repository, or where: the signer is the enrolled agent's and the directory is
// the registered workspace's.
func TestCIRunRefusesEveryFieldItDoesNotDocument(t *testing.T) {
	w, r := newFakeWorkspace(), &recRunner{}
	addr := serveCI(t, NewCITools(w, r), callerA)
	for _, extra := range []string{"signer", "key", "policy", "assignment", "repo", "repository", "commit", "cwd", "workdir", "dir", "command", "tree", "Argv", "ARGV", "options", "wait"} {
		if got := codeOf(t, callCI(t, addr, toolCIRun, with(unitReq(), extra, "x"))); got != CodeCIRequestSchema {
			t.Errorf("extra field %q: code %q, want %q", extra, got, CodeCIRequestSchema)
		}
	}
	for _, extra := range []string{"signer", "key", "path", "Name"} {
		att := []any{map[string]any{"name": "command-run", extra: "x"}}
		if got := codeOf(t, callCI(t, addr, toolCIRun, with(unitReq(), "attestors", att))); got != CodeCIRequestSchema {
			t.Errorf("attestor field %q: code %q, want %q", extra, got, CodeCIRequestSchema)
		}
	}
	if w.calls != 0 || r.count() != 0 {
		t.Fatalf("a refused request read the workspace %d times and started %d runs; it must do neither", w.calls, r.count())
	}
}

func TestCIRunHoldsTheRequestToItsBounds(t *testing.T) {
	w, r := newFakeWorkspace(), &recRunner{}
	ci := NewCITools(w, r)
	ci.MaxLive = 64 // the admitted cases below are distinct live runs
	addr := serveCI(t, ci, callerA)
	many := func(n int, v any) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = v
		}
		return out
	}
	att := func(name string, opts map[string]any) []any {
		a := map[string]any{"name": name}
		if opts != nil {
			a["options"] = opts
		}
		return []any{a}
	}
	distinct := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = map[string]any{"name": "a" + strings.Repeat("b", i)}
		}
		return out
	}
	big := strings.Repeat("a", maxCIArg+1)
	bad := map[string]map[string]any{
		"no argv":          with(unitReq(), "argv", nil),
		"empty argv":       with(unitReq(), "argv", []string{}),
		"argv not array":   with(unitReq(), "argv", "go test"),
		"argv null elem":   with(unitReq(), "argv", []any{"go", nil}),
		"argv number":      with(unitReq(), "argv", []any{"go", 1}),
		"argv too long":    with(unitReq(), "argv", many(maxCIArgv+1, "x")),
		"arg too big":      with(unitReq(), "argv", []any{"go", big}),
		"arg nul":          with(unitReq(), "argv", []any{"go", "te\x00st"}),
		"argv0 empty":      with(unitReq(), "argv", []any{"", "test"}),
		"argv0 relative":   with(unitReq(), "argv", []any{"./go", "test"}),
		"argv0 subdir":     with(unitReq(), "argv", []any{"bin/go"}),
		"argv0 unclean":    with(unitReq(), "argv", []any{"/usr/bin/../bin/go"}),
		"argv0 backslash":  with(unitReq(), "argv", []any{`bin\go`}),
		"argv0 flag":       with(unitReq(), "argv", []any{"-c"}),
		"attestors object": with(unitReq(), "attestors", map[string]any{"name": "git"}),
		"attestor string":  with(unitReq(), "attestors", []any{"git"}),
		"attestor null":    with(unitReq(), "attestors", []any{nil}),
		"attestor no name": with(unitReq(), "attestors", []any{map[string]any{}}),
		"attestor caps":    with(unitReq(), "attestors", att("Git", nil)),
		"attestor flag":    with(unitReq(), "attestors", att("-git", nil)),
		"attestor dup":     with(unitReq(), "attestors", []any{map[string]any{"name": "git"}, map[string]any{"name": "git"}}),
		"too many attest":  with(unitReq(), "attestors", distinct(maxCIAttestors+1)),
		"option flag val":  with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": "--evil"})),
		"option nul":       with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": "a\x00b"})),
		"option abs":       with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": "/etc/passwd"})),
		"option win abs":   with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": `\\host\share`})),
		"option dotdot":    with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": "out/../../x"})),
		"option dotdot bs": with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": `out\..\..\x`})),
		"option bad name":  with(unitReq(), "attestors", att("sarif", map[string]any{"--report-path": "x"})),
		"option number":    with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": 1})),
		"option too big":   with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": big})),
		"options array":    with(unitReq(), "attestors", []any{map[string]any{"name": "sarif", "options": []any{"x"}}}),
		"empty step":       with(unitReq(), "step", ""),
		"long step":        with(unitReq(), "step", strings.Repeat("s", maxCIStepName+1)),
		"step nul":         with(unitReq(), "step", "un\x00it"),
		"step number":      with(unitReq(), "step", 7),
		"env array":        with(unitReq(), "env", []any{"CI=1"}),
		"env lower":        with(unitReq(), "env", map[string]any{"ci": "1"}),
		"env value nul":    with(unitReq(), "env", map[string]any{"CI": "a\x00b"}),
		"env value number": with(unitReq(), "env", map[string]any{"CI": 1}),
		"env too big":      with(unitReq(), "env", map[string]any{"CI": big}),
		"negative wait":    with(unitReq(), "wait_ms", -1),
		"huge wait":        with(unitReq(), "wait_ms", maxCIWaitMS+1),
		"float wait":       with(unitReq(), "wait_ms", 1.5),
	}
	for _, name := range []string{"PATH", "HOME", "TMPDIR", "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "CILOCK_PLATFORM_URL", "CILOCK_NODE_SIGN_SOCKET", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY", "GODEBUG", "GIT_DIR", "GIT_WORK_TREE", "GIT_CONFIG_GLOBAL"} {
		bad["env "+name] = with(unitReq(), "env", map[string]any{name: "x"})
	}
	envMany := map[string]any{}
	for i := 0; i <= maxCIEnv; i++ {
		envMany["V"+strings.Repeat("A", i)] = "1"
	}
	bad["env too many"] = with(unitReq(), "env", envMany)
	for name, args := range bad {
		if got := codeOf(t, callCI(t, addr, toolCIRun, args)); got != CodeCIRequestSchema {
			t.Errorf("%s: code %q, want %q", name, got, CodeCIRequestSchema)
		}
	}
	if r.count() != 0 {
		t.Fatalf("a refused request started %d runs", r.count())
	}
	// The bounds themselves are admitted.
	good := map[string]map[string]any{
		"argv at bound":      with(unitReq(), "argv", many(maxCIArgv, "x")),
		"arg at bound":       with(unitReq(), "argv", []any{"go", big[:maxCIArg]}),
		"absolute argv0":     with(unitReq(), "argv", []any{"/usr/local/go/bin/go", "test"}),
		"empty later arg":    with(unitReq(), "argv", []any{"go", "test", "-run", ""}),
		"attestors at bound": with(unitReq(), "attestors", distinct(maxCIAttestors)),
		"no attestors":       with(unitReq(), "attestors", nil),
		"relative option":    with(unitReq(), "attestors", att("sarif", map[string]any{"report-path": "out/r.sarif"})),
		"step at bound":      with(unitReq(), "step", strings.Repeat("s", maxCIStepName)),
		"wait at bound":      with(unitReq(), "wait_ms", 0),
	}
	for name, args := range good {
		if res := callCI(t, addr, toolCIRun, args); res["isError"] == true {
			t.Errorf("%s: refused: %v", name, res)
		}
	}
}

// Two requests that differ in anything the run is told are two runs, so
// evidence signed for one step, environment or option is never returned for
// another; the same request again is the same run.
func TestCIRunKeysARunByEveryRequestField(t *testing.T) {
	ci := NewCITools(newFakeWorkspace(), &recRunner{})
	ci.MaxLive = 64
	addr := serveCI(t, ci, callerA)
	id := func(args map[string]any) string {
		res := callCI(t, addr, toolCIRun, args)
		if res["isError"] == true {
			t.Fatalf("refused: %v", res)
		}
		return res["structuredContent"].(map[string]any)["run_id"].(string)
	}
	first := id(unitReq())
	if again := id(with(unitReq(), "wait_ms", 5)); again != first {
		t.Fatalf("the same request started a second run: %q then %q", first, again)
	}
	seen := map[string]string{first: "base"}
	for name, args := range map[string]map[string]any{
		"argv":      with(unitReq(), "argv", []any{"go", "test", "./pkg/..."}),
		"attestor":  with(unitReq(), "attestors", []any{map[string]any{"name": "git"}}),
		"option":    with(unitReq(), "attestors", []any{map[string]any{"name": "command-run", "options": map[string]any{"trace": "true"}}}),
		"step":      with(unitReq(), "step", "unit-2"),
		"no step":   with(unitReq(), "step", nil),
		"env":       with(unitReq(), "env", map[string]any{"CI": "true"}),
		"env value": with(unitReq(), "env", map[string]any{"CI": "false"}),
	} {
		got := id(args)
		if prev, dup := seen[got]; dup {
			t.Errorf("%s shares run %s with %s", name, got, prev)
		}
		seen[got] = name
	}
}
