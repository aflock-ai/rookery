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

// jade:ring local

package mcptools

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
)

func testEnv(dir string) ([]string, error) { return []string{"HOME=" + dir}, nil }

func dispatch(t *testing.T, fx *fixture, c *Caller, tool, args string) Outcome {
	t.Helper()
	reg, err := Build(fx.tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if c != nil {
		ctx = WithCaller(ctx, *c)
	}
	return NewDispatcher(reg, fx.tree, testEnv).Call(ctx, tool, json.RawMessage(args))
}

func TestCallWithoutVerifiedCallerRunsNothing(t *testing.T) {
	fx := newFixture()
	for _, tool := range []string{"policy_validate", "sign", "nope"} {
		out := dispatch(t, fx, nil, tool, `{"policy":"p"}`)
		if out.Refusal == nil || out.Refusal.Code != CodePeerIdentity || out.Caller != nil {
			t.Errorf("%s without a caller: %+v", tool, out)
		}
	}
	partial := caller("1001")
	partial.VerifiedBy = ""
	if out := dispatch(t, fx, &partial, "policy_validate", `{"policy":"p"}`); out.Refusal == nil || out.Refusal.Code != CodePeerIdentity {
		t.Errorf("partial caller: %+v", out)
	}
	if len(fx.runs) != 0 {
		t.Errorf("a command ran without a verified caller: %v", fx.runs)
	}
}

func TestDeferredToolRefusesWithCustodyCodeAndRunsNothing(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	for _, tool := range []string{"sign", "_serve"} {
		out := dispatch(t, fx, &c, tool, `{}`)
		if out.Refusal == nil || out.Refusal.Code != CodeToolDeferred || out.Caller == nil || out.Caller.UID != "1001" {
			t.Errorf("%s: %+v", tool, out)
		}
	}
	if len(fx.runs) != 0 {
		t.Errorf("a deferred command ran: %v", fx.runs)
	}
}

func TestLiveToolRunsTheCommandsOwnFunction(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	out := dispatch(t, fx, &c, "policy_validate",
		`{"policy":"--strict","strict":true,"depth":3,"keys":["a","b"],"args":["--policy=evil","x"]}`)
	if out.Refusal != nil || out.Err != "" {
		t.Fatalf("refused or failed: %+v", out)
	}
	if fx.runs["validate"] != 1 || fx.seen["validate"] != "policy=--strict args=--policy=evil|x caller=uid:1001" {
		t.Fatalf("ran %v, saw %q", fx.runs, fx.seen["validate"])
	}
	if out.Structured["caller"] != "uid:1001" || out.Caller.Key() != "uid:1001" {
		t.Errorf("structured %v caller %v", out.Structured, out.Caller)
	}
}

func TestPositionalNamingASubcommandStaysAPositional(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	out := dispatch(t, fx, &c, "policy_bind", `{"args":["pushgate"]}`)
	if out.Refusal != nil || out.Err != "" || fx.runs["bind pushgate"] != 0 || fx.runs["bind"] != 1 {
		t.Fatalf("out %+v runs %v", out, fx.runs)
	}
}

func TestTwoCallersGetTheirOwnAnswers(t *testing.T) {
	fx := newFixture()
	a, b := caller("1001"), caller("1002")
	oa := dispatch(t, fx, &a, "policy_validate", `{"policy":"p"}`)
	ob := dispatch(t, fx, &b, "policy_validate", `{"policy":"p"}`)
	if oa.Structured["caller"] != "uid:1001" || ob.Structured["caller"] != "uid:1002" {
		t.Fatalf("answers crossed: %v / %v", oa.Structured, ob.Structured)
	}
}

func TestMalformedArgumentsAreRefusedBeforeAnythingRuns(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	for _, args := range []string{
		`{"policy":"p","log-level":"debug"}`, // a root process flag
		`{"policy":"p","secret":"x"}`,        // a hidden flag
		`{"policy":"p","help":true}`,
		`{"policy":1}`,
		`{"policy":"p","strict":"yes"}`,
		`{"policy":"p","depth":1.5}`,
		`{"policy":"p","keys":["a,b"]}`,
		`{"policy":"p","args":"x"}`,
		`[1,2]`,
		// encoding/json would read null as a zero value and "3" as a number.
		`{"policy":null}`,
		`{"policy":"p","strict":null}`,
		`{"policy":"p","depth":"3"}`,
		`{"policy":"p","depth":null}`,
		`{"policy":"p","keys":null}`,
		`{"policy":"p","keys":["a",null]}`,
		`{"policy":"p","keys":["a",1]}`,
		`{"policy":"p","args":null}`,
		`{"policy":"p","args":["x",null]}`,
		`{"policy":"p","args":[true]}`,
	} {
		out := dispatch(t, fx, &c, "policy_validate", args)
		if out.Refusal == nil || out.Refusal.Code != CodeRequestSchema {
			t.Errorf("%s: %+v", args, out)
		}
	}
	if out := dispatch(t, fx, &c, "policy_bind_pushgate", `{"args":["x"]}`); out.Refusal == nil {
		t.Errorf("args on a NoArgs tool: %+v", out)
	}
	if len(fx.runs) != 0 {
		t.Errorf("a malformed call ran: %v", fx.runs)
	}
	if out := dispatch(t, fx, &c, "nope", `{}`); !out.UnknownTool || out.Refusal != nil {
		t.Errorf("unknown tool: %+v", out)
	}
}

// The sandbox is process-wide state, so two dispatchers must never run at
// once: each call's output is its own even when calls overlap.
func TestOverlappingCallsThroughSeparateDispatchers(t *testing.T) {
	fx := newFixture()
	reg, err := Build(fx.tree(), fixtureTable)
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewDispatcher(reg, fx.tree, testEnv), NewDispatcher(reg, fx.tree, testEnv)
	var wg sync.WaitGroup
	errs := make(chan string, 40)
	for i := 0; i < 20; i++ {
		for j, d := range []*Dispatcher{a, b} {
			wg.Add(1)
			uid := fmt.Sprintf("%d", 2000+i*2+j)
			go func(d *Dispatcher, uid string) {
				defer wg.Done()
				c := caller(uid)
				out := d.Call(WithCaller(context.Background(), c), "slow", json.RawMessage(`{}`))
				if want := "start uid:" + uid + "\nend uid:" + uid + "\n"; out.Stdout != want || out.Err != "" {
					errs <- fmt.Sprintf("uid %s got %q (err %q)", uid, out.Stdout, out.Err)
				}
			}(d, uid)
		}
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

func TestCobraValidationStillApplies(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	out := dispatch(t, fx, &c, "policy_validate", `{}`)
	if out.Err == "" || !strings.Contains(out.Err, "policy") || fx.runs["validate"] != 0 {
		t.Errorf("a missing required flag ran: %+v %v", out, fx.runs)
	}
}

func TestTrailingDataCannotSmuggleArguments(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	for _, args := range []string{
		`{"policy":"p","out":"/tmp/x"} junk`,
		`{"policy":"p","out":"/tmp/x"}{}`,
		`{"policy":"p"}{"out":"/tmp/x"}`,
		`{"policy":"p"} null`,
	} {
		out := dispatch(t, fx, &c, "policy_validate", args)
		if out.Refusal == nil || out.Refusal.Code != CodeRequestSchema {
			t.Errorf("%s: %+v", args, out)
		}
	}
	if len(fx.runs) != 0 {
		t.Errorf("a call with trailing data ran: %v", fx.runs)
	}
}

func TestAPanickingCommandAnswersWithAnError(t *testing.T) {
	t.Setenv("DAEMON_ONLY", "daemon-secret")
	fx := newFixture()
	c := caller("1001")
	out := dispatch(t, fx, &c, "boom", `{}`)
	if out.Refusal != nil || !strings.Contains(out.Err, "panicked") {
		t.Fatalf("%+v", out)
	}
	if os.Getenv("DAEMON_ONLY") != "daemon-secret" || os.Getenv("HOME") == fx.seen["boom"] {
		t.Error("the sandbox was not left after the panic")
	}
	// The dispatcher is still usable: its lock was released.
	if again := dispatch(t, fx, &c, "policy_validate", `{"policy":"p"}`); again.Err != "" || again.Refusal != nil {
		t.Errorf("after a panic: %+v", again)
	}
}

func TestReviewedArgumentsOnly(t *testing.T) {
	fx := newFixture()
	c := caller("1001")
	if out := dispatch(t, fx, &c, "policy_validate", `{"policy":"p","out":"/tmp/x"}`); out.Refusal == nil || out.Refusal.Code != CodeToolDeferred {
		t.Errorf("a refused argument: %+v", out)
	}
	if out := dispatch(t, fx, &c, "policy_validate", `{"policy":"p","unreviewed":"x"}`); out.Refusal == nil || out.Refusal.Code != CodeRequestSchema {
		t.Errorf("an unreviewed argument: %+v", out)
	}
	if len(fx.runs) != 0 {
		t.Errorf("ran with a refused or unreviewed argument: %v", fx.runs)
	}
}

// A live call runs in a private HOME with nothing of the daemon's
// environment, its direct prints are captured, and whatever it does to the
// environment or that directory is gone when it returns.
func TestLiveCallIsSandboxed(t *testing.T) {
	t.Setenv("DAEMON_ONLY", "daemon-secret")
	realStdout := os.Stdout
	fx := newFixture()
	c := caller("1001")
	out := dispatch(t, fx, &c, "leaky", `{}`)
	if out.Refusal != nil || out.Err != "" || out.Structured["direct"] != true {
		t.Fatalf("%+v", out)
	}
	home, daemonOnly, _ := strings.Cut(fx.seen["leaky"], "|")
	if daemonOnly != "" || home == "" || home == os.Getenv("HOME") {
		t.Errorf("the call saw HOME=%q DAEMON_ONLY=%q", home, daemonOnly)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("the call's directory survived it: %v", err)
	}
	if os.Getenv("LEAKED_BY_CALL") != "" || os.Getenv("DAEMON_ONLY") != "daemon-secret" || os.Stdout != realStdout {
		t.Error("the process environment or os.Stdout was not restored")
	}
}

// A command that prints past the cap is cut at the cap, finishes rather
// than blocking, and leaves nothing larger than the cap on disk: the excess
// is drained, so a verbose command cannot fill the daemon's temp storage.
func TestOutputPastTheCapIsDrainedNotStored(t *testing.T) {
	c := caller("1001")
	out := dispatch(t, newFixture(), &c, "flood", `{}`)
	if len(out.Stdout) != maxOutputBytes || !strings.Contains(out.Err, "exceeded") {
		t.Fatalf("stdout %d bytes, err %q; want exactly the cap and an overflow error", len(out.Stdout), out.Err)
	}
	var largest int
	if _, err := fmt.Sscanf(out.Stderr, "largest=%d", &largest); err != nil {
		t.Fatalf("stderr %q: %v", out.Stderr, err)
	}
	if largest >= maxOutputBytes {
		t.Errorf("a %d-byte file sat in the call's directory; output past the cap must not be stored", largest)
	}
}

func TestOutputIsCapped(t *testing.T) {
	w := &capped{max: 4}
	_, _ = w.Write([]byte("abcdef"))
	if w.String() != "abcd" || !w.over {
		t.Errorf("capped = %q over=%v", w.String(), w.over)
	}
}
