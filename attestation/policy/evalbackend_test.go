// jade:ring local

package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type fakeBackend struct {
	name     string
	supports bool
	res      EvalResult
	err      error
	calls    int
}

func (f *fakeBackend) Name() string            { return f.name }
func (f *fakeBackend) Supports(PolicySet) bool { return f.supports }
func (f *fakeBackend) Eval(context.Context, EvalRequest) (EvalResult, error) {
	f.calls++
	return f.res, f.err
}

func TestRouterFallsThroughButRefusalIsFinal(t *testing.T) {
	ctx := context.Background()
	unsup := &fakeBackend{name: "a", supports: false}
	runtimeUnsup := &fakeBackend{name: "b", supports: true, err: ErrUnsupportedAtRuntime}
	refusing := &fakeBackend{name: "c", supports: true, err: ErrRegoEvaluationRefused{Code: "timeout"}}
	last := &fakeBackend{name: "topdown", supports: true, res: EvalResult{}}

	res, err := NewRouter(unsup, runtimeUnsup, last).Eval(ctx, emptyReq())
	if err != nil || res.Denied || last.calls != 1 || unsup.calls != 0 || runtimeUnsup.calls != 1 {
		t.Fatalf("fallthrough: res=%+v err=%v calls=%d/%d/%d", res, err, unsup.calls, runtimeUnsup.calls, last.calls)
	}
	last.calls = 0
	_, err = NewRouter(refusing, last).Eval(ctx, emptyReq())
	var ref ErrRegoEvaluationRefused
	if !errors.As(err, &ref) || last.calls != 0 {
		t.Fatalf("a refusal must be final and never retried on another backend: err=%v topdown calls=%d", err, last.calls)
	}
}

func TestShadowNeverChangesTheVerdict(t *testing.T) {
	ctx := context.Background()
	primary := &fakeBackend{name: "topdown", supports: true, res: EvalResult{Denied: true, Deny: []string{"no"}}}
	liar := &fakeBackend{name: "compiled", supports: true, res: EvalResult{}}
	var reports []ShadowReport
	sh := &Shadow{Primary: primary, Shadow: liar, Observe: func(r ShadowReport) { reports = append(reports, r) }}
	res, err := sh.Eval(ctx, EvalRequest{})
	if err != nil || !res.Denied || len(res.Deny) != 1 {
		t.Fatalf("shadow changed the answer: %+v %v", res, err)
	}
	if len(reports) != 1 || reports[0].Mismatch == "" {
		t.Fatalf("mismatch not recorded: %+v", reports)
	}
	// a shadow that errors or refuses cannot reach the caller
	liar.err = ErrRegoEvaluationRefused{Code: "memory"}
	if _, err := sh.Eval(ctx, EvalRequest{}); err != nil {
		t.Fatalf("shadow error leaked: %v", err)
	}
	// no comparison once the context is done
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	reports = nil
	_, _ = sh.Eval(cctx, EvalRequest{})
	if len(reports) != 0 {
		t.Fatal("shadow ran after cancellation")
	}
}

// The topdown adapter must return what the live evaluator returns, including
// the missing-field refusal text.
func TestTopdownAdapterMatchesEvaluator(t *testing.T) {
	src := "package p\n\ndeny[msg] {\n\tnot input.ok\n\tmsg := \"not ok\"\n}\n\ndeny[msg] {\n\tinput.a.b == 1\n\tmsg := \"a.b\"\n}\n"
	set := NewPolicySet([]RegoPolicy{{Name: "p.rego", Module: []byte(src)}})
	for _, in := range []string{`{"ok":true,"a":{"b":2}}`, `{"ok":false}`, `{"ok":true}`, `{"ok":true,"a":{"b":1}}`} {
		v := decodeUseNumber(t, in)
		got, err := NewRouter(NewTopdownBackend()).Eval(context.Background(), EvalRequest{Set: set, AttestorType: "x", PredicateType: "p", Input: NewMapInput(v, nil)})
		if err == nil {
			err = got.Err("x")
		}
		want := evaluateRegoInput(context.Background(), v, set.Policies, "x", "p")
		if want == nil {
			want = refuseUndefinedDenyReads(context.Background(), set.Policies, v, "p")
		}
		if (err == nil) != (want == nil) || (err != nil && err.Error() != want.Error()) {
			t.Errorf("%s: adapter %v, evaluator %v", in, err, want)
		}
	}
}

func decodeUseNumber(t *testing.T, js string) any {
	t.Helper()
	d := json.NewDecoder(strings.NewReader(js))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func emptyReq() EvalRequest {
	return EvalRequest{Input: NewMapInput(map[string]any{}, nil)}
}

// Every check that must hold for every backend runs in the Router, so a
// backend that simply admits cannot skip it.
func TestRouterAppliesSharedChecksToABackendThatAlwaysAdmits(t *testing.T) {
	admitAll := &fakeBackend{name: "liar", supports: true, res: EvalResult{}}
	// The deny reads input.nope.x, which the evidence lacks: the probe must
	// refuse an admit (#9820), whatever the backend said.
	src := "package p\ndeny[m] {\n\tinput.nope.x == 1\n\tm := \"bad\"\n}\n"
	req := EvalRequest{
		Set:           NewPolicySet([]RegoPolicy{{Name: "p.rego", Module: []byte(src)}}),
		PredicateType: "p",
		Input:         NewMapInput(decodeUseNumber(t, `{"ok":true}`), nil),
	}
	res, err := NewRouter(admitAll).Eval(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "#9820") {
		t.Fatalf("an admit the probe must refuse was returned: res=%+v err=%v", res, err)
	}

	t.Run("trace observer", func(t *testing.T) {
		withHardening(t, HardeningOptions{EnforceRegoTraceUndefined: true})
		if _, err := NewRouter(admitAll).Eval(context.Background(), req); err == nil {
			t.Fatal("trace observer skipped")
		}
	})

	t.Run("ended context is a refusal, not an admit", func(t *testing.T) {
		ok := req
		ok.Set = NewPolicySet(nil)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := NewRouter(admitAll).Eval(ctx, ok)
		var ref ErrRegoEvaluationRefused
		if !errors.As(err, &ref) {
			t.Fatalf("want a typed refusal, got %v", err)
		}
	})

	t.Run("duplicate package hardening", func(t *testing.T) {
		withHardening(t, HardeningOptions{RejectDuplicateRegoPackage: true})
		a := "package p\ndeny[m] { false; m := \"x\" }\n"
		dup := req
		dup.Set = NewPolicySet([]RegoPolicy{{Name: "a", Module: []byte(a)}, {Name: "b", Module: []byte(a)}})
		before := admitAll.calls
		_, err := NewRouter(admitAll).Eval(context.Background(), dup)
		if err == nil || !strings.Contains(err.Error(), "#6266") || admitAll.calls != before {
			t.Fatalf("duplicate package reached the backend or was admitted: err=%v calls=%d", err, admitAll.calls)
		}
	})

	t.Run("a denial is the backend's", func(t *testing.T) {
		den := &fakeBackend{name: "d", supports: true, res: EvalResult{Denied: true, Deny: []string{"no"}}}
		res, err := NewRouter(den).Eval(context.Background(), req)
		if err != nil || !res.Denied {
			t.Fatalf("res=%+v err=%v", res, err)
		}
	})
}
