// jade:ring local

package policy

import (
	"context"
	"strings"
	"testing"
)

// Every Hardening flag that changes rego evaluation, crossed with the compiled
// backend on and off, through Router.Eval only: the verdict and the error text
// must not depend on which backend answered. A flag a backend forgot would show
// here as a verdict that moves with the backend.
func TestHardeningFlagsTimesBackends(t *testing.T) {
	flags := map[string]HardeningOptions{
		"defaults":      {},
		"reject-dup":    {RejectDuplicateRegoPackage: true},
		"trace-observe": {EnforceRegoTraceUndefined: true},
		"both":          {RejectDuplicateRegoPackage: true, EnforceRegoTraceUndefined: true},
		"comparable":    {EnforceRegoComparableTypes: true},
		"all":           {RejectDuplicateRegoPackage: true, EnforceRegoTraceUndefined: true, EnforceRegoComparableTypes: true},
	}
	two := func(a, b string) []RegoPolicy {
		return []RegoPolicy{{Name: "a.rego", Module: []byte(a)}, {Name: "b.rego", Module: []byte(b)}}
	}
	one := func(a string) []RegoPolicy { return []RegoPolicy{{Name: "a.rego", Module: []byte(a)}} }
	sets := map[string][]RegoPolicy{
		"same package twice": two("package p\n\ndeny[m] { input.a == 1; m := \"x\" }\n", "package p\n\ndeny[m] { input.b == 1; m := \"y\" }\n"),
		"two packages":       two("package p\n\ndeny[m] { input.a == 1; m := \"x\" }\n", "package q\n\ndeny[m] { input.b == 1; m := \"y\" }\n"),
		"missing field read": one("package p\n\ndeny[m] { input.nope.x == 1; m := \"bad\" }\n"),
		"negation":           one("package p\n\ndeny[m] { not input.opt; m := \"no opt\" }\n"),
		"object.get default": one("package p\n\ndeny[m] { object.get(input, \"x\", 0) > 1; m := \"big\" }\n"),
		"ordering":           one("package p\n\ndeny[m] { input.approvals < 2; m := \"few approvals\" }\n"),
		"iteration":          one("package p\n\ndeny[m] { r := input.rows[_]; r.k == 2; m := sprintf(\"k%v\", [r.k]) }\n"),
	}
	inputs := []string{`{}`, `{"a":1}`, `{"a":2,"b":1,"opt":true}`, `{"x":5}`, `{"rows":[{"k":1},{"k":2}]}`, `{"rows":[]}`, `{"approvals":"1"}`, `{"approvals":1}`}
	// Pinned verdicts (substrings of "admit", "deny" or "refuse: <error>") so the
	// matrix cannot pass by two engines agreeing on the wrong answer, or by every
	// case admitting.
	pins := map[string]string{
		"defaults/same package twice/{\"a\":1}":                  "deny",
		"reject-dup/same package twice/{\"a\":1}":                "refuse: duplicate rego package name",
		"both/same package twice/{}":                             "refuse: duplicate rego package name",
		"trace-observe/same package twice/{\"a\":1}":             "deny",
		"defaults/two packages/{\"a\":2,\"b\":1,\"opt\":true}":   "deny",
		"reject-dup/two packages/{\"a\":2,\"b\":1,\"opt\":true}": "deny",
		"defaults/missing field read/{\"a\":1}":                  "refuse: rego ",
		"trace-observe/missing field read/{\"a\":1}":             "refuse: rego ",
		"defaults/negation/{}":                                   "deny",
		"defaults/negation/{\"a\":1}":                            "deny",
		"defaults/negation/{\"a\":2,\"b\":1,\"opt\":true}":       "admit",
		"defaults/object.get default/{\"x\":5}":                  "deny",
		"defaults/object.get default/{}":                         "admit",
		"both/iteration/{\"rows\":[{\"k\":1},{\"k\":2}]}":        "deny",
		"defaults/ordering/{\"approvals\":\"1\"}":                "admit",
		"comparable/ordering/{\"approvals\":\"1\"}":              "refuse: rego ",
		"all/ordering/{\"approvals\":\"1\"}":                     "refuse: rego ",
		"comparable/ordering/{\"approvals\":1}":                  "deny",
		"defaults/iteration/{\"rows\":[]}":                       "admit",
	}
	pinned := map[string]bool{}
	topdown := NewRouter(NewTopdownBackend())
	compiled := NewRouter(NewCompiledBackend(8), NewTopdownBackend())
	compiledRan := 0
	for fname, fl := range flags {
		withHardening(t, fl)
		for sname, pols := range sets {
			set := NewPolicySet(pols)
			if NewCompiledBackend(1).Supports(set) {
				compiledRan++
			}
			for _, in := range inputs {
				req := EvalRequest{Set: set, AttestorType: "x", PredicateType: "p", Input: NewMapInput(regoGenDecode(t, in), nil)}
				tres, terr := topdown.Eval(context.Background(), req)
				cres, cerr := compiled.Eval(context.Background(), req)
				if mm := compareResults(tres, terr, cres, cerr); mm != "" {
					t.Errorf("%s / %s / %s: %s", fname, sname, in, mm)
				}
				key := fname + "/" + sname + "/" + in
				if want, ok := pins[key]; ok {
					pinned[key] = true
					if got := verdictString(tres, terr); !strings.Contains(got, want) {
						t.Errorf("%s: topdown %q, pinned %q", key, got, want)
					}
					if got := verdictString(cres, cerr); !strings.Contains(got, want) {
						t.Errorf("%s: compiled router %q, pinned %q", key, got, want)
					}
				}
			}
		}
	}
	for k := range pins {
		if !pinned[k] {
			t.Errorf("pin %q was never exercised", k)
		}
	}
	if compiledRan == 0 {
		t.Error("the compiled backend supported none of the sets: the matrix compares topdown with itself")
	}
}

func verdictString(res EvalResult, err error) string {
	switch {
	case err != nil:
		return "refuse: " + err.Error()
	case res.Denied:
		return "deny"
	case len(res.Missing) > 0:
		return "refuse: missing " + res.Missing[0]
	}
	return "admit"
}

type panicBackend struct{}

func (panicBackend) Name() string                                          { return "panics" }
func (panicBackend) Supports(PolicySet) bool                               { return true }
func (panicBackend) Eval(context.Context, EvalRequest) (EvalResult, error) { panic("boom") }

// A backend that panics is an evaluation error, never an admit.
func TestRouterTurnsABackendPanicIntoAnError(t *testing.T) {
	set := NewPolicySet([]RegoPolicy{{Name: "a.rego", Module: []byte("package p\n\ndeny[m] { false; m := \"x\" }\n")}})
	req := EvalRequest{Set: set, AttestorType: "x", PredicateType: "p", Input: NewMapInput(regoGenDecode(t, `{}`), nil)}
	res, err := NewRouter(panicBackend{}).Eval(context.Background(), req)
	if err == nil || !strings.Contains(err.Error(), "panicked") || res.Denied {
		t.Fatalf("a panicking backend: res=%+v err=%v", res, err)
	}
}

// Topdown keeps propagating its panics: recovering them is the compiled
// backend's seam only, so the default path is byte for byte what it was.
func TestTopdownPanicStillPropagates(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a panic inside topdown was swallowed by the router")
		}
	}()
	_, _ = evalWithChecks(context.Background(), topdownBackend{}, EvalRequest{})
}
