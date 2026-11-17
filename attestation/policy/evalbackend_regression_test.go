// jade:ring local

package policy

import (
	"context"
	"errors"
	"os"
	"testing"
)

// TestRegressionIndexPrunedBodyHidesBuiltinError: see
// regoc.TestInterpreterSeesErrorTopdownIndexHides. The backend must answer
// exactly as topdown does.
func TestRegressionIndexPrunedBodyHidesBuiltinError(t *testing.T) {
	src := "package gen.p\n\ndeny[msg] {\n\ty := object.get(input.o, \"k2\", \"0123\")\n\tx := input.t\n\tmsg := \"m\"\n}\n"
	set := NewPolicySet([]RegoPolicy{{Name: "gen.rego", Module: []byte(src)}})
	in := regoGenDecode(t, `{"o":null}`)
	td, cb := sharedBackend{NewTopdownBackend()}, sharedBackend{NewCompiledBackend(4)}
	req := EvalRequest{Set: set, AttestorType: "x", PredicateType: "p", Input: NewMapInput(in, nil)}
	tres, terr := td.Eval(context.Background(), req)
	if terr != nil && cb.Supports(set) {
		// whichever way topdown answers, so must the router with compiled first
		cres, cerr := NewRouter(cb, td).Eval(context.Background(), req)
		if m := compareResults(tres, terr, cres, cerr); m != "" {
			t.Fatalf("router(compiled, topdown) differs from topdown: %s", m)
		}
		return
	}
	cres, cerr := NewRouter(cb, td).Eval(context.Background(), req)
	if m := compareResults(tres, terr, cres, cerr); m != "" {
		t.Fatalf("router(compiled, topdown) differs from topdown: %s", m)
	}
}

// A PolicySet whose Digest field lies must not be served another set's
// compiled program.
func TestCompiledCacheIgnoresCallerDigest(t *testing.T) {
	cb := NewCompiledBackend(4)
	deny := func(msg string) PolicySet {
		return NewPolicySet([]RegoPolicy{{Name: "a.rego", Module: []byte("package p\n\ndeny[msg] {\n\tinput.x == 1\n\tmsg := \"" + msg + "\"\n}\n")}})
	}
	a, b := deny("A"), deny("B")
	b.Digest = a.Digest // forged
	in := NewMapInput(regoGenDecode(t, `{"x":1}`), nil)
	ra, err := cb.Eval(context.Background(), EvalRequest{Set: a, AttestorType: "x", PredicateType: "p", Input: in})
	if err != nil {
		t.Fatal(err)
	}
	rb, err := cb.Eval(context.Background(), EvalRequest{Set: b, AttestorType: "x", PredicateType: "p", Input: in})
	if err != nil {
		t.Fatal(err)
	}
	if len(ra.Deny) != 1 || ra.Deny[0] != "A" || len(rb.Deny) != 1 || rb.Deny[0] != "B" {
		t.Fatalf("got %v and %v, want [A] and [B]", ra.Deny, rb.Deny)
	}
}

// Adobe's push.rego through both backends, strict probe included.
func TestAdobePushThroughBackends(t *testing.T) {
	src, err := os.ReadFile("regoc/testdata/push.rego")
	if err != nil {
		t.Fatal(err)
	}
	set := NewPolicySet([]RegoPolicy{{Name: "push.rego", Module: src}})
	cb := NewCompiledBackend(4)
	if !cb.Supports(set) {
		t.Fatal("compiled backend must support Adobe's push.rego")
	}
	repo := "registry.example.com/team/app"
	cases := []string{
		`{"attestation":{"registrydigests":[{"reference":"` + repo + `:v1","digest":{"sha256":"abc123abc123ffff"}}]},"steps":{"build":{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":"Successfully built abc123abc123\n","trace":[1,2,3]}}}}`,
		`{"attestation":{"registrydigests":[{"reference":"` + repo + `:v1","digest":{"sha256":"ffffffffffff"}}]},"steps":{"build":{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":"Successfully built abc123abc123\n"}}}}`,
		`{"attestation":{"registrydigests":[]},"steps":{}}`,
		`{"steps":{}}`,
		`{"attestation":[1],"steps":{}}`,
		`{"attestation":{"registrydigests":[{"reference":"` + repo + `@sha256:00","digest":{"sha256":"abc123abc123"}}]},"steps":{"build":{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":null}}}}`,
	}
	for i, in := range cases {
		req := EvalRequest{Set: set, AttestorType: "oci", PredicateType: "https://example.com/oci", Input: NewMapInput(regoGenDecode(t, in), nil)}
		tres, terr := NewRouter(NewTopdownBackend()).Eval(context.Background(), req)
		cres, cerr := NewRouter(cb, NewTopdownBackend()).Eval(context.Background(), req)
		if m := compareResults(tres, terr, cres, cerr); m != "" {
			t.Errorf("case %d: %s", i, m)
		}
	}
}

// Adobe-shaped, well-typed evidence must be answered by the compiled backend
// itself: fallback rate 0 (orchestrator, 2026-11-13). Wrong-typed evidence is
// allowed to fall back; it is not in this list.
func TestAdobeShapeNeverFallsBack(t *testing.T) {
	src, err := os.ReadFile("regoc/testdata/push.rego")
	if err != nil {
		t.Fatal(err)
	}
	set := NewPolicySet([]RegoPolicy{{Name: "push.rego", Module: src}})
	cb := NewCompiledBackend(4)
	repo := "registry.example.com/team/app"
	step := func(stdout string) string {
		return `{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":"` + stdout + `","trace":[{"a":1}]}}`
	}
	dig := func(ref, sha string) string {
		return `{"registrydigests":[{"reference":"` + ref + `","digest":{"sha256":"` + sha + `"}}]}`
	}
	for i, in := range []string{
		`{"attestation":` + dig(repo+":v1", "abc123abc123ff") + `,"steps":{"build":` + step("Successfully built abc123abc123") + `}}`,
		`{"attestation":` + dig(repo+":v1", "ffffffffffff") + `,"steps":{"build":` + step("Successfully built abc123abc123") + `}}`,
		`{"attestation":` + dig("evil.io/x:v1", "abc123abc123") + `,"steps":{"build":` + step("Successfully built abc123abc123") + `}}`,
		`{"attestation":` + dig(repo+":v1", "abc") + `,"steps":{"build":` + step("no image line") + `}}`,
		`{"attestation":{"registrydigests":[]},"steps":{}}`,
		`{"attestation":` + dig(repo+":v1", "abc") + `,"steps":{}}`,
	} {
		_, err := cb.Eval(context.Background(), EvalRequest{Set: set, AttestorType: "oci", PredicateType: "p", Input: NewMapInput(regoGenDecode(t, in), nil)})
		if errors.Is(err, ErrUnsupportedAtRuntime) {
			t.Errorf("case %d fell back to topdown: %v", i, err)
		}
	}
}
