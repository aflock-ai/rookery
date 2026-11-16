// jade:ring local

package regoc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/evidenceindex"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/open-policy-agent/opa/storage/inmem"
)

func decode(t testing.TB, js string) any {
	t.Helper()
	d := json.NewDecoder(bytes.NewReader([]byte(js)))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		t.Fatalf("bad input json: %v", err)
	}
	return v
}

// topdownRef mirrors evaluateRegoInput (rego.go): same options, same query
// shape, same unsafe set. It returns the per-entrypoint values rego.Eval gives.
func topdownRef(ctx context.Context, mods []Module, eps []Entrypoint, input any, pt string) ([]any, error) {
	return topdownRefStrict(ctx, mods, eps, input, pt, true)
}

// topdownRefStrict is topdownRef with StrictBuiltinErrors chosen by the caller.
func topdownRefStrict(ctx context.Context, mods []Module, eps []Entrypoint, input any, pt string, strict bool) ([]any, error) {
	var q strings.Builder
	opts := []func(*rego.Rego){
		rego.Input(input),
		rego.Store(inmem.NewFromObject(map[string]any{"rookery": map[string]any{"predicateType": pt}})),
		rego.Capabilities(topdownCaps()),
		rego.StrictBuiltinErrors(strict),
	}
	for _, m := range mods {
		pm, err := ast.ParseModule(m.Name, m.Source)
		if err != nil {
			return nil, err
		}
		opts = append(opts, rego.ParsedModule(pm))
	}
	for _, e := range eps {
		fmt.Fprintf(&q, "data.%s.%s\n", e.Package, e.Rule)
	}
	opts = append(opts, rego.UnsafeBuiltins(map[string]struct{}{
		"http.send": {}, "opa.runtime": {}, "net.lookup_ip_addr": {}, "net.cidr_contains": {},
		"net.cidr_intersects": {}, "net.cidr_merge": {}, "net.cidr_expand": {},
	}), rego.Query(q.String()))
	rs, err := rego.New(opts...).Eval(ctx)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, ErrUndefinedEntrypoint{Entrypoint: eps[0]}
	}
	var out []any
	for _, e := range rs[0].Expressions {
		out = append(out, e.Value)
	}
	return out, nil
}

func topdownCaps() *ast.Capabilities {
	c := ast.CapabilitiesForThisVersion()
	keep := c.Builtins[:0:0]
	for _, b := range c.Builtins {
		switch b.Name {
		case "http.send", "opa.runtime", "net.lookup_ip_addr":
		default:
			keep = append(keep, b)
		}
	}
	c.Builtins = keep
	return c
}

type parityCase struct {
	name  string
	mods  []Module
	eps   []Entrypoint
	input string
}

// checkParity compiles once and compares compiled vs topdown on one input:
// both error or both not, equal error text, equal values.
func checkParity(t *testing.T, prog *Program, c parityCase) {
	t.Helper()
	in := decode(t, c.input)
	want, werr := topdownRef(context.Background(), c.mods, c.eps, in, "https://example.com/pt")
	got, gerr := prog.Eval(context.Background(), MapInput(in), Options{PredicateType: "https://example.com/pt", Strict: true})
	switch {
	case werr != nil && gerr != nil:
		if werr.Error() != gerr.Error() && !bothConflict(werr, gerr) {
			if _, isUndef := werr.(ErrUndefinedEntrypoint); !isUndef {
				t.Errorf("%s: error text differs\n topdown: %v\n compiled: %v", c.name, werr, gerr)
			}
		}
	case werr != nil || gerr != nil:
		t.Errorf("%s: topdown err=%v compiled err=%v (values: %v / %v)", c.name, werr, gerr, want, got.Values)
	default:
		if !reflect.DeepEqual(want, got.Values) {
			t.Errorf("%s: values differ\n topdown:  %#v\n compiled: %#v", c.name, want, got.Values)
		}
	}
	checkTapeParity(t, prog, c, got, gerr)
}

// checkTapeParity evaluates the same input as bytes on an evidence tape, whole
// and chunked at two elements (so every array walk goes through the chunked
// path), and requires exactly the answer MapInput gave: the same values or the
// same error. Input that is not a tape's input (the build refuses it) is skipped.
func checkTapeParity(t *testing.T, prog *Program, c parityCase, want Result, werr error) {
	t.Helper()
	for _, o := range []evidenceindex.Options{{}, {ChunkMinElems: 2}} {
		tape, err := evidenceindex.BuildWith([]byte(c.input), o)
		if err != nil {
			return
		}
		got, gerr := prog.Eval(context.Background(), TapeInput(tape), Options{PredicateType: "https://example.com/pt", Strict: true})
		switch {
		case (werr == nil) != (gerr == nil):
			t.Errorf("%s (tape chunk=%d): MapInput err=%v tape err=%v", c.name, o.ChunkMinElems, werr, gerr)
		case werr != nil:
			if werr.Error() != gerr.Error() {
				t.Errorf("%s (tape chunk=%d): error text differs\n map:  %v\n tape: %v", c.name, o.ChunkMinElems, werr, gerr)
			}
		case !reflect.DeepEqual(want.Values, got.Values):
			t.Errorf("%s (tape chunk=%d): values differ\n map:  %#v\n tape: %#v", c.name, o.ChunkMinElems, want.Values, got.Values)
		}
	}
}

func mustCompile(t *testing.T, mods []Module, eps []Entrypoint) *Program {
	t.Helper()
	p, err := Compile(context.Background(), mods, eps, nil)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if !p.Supports() {
		t.Fatalf("unsupported: %s", p.Why())
	}
	return p
}

func readTestdata(t *testing.T, name string) string {
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

const pushPkg = "adobe.sekhmetws.push"

func TestAdobePushParity(t *testing.T) {
	mods := []Module{{Name: "push.rego", Source: readTestdata(t, "push.rego")}}
	eps := []Entrypoint{{Package: pushPkg, Rule: "deny"}}
	prog := mustCompile(t, mods, eps)
	repo := "registry.example.com/team/app"
	build := func(stdout string) string {
		return fmt.Sprintf(`{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":%q,"trace":[{"a":1},{"b":2}]}}`, stdout)
	}
	push := func(ref, sha string) string {
		return fmt.Sprintf(`{"registrydigests":[{"reference":%q,"digest":{"sha256":%q}}]}`, ref, sha)
	}
	cases := map[string]string{
		"pass":            fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push(repo+":v1", "abc123abc123ffff"), build("x\nSuccessfully built abc123abc123\n")),
		"tamper":          fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push(repo+":v1", "ffffffffffff"), build("Successfully built abc123abc123")),
		"wrong repo":      fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push("evil.io/x:v1", "abc123abc123"), build("Successfully built abc123abc123")),
		"digest ref":      fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push(repo+"@sha256:00", "abc123abc123"), build("Successfully built abc123abc123")),
		"no build line":   fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push(repo+":v1", "abc"), build("nothing")),
		"empty stdout":    fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push(repo+":v1", "abc"), build("")),
		"no build step":   fmt.Sprintf(`{"attestation":%s,"steps":{}}`, push(repo+":v1", "abc")),
		"no digests":      `{"attestation":{"registrydigests":[]},"steps":{}}`,
		"no attestation":  `{"steps":{}}`,
		"empty input":     `{}`,
		"null stdout":     fmt.Sprintf(`{"attestation":%s,"steps":{"build":{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":null}}}}`, push(repo+":v1", "abc")),
		"numeric stdout":  fmt.Sprintf(`{"attestation":%s,"steps":{"build":{"https://aflock.ai/attestations/command-run/v0.2":{"stdout":42}}}}`, push(repo+":v1", "abc")),
		"array attest":    `{"attestation":[1,2],"steps":{}}`,
		"string attest":   `{"attestation":"x","steps":{}}`,
		"digests string":  `{"attestation":{"registrydigests":"zz"},"steps":{}}`,
		"digests objects": `{"attestation":{"registrydigests":{"a":{"reference":"q"}}},"steps":{}}`,
		"input array":     `[1]`,
		"input scalar":    `"s"`,
		"two ids":         fmt.Sprintf(`{"attestation":%s,"steps":{"build":%s}}`, push(repo+":v1", "aaaaaaaaaaaa"), build("Successfully built aaaaaaaaaaaa\nSuccessfully built bbbbbbbbbbbb")),
		"step is array":   fmt.Sprintf(`{"attestation":%s,"steps":{"build":[1]}}`, push(repo+":v1", "abc")),
	}
	for name, in := range cases {
		checkParity(t, prog, parityCase{name: name, mods: mods, eps: eps, input: in})
	}
}

// bothConflict: a conflict is a hard error whose text names the rule topdown
// happened to evaluate first. The verifier backend never reports the
// interpreter's conflict (it falls back to topdown, see mapErr), so only the
// class is compared.
func bothConflict(a, b error) bool {
	return strings.Contains(a.Error(), "eval_conflict_error") && strings.Contains(b.Error(), "eval_conflict_error")
}
