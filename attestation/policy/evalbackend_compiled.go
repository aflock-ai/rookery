// Copyright 2026 The Aflock Authors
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

package policy

import (
	"context"
	"fmt"
	"strings"

	"github.com/aflock-ai/rookery/attestation/policy/regoc"
	"github.com/open-policy-agent/opa/ast"
)

// compiledPrograms is the deny program and the strict-probe program of one
// signed policy set. probe is nil when the set needs none.
type compiledPrograms struct {
	deny   *regoc.Program
	probe  *regoc.Program
	probes *strictProbes
	ok     bool // both compiled and the interpreter implements all of them
	whyNot string
}

// compiledBackend evaluates by interpreting OPA's plan IR (package regoc).
// It compiles once per signed policy digest, in a bounded LRU keyed by digest,
// OPA version and capabilities digest.
type compiledBackend struct {
	cache *regoc.Cache // deny and probe programs, two entries per signed set
}

// NewCompiledBackend returns the compiled-IR backend. maxSets bounds how many
// signed policy sets stay compiled.
func NewCompiledBackend(maxSets int) EvalBackend { return newCompiledBackend(maxSets) }

func newCompiledBackend(maxSets int) *compiledBackend {
	return &compiledBackend{cache: regoc.NewCache(maxSets * 2)}
}

// Name implements EvalBackend.
func (*compiledBackend) Name() string { return "compiled" }

func (b *compiledBackend) programs(ctx context.Context, set PolicySet) *compiledPrograms {
	caps := regoc.CapabilitiesDigest()
	build := func(ctx context.Context, probe bool) (*regoc.Program, error) {
		if probe {
			return b.buildProbe(ctx, set)
		}
		return b.buildDeny(ctx, set)
	}
	cp := &compiledPrograms{}
	// Key by the digest of the bytes in hand, never by a caller-supplied
	// Digest: a stale or forged one would hand another policy's compiled form
	// to this set (I3, bind to the bytes observed).
	digest := lintSetKey(set.Policies)
	dk := regoc.Key{PolicyDigest: digest, Caps: caps}
	pk := regoc.Key{PolicyDigest: digest, Caps: caps, Probe: true}
	deny, derr := b.cache.Get(ctx, dk, func(ctx context.Context) (*regoc.Program, error) { return build(ctx, false) })
	if derr != nil || !deny.Supports() {
		cp.whyNot = whyProgram(deny, derr)
		return cp
	}
	cp.deny = deny
	cp.probes = strictProbesCached(set.Policies)
	if cp.probes.err != nil {
		cp.whyNot = "probe build: " + cp.probes.err.Error()
		return cp
	}
	if cp.probes.query != "" {
		probe, perr := b.cache.Get(ctx, pk, func(ctx context.Context) (*regoc.Program, error) { return build(ctx, true) })
		if perr != nil || !probe.Supports() {
			cp.whyNot = "probe: " + whyProgram(probe, perr)
			return cp
		}
		cp.probe = probe
	}
	cp.ok = true
	return cp
}

func whyProgram(p *regoc.Program, err error) string {
	if err != nil {
		return err.Error()
	}
	return p.Why()
}

// denyEntrypoints is the packages of the modules, once each, in order: the
// query evaluateRegoInput builds (rego.go "denyPaths").
func denyEntrypoints(policies []RegoPolicy, rule string) ([]regoc.Entrypoint, bool) {
	var eps []regoc.Entrypoint
	seen := map[string]bool{}
	for _, p := range policies {
		mod, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil || mod == nil {
			return nil, false
		}
		pkg := strings.TrimPrefix(mod.Package.Path.String(), "data.")
		if seen[pkg] {
			// A second module in one package: topdown merges them (or the
			// hardening flag rejects the set). Leave both to topdown.
			return nil, false
		}
		seen[pkg] = true
		eps = append(eps, regoc.Entrypoint{Package: pkg, Rule: rule})
	}
	return eps, true
}

func (b *compiledBackend) buildDeny(ctx context.Context, set PolicySet) (*regoc.Program, error) {
	eps, ok := denyEntrypoints(set.Policies, "deny")
	if !ok || len(eps) == 0 {
		return nil, fmt.Errorf("%w: entrypoints", regoc.ErrUnsupported)
	}
	mods := make([]regoc.Module, len(set.Policies))
	for i, p := range set.Policies {
		mods[i] = regoc.Module{Name: p.Name, Source: string(p.Module)}
	}
	return regoc.Compile(ctx, mods, eps, nil)
}

func (b *compiledBackend) buildProbe(ctx context.Context, set PolicySet) (*regoc.Program, error) {
	probes := strictProbesCached(set.Policies)
	var eps []regoc.Entrypoint
	for _, line := range strings.Split(probes.query, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		pkg := strings.TrimSuffix(strings.TrimPrefix(line, "data."), "."+probes.rule)
		eps = append(eps, regoc.Entrypoint{Package: pkg, Rule: probes.rule})
	}
	mods := make([]regoc.Module, len(probes.modules))
	for i, m := range probes.modules {
		name := ""
		if i < len(set.Policies) {
			name = set.Policies[i].Name // probes.modules is built in policy order, skipping none that parsed
		}
		mods[i] = regoc.Module{Name: name, Parsed: m}
	}
	return regoc.Compile(ctx, mods, eps, nil)
}

// Supports implements EvalBackend. It is false when the set does not compile
// under restricted capabilities, shares a package between modules, or uses an
// IR statement or builtin the interpreter does not implement.
func (b *compiledBackend) Supports(set PolicySet) bool {
	return b.programs(context.Background(), set).ok
}

// Eval implements EvalBackend.
func (b *compiledBackend) Eval(ctx context.Context, req EvalRequest) (EvalResult, error) {
	cp := b.programs(ctx, req.Set)
	if !cp.ok {
		return EvalResult{}, fmt.Errorf("%w: %s", ErrUnsupportedAtRuntime, cp.whyNot)
	}
	for _, p := range req.Set.Policies {
		warnLegacyStepsShape(p.Name, string(p.Module))
	}
	node := req.Input.Node()
	res, err := cp.deny.Eval(ctx, node, regoc.Options{PredicateType: req.PredicateType, Strict: true})
	if err != nil {
		return EvalResult{}, b.mapErr(ctx, err, req, false)
	}
	out := EvalResult{}
	for _, v := range res.Values {
		switch v := v.(type) {
		case []interface{}:
			if len(v) > 0 {
				out.Denied = true
			}
			for _, reason := range v {
				if s, ok := reason.(string); ok {
					out.Deny = append(out.Deny, s)
				} else {
					out.Deny = append(out.Deny, fmt.Sprintf("%v", reason))
				}
			}
		default:
			// An object-valued deny iterates in map order in topdown; any
			// other shape is an ErrRegoInvalidData there. Not modelled.
			return EvalResult{}, fmt.Errorf("%w: deny value %T", ErrUnsupportedAtRuntime, v)
		}
	}
	// The missing-field check is not here: the Router runs it once for every
	// backend after an admit, through Probe below (evalbackend.go).
	return out, nil
}

// Probe is the missing-field check over the same Node the deny pass read, so
// the check never builds the AST the compiled path exists to avoid. The Router
// calls it instead of topdown's probe when the chosen backend offers it. It
// returns exactly what refuseUndefinedDenyReads returns: nil, the #9820
// refusal, or a typed evaluation refusal. An interpreter error or an
// unsupported program is not a verdict: the probe is replayed on topdown.
func (b *compiledBackend) Probe(ctx context.Context, req EvalRequest) error {
	cp := b.programs(ctx, req.Set)
	if !cp.ok {
		return topdownProbe(ctx, req)
	}
	missing, replay, err := probeProgram(ctx, cp, req)
	if err != nil {
		return err
	}
	if replay {
		return topdownProbe(ctx, req)
	}
	if te, ok := req.Input.(*tapeEvidence); ok {
		root := te.root()
		for _, s := range cp.probes.static {
			if !everyBindingResolvesRef(root, s.ref[1:]) {
				missing = append(missing, s.msg)
			}
		}
	} else {
		node := req.Input.Node()
		for _, s := range cp.probes.static {
			if !everyBindingResolvesNode(node, s.ref[1:]) {
				missing = append(missing, s.msg)
			}
		}
	}
	if len(missing) == 0 {
		if ctx.Err() != nil {
			return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: ctx.Err()}
		}
		return nil
	}
	return EvalResult{Missing: missing}.Err(req.AttestorType)
}

// probeProgram runs the compiled probe over the request's Node. replay is true
// when the interpreter could not answer (not a verdict: the caller replays the
// probe on topdown); err is a typed refusal when the evaluation was cancelled.
func probeProgram(ctx context.Context, cp *compiledPrograms, req EvalRequest) (missing []string, replay bool, err error) {
	if cp.probe == nil {
		return nil, false, nil
	}
	pres, err := cp.probe.Eval(ctx, req.Input.Node(), regoc.Options{PredicateType: req.PredicateType, Strict: true})
	if err != nil {
		if ctx.Err() != nil {
			return nil, false, ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: ctx.Err()}
		}
		return nil, true, nil
	}
	for _, v := range pres.Values {
		if set, ok := v.([]interface{}); ok {
			for _, m := range set {
				missing = append(missing, fmt.Sprint(m))
			}
		}
	}
	return missing, false, nil
}

// mapErr decides what an interpreter error means. Only cancellation is
// answered here (a refusal, exactly as topdown's path returns it). Every other
// error, builtin type errors and conflicts included, is handed to topdown by
// returning ErrUnsupportedAtRuntime.
//
// Why not report the interpreter's own strict-builtin error: topdown does not
// evaluate every rule body the plan does. Its rule index prunes a rule whose
// indexed input ref is undefined before any body expression runs, and complete
// rules exit early (trace: "Index data.p.deny (matched 0 rules, early exit)").
// A builtin error in a pruned body is never recorded by topdown, so an error
// the interpreter sees can be one topdown would not raise. Replaying the
// evaluation on topdown makes the error path exact by construction; the
// compiled answer is trusted only when no builtin error occurred. (The
// converse, topdown erroring where the plan does not, would be a mismatch the
// differential tests are built to find.)
func (b *compiledBackend) mapErr(ctx context.Context, err error, req EvalRequest, _ bool) error {
	if ctx.Err() != nil {
		return ErrRegoEvaluationRefused{Code: regoRefusalCode(ctx), cause: fmt.Errorf("rego policy evaluation for attestor type %s: %w", req.AttestorType, err)}
	}
	return fmt.Errorf("%w: %v", ErrUnsupportedAtRuntime, err)
}
