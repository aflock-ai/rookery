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
	"crypto/sha256"
	"errors"
	"fmt"
	"sort"

	"github.com/open-policy-agent/opa/ast"
)

// The evaluation backend seam (docs/design/planned/verifier-memory-architecture.md,
// "The evaluation backend seam"). A backend takes the deny query and the strict
// missing-field probe as one unit, so a backend that reads evidence lazily can
// answer both in one pass. topdown is the reference and the permanent
// fallback; nothing here changes a verdict.

// ErrUnsupportedAtRuntime is returned by a backend that met, mid-evaluation,
// something it cannot do after Supports said yes. The router treats it like
// Supports==false and lets the next backend answer. It is never a verdict.
var ErrUnsupportedAtRuntime = errors.New("rego backend: unsupported at runtime")

// PolicySet is one signed policy set: the modules plus a digest of exactly
// those bytes. Backends key compiled forms by Digest.
type PolicySet struct {
	Policies []RegoPolicy
	Digest   [sha256.Size]byte
}

// NewPolicySet digests policies the way the lint and probe caches do
// (lintSetKey: length-prefixed name and module bytes, in order).
func NewPolicySet(policies []RegoPolicy) PolicySet {
	return PolicySet{Policies: policies, Digest: lintSetKey(policies)}
}

// EvidenceInput is the Rego input document. Value is the generic JSON form
// topdown consumes. Parsed, when non-nil, is the same document already
// converted to OPA terms (#19083), shared by the deny pass and the probe.
// Backends that read evidence lazily will add their own optional accessor.
type EvidenceInput interface {
	Value() any
	Parsed() ast.Value
}

// MapInput wraps a decoded generic JSON input (json.Number numbers).
type MapInput struct {
	v      any
	parsed ast.Value
}

// NewMapInput wraps v, as buildRegoInput produces it. parsed may be nil.
func NewMapInput(v any, parsed ast.Value) *MapInput { return &MapInput{v: v, parsed: parsed} }

// Value returns the wrapped generic value.
func (m *MapInput) Value() any { return m.v }

// Parsed returns the pre-converted document, or nil.
func (m *MapInput) Parsed() ast.Value { return m.parsed }

// EvalRequest is one evaluation.
type EvalRequest struct {
	Set           PolicySet
	AttestorType  string // labels errors only
	PredicateType string // data.rookery.predicateType
	Input         EvidenceInput
}

// EvalResult is a backend's answer when it produced one. Denied means a deny
// rule fired (Deny may be empty: a non-empty deny whose elements all failed to
// serialize is still a denial). Missing is the strict probe's findings and is
// filled only when the deny query admitted, as today.
type EvalResult struct {
	Denied  bool
	Deny    []string
	Missing []string
}

// Err renders the result as the error evaluateRegoInput and
// refuseUndefinedReads return today; nil when admitted.
func (r EvalResult) Err(attestorType string) error {
	if r.Denied {
		return fmt.Errorf("rego policy evaluation failed for attestor type %s: %w", attestorType, ErrPolicyDenied{Reasons: r.Deny})
	}
	if len(r.Missing) == 0 {
		return nil
	}
	missing := append([]string(nil), r.Missing...)
	sort.Strings(missing)
	return fmt.Errorf("rego %s, which this attestation does not carry for the values the deny read, so the deny cannot fire and the policy admits by default; refusing (#9820). Read an optional field with object.get and a default, or test for its absence with `not`", missing[0])
}

// EvalBackend evaluates one signed policy set over one input.
type EvalBackend interface {
	Name() string
	// Supports reports, statically and conservatively, whether this backend
	// can evaluate the set. false means "route to the next backend".
	Supports(set PolicySet) bool
	// Eval returns a result or a typed refusal/error exactly as today's
	// evaluator would. A refusal is final: the router never retries it.
	Eval(ctx context.Context, req EvalRequest) (EvalResult, error)
}

// regoBackends is the router every Rego evaluation goes through. Today it is
// topdown alone; other backends are added behind an explicit rollout switch.
var regoBackends = NewRouter(topdownBackend{})

// NewTopdownBackend returns today's evaluator behind the seam.
func NewTopdownBackend() EvalBackend { return topdownBackend{} }

// topdownBackend is today's behaviour: evaluateRegoInput, then (only on
// admit) the strict missing-field probe.
type topdownBackend struct{}

// Name implements EvalBackend.
func (topdownBackend) Name() string { return "topdown" }

// Supports implements EvalBackend: topdown takes everything.
func (topdownBackend) Supports(PolicySet) bool { return true }

// Eval implements EvalBackend.
func (topdownBackend) Eval(ctx context.Context, req EvalRequest) (EvalResult, error) {
	input := req.Input.Value()
	var parsed []ast.Value
	if p := req.Input.Parsed(); p != nil {
		parsed = []ast.Value{p}
	}
	if err := evaluateRegoInput(ctx, input, req.Set.Policies, req.AttestorType, req.PredicateType, parsed...); err != nil {
		var denied ErrPolicyDenied
		if errors.As(err, &denied) {
			return EvalResult{Denied: true, Deny: denied.Reasons}, nil
		}
		return EvalResult{}, err
	}
	// The missing-field check (probes, plus the trace observer when
	// EnforceRegoTraceUndefined is on) is topdown's own and returns its refusal
	// as the error it always has; Missing stays empty for this backend.
	var p0 ast.Value
	if len(parsed) > 0 {
		p0 = parsed[0]
	} else {
		v, cerr := ast.InterfaceToValue(input)
		if cerr != nil {
			return EvalResult{}, cerr
		}
		p0 = v
	}
	if err := refuseUndefinedReads(ctx, req.Set.Policies, input, req.PredicateType, p0); err != nil {
		return EvalResult{}, err
	}
	return EvalResult{}, nil
}

// Router picks the first backend whose Supports is true. A refusal or an error
// from the chosen backend is final. Supports==false and ErrUnsupportedAtRuntime
// fall through to the next backend; the last must be topdown.
type Router struct {
	backends []EvalBackend
}

// NewRouter builds a router over backends in preference order.
func NewRouter(backends ...EvalBackend) *Router { return &Router{backends: backends} }

// Eval routes one evaluation.
func (r *Router) Eval(ctx context.Context, req EvalRequest) (EvalResult, error) {
	for _, b := range r.backends {
		if !b.Supports(req.Set) {
			continue
		}
		res, err := b.Eval(ctx, req)
		if errors.Is(err, ErrUnsupportedAtRuntime) {
			continue
		}
		return res, err
	}
	return EvalResult{}, fmt.Errorf("rego: no evaluation backend supports this policy set")
}

// Shadow runs Primary and, only when the primary has answered and the context
// is live, runs Shadow over the same request and reports any difference. It
// always returns the primary's answer: shadow mode never changes a verdict,
// and nothing the shadow backend does (error, refusal) reaches the caller.
type Shadow struct {
	Primary, Shadow EvalBackend
	// Observe is called for each comparison that ran.
	Observe func(ShadowReport)
}

// ShadowReport is one primary/shadow comparison.
type ShadowReport struct {
	Primary, Shadow string
	Mismatch        string // empty: agree
}

// Name implements EvalBackend.
func (s *Shadow) Name() string { return s.Primary.Name() + "+shadow:" + s.Shadow.Name() }

// Supports implements EvalBackend.
func (s *Shadow) Supports(set PolicySet) bool { return s.Primary.Supports(set) }

// Eval implements EvalBackend.
func (s *Shadow) Eval(ctx context.Context, req EvalRequest) (EvalResult, error) {
	res, err := s.Primary.Eval(ctx, req)
	if s.Observe == nil || ctx.Err() != nil || !s.Shadow.Supports(req.Set) {
		return res, err
	}
	sres, serr := s.Shadow.Eval(ctx, req)
	if errors.Is(serr, ErrUnsupportedAtRuntime) {
		return res, err
	}
	s.Observe(ShadowReport{Primary: s.Primary.Name(), Shadow: s.Shadow.Name(), Mismatch: compareResults(res, err, sres, serr)})
	return res, err
}

func compareResults(a EvalResult, aerr error, b EvalResult, berr error) string {
	if aerr != nil || berr != nil {
		return compareErrors(aerr, berr)
	}
	if a.Denied != b.Denied || !sameStrings(a.Deny, b.Deny) {
		return fmt.Sprintf("deny differs: %v %q vs %v %q", a.Denied, a.Deny, b.Denied, b.Deny)
	}
	am, bm := append([]string(nil), a.Missing...), append([]string(nil), b.Missing...)
	sort.Strings(am)
	sort.Strings(bm)
	if !sameStrings(am, bm) {
		return fmt.Sprintf("missing-field findings differ: %q vs %q", am, bm)
	}
	return ""
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// compareErrors compares two evaluations of which at least one failed.
func compareErrors(aerr, berr error) string {
	if aerr == nil || berr == nil {
		return fmt.Sprintf("error presence differs: %v vs %v", aerr, berr)
	}
	var ra, rb ErrRegoEvaluationRefused
	isA, isB := errors.As(aerr, &ra), errors.As(berr, &rb)
	switch {
	case isA && isB && ra.Code == rb.Code:
		return ""
	case isA || isB:
		return fmt.Sprintf("refusal differs: %v vs %v", aerr, berr)
	case aerr.Error() != berr.Error():
		return fmt.Sprintf("error text differs: %q vs %q", aerr, berr)
	}
	return ""
}
