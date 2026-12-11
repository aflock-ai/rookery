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
	"reflect"
	"sort"

	"github.com/aflock-ai/rookery/attestation/internal/phasetrace"
	"github.com/aflock-ai/rookery/attestation/policy/regoc"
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
	// Node is the lazy view the compiled backend walks. MapInput adapts the
	// same decoded value; an evidence tape implements it without building Value.
	Node() regoc.Node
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

// Node returns the lazy view of the same value.
func (m *MapInput) Node() regoc.Node { return regoc.MapInput(m.v) }

// EvalRequest is one evaluation.
type EvalRequest struct {
	Set           PolicySet
	AttestorType  string // labels errors only
	PredicateType string // data.rookery.predicateType
	Input         EvidenceInput
}

// EvalResult is a backend's answer when it produced one. Denied means a deny
// rule fired (Deny may be empty: a non-empty deny whose elements all failed to
// serialize is still a denial). Missing is for a backend that reports missing-field findings itself.
// The Router's own probe (sharedAdmitChecks) returns its refusal as an error
// and leaves Missing empty; no backend need fill it.
type EvalResult struct {
	Denied  bool
	Deny    []string
	Denials []Denial
	Missing []string
}

// Err renders the result as the error evaluateRegoInput and
// refuseUndefinedReads return today; nil when admitted.
func (r EvalResult) Err(attestorType string) error {
	if r.Denied {
		return fmt.Errorf("rego policy evaluation failed for attestor type %s: %w", attestorType, ErrPolicyDenied{Reasons: r.Deny, Denials: r.Denials, AttestorType: attestorType})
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

// topdownBackend is today's deny evaluation (evaluateRegoInput). The checks
// that must hold for every backend run in Router.Eval, not here.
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
			return EvalResult{Denied: true, Deny: denied.Reasons, Denials: denied.Denials}, nil
		}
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

// Eval routes one evaluation and applies the checks every backend is subject
// to, once, around the chosen backend (a backend returns its deny answer and
// cannot skip them):
//
//   - before: the duplicate-package hardening (#6266), when enabled;
//   - after an admit: the missing-field probe plus the EnforceRegoTraceUndefined
//     observer (refuseUndefinedReads, #9820), the EnforceRegoComparableTypes
//     check (refuseMistypedIfEnforced), and the deadline/memory refusal for an
//     evaluation whose context ended (regoRefusalCode).
//
// A denial is returned as the backend produced it. A backend that reports
// Missing itself is also refused through EvalResult.Err.
func (r *Router) Eval(ctx context.Context, req EvalRequest) (EvalResult, error) {
	res, _, err := r.EvalTraced(ctx, req)
	return res, err
}

// RouteTrace says which backend answered one evaluation and which declined it
// first (Supports false, or ErrUnsupportedAtRuntime with its reason). It is for
// the debug output that proves which path ran.
type RouteTrace struct {
	Backend  string
	Declined []string
}

// EvalTraced is Eval plus the route taken.
func (r *Router) EvalTraced(ctx context.Context, req EvalRequest) (EvalResult, RouteTrace, error) {
	end := phasetrace.Span("rego eval", req.AttestorType)
	res, tr, err := r.evalTraced(ctx, req)
	end(tr.Backend)
	return res, tr, err
}

// evalTraced is EvalTraced without its phase span.
func (r *Router) evalTraced(ctx context.Context, req EvalRequest) (EvalResult, RouteTrace, error) {
	var tr RouteTrace
	if err := rejectDuplicatePackages(req.Set.Policies); err != nil {
		return EvalResult{}, tr, err
	}
	for _, b := range r.backends {
		if !b.Supports(req.Set) {
			tr.Declined = append(tr.Declined, b.Name()+": unsupported policy set")
			continue
		}
		res, err := evalWithChecks(ctx, b, req)
		if errors.Is(err, ErrUnsupportedAtRuntime) {
			tr.Declined = append(tr.Declined, b.Name()+": "+err.Error())
			continue
		}
		tr.Backend = b.Name()
		return res, tr, err
	}
	return EvalResult{}, tr, fmt.Errorf("rego: no evaluation backend supports this policy set")
}

// AdmitProber is optionally implemented by a backend that can run the
// missing-field probe over the input it already reads, without the AST topdown
// builds for it. Probe returns what refuseUndefinedDenyReads returns. The
// Router still decides to run the probe and the trace observer; a backend only
// chooses how the probe is computed.
type AdmitProber interface {
	Probe(ctx context.Context, req EvalRequest) error
}

// EvalChecked runs one backend and the Router's shared checks over its answer,
// without routing: ErrUnsupportedAtRuntime comes back as is. It is for
// differential harnesses that count what the compiled backend declined; the
// product path is Router.Eval.
func EvalChecked(ctx context.Context, b EvalBackend, req EvalRequest) (EvalResult, error) {
	if err := rejectDuplicatePackages(req.Set.Policies); err != nil {
		return EvalResult{}, err
	}
	return evalWithChecks(ctx, b, req)
}

// evalWithChecks runs one backend and the checks that follow its answer. A
// backend's error, denial or own Missing findings are final; an admit goes
// through sharedAdmitChecks.
func evalWithChecks(ctx context.Context, b EvalBackend, req EvalRequest) (res EvalResult, err error) {
	// A backend other than topdown that panics must never read as an admit: it
	// is an evaluation error, which the caller refuses on. Topdown, the path
	// every evaluation took before this seam, keeps propagating its panics, so
	// the default behaviour is unchanged.
	if _, isTopdown := b.(topdownBackend); !isTopdown {
		defer func() {
			if r := recover(); r != nil {
				res, err = EvalResult{}, fmt.Errorf("rego: evaluation backend %s panicked: %v; refusing", b.Name(), r)
			}
		}()
	}
	res, err = b.Eval(ctx, req)
	if err != nil || res.Denied || len(res.Missing) > 0 {
		return res, err
	}
	return EvalResult{}, sharedAdmitChecks(ctx, req, b)
}

// sharedAdmitChecks is what an admit must still pass, whichever backend
// produced it: the probe (the backend's own if it offers one, else topdown's)
// the EnforceRegoTraceUndefined observer and the EnforceRegoComparableTypes check.
func sharedAdmitChecks(ctx context.Context, req EvalRequest, b EvalBackend) error {
	if err := missingFieldChecks(ctx, req, b); err != nil {
		return err
	}
	// EnforceRegoComparableTypes (regotypes.go): off by default; on, it builds the
	// OPA terms of the input it needs.
	if !Hardening().EnforceRegoComparableTypes {
		return nil
	}
	parsed, err := parsedOrConvert(req)
	if err != nil {
		return err
	}
	return refuseMistypedIfEnforced(ctx, req.Set.Policies, req.Input.Value(), req.PredicateType, parsed)
}

// missingFieldChecks is the #9820 probe (the backend's own if it offers one,
// else topdown's) and the EnforceRegoTraceUndefined observer.
func missingFieldChecks(ctx context.Context, req EvalRequest, b EvalBackend) error {
	if p, ok := b.(AdmitProber); ok {
		return refuseUndefinedWithProbe(ctx, req.Set.Policies, req.Input.Value, req.PredicateType, p.Probe(ctx, req))
	}
	parsed, err := parsedOrConvert(req)
	if err != nil {
		return err
	}
	return refuseUndefinedReads(ctx, req.Set.Policies, req.Input.Value(), req.PredicateType, parsed)
}

// topdownProbe is refuseUndefinedDenyReads over the request's input.
func topdownProbe(ctx context.Context, req EvalRequest) error {
	parsed, err := parsedOrConvert(req)
	if err != nil {
		return err
	}
	return refuseUndefinedDenyReads(ctx, req.Set.Policies, req.Input.Value(), req.PredicateType, parsed)
}

func parsedOrConvert(req EvalRequest) (ast.Value, error) {
	if p := req.Input.Parsed(); p != nil {
		return p, nil
	}
	return ast.InterfaceToValue(req.Input.Value())
}

// rejectDuplicatePackages is the #6266 hardening for every backend. Off by
// default. A module that does not parse is left for the backend to report.
func rejectDuplicatePackages(policies []RegoPolicy) error {
	if !Hardening().RejectDuplicateRegoPackage {
		return nil
	}
	seen := map[string]struct{}{}
	for _, policy := range policies {
		m, err := ast.ParseModule(policy.Name, string(policy.Module))
		if err != nil || m.Package == nil {
			continue
		}
		path := m.Package.Path.String()
		if _, dup := seen[path]; dup {
			return fmt.Errorf("duplicate rego package name %v across modules; OPA merges same-package rules which can shadow each other — give each module a distinct package (#6266)", m.Package.Path)
		}
		seen[path] = struct{}{}
	}
	return nil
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
	if !reflect.DeepEqual(a.Denials, b.Denials) {
		return fmt.Sprintf("denials differ: %+v vs %+v", a.Denials, b.Denials)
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
