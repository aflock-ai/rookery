// jade:ring local

package policy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// kvDeployRego reads the build trace's view through attestationsFrom, so the
// cross-step context has to produce it: it denies when the run tag is "a".
const kvDeployRego = `package kv.deploy

deny[msg] {
	input.steps.build["` + lvV02 + `"].hydrated.cmd[_] == "a"
	msg := "deploy refused: the build ran a"
}
`

// kvVerify is Policy.Verify over one build collection holding the skeletons (the
// real gate, then the real cross-step context of the deploy step when deploy is
// set), with the companions the verify loaded.
func kvVerify(deploy bool, bodies map[string][]byte, skeletons ...*kvSkeleton) (bool, map[string]StepResult, error) {
	atts := make([]attestation.Attestor, 0, len(skeletons))
	for _, sk := range skeletons {
		atts = append(atts, sk)
	}
	return kvVerifyAtts(deploy, bodies, atts)
}

// kvVerifyAtts is kvVerify over any skeleton attestors.
func kvVerifyAtts(deploy bool, bodies map[string][]byte, skeletons []attestation.Attestor) (bool, map[string]StepResult, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, nil, err
	}
	verifier := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	keyID, err := verifier.KeyID()
	if err != nil {
		return false, nil, err
	}
	mk := func(name string, atts ...attestation.CollectionAttestation) source.CollectionVerificationResult {
		return source.CollectionVerificationResult{
			Verifiers: []cryptoutil.Verifier{verifier},
			CollectionEnvelope: source.CollectionEnvelope{
				Collection: attestation.Collection{Name: name, Attestations: atts},
				Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
			},
		}
	}
	build := mk("build")
	for _, sk := range skeletons {
		build.Collection.Attestations = append(build.Collection.Attestations, attestation.CollectionAttestation{Type: lvV03, Attestation: sk})
	}
	byStep := map[string][]source.CollectionVerificationResult{"build": {build}}
	steps := map[string]Step{"build": {Name: "build", Functionaries: []Functionary{{PublicKeyID: keyID}}, Attestations: []Attestation{{Type: lvV03}}}}
	if deploy {
		const deployType = "https://example.com/deploy/v1"
		byStep["deploy"] = []source.CollectionVerificationResult{mk("deploy",
			attestation.CollectionAttestation{Type: deployType, Attestation: attestation.NewRawAttestation(deployType, json.RawMessage(`{}`))})}
		steps["deploy"] = Step{Name: "deploy", Functionaries: []Functionary{{PublicKeyID: keyID}}, AttestationsFrom: []string{"build"},
			Attestations: []Attestation{{Type: deployType, RegoPolicies: []RegoPolicy{{Name: "deploy", Module: []byte(kvDeployRego)}}}}}
	}
	p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
	return p.Verify(context.Background(), WithVerifiedSource(&stepAwareVerifiedSource{byStep: byStep}), WithSubjectDigests([]string{"sha256:abc"}),
		WithTraceLookup(func(d string) ([]byte, bool) { b, ok := bodies[d]; return b, ok }))
}

// The deploy step reads the build trace through the context the gate fed, and
// that costs no hydration beyond the gate's own: the same verify without the
// deploy step hydrates exactly as often. The view the rego read is the build's
// (the deploy is refused for what the run tag says), not an empty or other one.
func TestDependentStepReadsTheGateViewWithoutHydratingAgain(t *testing.T) {
	withLazy(t, true)
	body, d := kvCompanion("a")
	bodies := map[string][]byte{d: body}

	kvHydrations.Store(0)
	pass, _, err := kvVerify(false, bodies, &kvSkeleton{Digest: d})
	require.NoError(t, err)
	require.True(t, pass)
	gateOnly := kvHydrations.Load()
	require.Positive(t, gateOnly, "the gate hydrates the skeleton")

	kvHydrations.Store(0)
	pass, results, err := kvVerify(true, bodies, &kvSkeleton{Digest: d})
	require.NoError(t, err)
	require.False(t, pass)
	t.Logf("hydrations: gate-only verify %d, verify with the dependent step %d", gateOnly, kvHydrations.Load())
	require.Equal(t, gateOnly, kvHydrations.Load(), "the dependent step's context hydrated again")
	require.Len(t, results["build"].Passed, 1)
	require.Contains(t, results["deploy"].Rejected[0].Reason.Error(), "the build ran a", "the rego read the build's view")
	require.NotEmpty(t, results["build"].Passed[0].traces.views, "the gate kept the view")
}

// A smoke test: six independent verifies at once, each building its own
// verifiedTraces, so it shares nothing between goroutines and proves only that
// the gate and the context agree on the result when run concurrently. Sharing is
// held by TestSharedKeptViewIsSafeAcrossConcurrentContextReads. CI does not run
// this package with -race (the shards set race=false for pull requests and the
// merge group); the -race runs quoted in the PR body were made on a worker.
func TestGateAndContextAreSafeUnderConcurrentVerifies(t *testing.T) {
	withLazy(t, true)
	body, d := kvCompanion("a")
	var wg sync.WaitGroup
	for range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results, err := kvVerify(true, map[string][]byte{d: body}, &kvSkeleton{Digest: d})
			// Two rejections, as main gives for this input with the switch off or on
			// and alone or concurrent: the rego denial, then the artifact stage
			// finding the step has no passed collection.
			rej := results["deploy"].Rejected
			if err != nil || len(rej) != 2 || !strings.Contains(rej[0].Reason.Error(), "the build ran a") ||
				!strings.Contains(rej[1].Reason.Error(), "no passed collections present") {
				t.Errorf("concurrent verify: err=%v rejected=%d", err, len(rej))
			}
		}()
	}
	wg.Wait()
}

// Two skeletons in one collection that name the same digest: both honest, they
// share one kept view and neither hydrates again; one honest and one that claims
// something the companion does not hold, in either order, the whole collection is
// refused and nothing is kept (the #20339 round-1 hole).
func TestTwoSkeletonsOfOneDigest(t *testing.T) {
	withLazy(t, true)
	body, d := kvCompanion("a")
	bodies := map[string][]byte{d: body}
	lookup := func(k string) ([]byte, bool) { b, ok := bodies[k]; return b, ok }

	t.Run("both honest: one view, no second hydration", func(t *testing.T) {
		s1, s2 := &kvSkeleton{Digest: d, Claim: "a"}, &kvSkeleton{Digest: d, Claim: "a"}
		_, vt, err := verifyTraces(kvCollection(s1, s2), lookup)
		require.NoError(t, err)
		require.Len(t, vt.views, 1)
		kvHydrations.Store(0)
		for _, s := range []*kvSkeleton{s1, s2} {
			ab, outcome := lazyViewedBody(attestation.CollectionAttestation{Type: lvV03, Attestation: s}, s, vt.lookup(), body, "id", "build", &lazyStats{})
			require.Equal(t, lazyOK, outcome)
			full, err := ab.bytes()
			require.NoError(t, err)
			require.Equal(t, kvViewOf(body), full)
		}
		require.Zero(t, kvHydrations.Load())
	})

	for _, order := range []string{"honest first", "forged first"} {
		t.Run(order, func(t *testing.T) {
			honest, forged := &kvSkeleton{Digest: d, Claim: "a"}, &kvSkeleton{Digest: d, Claim: "x"}
			sks := []*kvSkeleton{honest, forged}
			if order == "forged first" {
				sks = []*kvSkeleton{forged, honest}
			}
			_, vt, err := verifyTraces(kvCollection(sks...), lookup)
			require.ErrorIs(t, err, attestation.ErrTraceMismatch)
			require.Nil(t, vt.views)
			require.Nil(t, vt.companions)
			pass, results, err := kvVerify(true, bodies, sks...)
			require.NoError(t, err)
			require.False(t, pass)
			require.Empty(t, results["build"].Passed)
			require.ErrorIs(t, results["build"].Rejected[0].Reason, attestation.ErrTraceMismatch)
		})
	}
}

// What the guard in TestVerifiedTracesConstructedOnlyByTheGate does not reach:
// a conversion verifiedTraces(x); new(verifiedTraces); delete, clear or maps.*
// on its maps; an alias of a map field (m := vt.companions); indexing them from
// a method of another type that happens to be called lookup; an unkeyed
// PassedCollection literal; and a PassedCollection.traces that is written
// anywhere but at the gate's one site, by the name traceBodies.
//
// Known gaps, not proven by this test: it is a syntactic check, not dataflow, so
// it does not prove that traces only ever receives verifyTraces's output (a
// reassignment traceBodies = prior.traces inside gateOneContext, a type alias,
// reflect or unsafe, and a delete or clear inside a method of verifiedTraces
// are not detected). Also not detected: a var declaration alias
// (var m = vt.views), a map field passed, returned or stored in a struct
// literal or call argument, a parenthesised conversion, and everything inside
// methods of verifiedTraces (exempt wholesale).
func TestTracesFieldAndTypeAreTouchedOnlyAtTheGate(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	isMapField := func(e ast.Expr) bool {
		sel, ok := e.(*ast.SelectorExpr)
		return ok && (sel.Sel.Name == "companions" || sel.Sel.Name == "views")
	}
	sites := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, f, src, 0)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, isFn := decl.(*ast.FuncDecl)
			name, onVerified := "", false
			if isFn {
				name = fn.Name.Name
				if fn.Recv != nil && len(fn.Recv.List) == 1 {
					if id, ok := fn.Recv.List[0].Type.(*ast.Ident); ok && id.Name == "verifiedTraces" {
						onVerified = true
					}
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
						if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "maps" {
							for _, arg := range x.Args {
								if isMapField(arg) && !onVerified && name != "verifyTraces" && name != "keepTraceViews" {
									t.Errorf("%s: maps.%s on a verifiedTraces map in %q", fset.Position(x.Pos()), sel.Sel.Name, name)
								}
							}
						}
					}
					if id, ok := x.Fun.(*ast.Ident); ok {
						if id.Name == "verifiedTraces" {
							t.Errorf("%s: conversion to verifiedTraces in %q", fset.Position(x.Pos()), name)
						}
						if isNewVerified(id, x) && name != "verifyTraces" {
							t.Errorf("%s: new(verifiedTraces) in %q", fset.Position(x.Pos()), name)
						}
						if (id.Name == "delete" || id.Name == "clear") && len(x.Args) > 0 && isMapField(x.Args[0]) && !onVerified && name != "verifyTraces" {
							t.Errorf("%s: %s on a verifiedTraces map in %q", fset.Position(x.Pos()), id.Name, name)
						}
					}
				case *ast.IndexExpr:
					if isMapField(x.X) && !onVerified && name != "verifyTraces" && name != "keepTraceViews" {
						t.Errorf("%s: index of a verifiedTraces map in %q, which is not one of its methods", fset.Position(x.Pos()), name)
					}
				case *ast.CompositeLit:
					if id, ok := x.Type.(*ast.Ident); ok && id.Name == "PassedCollection" {
						for _, elt := range x.Elts {
							if _, keyed := elt.(*ast.KeyValueExpr); !keyed {
								t.Errorf("%s: unkeyed PassedCollection literal in %q", fset.Position(x.Pos()), name)
							}
						}
					}
				case *ast.KeyValueExpr:
					if id, ok := x.Key.(*ast.Ident); ok && id.Name == "traces" {
						sites++
						if val, ok := x.Value.(*ast.Ident); !ok || val.Name != "traceBodies" || name != "gateOneContext" {
							t.Errorf("%s: PassedCollection.traces set in %q: only gateOneContext may, from verifyTraces' result", fset.Position(x.Pos()), name)
						}
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "traces" {
							t.Errorf("%s: write to .traces in %q", fset.Position(x.Pos()), name)
						}
					}
					// An alias of a map field (m := vt.companions) lets a write
					// through it escape the index check above.
					for _, rhs := range x.Rhs {
						if isMapField(rhs) && !onVerified && name != "verifyTraces" && name != "keepTraceViews" {
							t.Errorf("%s: alias of a verifiedTraces map in %q", fset.Position(x.Pos()), name)
						}
					}
				}
				return true
			})
		}
	}
	require.Equal(t, 1, sites, "exactly one production site sets PassedCollection.traces")
}

// The cross-step context of a dependent step, over a collection with two
// skeletons: each reads its own kept view, neither hydrates again, and without
// the kept views both would.
func TestContextReadsEachSkeletonsKeptViewWithoutHydrating(t *testing.T) {
	withLazy(t, true)
	b1, d1 := kvCompanion("a")
	b2, d2 := kvCompanion("b")
	s1, s2 := &kvSkeleton{Digest: d1}, &kvSkeleton{Digest: d2}
	bodies := map[string][]byte{d1: b1, d2: b2}
	_, vt, err := verifyTraces(kvCollection(s1, s2), func(k string) ([]byte, bool) { b, ok := bodies[k]; return b, ok })
	require.NoError(t, err)
	for _, kept := range []bool{true, false} {
		traces := vt.lookup()
		if !kept {
			traces = verifiedTraces{companions: bodies}.lookup()
		}
		kvHydrations.Store(0)
		for _, c := range []struct {
			sk   *kvSkeleton
			body []byte
		}{{s1, b1}, {s2, b2}} {
			ab, outcome := lazyViewedBody(attestation.CollectionAttestation{Type: lvV03, Attestation: c.sk}, c.sk, traces, c.body, "id", "build", &lazyStats{})
			require.Equal(t, lazyOK, outcome)
			full, err := ab.bytes()
			require.NoError(t, err)
			require.Equal(t, kvViewOf(c.body), full, "each skeleton reads its own view")
		}
		if kept {
			require.Zero(t, kvHydrations.Load())
		} else {
			require.Positive(t, kvHydrations.Load(), "control: without kept views the context hydrates")
		}
	}
}

// Readers share one kept view and one companion map and append to what they get.
// Run under -race (jade remote test --race): an unclamped slice makes the
// appends write the shared backing array and the detector reports it.
func TestKeptViewIsSafeForConcurrentReaders(t *testing.T) {
	withLazy(t, true)
	body, d := kvCompanion("a")
	var spare []byte
	sk := &kvSkeleton{Digest: d, spare: &spare}
	_, vt, err := verifyTraces(kvCollection(sk), func(string) ([]byte, bool) { return body, true })
	require.NoError(t, err)
	require.Equal(t, "SENTINEL", string(spare), "fixture: the view was handed out with room behind it")
	want := kvViewOf(body)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			view, ok := vt.lookup()(traceViewKey(d))
			if !ok || !bytes.Equal(view, want) {
				t.Error("kept view missing or changed")
				return
			}
			_ = append(view, "XXXXXXXX"...)
			if members, ok := splitObject(view); ok {
				for _, m := range members {
					_ = append(m.raw, "XXXXXXXX"...)
				}
			}
		}()
	}
	wg.Wait()
	require.Equal(t, "SENTINEL", string(spare))
}

// One gate-built verifiedTraces read by many goroutines through the cross-step
// reader (lazyViewedBody) and the chain reader's lookup, each appending to what
// it is handed. With the clamps removed the appends write the shared backing
// array and -race reports it; with them in place the view is unchanged.
func TestSharedKeptViewIsSafeAcrossConcurrentContextReads(t *testing.T) {
	withLazy(t, true)
	saved := lazyViewThreshold
	lazyViewThreshold = 8
	defer func() { lazyViewThreshold = saved }()
	body, d := kvCompanion("a")
	var spare []byte
	sk := &kvSkeleton{Digest: d, Claim: "a", spare: &spare}
	_, vt, err := verifyTraces(kvCollection(sk), func(string) ([]byte, bool) { return body, true })
	require.NoError(t, err)
	require.Equal(t, "SENTINEL", string(spare), "fixture: the view was handed out with room behind it")
	want := kvViewOf(body)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ab, outcome := lazyViewedBody(attestation.CollectionAttestation{Type: lvV03, Attestation: sk}, sk, vt.lookup(), body, "id", "build", &lazyStats{})
			if outcome != lazyOK {
				t.Errorf("outcome %v", outcome)
				return
			}
			full, err := ab.bytes()
			if err != nil || !bytes.Equal(full, want) {
				t.Errorf("view differs: %v", err)
				return
			}
			_ = append(full, "XXXXXXXX"...)
			if view, ok := vt.lookup()(traceViewKey(d)); ok {
				_ = append(view, "XXXXXXXX"...)
			}
		}()
	}
	wg.Wait()
	require.Equal(t, "SENTINEL", string(spare))
}

// The cross-step reader keys a kept view by digest alone: a skeleton that names
// the same digest as a verified one is served that view, with no claim check of
// its own. The gate is the only barrier (it refuses such a skeleton, held by
// TestTwoSkeletonsOfOneDigest); this pins the reader's behaviour so a change to
// it is deliberate.
func TestCrossStepReaderServesTheKeptViewByDigestAlone(t *testing.T) {
	withLazy(t, true)
	body, d := kvCompanion("a")
	honest := &kvSkeleton{Digest: d, Claim: "a"}
	forged := &kvSkeleton{Digest: d, Claim: "x"}
	_, vt, err := verifyTraces(kvCollection(honest), func(string) ([]byte, bool) { return body, true })
	require.NoError(t, err)
	kvHydrations.Store(0)
	ab, outcome := lazyViewedBody(attestation.CollectionAttestation{Type: lvV03, Attestation: forged}, forged, vt.lookup(), body, "id", "build", &lazyStats{})
	require.Equal(t, lazyOK, outcome)
	full, err := ab.bytes()
	require.NoError(t, err)
	require.Equal(t, kvViewOf(body), full, "the reader serves the verified view to a skeleton it never checked")
	require.Zero(t, kvHydrations.Load(), "and does not hydrate the forged skeleton against the body")
}

// isNewVerified reports a call new(verifiedTraces).
func isNewVerified(fn *ast.Ident, call *ast.CallExpr) bool {
	if fn.Name != "new" || len(call.Args) != 1 {
		return false
	}
	arg, ok := call.Args[0].(*ast.Ident)
	return ok && arg.Name == "verifiedTraces"
}

// kvTypedHydrations counts HydrateTrace calls of kvTypedSkeleton.
var kvTypedHydrations atomic.Int64

// kvTypedSkeleton is the strict-path shape of commandrun's real hydrator: it
// hydrates to a typed attestor that is NOT an evidenceindex.Viewer, and offers no
// HydrateTraceView, so a gate that keeps views has nothing to keep.
type kvTypedSkeleton struct{ Digest string }

func (k *kvTypedSkeleton) Name() string                                   { return "kv-typed-skeleton" }
func (k *kvTypedSkeleton) Type() string                                   { return lvV03 }
func (k *kvTypedSkeleton) RunType() attestation.RunType                   { return "test" }
func (k *kvTypedSkeleton) Attest(_ *attestation.AttestationContext) error { return nil }
func (k *kvTypedSkeleton) Schema() *jsonschema.Schema                     { return nil }
func (k *kvTypedSkeleton) TraceDigest() string                            { return k.Digest }
func (k *kvTypedSkeleton) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"digest": k.Digest})
}

func (k *kvTypedSkeleton) HydrateTrace(body []byte) (attestation.Attestor, error) {
	kvTypedHydrations.Add(1)
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != k.Digest {
		return nil, attestation.ErrTraceMismatch
	}
	return &kvTypedView{doc: kvViewOf(body)}, nil
}

type kvTypedView struct{ doc []byte }

func (v *kvTypedView) Name() string                                   { return "kv-typed-view" }
func (v *kvTypedView) Type() string                                   { return lvV02 }
func (v *kvTypedView) RunType() attestation.RunType                   { return "test" }
func (v *kvTypedView) Attest(_ *attestation.AttestationContext) error { return nil }
func (v *kvTypedView) Schema() *jsonschema.Schema                     { return nil }
func (v *kvTypedView) MarshalJSON() ([]byte, error)                   { return v.doc, nil }

// With the page-fault switch off and a hydrator that returns typed structs (the
// real command-run decoder's strict shape), the gate keeps no view and the
// dependent step's context hydrates again, as it did before kept views existed:
// strict mode never reads or keeps a view. The fake hydrators elsewhere in this
// package return a Viewer even with the switch off, so this one is separate.
func TestStrictPathKeepsNoViewAndTheContextHydratesAgain(t *testing.T) {
	withLazy(t, false)
	body, d := kvCompanion("a")
	bodies := map[string][]byte{d: body}

	kvTypedHydrations.Store(0)
	pass, results, err := kvVerifyAtts(false, bodies, []attestation.Attestor{&kvTypedSkeleton{Digest: d}})
	require.NoError(t, err)
	require.True(t, pass)
	gateOnly := kvTypedHydrations.Load()
	require.Positive(t, gateOnly)
	require.Nil(t, results["build"].Passed[0].traces.views, "strict path keeps no view")
	require.NotEmpty(t, results["build"].Passed[0].traces.companions, "the companions are still retained")

	kvTypedHydrations.Store(0)
	pass, results, err = kvVerifyAtts(true, bodies, []attestation.Attestor{&kvTypedSkeleton{Digest: d}})
	require.NoError(t, err)
	require.False(t, pass)
	require.Nil(t, results["build"].Passed[0].traces.views, "strict path keeps no view with a dependent step either")
	require.Contains(t, results["deploy"].Rejected[0].Reason.Error(), "the build ran a", "the rego read the typed document")
	t.Logf("strict hydrations: gate-only verify %d, verify with the dependent step %d", gateOnly, kvTypedHydrations.Load())
	require.Greater(t, kvTypedHydrations.Load(), gateOnly, "the dependent step's context hydrates again, as it always did")
}
