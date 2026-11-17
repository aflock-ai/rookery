// jade:ring local

package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// forgeVerifiedTraces stands in for a gate that retained exactly these
// companions, whatever they are. Production cannot do this (the only
// constructor is verifyTraces); tests that hold a reader to its own refusals
// on companions the gate would never have kept need it.
func forgeVerifiedTraces(companions map[string][]byte) verifiedTraces {
	return verifiedTraces{companions: companions}
}

// kvSkeleton is a skeleton whose hydrator is a TraceViewer and a lazy hydrator:
// the shape commandrun.SkeletonDecoder has. Its policy-visible bytes are NOT the
// companion's, so a test can tell which of the two a reader was handed.
type kvSkeleton struct {
	Digest string `json:"digest"`
	// spare is the extra capacity every view it hydrates is returned with, and
	// sentinel is where a write past the view's length would land.
	spare *[]byte
	// Claim, when set, is the run tag the skeleton says the companion holds;
	// hydrating it against a companion without that tag refuses it, as
	// skeletonMatches does for a skeleton whose claims differ from the body.
	Claim string
}

func (k *kvSkeleton) Name() string                                   { return "kv-skeleton" }
func (k *kvSkeleton) Type() string                                   { return lvV03 }
func (k *kvSkeleton) RunType() attestation.RunType                   { return "test" }
func (k *kvSkeleton) Attest(_ *attestation.AttestationContext) error { return nil }
func (k *kvSkeleton) Schema() *jsonschema.Schema                     { return nil }
func (k *kvSkeleton) TraceDigest() string                            { return k.Digest }
func (k *kvSkeleton) HydratedType() string                           { return lvV02 }
func (k *kvSkeleton) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]string{"digest": k.Digest})
}

func (k *kvSkeleton) check(body []byte) error {
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != k.Digest {
		return attestation.ErrTraceMismatch
	}
	if k.Claim != "" && !bytes.Contains(body, []byte(`"`+k.Claim+`"`)) {
		return attestation.ErrTraceMismatch
	}
	return nil
}

// kvViewOf is the policy-visible bytes of a companion: a different document.
func kvViewOf(body []byte) []byte {
	return append([]byte(`{"hydrated":`), append(bytes.Clone(body), '}')...)
}

// kvHydrations counts HydrateTraceView calls, so a test can tell a view that was
// kept (no call) from one produced again (a call) when the bytes are the same.
var kvHydrations atomic.Int64

func (k *kvSkeleton) HydrateTraceView(body []byte) ([]byte, error) {
	kvHydrations.Add(1)
	if err := k.check(body); err != nil {
		return nil, err
	}
	v := kvViewOf(body)
	if k.spare != nil {
		// Return the view with writable room behind it, and remember the room.
		backing := make([]byte, len(v)+8)
		copy(backing, v)
		copy(backing[len(v):], "SENTINEL")
		*k.spare = backing[len(v):]
		return backing[:len(v)], nil
	}
	return v, nil
}

func (k *kvSkeleton) HydrateTrace(body []byte) (attestation.Attestor, error) {
	return k.HydrateTraceLazy(body)
}

func (k *kvSkeleton) HydrateTraceLazy(body []byte) (attestation.Attestor, error) {
	v, err := k.HydrateTraceView(body)
	if err != nil {
		return nil, err
	}
	return &kvView{view: v}, nil
}

type kvView struct{ view []byte }

func (v *kvView) Name() string                                   { return "kv-view" }
func (v *kvView) Type() string                                   { return lvV02 }
func (v *kvView) RunType() attestation.RunType                   { return "test" }
func (v *kvView) Attest(_ *attestation.AttestationContext) error { return nil }
func (v *kvView) Schema() *jsonschema.Schema                     { return nil }
func (v *kvView) PolicyView() []byte                             { return v.view }
func (v *kvView) MarshalJSON() ([]byte, error)                   { return v.view, nil }

func kvCollection(skeletons ...*kvSkeleton) attestation.Collection {
	atts := make([]attestation.CollectionAttestation, 0, len(skeletons))
	for _, s := range skeletons {
		atts = append(atts, attestation.CollectionAttestation{Type: lvV03, Attestation: s})
	}
	return attestation.Collection{Name: "build", Attestations: atts}
}

func kvCompanion(tag string) ([]byte, string) {
	b := []byte(`{"cmd":["` + tag + `"]}`)
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:])
}

// ---- keepTraceViews / viewedBytes ----

// What the gate keeps are the bytes of the companion it verified: a view of the
// hydrated run (not the companion), filed under that companion's digest, with
// nothing kept for a collection the gate refused.
func TestKeepTraceViewsKeepsOnlyWhatTheGateVerified(t *testing.T) {
	for _, lazy := range []bool{true, false} {
		t.Run(fmt.Sprintf("lazy=%v", lazy), func(t *testing.T) {
			withLazy(t, lazy)
			body, d := kvCompanion("a")
			other, od := kvCompanion("b")

			hydrated, vt, err := verifyTraces(kvCollection(&kvSkeleton{Digest: d}, &kvSkeleton{Digest: od}),
				func(k string) ([]byte, bool) { return map[string][]byte{d: body, od: other}[k], true })
			require.NoError(t, err)
			require.Len(t, hydrated.Attestations, 2)

			look := vt.lookup()
			for digest, companion := range map[string][]byte{d: body, od: other} {
				got, ok := look(digest)
				require.True(t, ok)
				require.Equal(t, companion, got, "the companion by its digest")
				view, ok := look(traceViewKey(digest))
				require.True(t, ok, "a view is kept for a hydrated trace")
				require.Equal(t, kvViewOf(companion), view, "the kept bytes are the hydrated view of the verified companion")
				require.NotEqual(t, companion, view)
				require.Equal(t, len(view), cap(view), "kept views are capacity-clamped")
			}
		})
	}

	t.Run("a tampered companion keeps nothing, not even for the honest sibling", func(t *testing.T) {
		withLazy(t, true)
		body, d := kvCompanion("a")
		other, od := kvCompanion("b")
		bad := bytes.Clone(other)
		bad[len(bad)/2] ^= 1
		hydrated, vt, err := verifyTraces(kvCollection(&kvSkeleton{Digest: d}, &kvSkeleton{Digest: od}),
			func(k string) ([]byte, bool) { return map[string][]byte{d: body, od: bad}[k], true })
		require.ErrorIs(t, err, attestation.ErrTraceMismatch)
		require.Empty(t, hydrated.Attestations)
		require.Nil(t, vt.companions)
		require.Nil(t, vt.views)
		_, ok := vt.lookup()(traceViewKey(d))
		require.False(t, ok, "no view of a collection the gate refused")
	})

	t.Run("a missing companion keeps nothing", func(t *testing.T) {
		withLazy(t, true)
		_, d := kvCompanion("a")
		_, vt, err := verifyTraces(kvCollection(&kvSkeleton{Digest: d}), func(string) ([]byte, bool) { return nil, false })
		require.ErrorIs(t, err, attestation.ErrTraceNotResolved)
		require.Nil(t, vt.views)
		require.Nil(t, vt.companions)
	})

	t.Run("no skeleton, nothing to keep", func(t *testing.T) {
		withLazy(t, true)
		_, vt, err := verifyTraces(attestation.Collection{Name: "build"}, nil)
		require.NoError(t, err)
		require.Nil(t, vt.companions)
		require.Nil(t, vt.views)
	})
}

// viewedBytes serves the view the gate kept, not a view it produces again: the
// kept bytes here are forged to differ from what hydration would return, and the
// hydration counter stays at zero. Nothing kept, it hydrates (and the skeleton
// refuses a body that is not its companion).
func TestViewedBytesReadsTheKeptViewNotTheCompanion(t *testing.T) {
	withLazy(t, true)
	body, d := kvCompanion("a")
	sk := &kvSkeleton{Digest: d}
	_, vt, err := verifyTraces(kvCollection(sk), func(string) ([]byte, bool) { return body, true })
	require.NoError(t, err)
	kvHydrations.Store(0)
	got, err := viewedBytes(sk, vt.lookup(), body)
	require.NoError(t, err)
	require.Equal(t, kvViewOf(body), got)
	require.Zero(t, kvHydrations.Load(), "a kept view is served without hydrating")

	forged := verifiedTraces{companions: map[string][]byte{d: body}, views: map[string][]byte{d: []byte(`{"kept":1}`)}}
	got, err = viewedBytes(sk, forged.lookup(), body)
	require.NoError(t, err)
	require.Equal(t, `{"kept":1}`, string(got), "the kept bytes, not a fresh hydration")

	got, err = viewedBytes(sk, verifiedTraces{}.lookup(), body)
	require.NoError(t, err)
	require.Equal(t, kvViewOf(body), got)
	require.Equal(t, int64(1), kvHydrations.Load(), "nothing kept: hydrated once")
	_, err = viewedBytes(sk, verifiedTraces{}.lookup(), append(bytes.Clone(body), ' '))
	require.ErrorIs(t, err, attestation.ErrTraceMismatch)
	_, err = viewedBytes(sk, nil, body)
	require.NoError(t, err)
}

// The context-time check (lazyUnreadSkeletonFails, hydratedBytes) relies on the
// companions of a passed collection being the gate's. It still refuses a
// companion that is absent from what the gate retained.
func TestContextCheckRefusesAbsentCompanion(t *testing.T) {
	withLazy(t, true)
	_, d := kvCompanion("a")
	att := attestation.CollectionAttestation{Type: lvV03, Attestation: &kvSkeleton{Digest: d}}
	require.True(t, lazyUnreadSkeletonFails(att, verifiedTraces{}.lookup()), "a skeleton with no retained companion fails the context")
	body, _ := kvCompanion("a")
	require.False(t, lazyUnreadSkeletonFails(att, forgeVerifiedTraces(map[string][]byte{d: body}).lookup()))
}

// ---- the shared view bytes cannot be scribbled on ----

func hashOf(b ...[]byte) string {
	h := sha256.New()
	for _, x := range b {
		h.Write(x)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A member of a split view is a sub-slice of the kept view. Appending to it must
// not write the bytes that follow it in the view.
func TestSplitObjectMembersCannotAppendIntoTheKeptView(t *testing.T) {
	view := kvViewOf([]byte(`{"a":[1,2,3],"b":{"c":"d"}}`))
	backing := bytes.Clone(view)
	members, ok := splitObject(backing)
	require.True(t, ok)
	require.NotEmpty(t, members)
	for _, m := range members {
		require.Equal(t, len(m.raw), cap(m.raw), "member %q: sub-slice capacity reaches past its value", m.key)
		_ = append(m.raw, []byte("XXXXXXXX")...)
	}
	require.Equal(t, view, backing, "an append on a member rewrote the view")
}

// The view a gate keeps, run through every reader the cross-step context has
// (split, decode, reproduction), with a write attempted on whatever each returns,
// is byte-identical afterwards. The slice kept is the one PolicyView returned,
// and its spare capacity is intact.
func TestKeptViewSurvivesEveryReaderAndWriter(t *testing.T) {
	withLazy(t, true)
	saved := lazyViewThreshold
	lazyViewThreshold = 8
	defer func() { lazyViewThreshold = saved }()

	body, d := kvCompanion("a")
	var spare []byte
	sk := &kvSkeleton{Digest: d, spare: &spare}
	_, vt, err := verifyTraces(kvCollection(sk), func(string) ([]byte, bool) { return body, true })
	require.NoError(t, err)
	kept, ok := vt.lookup()(traceViewKey(d))
	require.True(t, ok)
	require.Equal(t, "SENTINEL", string(spare), "fixture: the view was handed out with room behind it")
	before := hashOf(kept, spare)

	// Append past the end: capacity is clamped, so it must reallocate.
	grown := append(kept, []byte("APPENDED")...)
	require.Equal(t, "SENTINEL", string(spare), "an append on the kept view wrote into the producer's spare room")
	require.NotEqual(t, len(kept), len(grown))

	// Readers.
	got, err := viewedBytes(sk, vt.lookup(), body)
	require.NoError(t, err)
	members, ok := splitObject(got)
	require.True(t, ok)
	for _, m := range members {
		_ = append(m.raw, []byte("XXXXXXXX")...)
		_, derr := decodeJSONValue(m.raw)
		require.NoError(t, derr)
	}
	again := &reproduction{produce: func() ([]byte, error) { return viewedBytes(sk, vt.lookup(), body) }}
	full, err := again.full()
	require.NoError(t, err)
	_ = append(full, []byte("XXXXXXXX")...)
	for _, m := range members {
		raw, merr := again.member(m.key)()
		require.NoError(t, merr)
		_ = append(raw, []byte("XXXXXXXX")...)
	}
	_, _, err = deferredBodyValue(got, "id", func() ([]byte, error) { return viewedBytes(sk, vt.lookup(), body) }, &lazyStats{})
	require.NoError(t, err)

	after := hashOf(kept, spare)
	require.Equal(t, before, after, "a reader or an append changed the kept view or the room behind it")
	require.True(t, bytes.Equal(kept, kvViewOf(body)))
}

// ---- verifiedTraces is only built by the gate ----

// verifiedTraces has unexported fields in the same package as everything that
// reads it, so the compiler cannot stop a new constructor. This does: no
// non-test file may build one, or write its fields, outside verifyTraces and
// keepTraceViews. A new unverified source of companions then fails here, and
// the PassedCollection.traces field type refuses a raw map at compile time.
func TestVerifiedTracesConstructedOnlyByTheGate(t *testing.T) {
	allowed := map[string]bool{"verifyTraces": true, "keepTraceViews": true}
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	scanned := 0
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		file, err := parser.ParseFile(fset, f, src, 0)
		require.NoError(t, err)
		scanned++
		for _, decl := range file.Decls {
			fn, isFn := decl.(*ast.FuncDecl)
			name := ""
			if isFn {
				name = fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CompositeLit:
					if id, ok := x.Type.(*ast.Ident); ok && id.Name == "verifiedTraces" && !allowed[name] {
						t.Errorf("%s: verifiedTraces literal in %q: only verifyTraces may build one", fset.Position(x.Pos()), name)
					}
				case *ast.AssignStmt:
					for _, lhs := range x.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && (sel.Sel.Name == "companions" || sel.Sel.Name == "views") && !allowed[name] {
							t.Errorf("%s: write to verifiedTraces.%s in %q", fset.Position(x.Pos()), sel.Sel.Name, name)
						}
					}
				case *ast.IndexExpr:
					if sel, ok := x.X.(*ast.SelectorExpr); ok && (sel.Sel.Name == "companions" || sel.Sel.Name == "views") && !allowed[name] {
						// reads are fine only inside the lookup method
						if name != "lookup" {
							t.Errorf("%s: index of verifiedTraces.%s in %q", fset.Position(x.Pos()), sel.Sel.Name, name)
						}
					}
				}
				return true
			})
		}
	}
	require.Greater(t, scanned, 20, "the guard must scan the package")
}
