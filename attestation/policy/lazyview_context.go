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

package policy

// The lazy twin of buildStepContextChecked / collectionContext (step.go). It
// returns a context of the same shape and the same keys; the only difference is
// that big top-level members of an attestor body are lazyBody placeholders
// instead of decoded trees. Every consumer that treats the context as opaque
// (buildRegoInput, splitStepAndExternalContext, withCurrentCollection) works on
// it unchanged. A consumer that needs the whole content (the gate memo's
// json.Marshal, everyBindingResolves) forces the placeholders it touches.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/internal/phasetrace"
	"github.com/aflock-ai/rookery/attestation/log"
)

// lazyStats counts page faults. Tests assert on it; a nil *lazyStats is fine.
type lazyStats struct {
	faults atomic.Int64
}

func (s *lazyStats) counter() *atomic.Int64 {
	if s == nil {
		return nil
	}
	return &s.faults
}

// Faults is the number of placeholders forced so far.
func (s *lazyStats) Faults() int64 {
	if s == nil {
		return 0
	}
	return s.faults.Load()
}

// attestorBody is one attestor of a collection after typed marshal and trace
// resolution, with what the context needs: its type, the identity used for the
// ambiguity check, an exact-bytes accessor for that check, and the context value.
type attestorBody struct {
	attType string
	// identity: two bodies with the same identity marshal equal (a pure
	// function of bytes both were derived from). Empty means "unknown".
	identity string
	// bytes returns the full typed marshal; used only when two bodies of one
	// key class have different identities.
	bytes func() ([]byte, error)
	value interface{}
}

// lazyCollectionBodies is collectionBodies over attestorBody.
type lazyCollectionBodies map[string]attestorBody

// conflicts is collectionBodies.conflicts: same key rule, and a second body
// conflicts only when its typed marshal differs byte for byte.
func (c lazyCollectionBodies) conflicts(a attestorBody) bool {
	key := a.attType
	if len(attestation.RenamedSpellings(a.attType)) >= 2 {
		key = attestation.TypeClass(a.attType)
	}
	prev, seen := c[key]
	if !seen {
		c[key] = a
		return false
	}
	if prev.identity != "" && prev.identity == a.identity {
		return false
	}
	pb, perr := prev.bytes()
	ab, aerr := a.bytes()
	if perr != nil || aerr != nil {
		// Unreadable bodies cannot be shown equal: report ambiguous, which refuses.
		return true
	}
	return !bytes.Equal(pb, ab)
}

type lazyOutcome int

const (
	lazyOK lazyOutcome = iota
	lazySkipAttestor
	lazySkipCollection
)

// lazyPlainBody is lazyAttestorBody for an attestor that is not a trace skeleton.
func lazyPlainBody(att attestation.CollectionAttestation, depStep string, wanted bool, stats *lazyStats) (attestorBody, lazyOutcome) {
	b, err := json.Marshal(att.Attestation)
	if err != nil {
		log.Debugf("failed to marshal attestation %s from step %s: %v", att.Type, depStep, err)
		return attestorBody{}, lazySkipAttestor
	}
	var value interface{}
	if wanted {
		if value, err = lazyBodyValue(b, stats.counter()); err != nil {
			log.Debugf("failed to decode attestation %s from step %s: %v", att.Type, depStep, err)
			return attestorBody{}, lazySkipAttestor
		}
	}
	return attestorBody{attType: att.Type, identity: digestIdentity("b:", b), bytes: func() ([]byte, error) { return b, nil }, value: value}, lazyOK
}

// lazyAttestorBody marshals one attestor the way collectionContext does and
// returns its context value, or which part collectionContext skips.
func lazyAttestorBody(att attestation.CollectionAttestation, traces func(string) ([]byte, bool), depStep string, wanted bool, stats *lazyStats) (attestorBody, lazyOutcome) {
	hydrator, isHydrator := att.Attestation.(attestation.TraceHydrator)
	if !isHydrator {
		return lazyPlainBody(att, depStep, wanted, stats)
	}
	return lazyHydratedBody(att, hydrator, traces, depStep, wanted, stats)
}

// lazyHydratedBody is lazyAttestorBody for a trace skeleton: the policy reads
// what its companion hydrates to.
func lazyHydratedBody(att attestation.CollectionAttestation, hydrator attestation.TraceHydrator, traces func(string) ([]byte, bool), depStep string, wanted bool, stats *lazyStats) (attestorBody, lazyOutcome) {
	body, found := []byte(nil), false
	if traces != nil {
		body, found = traces(hydrator.TraceDigest())
	}
	if !found {
		log.Debugf("failed to rehydrate attestation %s from step %s for rego context: %v", att.Type, depStep, attestation.ErrTraceNotResolved)
		return attestorBody{}, lazySkipCollection
	}
	skeleton, err := json.Marshal(att.Attestation)
	if err != nil {
		log.Debugf("failed to marshal attestation %s from step %s: %v", att.Type, depStep, err)
		return attestorBody{}, lazySkipCollection
	}
	identity := "t:" + string(skeleton)

	if _, viewed := hydrator.(attestation.TraceViewer); !wanted && viewed {
		// Only the ambiguity check can read this body: identity decides when
		// two skeletons are the same, and bytes hydrates on demand.
		return attestorBody{attType: hydratedType(att, hydrator), identity: identity, bytes: func() ([]byte, error) { return hydratedBytes(hydrator, traces, body) }}, lazyOK
	}

	// A hydrator that can produce the policy-visible bytes without holding the
	// trace as structs: take them once to learn the shape and the small claims,
	// drop the big members, and produce them again on the first touch.
	if viewer, ok := att.Attestation.(attestation.TraceViewer); ok {
		return lazyViewedBody(att, viewer, traces, body, identity, depStep, stats)
	}

	// No viewer: hydrate once, marshal, and keep only the bytes. The typed
	// structs are garbage when this returns; nothing is decoded generically.
	endPhase := phaseHydrate("typed HydrateTrace for the cross-step context", depStep, att.Type)
	view, err := hydrator.HydrateTrace(body)
	endPhase()
	if err != nil {
		log.Debugf("failed to rehydrate attestation %s from step %s for rego context: %v", att.Type, depStep, err)
		return attestorBody{}, lazySkipCollection
	}
	b, err := json.Marshal(view)
	if err != nil {
		log.Debugf("failed to marshal attestation %s from step %s: %v", view.Type(), depStep, err)
		return attestorBody{}, lazySkipAttestor
	}
	value, err := lazyBodyValue(b, stats.counter())
	if err != nil {
		log.Debugf("failed to decode attestation %s from step %s: %v", view.Type(), depStep, err)
		return attestorBody{}, lazySkipAttestor
	}
	return attestorBody{attType: view.Type(), identity: identity, bytes: func() ([]byte, error) { return b, nil }, value: value}, lazyOK
}

func lazyViewedBody(att attestation.CollectionAttestation, viewer attestation.TraceViewer, traces func(string) ([]byte, bool), body []byte, identity, depStep string, stats *lazyStats) (attestorBody, lazyOutcome) {
	produce := func() ([]byte, error) {
		if view, kept := keptView(viewer, traces); kept {
			return view, nil
		}
		defer phaseHydrate("HydrateTraceView for the cross-step context", depStep, att.Type)()
		return viewer.HydrateTraceView(body)
	}
	first, err := produce()
	if err != nil {
		log.Debugf("failed to rehydrate attestation %s from step %s for rego context: %v", att.Type, depStep, err)
		return attestorBody{}, lazySkipCollection
	}
	value, full, err := deferredBodyValue(first, identity, produce, stats)
	if err != nil {
		log.Debugf("failed to decode attestation %s from step %s: %v", viewer.HydratedType(), depStep, err)
		return attestorBody{}, lazySkipAttestor
	}
	return attestorBody{attType: viewer.HydratedType(), identity: identity, bytes: full, value: value}, lazyOK
}

func digestIdentity(prefix string, b []byte) string {
	sum := sha256.Sum256(b)
	return prefix + hex.EncodeToString(sum[:])
}

// deferredBodyValue is lazyBodyValue for a body that can be produced again.
// first holds the bytes of this production; they are not retained. Members at
// or under the threshold are decoded now, the others become placeholders that
// share one memoized re-production (produce, called at most once for them all).
// A body that does not split decodes as the eager path does. full returns the
// whole body for the ambiguity check.
func deferredBodyValue(first []byte, identity string, produce func() ([]byte, error), stats *lazyStats) (value interface{}, full func() ([]byte, error), err error) {
	again := &reproduction{produce: produce}
	if len(first) > lazyViewThreshold {
		if out, ok := again.objectValue(first, identity, stats); ok {
			return out, again.full, nil
		}
	}
	v, err := decodeJSONValue(first)
	return v, func() ([]byte, error) { return first, nil }, err
}

// reproduction produces a body a second time, once, and indexes its members.
type reproduction struct {
	produce func() ([]byte, error)
	once    sync.Once
	b       []byte
	err     error
	members map[string][]byte
}

func (r *reproduction) full() ([]byte, error) {
	r.once.Do(func() {
		r.b, r.err = r.produce()
		if r.err != nil {
			return
		}
		parts, ok := splitObject(r.b)
		if !ok {
			return
		}
		r.members = make(map[string][]byte, len(parts))
		for _, m := range parts {
			r.members[m.key] = m.raw
		}
	})
	return r.b, r.err
}

func (r *reproduction) member(key string) func() ([]byte, error) {
	return func() ([]byte, error) {
		if _, err := r.full(); err != nil {
			return nil, err
		}
		raw, ok := r.members[key]
		if !ok {
			return nil, fmt.Errorf("the hydrated trace has no member %q", key)
		}
		return raw, nil
	}
}

// objectValue is the split of deferredBodyValue; ok is false when first is not
// an object or a small member does not decode.
func (r *reproduction) objectValue(first []byte, identity string, stats *lazyStats) (map[string]interface{}, bool) {
	parts, ok := splitObject(first)
	if !ok {
		return nil, false
	}
	out := make(map[string]interface{}, len(parts))
	for _, m := range parts {
		if len(m.raw) > lazyViewThreshold {
			out[m.key] = newDeferredBody(identity+"/"+m.key, r.member(m.key), stats.counter())
			continue
		}
		v, err := decodeJSONValue(m.raw)
		if err != nil {
			return nil, false
		}
		out[m.key] = v
	}
	return out, true
}

// hydratedType is the type the policy sees for a skeleton's body.
func hydratedType(att attestation.CollectionAttestation, hydrator attestation.TraceHydrator) string {
	if v, ok := hydrator.(attestation.TraceViewer); ok {
		return v.HydratedType()
	}
	return att.Type
}

// keptView is the bytes the gate already produced for this companion
// (keepTraceViews), if it kept any. The view is read-only.
func keptView(v attestation.TraceViewer, traces func(string) ([]byte, bool)) ([]byte, bool) {
	if h, ok := v.(attestation.TraceHydrator); ok && traces != nil {
		return traces(traceViewKey(h.TraceDigest()))
	}
	return nil, false
}

// viewedBytes is v.HydrateTraceView(body), or the kept view when there is one.
func viewedBytes(v attestation.TraceViewer, traces func(string) ([]byte, bool), body []byte) ([]byte, error) {
	if view, kept := keptView(v, traces); kept {
		return view, nil
	}
	return v.HydrateTraceView(body)
}

// hydratedBytes is the typed marshal of a hydrated companion.
func hydratedBytes(hydrator attestation.TraceHydrator, traces func(string) ([]byte, bool), body []byte) ([]byte, error) {
	if v, ok := hydrator.(attestation.TraceViewer); ok {
		return viewedBytes(v, traces, body)
	}
	view, err := hydrator.HydrateTrace(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(view)
}

// lazyCollectionContextNeeded is collectionContextNeeded (step.go) for a passed
// collection whose trace skeletons stay unhydrated: it reads the signed
// collection and the companions the gate retained, and defers each hydrated
// body's big members into placeholders. Same keys, same conflict rule, same
// kept/skipped outcomes. skip is true where buildStepContextNeeded skips the
// collection (a rehydration failure); name is the collection's name.
func lazyCollectionContextNeeded(pc PassedCollection, stepData map[string]interface{}, depStep string, need *stepsNeed, stats *lazyStats) (attestors map[string]interface{}, kept bool, name string, skip bool, ambiguous error) {
	coll, err := pc.signedCollection()
	if err != nil {
		log.Debugf("failed to rehydrate collection %s from step %s for rego context: %v", pc.Collection.Reference, depStep, err)
		return nil, false, "", true, nil
	}
	items, skip := lazyResolveItems(coll, pc.traceBodies(), depStep, need, stats)
	if skip {
		return nil, false, "", true, nil
	}
	reference := pc.Collection.Reference
	attestors = make(map[string]interface{})
	bodies := lazyCollectionBodies{}
	for _, it := range items {
		kept = true
		if it.body.attType == "" {
			continue // unread and alone: nothing to conflict with
		}
		if bodies.conflicts(it.body) && ambiguous == nil {
			ambiguous = fmt.Errorf("collection %s of step %q carries more than one different body of %s; "+
				"the cross-step context could show only one of them, so this evidence is refused as ambiguous (#11397, #12402)",
				reference, depStep, attestation.ResolveLegacyType(it.body.attType))
		}
		if it.refused != nil {
			if ambiguous == nil {
				ambiguous = fmt.Errorf("collection %s: %w", reference, it.refused)
			}
			continue
		}
		if it.wanted {
			addStepContextBody(attestors, stepData, it.body.attType, it.body.value, depStep, reference, need)
		}
	}
	return attestors, kept, coll.Name, false, ambiguous
}

type lazyItem struct {
	body   attestorBody
	wanted bool
	// refused is set when a wanted body may not be shown under a key the
	// step reads (refuseConflictedContextBody, #13477).
	refused error
}

// lazyResolveItems resolves every attestor a step could read, or must compare,
// before anything is added to the context, so a collection that is skipped adds
// nothing. An attestor nobody reads and nothing conflicts with is left alone.
func lazyResolveItems(coll attestation.Collection, traces func(string) ([]byte, bool), depStep string, need *stepsNeed, stats *lazyStats) (items []lazyItem, skip bool) {
	// The eager build keys everything by the type of the HYDRATED attestor (a
	// skeleton is a command-run/v0.3 in the collection and a v0.2 once resolved),
	// so a raw v0.2 body and a v0.3 skeleton share a conflict key there.
	types := make([]string, len(coll.Attestations))
	perKey := make(map[string]int, len(coll.Attestations))
	for i, att := range coll.Attestations {
		types[i] = lazyEffectiveType(att, traces)
		perKey[conflictKey(types[i])]++
	}
	for i, att := range coll.Attestations {
		wanted := attestorWanted(types[i], depStep, need)
		if !wanted && perKey[conflictKey(types[i])] == 1 {
			// Nothing reads it and nothing conflicts with it, but the eager path
			// hydrates the whole collection first and skips the whole collection
			// when one skeleton cannot be resolved: keep that exclusion.
			if lazyUnreadSkeletonFails(att, traces) {
				return nil, true
			}
			items = append(items, lazyItem{})
			continue
		}
		body, outcome := lazyAttestorBody(att, traces, depStep, wanted, stats)
		if outcome == lazySkipCollection {
			return nil, true
		}
		if outcome == lazyOK {
			var refused error
			if wanted {
				refused = refuseConflictedContextBody(att, depStep, need)
			}
			items = append(items, lazyItem{body: body, wanted: wanted, refused: refused})
		}
	}
	return items, false
}

// lazyEffectiveType is the type the eager build sees for att: its own, or for a
// trace skeleton the type of the run it hydrates to. A hydrator that cannot say
// without hydrating is hydrated once here and dropped; one that cannot be
// hydrated keeps its own type (the collection is skipped later anyway).
func lazyEffectiveType(att attestation.CollectionAttestation, traces func(string) ([]byte, bool)) string {
	hydrator, ok := att.Attestation.(attestation.TraceHydrator)
	if !ok {
		return att.Type
	}
	if v, ok := hydrator.(attestation.TraceViewer); ok {
		return v.HydratedType()
	}
	if traces == nil {
		return att.Type
	}
	body, found := traces(hydrator.TraceDigest())
	if !found {
		return att.Type
	}
	endPhase := phaseHydrate("typed HydrateTrace only to learn the effective type", "", att.Type)
	view, err := hydrator.HydrateTrace(body)
	endPhase()
	if err != nil {
		return att.Type
	}
	return view.Type()
}

// attestorWanted reports whether the step's rego can read an attestor of attType.
func attestorWanted(attType, depStep string, need *stepsNeed) bool {
	for _, key := range attestation.RenamedSpellings(attType) {
		if need.wantsType(depStep, key) || need.wantsCollectionAttestation(depStep, key) {
			return true
		}
	}
	return false
}

// lazyUnreadSkeletonFails reports whether att is a trace skeleton whose companion
// is missing or fails hydration, the case where the eager context build skips
// the collection. The produced view is dropped at once.
func lazyUnreadSkeletonFails(att attestation.CollectionAttestation, traces func(string) ([]byte, bool)) bool {
	hydrator, ok := att.Attestation.(attestation.TraceHydrator)
	if !ok {
		return false
	}
	body, found := []byte(nil), false
	if traces != nil {
		body, found = traces(hydrator.TraceDigest())
	}
	if !found {
		return true
	}
	_, err := hydratedBytes(hydrator, traces, body)
	return err != nil
}

// phaseHydrate is the phase trace's mark around one hydration of a companion in
// the cross-step context, numbered per step and type so that a second hydration
// of the same body shows as #2 (CILOCK_PAGEFAULT_DEBUG=phases; free when unset).
func phaseHydrate(what, depStep, attType string) func() {
	if !phasetrace.Enabled() {
		return func() {} // nothing is formatted or boxed with the trace off
	}
	return phasetrace.Begin("%s step=%q type=%s (hydration #%d of this step and type)", what, depStep, attType, phasetrace.Count("ctx:"+depStep+"|"+attType))
}
