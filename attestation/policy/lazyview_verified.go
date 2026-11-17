package policy

import (
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/evidenceindex"
)

// verifiedTraces is the command-run trace companions, and the policy-visible
// bytes hydrated from them, that a step gate resolved AND verified against the
// signed skeletons. It is the only thing PassedCollection.traces can hold, and
// the only things that read it (chainCollection's companion check, the
// cross-step context, viewedBytes) therefore never see a companion or a view
// the gate did not check.
//
// The zero value is "no companions" (a collection with no v0.3 command-run,
// or one checkFunctionaries built before any gate ran): every lookup misses,
// so a skeleton against it is refused as unresolved.
//
// Go cannot make this unconstructible inside its own package. The compiler
// stops a raw map from being assigned (the field is not a map any more); a
// literal of this type or a write to its fields outside verifyTraces and
// keepTraceViews is stopped by TestVerifiedTracesConstructedOnlyByTheGate,
// which parses the package and fails on it.
type verifiedTraces struct {
	companions map[string][]byte // sha256 -> companion predicate bytes
	views      map[string][]byte // sha256 -> policy-visible bytes of the hydrated run
}

// verifyTraces is the gate's trace resolution: every skeleton in c is resolved
// against its companion (resolveTracesFor refuses a missing or mismatching
// one), and what comes back is the hydrated collection plus the verified
// companions and views. It is the one production constructor of verifiedTraces.
func verifyTraces(c attestation.Collection, lookup func(string) ([]byte, bool)) (attestation.Collection, verifiedTraces, error) {
	hydrated, bodies, err := resolveTracesFor(c, lookup)
	if err != nil {
		return attestation.Collection{}, verifiedTraces{}, err
	}
	vt := verifiedTraces{companions: bodies}
	keepTraceViews(c, hydrated, &vt)
	return hydrated, vt, nil
}

// traceViewKey is where a hydrated trace's policy-visible bytes are looked up
// through lookup(): beside the companion under its digest, in a namespace no
// sha256 hex string is in.
func traceViewKey(digest string) string { return "view:" + digest }

// lookup is the read side: a companion by its sha256, or a kept view by
// traceViewKey(sha256).
func (v verifiedTraces) lookup() func(string) ([]byte, bool) {
	return func(key string) ([]byte, bool) {
		if digest, isView := strings.CutPrefix(key, "view:"); isView {
			b, ok := v.views[digest]
			return b, ok
		}
		b, ok := v.companions[key]
		return b, ok
	}
}

// keepTraceViews files each hydrated trace's policy-visible bytes (the page-fault
// hydration holds them as evidenceindex.Viewer) into vt, so the cross-step
// context of a dependent step reads the bytes the gate already produced instead
// of producing them again (a 100 MB companion was normalised once per reader:
// the gate, the context, its fault). They are a function of the companion
// alone, which the gate checked against its skeleton. It is called only from
// verifyTraces, with the signed collection and the hydrated copy that one
// resolveTracesFor call returned.
//
// The kept slice is capacity-clamped: it is shared by every reader, so an
// append on it must reallocate rather than write past the end into the view.
func keepTraceViews(signed, hydrated attestation.Collection, vt *verifiedTraces) {
	if vt.companions == nil {
		return
	}
	for i := range signed.Attestations {
		h, ok := signed.Attestations[i].Attestation.(attestation.TraceHydrator)
		if !ok || i >= len(hydrated.Attestations) {
			continue
		}
		if v, ok := hydrated.Attestations[i].Attestation.(evidenceindex.Viewer); ok {
			if vt.views == nil {
				vt.views = map[string][]byte{}
			}
			view := v.PolicyView()
			vt.views[h.TraceDigest()] = view[:len(view):len(view)]
		}
	}
}
