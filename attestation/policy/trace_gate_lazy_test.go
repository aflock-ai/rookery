// jade:ring local

package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// The page-fault switch (CILOCK_PAGEFAULT_INPUT) hydrates a skeleton through
// HydrateTraceLazy at every trace call site: the step gate, hydratedCollection
// and Collection.ResolveTraces. The artifactsFrom readers in policy.go and the
// chain-reach reader in chain_reach.go go through chainCollection, which is
// hydratedCollection with the switch off and the signed collection with it on
// (chain_collection_test.go holds that pair to each other). Whatever the skeleton's
// companion is, a switch-on verify must reach the verdict, the refusal class and
// the refusal text the switch-off verify reaches. fakeTrace stands in for
// commandrun.SkeletonDecoder; the real decoder is held to the same equality by
// its own differential (commandrun.TestHydrateTraceLazyMatchesTypedOutcome and
// TestResolveTracesLazyMatchesTyped).

// lazyCalls counts HydrateTraceLazy calls, so a test proves the switch took the
// lazy path rather than comparing the typed path with itself.
var lazyCalls int

// fakeLazyView is the lazy hydrated run: the document bytes, not the typed view.
type fakeLazyView struct{ doc []byte }

func (f *fakeLazyView) Name() string                                   { return "fake-trace-inline" }
func (f *fakeLazyView) Type() string                                   { return fakeInlineType }
func (f *fakeLazyView) RunType() attestation.RunType                   { return "test" }
func (f *fakeLazyView) Attest(_ *attestation.AttestationContext) error { return nil }
func (f *fakeLazyView) Schema() *jsonschema.Schema                     { return nil }
func (f *fakeLazyView) MarshalJSON() ([]byte, error)                   { return f.doc, nil }

// HydrateTraceLazy makes every check HydrateTrace makes (it calls it) and
// returns the same refusals, then hands back the marshaled document.
func (f *fakeTrace) HydrateTraceLazy(body []byte) (attestation.Attestor, error) {
	lazyCalls++
	typed, err := f.HydrateTrace(body)
	if err != nil {
		return nil, err
	}
	doc, err := json.Marshal(typed)
	if err != nil {
		return nil, err
	}
	return &fakeLazyView{doc: doc}, nil
}

type tgLazyCase struct {
	name    string
	digests func(good, other string) []string // skeletons the collection holds
	bodies  func(good, other, garbage []byte, gd, od, rd string) map[string][]byte
}

func tgLazyCases() []tgLazyCase {
	one := func(good, other string) []string { return []string{good} }
	return []tgLazyCase{
		{"honest clean", one, func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{gd: g} }},
		{"missing companion", one, func(g, o, x []byte, gd, od, rd string) map[string][]byte { return nil }},
		{"companion corrupt", one, func(g, o, x []byte, gd, od, rd string) map[string][]byte {
			bad := bytes.Clone(g)
			bad[len(bad)/2] ^= 0xff
			return map[string][]byte{gd: bad}
		}},
		{"companion of another run under the signed digest", one, func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{gd: o} }},
		{"digest right, body not a document", func(good, other string) []string { return []string{""} },
			func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{rd: x} }},
		{"forged skeleton naming nothing", func(good, other string) []string { return []string{"deadbeef"} },
			func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{gd: g} }},
		{"duplicate skeletons, same body", func(good, other string) []string { return []string{good, good} },
			func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{gd: g} }},
		{"two different skeletons (ambiguous)", func(good, other string) []string { return []string{good, other} },
			func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{gd: g, od: o} }},
		{"second companion missing", func(good, other string) []string { return []string{good, other} },
			func(g, o, x []byte, gd, od, rd string) map[string][]byte { return map[string][]byte{gd: g} }},
	}
}

func tgLazyCollection(t *testing.T, digests []string, withPayload bool) (source.CollectionVerificationResult, string) {
	t.Helper()
	verifier, keyID := tgVerifier(t)
	atts := make([]attestation.CollectionAttestation, 0, len(digests))
	raw := make([]any, 0, len(digests))
	for _, d := range digests {
		atts = append(atts, attestation.CollectionAttestation{Type: fakeTraceType, Attestation: &fakeTrace{Digest: d}})
		raw = append(raw, map[string]any{"type": fakeTraceType, "attestation": json.RawMessage(`{"digest":"` + d + `"}`)})
	}
	cvr := source.CollectionVerificationResult{
		Verifiers: []cryptoutil.Verifier{verifier},
		CollectionEnvelope: source.CollectionEnvelope{
			Collection: attestation.Collection{Name: "build", Attestations: atts},
			Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
		},
	}
	if withPayload {
		predicate, err := json.Marshal(map[string]any{"name": "build", "attestations": raw})
		require.NoError(t, err)
		payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: attestation.CollectionType, Predicate: predicate})
		require.NoError(t, err)
		cvr.Envelope.Payload = payload
	}
	return cvr, keyID
}

// tgOutcome is everything an observer of one hydration can tell apart.
type tgOutcome struct {
	Pass     bool
	Err      string
	Rejected []string
	Class    []string // typed refusal causes
	Passed   int
	Types    []string
	Marshal  []string
}

func tgClass(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, attestation.ErrTraceNotResolved):
		return "not-resolved"
	case errors.Is(err, attestation.ErrTraceMismatch):
		return "mismatch"
	}
	return "other"
}

func tgDescribeCollection(o *tgOutcome, c attestation.Collection) {
	for _, a := range c.Attestations {
		o.Types = append(o.Types, a.Type+"|"+a.Attestation.Name()+"|"+string(a.Attestation.RunType()))
		b, err := json.Marshal(a.Attestation)
		o.Marshal = append(o.Marshal, string(b)+fmt.Sprint(err))
	}
}

func TestTraceCallSitesMatchTypedOnMutatedCompanions(t *testing.T) {
	good, gd := companionFor("/usr/bin/cc", "/etc/hostname")
	other, od := companionFor("/usr/bin/cc", "/etc/shadow")
	garbage := []byte("not a json document")
	rd := lvDigest(garbage)
	defer lazyInputEnabled.Store(false)

	for _, tc := range tgLazyCases() {
		for _, withPayload := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/payload=%v", tc.name, withPayload), func(t *testing.T) {
				digests := tc.digests(gd, od)
				for i, d := range digests {
					if d == "" {
						digests[i] = rd
					}
				}
				bodies := tc.bodies(good, other, garbage, gd, od, rd)
				cvr, keyID := tgLazyCollection(t, digests, withPayload)

				// Site 1: the step gate (gateOneContext through Policy.Verify).
				gate := func(on bool) (tgOutcome, PassedCollection) {
					lazyInputEnabled.Store(on)
					defer lazyInputEnabled.Store(false)
					pass, results, err := verifyTraceCollection(cvr, keyID, fakeTraceType, WithTraceLookup(func(d string) ([]byte, bool) {
						b, ok := bodies[d]
						return b, ok
					}))
					o := tgOutcome{Pass: pass}
					if err != nil {
						o.Err = err.Error()
					}
					for _, r := range results["build"].Rejected {
						o.Rejected = append(o.Rejected, r.Reason.Error())
						o.Class = append(o.Class, tgClass(r.Reason))
					}
					o.Passed = len(results["build"].Passed)
					var pc PassedCollection
					if o.Passed > 0 {
						pc = results["build"].Passed[0]
						// The retained companions are what the later readers resolve with.
						tgDescribeCollection(&o, func() attestation.Collection {
							c, err := pc.hydratedCollection()
							require.NoError(t, err)
							return c
						}())
					}
					return o, pc
				}
				eager, _ := gate(false)
				callsBefore := lazyCalls
				lazy, _ := gate(true)
				require.Equal(t, eager, lazy, "gate verdict, refusal text/class or hydrated document differs with the switch on")
				if eager.Passed > 0 {
					require.Greater(t, lazyCalls, callsBefore, "the switch on must take the lazy path")
				}

				// Sites 2-4: the artifactsFrom readers (policy.go 2652/2746)
				// and chain_reach 381 read through chainCollection; hydrated-
				// Collection is read beside it, over a passed collection that
				// retained the companions, including one that retained the
				// wrong ones.
				reader := func(on bool) tgOutcome {
					lazyInputEnabled.Store(on)
					defer lazyInputEnabled.Store(false)
					pc := PassedCollection{Collection: cvr, traces: forgeVerifiedTraces(bodies)}
					pc.Collection.Reference = "ref"
					o := tgOutcome{}
					c, err := pc.hydratedCollection()
					if err != nil {
						o.Err = err.Error()
						o.Class = []string{tgClass(err)}
						return o
					}
					tgDescribeCollection(&o, c)
					_, mats, merr := hydrateDownstreamMaterials(&verifyOptions{}, Step{Name: "build"}, pc)
					o.Rejected = append(o.Rejected, fmt.Sprint(merr), fmt.Sprint(len(mats)))
					o.Pass = producedAConsumedFile(&verifyOptions{}, Step{Name: "build"}, pc, pc)
					return o
				}
				require.Equal(t, reader(false), reader(true), "hydratedCollection readers differ with the switch on")
			})
		}
	}
}
