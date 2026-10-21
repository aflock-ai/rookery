// jade:ring local

package policy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
	"time"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// A command-run/v0.3 skeleton is not the trace. The step gate loads the
// companion before it reads the collection, and refuses the collection when it
// cannot, so a rule over the process tree is never run against a skeleton that
// has none. The attestor below stands in for commandrun.SkeletonDecoder (this
// module cannot import the plugin); the real one is covered in the plugin and
// in cilock/cli.

const (
	fakeTraceType  = "https://aflock.ai/attestations/command-run/v0.3"
	fakeInlineType = "https://aflock.ai/attestations/command-run/v0.2"
)

type fakeTrace struct {
	Digest string `json:"digest,omitempty"`
}

func (f *fakeTrace) Name() string                                   { return "fake-trace" }
func (f *fakeTrace) Type() string                                   { return fakeTraceType }
func (f *fakeTrace) RunType() attestation.RunType                   { return "test" }
func (f *fakeTrace) Attest(_ *attestation.AttestationContext) error { return nil }
func (f *fakeTrace) Schema() *jsonschema.Schema                     { return nil }
func (f *fakeTrace) TraceDigest() string                            { return f.Digest }
func (f *fakeTrace) HydrateTrace(body []byte) (attestation.Attestor, error) {
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != f.Digest {
		return nil, attestation.ErrTraceMismatch
	}
	view := &fakeTraceView{}
	if err := json.Unmarshal(body, view); err != nil {
		return nil, err
	}
	return view, nil
}
func (f *fakeTrace) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"digest": f.Digest})
}
func (f *fakeTrace) UnmarshalJSON(b []byte) error {
	var v struct {
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	f.Digest = v.Digest
	return nil
}

// fakeTraceView is what a fakeTrace's companion decodes to: the inline
// document, of the inline type, as commandrun.SkeletonDecoder hydrates to a
// command-run/v0.2 run.
type fakeTraceView struct {
	Paths []string `json:"paths"`
}

func (f *fakeTraceView) Name() string                                   { return "fake-trace-inline" }
func (f *fakeTraceView) Type() string                                   { return fakeInlineType }
func (f *fakeTraceView) RunType() attestation.RunType                   { return "test" }
func (f *fakeTraceView) Attest(_ *attestation.AttestationContext) error { return nil }
func (f *fakeTraceView) Schema() *jsonschema.Schema                     { return nil }

func init() {
	attestation.RegisterAttestation("fake-trace", fakeTraceType, "test", func() attestation.Attestor { return &fakeTrace{} })
	attestation.RegisterAttestation("fake-trace-inline", fakeInlineType, "test", func() attestation.Attestor { return &fakeTraceView{} })
}

const noShadowRego = `package fake.trace

deny[msg] {
	input.paths[_] == "/etc/shadow"
	msg := "the build read /etc/shadow"
}
`

func tgVerifier(t *testing.T) (cryptoutil.Verifier, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	v := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	id, err := v.KeyID()
	require.NoError(t, err)
	return v, id
}

func companionFor(paths ...string) (body []byte, digest string) {
	body, _ = json.Marshal(map[string]any{"paths": paths})
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:])
}

// verifyTrace runs Policy.Verify over one build collection holding a skeleton
// that names `digest`, with the opts the caller supplies.
func verifyTrace(t *testing.T, digest string, withPayload bool, opts ...VerifyOption) (bool, map[string]StepResult, error) {
	t.Helper()
	return verifyTraceAt(t, fakeTraceType, digest, withPayload, opts...)
}

// verifyTraceAt is verifyTrace with the type the policy step pins.
func verifyTraceAt(t *testing.T, pinned, digest string, withPayload bool, opts ...VerifyOption) (bool, map[string]StepResult, error) {
	t.Helper()
	cvr, keyID := traceCollection(t, digest, withPayload)
	return verifyTraceCollection(cvr, keyID, pinned, opts...)
}

// traceCollection is one signed build collection holding a skeleton that names
// `digest`, and the key ID of the verifier that admits it.
func traceCollection(t *testing.T, digest string, withPayload bool) (source.CollectionVerificationResult, string) {
	t.Helper()
	verifier, keyID := tgVerifier(t)
	att := &fakeTrace{Digest: digest}
	cvr := source.CollectionVerificationResult{
		Verifiers: []cryptoutil.Verifier{verifier},
		CollectionEnvelope: source.CollectionEnvelope{
			Collection: attestation.Collection{Name: "build", Attestations: []attestation.CollectionAttestation{{Type: fakeTraceType, Attestation: att}}},
			Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
		},
	}
	if withPayload {
		// A retained payload turns on pass-time compaction: the decoded
		// attestors are dropped and re-decoded on demand.
		predicate, err := json.Marshal(map[string]any{"name": "build", "attestations": []any{
			map[string]any{"type": fakeTraceType, "attestation": json.RawMessage(`{"digest":"` + digest + `"}`)},
		}})
		require.NoError(t, err)
		payload, err := json.Marshal(intoto.Statement{Type: intoto.StatementType, PredicateType: attestation.CollectionType, Predicate: predicate})
		require.NoError(t, err)
		cvr.Envelope.Payload = payload
	}
	return cvr, keyID
}

// verifyTraceCollection runs Policy.Verify over cvr as the one build candidate.
func verifyTraceCollection(cvr source.CollectionVerificationResult, keyID, pinned string, opts ...VerifyOption) (bool, map[string]StepResult, error) {
	steps := map[string]Step{"build": {
		Name:          "build",
		Functionaries: []Functionary{{PublicKeyID: keyID}},
		Attestations:  []Attestation{{Type: pinned, RegoPolicies: []RegoPolicy{{Name: "no-shadow", Module: []byte(noShadowRego)}}}},
	}}
	src := &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{"build": {cvr}}}
	p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
	return p.Verify(context.Background(), append([]VerifyOption{WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:abc"})}, opts...)...)
}

func TestTraceGate_MissingCompanionRejectsTheCollection(t *testing.T) {
	_, digest := companionFor("/usr/bin/cc")
	pass, results, err := verifyTrace(t, digest, false)
	require.NoError(t, err)
	require.False(t, pass)
	require.Empty(t, results["build"].Passed)
	require.NotEmpty(t, results["build"].Rejected)
	require.ErrorIs(t, results["build"].Rejected[0].Reason, attestation.ErrTraceNotResolved)
}

func TestTraceGate_HydratesFromTheLoadedEnvelopesAndEvaluatesTheTree(t *testing.T) {
	for _, tc := range []struct {
		name  string
		paths []string
		pass  bool
	}{
		{"clean tree passes", []string{"/usr/bin/cc", "/etc/hostname"}, true},
		{"tree reading /etc/shadow is denied", []string{"/usr/bin/cc", "/etc/shadow"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, digest := companionFor(tc.paths...)
			pass, results, err := verifyTrace(t, digest, false, WithMaterialManifests(map[string][]byte{digest: body}))
			require.NoError(t, err)
			require.Equal(t, tc.pass, pass, "%+v", results["build"].Rejected)
			if !tc.pass {
				require.NotErrorIs(t, results["build"].Rejected[0].Reason, attestation.ErrTraceNotResolved,
					"denied by the rule over the tree, not for lack of one")
			}
		})
	}
}

func TestTraceGate_HydratesThroughTheLookup(t *testing.T) {
	body, digest := companionFor("/etc/shadow")
	asked := 0
	pass, _, err := verifyTrace(t, digest, false, WithTraceLookup(func(d string) ([]byte, bool) {
		asked++
		return body, d == digest
	}))
	require.NoError(t, err)
	require.False(t, pass, "the rule over the tree ran, and denied")
	require.Positive(t, asked)
}

func TestTraceGate_RefusesACompanionThatIsNotTheSignedOne(t *testing.T) {
	_, digest := companionFor("/usr/bin/cc")
	other, _ := companionFor("/usr/bin/cc", "/somewhere/else")
	pass, results, err := verifyTrace(t, digest, false, WithMaterialManifests(map[string][]byte{digest: other}))
	require.NoError(t, err)
	require.False(t, pass)
	require.True(t, errors.Is(results["build"].Rejected[0].Reason, attestation.ErrTraceMismatch))
}

// Pass-time compaction drops the decoded bodies and the cross-step Rego input
// re-decodes them: the re-decoded attestor must be the hydrated one, not a
// skeleton that a later step's rule would read as an empty tree.
func TestTraceGate_ThePassedCollectionRehydratesWithItsTrace(t *testing.T) {
	body, digest := companionFor("/usr/bin/cc", "/etc/hostname")
	pass, results, err := verifyTrace(t, digest, true, WithMaterialManifests(map[string][]byte{digest: body}))
	require.NoError(t, err)
	require.True(t, pass)
	require.Len(t, results["build"].Passed, 1)

	coll, err := results["build"].Passed[0].HydratedCollection()
	require.NoError(t, err)
	require.Len(t, coll.Attestations, 1)
	require.IsType(t, &fakeTraceView{}, coll.Attestations[0].Attestation, "a re-decode must come back hydrated")
	require.Equal(t, fakeInlineType, coll.Attestations[0].Type)
	out, err := json.Marshal(coll.Attestations[0].Attestation)
	require.NoError(t, err)
	require.JSONEq(t, `{"paths":["/usr/bin/cc","/etc/hostname"]}`, string(out))
}

// Every policy written before v0.3 pins the v0.2 type. A hydrated skeleton
// satisfies that pin, and the rule over the tree still runs.
func TestTraceGate_AV02PinIsSatisfiedByAHydratedSkeletonOnly(t *testing.T) {
	cleanBody, cleanDigest := companionFor("/usr/bin/cc")
	badBody, badDigest := companionFor("/usr/bin/cc", "/etc/shadow")

	pass, results, err := verifyTraceAt(t, fakeInlineType, cleanDigest, false, WithMaterialManifests(map[string][]byte{cleanDigest: cleanBody}))
	require.NoError(t, err)
	require.True(t, pass, "%+v", results["build"].Rejected)

	pass, _, err = verifyTraceAt(t, fakeInlineType, badDigest, false, WithMaterialManifests(map[string][]byte{badDigest: badBody}))
	require.NoError(t, err)
	require.False(t, pass, "the pin is satisfied and the rule over the tree denies")

	pass, results, err = verifyTraceAt(t, fakeInlineType, cleanDigest, false)
	require.NoError(t, err)
	require.False(t, pass, "an unhydrated skeleton never satisfies the v0.2 pin")
	require.ErrorIs(t, results["build"].Rejected[0].Reason, attestation.ErrTraceNotResolved)
}

// A source may hand the same decoded collection to more than one gate (a
// cached candidate, the same step reached at two depths), and a verify may
// meet several skeletons in any order. Hydration is pure, so none of that can
// change an answer: every gate over the collection passes or fails on its
// own resolution, every passed result rehydrates with its trace for a policy,
// every serialized result is the signed collection and decodes back through
// the skeleton decoder, and the collection the source holds is never changed.
// (Before, hydration mutated the shared attestor: a second gate found nothing
// to resolve and dropped the companion, and a serialized result carried a
// hydrated body under the skeleton's type.)
func TestTraceResolutionIsPureAcrossGatesAndOrders(t *testing.T) {
	cleanBody, cleanDigest := companionFor("/usr/bin/cc", "/etc/hostname")
	badBody, badDigest := companionFor("/usr/bin/cc", "/etc/shadow")
	bodies := map[string][]byte{cleanDigest: cleanBody, badDigest: badBody}
	asked := map[string]int{}
	lookup := WithTraceLookup(func(d string) ([]byte, bool) {
		asked[d]++
		b, ok := bodies[d]
		return b, ok
	})

	for _, withPayload := range []bool{false, true} {
		clean, cleanKey := traceCollection(t, cleanDigest, withPayload)
		bad, badKey := traceCollection(t, badDigest, withPayload)
		type run struct {
			cvr  source.CollectionVerificationResult
			key  string
			pass bool
			want string
		}
		cases := []run{{clean, cleanKey, true, cleanDigest}, {bad, badKey, false, badDigest}}
		for _, order := range [][]int{{0, 1, 0, 1, 0}, {1, 0, 1, 1, 0, 0}} {
			for n, i := range order {
				c := cases[i]
				pass, results, err := verifyTraceCollection(c.cvr, c.key, fakeTraceType, lookup)
				require.NoError(t, err)
				require.Equal(t, c.pass, pass, "payload=%v order=%v gate %d: %+v", withPayload, order, n, results["build"].Rejected)
				signed, err := json.Marshal(c.cvr.Collection.Attestations[0].Attestation)
				require.NoError(t, err)
				require.JSONEq(t, `{"digest":"`+c.want+`"}`, string(signed), "the source's collection is still the skeleton")
				if !c.pass {
					require.NotErrorIs(t, results["build"].Rejected[0].Reason, attestation.ErrTraceNotResolved,
						"denied by the rule over the tree, not for lack of one")
					continue
				}
				passed := results["build"].Passed[0]
				coll, err := passed.HydratedCollection()
				require.NoError(t, err, "gate %d: the passed collection rehydrates with its trace", n)
				out, err := json.Marshal(coll.Attestations[0].Attestation)
				require.NoError(t, err)
				require.JSONEq(t, `{"paths":["/usr/bin/cc","/etc/hostname"]}`, string(out))

				raw, err := json.Marshal(passed)
				require.NoError(t, err, "gate %d: the result serializes", n)
				var back struct {
					Collection struct {
						Collection attestation.Collection
					}
				}
				require.NoError(t, json.Unmarshal(raw, &back), "gate %d: the serialized result decodes back", n)
				require.Len(t, back.Collection.Collection.Attestations, 1)
				require.Equal(t, fakeTraceType, back.Collection.Collection.Attestations[0].Type, "serialized as signed")
				require.IsType(t, &fakeTrace{}, back.Collection.Collection.Attestations[0].Attestation, "through the skeleton decoder")
			}
		}
	}
	require.Positive(t, asked[cleanDigest])
}
