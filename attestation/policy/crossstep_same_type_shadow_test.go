// jade:ring local

package policy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	metav1 "github.com/aflock-ai/rookery/attestation/policy/metav1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/aflock-ai/rookery/attestation/source"
)

// #12402: one dependency collection carrying two different bodies of ONE
// attestation type showed a downstream step's Rego only the first body, in
// both cross-step views. A dirty scan placed after a clean one passed a gate
// that the same two bodies in the other order failed.

const shadowSarifType = "https://aflock.ai/attestations/sarif/v0.1"

const (
	shadowGateLegacy = `package shadowgate
deny[msg] {
	count(input.steps.scan["https://aflock.ai/attestations/sarif/v0.1"].findings) > 0
	msg := "upstream findings"
}`
	shadowGateCollections = `package shadowgate
deny[msg] {
	count(input.steps.scan.collections[_].attestations["https://aflock.ai/attestations/sarif/v0.1"].findings) > 0
	msg := "upstream findings"
}`
	shadowScanNoFindings = `package shadowscan
deny[msg] {
	count(input.findings) > 0
	msg := "scan findings"
}`
)

// shadowVerify runs scan -> gate. scan requires shadowSarifType (with
// scanRego when non-empty); gate reads scan through attestationsFrom with
// gateRego. scan's single collection carries bodies, in order.
func shadowVerify(t *testing.T, gateRego, scanRego string, bodies ...string) (bool, error) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	verifier := cryptoutil.NewECDSAVerifier(&priv.PublicKey, crypto.SHA256)
	keyID, err := verifier.KeyID()
	require.NoError(t, err)
	const gateType = "https://example.com/gate/v1"

	scanAtt := Attestation{Type: shadowSarifType}
	if scanRego != "" {
		scanAtt.RegoPolicies = []RegoPolicy{{Name: "scan.rego", Module: []byte(scanRego)}}
	}
	fn := []Functionary{{PublicKeyID: keyID}}
	steps := map[string]Step{
		"scan": {Name: "scan", Functionaries: fn, Attestations: []Attestation{scanAtt}},
		"gate": {
			Name:             "gate",
			AttestationsFrom: []string{"scan"},
			Functionaries:    fn,
			Attestations: []Attestation{{
				Type:         gateType,
				RegoPolicies: []RegoPolicy{{Name: "gate.rego", Module: []byte(gateRego)}},
			}},
		},
	}
	atts := make([]attestation.CollectionAttestation, 0, len(bodies))
	for _, b := range bodies {
		atts = append(atts, attestation.CollectionAttestation{
			Type: shadowSarifType, Attestation: attestation.NewRawAttestation(shadowSarifType, json.RawMessage(b)),
		})
	}
	cvr := func(name string, atts []attestation.CollectionAttestation) source.CollectionVerificationResult {
		return source.CollectionVerificationResult{
			Verifiers: []cryptoutil.Verifier{verifier},
			CollectionEnvelope: source.CollectionEnvelope{
				Reference:  name,
				Collection: attestation.Collection{Name: name, Attestations: atts},
				Statement:  intoto.Statement{PredicateType: attestation.CollectionType},
			},
		}
	}
	gate := []attestation.CollectionAttestation{{
		Type: gateType, Attestation: attestation.NewRawAttestation(gateType, json.RawMessage(`{}`)),
	}}
	src := &stepAwareVerifiedSource{byStep: map[string][]source.CollectionVerificationResult{
		"scan": {cvr("scan", atts)},
		"gate": {cvr("gate", gate)},
	}}
	p := Policy{Expires: metav1.Time{Time: time.Now().Add(time.Hour)}, Steps: steps}
	pass, _, err := p.Verify(context.Background(), WithVerifiedSource(src), WithSubjectDigests([]string{"sha256:abc"}))
	return pass, err
}

// TestCrossStepSameTypeBodiesCannotShadow is the issue's repro matrix. Rows
// 1 and 5 passed before the fix. A collection whose same-type bodies differ
// is now refused as ambiguous evidence, in either order and through either
// view, the way two spellings of a renamed type already are (#11397).
func TestCrossStepSameTypeBodiesCannotShadow(t *testing.T) {
	clean := `{"findings":[]}`
	dirty := `{"findings":[{"rule":"x"}]}`
	views := map[string]string{"legacy key": shadowGateLegacy, "collections": shadowGateCollections}

	for view, gate := range views {
		t.Run(view, func(t *testing.T) {
			for name, bodies := range map[string][]string{
				"clean, dirty": {clean, dirty},
				"dirty, clean": {dirty, clean},
			} {
				t.Run(name+" is refused as ambiguous", func(t *testing.T) {
					pass, err := shadowVerify(t, gate, "", bodies...)
					require.Error(t, err, "a dirty body must not hide behind a clean one of the same type")
					assert.Contains(t, err.Error(), "ambiguous")
					assert.Contains(t, err.Error(), shadowSarifType)
					assert.False(t, pass)
				})
			}

			t.Run("dirty alone fails the gate", func(t *testing.T) {
				pass, err := shadowVerify(t, gate, "", dirty)
				require.NoError(t, err)
				assert.False(t, pass)
			})
			t.Run("clean alone passes the gate", func(t *testing.T) {
				pass, err := shadowVerify(t, gate, "", clean)
				require.NoError(t, err)
				assert.True(t, pass)
			})
			t.Run("two identical clean bodies pass the gate", func(t *testing.T) {
				pass, err := shadowVerify(t, gate, "", clean, clean)
				require.NoError(t, err)
				assert.True(t, pass)
			})
			t.Run("two identical dirty bodies fail the gate", func(t *testing.T) {
				pass, err := shadowVerify(t, gate, "", dirty, dirty)
				require.NoError(t, err)
				assert.False(t, pass)
			})
			t.Run("a third, later dirty body is refused too", func(t *testing.T) {
				pass, err := shadowVerify(t, gate, "", clean, clean, dirty)
				require.Error(t, err)
				assert.Contains(t, err.Error(), "ambiguous")
				assert.False(t, pass)
			})
		})
	}

	// Row 9: the scan step's own Rego already sees every body (#5747), so it
	// rejects the collection and the gate never gets a context to misread.
	t.Run("scan's own rego rejects clean, dirty", func(t *testing.T) {
		pass, err := shadowVerify(t, shadowGateLegacy, shadowScanNoFindings, clean, dirty)
		require.NoError(t, err)
		assert.False(t, pass)
	})
}

// TestBuildStepContextSameTypeBodiesAmbiguous pins the context builder
// directly: the checked builder returns the refusal, and two different types
// in one collection are not a conflict.
func TestBuildStepContextSameTypeBodiesAmbiguous(t *testing.T) {
	coll := func(atts ...attestation.CollectionAttestation) map[string]StepResult {
		return map[string]StepResult{"scan": {Step: "scan", Passed: []PassedCollection{{
			Collection: source.CollectionVerificationResult{CollectionEnvelope: source.CollectionEnvelope{
				Reference:  "ref-1",
				Collection: attestation.Collection{Name: "scan", Attestations: atts},
			}},
		}}}}
	}
	raw := func(typ, body string) attestation.CollectionAttestation {
		return attestation.CollectionAttestation{Type: typ, Attestation: attestation.NewRawAttestation(typ, json.RawMessage(body))}
	}

	_, err := buildStepContextChecked([]string{"scan"}, coll(raw(shadowSarifType, `{"a":1}`), raw(shadowSarifType, `{"a":2}`)))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ref-1")

	ctx, err := buildStepContextChecked([]string{"scan"}, coll(raw(shadowSarifType, `{"a":1}`), raw("https://example.com/other/v1", `{"a":2}`)))
	require.NoError(t, err)
	require.NotNil(t, ctx["scan"])
}
