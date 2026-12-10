// jade:ring local

package workflow

import (
	"crypto"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

// #25423: an attestor that fails without recordable evidence makes the run
// sign nothing. Before, the attestors that succeeded (material, product) were
// signed into a collection beside a non-zero exit, which a policy reading only
// those attestors would pass.

// phaseAttestor fails its Attest (or its Finalize) in one run phase.
type phaseAttestor struct {
	name        string
	runType     attestation.RunType
	attestErr   error
	finalizeErr error
}

func (a *phaseAttestor) Name() string                 { return a.name }
func (a *phaseAttestor) Type() string                 { return "https://example.com/" + a.name + "/v1" }
func (a *phaseAttestor) RunType() attestation.RunType { return a.runType }
func (a *phaseAttestor) Schema() *jsonschema.Schema   { return nil }
func (a *phaseAttestor) Attest(*attestation.AttestationContext) error {
	return a.attestErr
}
func (a *phaseAttestor) Subjects() map[string]cryptoutil.DigestSet {
	return map[string]cryptoutil.DigestSet{"file:" + a.name: {cryptoutil.DigestValue{Hash: crypto.SHA256}: "00"}}
}

// finalizingAttestor is a phaseAttestor that implements attestation.Finalizer.
type finalizingAttestor struct{ phaseAttestor }

func (a *finalizingAttestor) Finalize(*attestation.AttestationContext) error { return a.finalizeErr }

// exportingAttestor signs its own envelope, so a refused run must not sign it.
type exportingAttestor struct{ phaseAttestor }

func (a *exportingAttestor) Export() bool { return true }

// countingSigner counts every signature the run asks for.
type countingSigner struct {
	cryptoutil.Signer
	calls atomic.Int32
}

func (s *countingSigner) Sign(r io.Reader) ([]byte, error) {
	s.calls.Add(1)
	return s.Signer.Sign(r)
}

// succeeding is one passing attestor in every phase, plus an exported one, so
// a refused run has something it could have signed in each.
func succeeding() []attestation.Attestor {
	return []attestation.Attestor{
		&phaseAttestor{name: "ok-prematerial", runType: attestation.PreMaterialRunType},
		&phaseAttestor{name: "ok-material", runType: attestation.MaterialRunType},
		&phaseAttestor{name: "ok-execute", runType: attestation.ExecuteRunType},
		&phaseAttestor{name: "ok-product", runType: attestation.ProductRunType},
		&exportingAttestor{phaseAttestor{name: "ok-exported", runType: attestation.PostProductRunType}},
	}
}

func TestRunSignsNothingWhenAnAttestorFailsInAnyPhase(t *testing.T) {
	failure := errors.New("could not observe")
	cases := map[string]attestation.Attestor{}
	for _, rt := range []attestation.RunType{
		attestation.PreMaterialRunType, attestation.MaterialRunType, attestation.ExecuteRunType,
		attestation.ProductRunType, attestation.PostProductRunType,
	} {
		cases[rt.String()] = &phaseAttestor{name: "broken", runType: rt, attestErr: failure}
	}
	cases["finalize"] = &finalizingAttestor{phaseAttestor{name: "broken", runType: attestation.MaterialRunType, finalizeErr: failure}}
	cases["finalize after a detection"] = &finalizingAttestor{phaseAttestor{name: "broken", runType: attestation.ExecuteRunType,
		attestErr: attestation.NewDetectionError("exit status 1"), finalizeErr: failure}}
	cases["panic"] = &failingAttestor{name: "broken", fail: func() error { panic("boom") }}

	for name, broken := range cases {
		t.Run(name, func(t *testing.T) {
			signer := &countingSigner{Signer: sizeTestSigner(t)}
			results, err := RunWithExports("partial", RunWithSigners(signer), RunWithAttestors(append(succeeding(), broken)))

			var partial *PartialRunError
			require.ErrorAs(t, err, &partial)
			require.Equal(t, []string{"broken"}, partial.Failed)
			require.Empty(t, results, "no collection, exported attestation or companion")
			require.Zero(t, signer.calls.Load(), "nothing reached the signer")

			var agg *AttestorRunErrors
			require.ErrorAs(t, err, &agg, "the legs stay reachable for the exit-code classification")
			require.True(t, agg.HasFatal())

			insecure, err := RunWithExports("partial", RunWithInsecure(true), RunWithAttestors(append(succeeding(), broken)))
			require.ErrorAs(t, err, &partial)
			require.Empty(t, insecure, "an unsigned collection is the same false claim")
		})
	}
}

// A finalize error on an attestor that already failed without evidence keeps
// the first error.
func TestFinalizeErrorDoesNotReplaceAnAttestError(t *testing.T) {
	broken := &finalizingAttestor{phaseAttestor{name: "broken", runType: attestation.MaterialRunType,
		attestErr: attestation.SoftError{Reason: "nothing to attest"}, finalizeErr: errors.New("late")}}
	results, err := RunWithExports("soft", RunWithSigners(sizeTestSigner(t)), RunWithAttestors([]attestation.Attestor{broken}))
	require.NotErrorAs(t, err, new(*PartialRunError), "the soft attest error decides, not the finalize error")
	require.NotEmpty(t, results)
}

// The failures that still sign: evidence a detection recorded, an attestor
// that had nothing to observe, a leg the caller softened, and the opt-in
// RunWithIgnoreErrors. Each signs the attestors that succeeded and names the
// failed one in failedattestors.
func TestRunStillSignsRecordableSoftAndIgnoredFailures(t *testing.T) {
	hard := &phaseAttestor{name: "broken", runType: attestation.PostProductRunType, attestErr: fmt.Errorf("could not observe")}
	cases := []struct {
		name       string
		broken     attestation.Attestor
		opts       []RunOption
		wantErr    bool
		wantRecord attestation.FailureClass // "" when no record is expected
	}{
		{name: "detection", broken: &phaseAttestor{name: "broken", runType: attestation.ExecuteRunType, attestErr: attestation.NewDetectionError("exit status 1")}, wantErr: true},
		{name: "soft", broken: &phaseAttestor{name: "broken", runType: attestation.ProductRunType, attestErr: attestation.SoftError{Reason: "no products"}}, wantErr: true, wantRecord: attestation.FailureNoInput},
		{name: "softened by the caller", broken: hard, wantErr: true, wantRecord: attestation.FailureOther, opts: []RunOption{RunWithSoftenLegs(func(agg *AttestorRunErrors) {
			for i := range agg.Legs {
				agg.Legs[i].Err = attestation.NewSoftError(agg.Legs[i].Err.Error())
			}
		})}},
		{name: "ignore errors", broken: hard, wantRecord: attestation.FailureOther, opts: []RunOption{RunWithIgnoreErrors(true)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := append([]RunOption{RunWithSigners(sizeTestSigner(t)), RunWithAttestors(append(succeeding(), c.broken))}, c.opts...)
			results, err := RunWithExports("signed", opts...)
			require.NotErrorAs(t, err, new(*PartialRunError))
			require.Equal(t, c.wantErr, err != nil, "err: %v", err)
			require.Len(t, results, 2, "the exported attestation and the collection")
			coll := results[len(results)-1].Collection
			require.NotEmpty(t, results[len(results)-1].SignedEnvelope.Signatures)
			if c.wantRecord != "" {
				require.Equal(t, []attestation.FailedAttestor{{Name: "broken", Class: c.wantRecord}}, coll.FailedAttestors)
				return
			}
			require.Empty(t, coll.FailedAttestors)
			var types []string
			for _, a := range coll.Attestations {
				types = append(types, a.Type)
			}
			require.Contains(t, types, c.broken.Type(), "the detecting attestor's evidence is in the collection")
		})
	}
}
