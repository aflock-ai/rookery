package commandrun

import (
	"errors"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

// HydrateTraceLazy is HydrateTrace for a verifier that only reads the run's
// document, never its typed fields. It performs every check HydrateTrace does,
// now, and returns the same refusals; on success it returns an attestor that
// holds the policy-visible bytes (HydrateTraceView) instead of the
// 89 MB trace decoded into ProcessInfo structs, digest sets and maps.
//
// The result is an attestation.Attestor with the type, name, run type and
// schema of the *CommandRun HydrateTrace returns, and json.Marshal of it is
// byte-identical to json.Marshal of that run. It is NOT a *CommandRun: a
// caller that needs the typed fields (cilock run, trainscore, lineage)
// keeps calling HydrateTrace. On the verify path nothing type-asserts
// *CommandRun, and *CommandRun implements none of Subjecter, Materialer,
// Producer, BackReffer or the inventory interfaces (attestation/collection.go).
func (d *SkeletonDecoder) HydrateTraceLazy(body []byte) (attestation.Attestor, error) {
	view, err := d.HydrateTraceView(body)
	if err != nil {
		return nil, err
	}
	return &tracedView{view: view}, nil
}

// tracedView is the hydrated command-run as the document a policy reads.
type tracedView struct{ view []byte }

func (v *tracedView) Name() string                 { return Name }
func (v *tracedView) Type() string                 { return Type }
func (v *tracedView) RunType() attestation.RunType { return RunType }
func (v *tracedView) Schema() *jsonschema.Schema   { return (&CommandRun{}).Schema() }
func (v *tracedView) Attest(*attestation.AttestationContext) error {
	return errors.New("command-run trace view is verify-only and cannot attest")
}

// PolicyView is the view bytes themselves, not a copy: a verifier that indexes
// them (evidenceindex.Viewer) must not modify them.
func (v *tracedView) PolicyView() []byte { return v.view }

// MarshalJSON returns the view. encoding/json compacts it again, which is a
// no-op on the already compact, already HTML-escaped bytes HydrateTraceView
// returns.
func (v *tracedView) MarshalJSON() ([]byte, error) { return v.view, nil }

var (
	_ attestation.TraceViewer = (*SkeletonDecoder)(nil)
	_ attestation.Attestor    = (*tracedView)(nil)
)
