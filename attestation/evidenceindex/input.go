package evidenceindex

import "encoding/json"

// Input is the evidence a verifier backend reads: one root over the
// policy-visible JSON of a step context. A backend walks Root() and never
// needs to know whether the bytes behind it were decoded.
type Input interface {
	Root() Node
}

// TapeInput is an Input over a tape. The tape borrows its source bytes: the
// caller must not modify them while the input is in use, and they must be the
// bytes this process verified (design invariant I3).
type TapeInput struct{ t *Tape }

// Root implements Input.
func (in TapeInput) Root() Node { return in.t.Root() }

// Tape returns the underlying tape (for validation, spans and size reporting).
func (in TapeInput) Tape() *Tape { return in.t }

// NewTapeInput indexes src, which must already be the normalized
// policy-visible JSON. It fails closed: any error means "use the typed path".
func NewTapeInput(src []byte) (TapeInput, error) { return NewTapeInputWith(src, Options{}) }

// NewTapeInputWith is NewTapeInput with build options (see Options.ChunkMinElems).
func NewTapeInputWith(src []byte, o Options) (TapeInput, error) {
	t, err := BuildWith(src, o)
	if err != nil {
		return TapeInput{}, err
	}
	return TapeInput{t}, nil
}

// FromMarshal is the fallback for attestor types without a streaming
// normalizer: it takes the typed path once (json.Marshal of the hydrated
// value, which is exactly what policy sees today), indexes the bytes, and
// returns. The caller can then drop v; the result keeps only the marshaled
// bytes and the tape, not a map and two ASTs.
func FromMarshal(v any) (TapeInput, []byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return TapeInput{}, nil, err
	}
	in, err := NewTapeInput(b)
	return in, b, err
}

type mapInput struct{ v any }

// Root implements Input.
func (in mapInput) Root() Node { return MapInput(in.v) }

// NewMapInput wraps today's generic decoded value as an Input.
func NewMapInput(v any) Input { return mapInput{v} }

// Viewer is implemented by an attestor that already holds its policy-visible
// JSON (commandrun's HydrateTraceLazy result): the tape is built straight from
// those bytes, with no typed run and no generic map in between.
type Viewer interface{ PolicyView() []byte }

// NewTapeInputFromView indexes a Viewer's bytes. The Viewer must outlive the
// input: the tape borrows the bytes.
func NewTapeInputFromView(v Viewer) (TapeInput, error) { return NewTapeInput(v.PolicyView()) }

// NewTapeInputFromViewWith is NewTapeInputFromView with build options.
func NewTapeInputFromViewWith(v Viewer, o Options) (TapeInput, error) {
	return NewTapeInputWith(v.PolicyView(), o)
}
