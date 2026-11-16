package regoc

import "github.com/aflock-ai/rookery/attestation/evidenceindex"

// TapeInput is the root of an evidence tape (evidenceindex) as a Node: the
// compiled interpreter reads the policy-visible JSON where it lies, with no
// decoded map and no OPA AST of it. A tape built with ChunkMinElems indexes a
// huge array element by element on demand, so a walk holds one element's tape.
//
// The tape borrows its source bytes, which must stay unchanged while the Node
// is in use. Every method answers as MapInput does over the same JSON (object
// keys ascending, numbers verbatim as json.Number, absent members undefined).
func TapeInput(t *evidenceindex.Tape) Node { return tapeNode{t.Ref()} }

type tapeNode struct{ r evidenceindex.Ref }

func (n tapeNode) Kind() Kind {
	switch n.r.Kind() {
	case evidenceindex.KindBool:
		return KindBool
	case evidenceindex.KindNumber:
		return KindNumber
	case evidenceindex.KindString:
		return KindString
	case evidenceindex.KindArray:
		return KindArray
	case evidenceindex.KindObject:
		return KindObject
	}
	return KindNull
}

func (n tapeNode) Get(key string) (Node, bool) {
	c, ok := n.r.Field(key)
	if !ok {
		return nil, false
	}
	return tapeNode{c}, true
}

func (n tapeNode) Len() int { return n.r.Len() }

func (n tapeNode) At(i int) Node {
	c, ok := n.r.Index(i)
	if !ok {
		return nil
	}
	return tapeNode{c}
}

func (n tapeNode) Keys(yield func(string) bool) {
	n.r.EachField(func(k []byte, _ evidenceindex.Ref) bool { return yield(string(k)) })
}

func (n tapeNode) Scalar() (any, bool) { return n.r.Scalar() }

func (n tapeNode) Materialize() any { return n.r.Materialize() }
