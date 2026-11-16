package regoc

import (
	"sort"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/open-policy-agent/opa/v1/ast"
)

// setOff makes MakeSetStmt build a plain ast.Set (tests compare the two).
var setOff atomic.Bool

// A partial set under construction.
//
// ast.Set files an element under Hash() and probes the next slot on a collision.
// An array hashes to the SUM of its elements' hashes and a small integer hashes
// to itself, so a set of [pid, pathId, digestId] triples (build_trace's
// src_read) puts thousands of elements on each sum and every insert walks the
// run: quadratic, and at Maven sizes most of the evaluation (topdown pays the
// same, it is the same ast.Set). mSet dedups through a canonical string key
// instead, keeps the first-inserted term of each class (as ast.Set does), and
// iterates in ast.Compare order (as ast.Set's Iter does), so scans, joins and
// the order of block entries are the same.
//
// Elements whose equality the key cannot vouch for (a float, an object, a set,
// anything that is not an int64, string, bool, null or an array of those) send
// the whole set to a plain ast.Set from that point on (fb): nothing is lost,
// only the speed-up.
type mSet struct {
	seen   map[string]struct{}
	ts     []*ast.Term
	sorted bool
	fb     ast.Set // non-nil: the set has fallen back to the OPA set
}

func newMSet() *mSet { return &mSet{seen: map[string]struct{}{}, sorted: true} }

// canonKey is a string that two values share iff ast.Compare calls them equal.
// ok is false for values it cannot vouch for.
func canonKey(b *strings.Builder, v ast.Value) bool {
	switch x := v.(type) {
	case ast.String:
		b.WriteByte('s')
		b.WriteString(strconv.Itoa(len(x)))
		b.WriteByte(':')
		b.WriteString(string(x))
	case ast.Boolean:
		if x {
			b.WriteString("b1")
		} else {
			b.WriteString("b0")
		}
	case ast.Null:
		b.WriteByte('z')
	case ast.Number:
		i, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil {
			return false
		}
		b.WriteByte('n')
		b.WriteString(strconv.FormatInt(i, 10))
		b.WriteByte(';')
	case *ast.Array:
		b.WriteByte('[')
		for i := 0; i < x.Len(); i++ {
			if !canonKey(b, x.Elem(i).Value) {
				return false
			}
		}
		b.WriteByte(']')
	default:
		return false
	}
	return true
}

func (s *mSet) add(t *ast.Term) {
	if s.fb != nil {
		s.fb.Add(t)
		return
	}
	var b strings.Builder
	if !canonKey(&b, t.Value) {
		s.fall()
		s.fb.Add(t)
		return
	}
	k := b.String()
	if _, dup := s.seen[k]; dup {
		return
	}
	s.seen[k] = struct{}{}
	s.ts = append(s.ts, t)
	s.sorted = false
}

// fall moves the elements into an ast.Set.
func (s *mSet) fall() {
	if s.fb != nil {
		return
	}
	s.fb = ast.NewSet(s.ts...)
	s.seen, s.ts = nil, nil
}

func (s *mSet) order() {
	if !s.sorted {
		sort.SliceStable(s.ts, func(i, j int) bool { return ast.Compare(s.ts[i].Value, s.ts[j].Value) < 0 })
		s.sorted = true
	}
}

// Len and Iter make mSet usable wherever the join code reads an ast.Set.
func (s *mSet) Len() int {
	if s.fb != nil {
		return s.fb.Len()
	}
	return len(s.ts)
}

func (s *mSet) Iter(f func(*ast.Term) error) error {
	if s.fb != nil {
		return s.fb.Iter(f)
	}
	s.order()
	for _, t := range s.ts {
		if err := f(t); err != nil {
			return err
		}
	}
	return nil
}

// contains is set membership of v.
func (s *mSet) contains(v ast.Value) bool {
	if s.fb != nil {
		return s.fb.Contains(ast.NewTerm(v))
	}
	var b strings.Builder
	if !canonKey(&b, v) {
		// not vouched for: no element of the keyed set can be equal to it
		// unless Compare says so, so ask the OPA set.
		s.fall()
		return s.fb.Contains(ast.NewTerm(v))
	}
	_, ok := s.seen[b.String()]
	return ok
}

// asSet is the ast.Set the rest of the world sees (builtins, results).
func (s *mSet) asSet() ast.Set {
	if s.fb != nil {
		return s.fb
	}
	s.fall()
	return s.fb
}

// termSet is what the join reads.
type termSet interface {
	Len() int
	Iter(func(*ast.Term) error) error
}
