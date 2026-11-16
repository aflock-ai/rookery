package regoc

import (
	"strconv"
	"sync/atomic"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/ir"
)

// Equi-join over a partial set.
//
// `a := s[_]; b := s[_]; a[K] == b[K]; ...` plans to a ScanStmt over the set
// whose block starts with a fixed shape: copy the key and the value, read
// outer[K] and inner[K], EqualStmt. Run naively that is |s|^2 block entries,
// which at ten thousand elements is most of the 30 s evaluation deadline.
//
// scanJoin keeps the block exactly as planned and only narrows WHICH elements
// it is entered for: those whose [K] hashes to the outer element's [K]. The
// EqualStmt still runs on every candidate, so a wrong bucket can only drop a
// pair, never add one; dropping is ruled out by hashing only keys whose
// equality is exactly equality of the hash (strings, bools, null and integers
// that fit int64). Anything else (a float, a composite, an element whose [K]
// is not hashable) takes the nested loop. Candidates keep the set's iteration
// order, so the sequence of block entries is a subsequence of the naive one.

// joinPat is the recognized prefix of an inner ScanStmt block.
type joinPat struct {
	outerKeyNum *ir.MakeNumberRefStmt // K for the outer element
	outerDot    *ir.DotStmt           // outer[K]
	innerKeyNum *ir.MakeNumberRefStmt // K for the inner element
	innerDot    *ir.DotStmt           // inner[K]
	innerLocal  ir.Local              // local holding the inner element
}

type joinKey struct {
	set termSet
	k   ast.Number
}

type joinIndex struct {
	n       int // set length when built; sets only grow
	usable  bool
	buckets map[string][]*ast.Term
}

// joinStats counts scans the join narrowed and scans that took the nested loop
// (tests assert both paths are exercised).
var joinStats struct{ narrowed, nested atomic.Int64 }

func localOf(o ir.Operand) (ir.Local, bool) {
	switch v := o.Value.(type) {
	case *ir.Local:
		return *v, true
	case ir.Local:
		return v, true
	}
	return 0, false
}

// joinOff disables the join (tests time the nested loop with it).
var joinOff atomic.Bool

// joinFor recognizes the shape once per ScanStmt. The answer lives on the
// Program that owns the statement, so it is dropped with the program.
func (p *Program) joinFor(s *ir.ScanStmt) *joinPat {
	if joinOff.Load() {
		return nil
	}
	if v, ok := p.joinPats.Load(s); ok {
		jp, _ := v.(*joinPat)
		return jp
	}
	jp := recognizeJoin(s)
	p.joinPats.Store(s, jp)
	return jp
}

// valueCopy finds, in the first two statements of the block, the local the
// scan's value is copied into.
func valueCopy(s *ir.ScanStmt) (ir.Local, bool) {
	var out ir.Local
	found := false
	for _, x := range s.Block.Stmts[:2] {
		a, ok := x.(*ir.AssignVarStmt)
		if !ok {
			return 0, false
		}
		src, ok := localOf(a.Source)
		if !ok {
			return 0, false
		}
		if src == s.Value {
			out, found = a.Target, true
		}
	}
	return out, found
}

// joinStmts is the fixed run of statements after the two copies.
type joinStmts struct {
	n1, n2 *ir.MakeNumberRefStmt
	d1, d2 *ir.DotStmt
	eq     *ir.EqualStmt
}

func joinStatements(st []ir.Stmt) (joinStmts, bool) {
	var j joinStmts
	var ok [5]bool
	j.n1, ok[0] = st[2].(*ir.MakeNumberRefStmt)
	j.d1, ok[1] = st[3].(*ir.DotStmt)
	j.n2, ok[2] = st[4].(*ir.MakeNumberRefStmt)
	j.d2, ok[3] = st[5].(*ir.DotStmt)
	j.eq, ok[4] = st[6].(*ir.EqualStmt)
	for _, k := range ok {
		if !k {
			return j, false
		}
	}
	return j, true
}

func recognizeJoin(s *ir.ScanStmt) *joinPat {
	if s.Block == nil || len(s.Block.Stmts) < 7 {
		return nil
	}
	valCopy, ok := valueCopy(s)
	if !ok {
		return nil
	}
	j, ok := joinStatements(s.Block.Stmts)
	if !ok {
		return nil
	}
	p, ok := orientJoin(j, valCopy)
	if !ok {
		return nil
	}
	// The outer dot is evaluated once per outer element, before any candidate
	// is entered. It must therefore read a local the block does not write
	// (the two copies at its head included, key copy as well as value copy);
	// otherwise the naive loop would read what a copy had just stored and the
	// narrowed scan would read it unset.
	if o, ok := localOf(p.outerDot.Source); !ok || o == s.Key || o == s.Value || writtenInPrefix(s.Block.Stmts[:7], o) {
		return nil
	}
	if !equatesDots(j.eq, p) {
		return nil
	}
	return p
}

// writtenInPrefix is true when one of the recognized statements stores into l.
func writtenInPrefix(st []ir.Stmt, l ir.Local) bool {
	for _, x := range st {
		switch v := x.(type) {
		case *ir.AssignVarStmt:
			if v.Target == l {
				return true
			}
		case *ir.MakeNumberRefStmt:
			if v.Target == l {
				return true
			}
		case *ir.DotStmt:
			if v.Target == l {
				return true
			}
		}
	}
	return false
}

// orientJoin tells the outer dot from the inner one: exactly one reads the
// inner element's copy, in either order (a[1] == b[1] and b[1] == a[1] both
// occur), and each dot's key is its own MakeNumberRef.
func orientJoin(j joinStmts, valCopy ir.Local) (*joinPat, bool) {
	k1, okk1 := localOf(j.d1.Key)
	k2, okk2 := localOf(j.d2.Key)
	s1, oks1 := localOf(j.d1.Source)
	s2, oks2 := localOf(j.d2.Source)
	if !okk1 || !okk2 || !oks1 || !oks2 || k1 != j.n1.Target || k2 != j.n2.Target {
		return nil, false
	}
	switch {
	case s2 == valCopy && s1 != valCopy:
		return &joinPat{outerKeyNum: j.n1, outerDot: j.d1, innerKeyNum: j.n2, innerDot: j.d2, innerLocal: valCopy}, true
	case s1 == valCopy && s2 != valCopy:
		return &joinPat{outerKeyNum: j.n2, outerDot: j.d2, innerKeyNum: j.n1, innerDot: j.d1, innerLocal: valCopy}, true
	}
	return nil, false
}

// equatesDots is true when the EqualStmt compares the outer dot's result with
// the inner dot's, in either order.
func equatesDots(eq *ir.EqualStmt, p *joinPat) bool {
	a, oka := localOf(eq.A)
	b, okb := localOf(eq.B)
	if !oka || !okb {
		return false
	}
	return (a == p.outerDot.Target && b == p.innerDot.Target) || (b == p.outerDot.Target && a == p.innerDot.Target)
}

// joinHash maps a value to a key such that two values are equal under
// ast.Compare iff their keys are equal. ok is false for values it cannot vouch
// for, which sends the scan down the nested loop.
func joinHash(v val) (string, bool) {
	switch x := v.(type) {
	case ast.String:
		return "s" + string(x), true
	case ast.Boolean:
		if x {
			return "b1", true
		}
		return "b0", true
	case ast.Null:
		return "z", true
	case ast.Number:
		i, err := strconv.ParseInt(string(x), 10, 64)
		if err != nil {
			return "", false
		}
		return "n" + strconv.FormatInt(i, 10), true
	}
	return "", false
}

// scanJoin runs the inner scan over the candidate elements only. handled is
// false when the nested loop must run instead; nothing has then been entered.
func (r *run) scanJoin(f []val, p *joinPat, set termSet, step func(k, v val) (bool, int, error)) (handled, stop bool, c int, err error) {
	// The three statements the naive loop runs first, once per outer element
	// instead of once per pair. They are pure.
	if c, err = r.stmt(f, p.outerKeyNum); err != nil || c != ctlDone {
		return false, false, 0, err
	}
	if c, err = r.stmt(f, p.outerDot); err != nil {
		return false, false, 0, err
	}
	if c != ctlDone {
		// outer[K] is undefined, so every inner entry would abandon its block.
		return true, false, 0, nil
	}
	if c, err = r.stmt(f, p.innerKeyNum); err != nil || c != ctlDone {
		return false, false, 0, err
	}
	want, ok := joinHash(f[p.outerDot.Target])
	if !ok {
		joinStats.nested.Add(1)
		return false, false, 0, nil
	}
	kc, _ := f[p.innerKeyNum.Target].(ast.Number)
	idx, err := r.joinIndexFor(set, kc)
	if err != nil {
		return false, false, 0, err
	}
	if !idx.usable {
		joinStats.nested.Add(1)
		return false, false, 0, nil
	}
	joinStats.narrowed.Add(1)
	for _, t := range idx.buckets[want] {
		var cc int
		stop, cc, err = step(t.Value, t.Value)
		if err != nil || stop {
			return true, stop, cc, err
		}
	}
	return true, false, 0, nil
}

func (r *run) joinIndexFor(set termSet, kc ast.Number) (*joinIndex, error) {
	key := joinKey{set, kc}
	if idx, ok := r.jidx[key]; ok && idx.n == set.Len() {
		return idx, nil
	}
	idx := &joinIndex{n: set.Len(), usable: true, buckets: map[string][]*ast.Term{}}
	var terr error
	_ = set.Iter(func(t *ast.Term) error {
		if terr = r.tick(); terr != nil {
			return terr
		}
		v := r.dot(t.Value, kc)
		if v == nil {
			return nil // [K] undefined: this element can never satisfy the equality
		}
		h, ok := joinHash(v)
		if !ok {
			idx.usable = false
			return errStop
		}
		idx.buckets[h] = append(idx.buckets[h], t)
		return nil
	})
	if terr != nil {
		return nil, terr
	}
	if r.jidx == nil {
		r.jidx = map[joinKey]*joinIndex{}
	}
	r.jidx[key] = idx
	return idx, nil
}
