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
	cmp         *joinCmp              // a pruning comparison right after the equality, if any
}

// The OPA builtin names of the comparisons a join can narrow by.
const (
	opLt  = "lt"
	opLte = "lte"
	opGt  = "gt"
	opGte = "gte"
	opNeq = "neq"
)

// joinCmp is a comparison of one more column of the two elements, run
// unconditionally right after the equality: a[J] < b[J] and its kin. It only
// ever drops candidates the naive loop would have abandoned at that call, so
// the scan can skip them. Everything between the equality and the call is a
// MakeNumberRef, a Dot or an AssignVar (pure, never an error).
type joinCmp struct {
	op         string // lt, lte, gt, gte, neq
	outerFirst bool   // the outer element's column is the call's first argument
	keyIndex   int    // the static-string index of J, to compare with the other side's
	key        *ir.MakeNumberRefStmt
}

type joinKey struct {
	set  termSet
	k, j ast.Number // j is empty for the equality-only index
}

type joinBucket struct {
	terms    []*ast.Term
	js       []int64 // each term's J column (comparison index only)
	min, max int64
}

type joinIndex struct {
	n       int // set length when built; sets only grow
	usable  bool
	buckets map[string]*joinBucket
}

// joinStats counts scans the join narrowed and scans that took the nested loop
// (tests assert both paths are exercised).
var joinStats struct{ narrowed, nested, pruned atomic.Int64 }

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
	p.cmp = recognizeCmp(s.Block.Stmts[7:], p)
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

// recognizeCmp reads the statements after the equality: MakeNumberRef, Dot and
// AssignVar only, up to a CallStmt of a comparison builtin whose two arguments
// are the outer element's and the inner element's column J, followed by the
// NotEqualStmt (result != false) that abandons the block when it is false.
// Anything else ends the recognition with no comparison, which is always safe.
func recognizeCmp(st []ir.Stmt, p *joinPat) *joinCmp {
	outer, ok := localOf(p.outerDot.Source)
	if !ok {
		return nil
	}
	g := &cmpRecog{outer: outer, p: p, nums: map[ir.Local]*ir.MakeNumberRefStmt{}, cols: map[ir.Local]cmpCol{}}
	for i, x := range st {
		switch x := x.(type) {
		case *ir.MakeNumberRefStmt:
			g.nums[x.Target] = x
		case *ir.DotStmt:
			if !g.dot(x) {
				return nil
			}
		case *ir.AssignVarStmt:
			if !g.assign(x) {
				return nil
			}
		case *ir.CallStmt:
			if i+1 >= len(st) {
				return nil
			}
			return g.call(x, st[i+1])
		default:
			return nil
		}
	}
	return nil
}

// cmpCol is a local that holds one element's column: the inner element's or the
// outer one's, and the MakeNumberRef that names the column.
type cmpCol struct {
	inner bool
	key   *ir.MakeNumberRefStmt
}

// cmpRecog is recognizeCmp's state: the numbers and columns the statements so far define.
type cmpRecog struct {
	outer ir.Local
	p     *joinPat
	nums  map[ir.Local]*ir.MakeNumberRefStmt
	cols  map[ir.Local]cmpCol
}

// dot records x as a column of the outer or the inner element; false ends the recognition.
func (g *cmpRecog) dot(x *ir.DotStmt) bool {
	src, ok1 := localOf(x.Source)
	key, ok2 := localOf(x.Key)
	n := g.nums[key]
	if !ok1 || !ok2 || n == nil || (src != g.outer && src != g.p.innerLocal) {
		return false
	}
	g.cols[x.Target] = cmpCol{inner: src == g.p.innerLocal, key: n}
	return true
}

// assign follows a copy of a column or of a number; false ends the recognition.
func (g *cmpRecog) assign(x *ir.AssignVarStmt) bool {
	src, ok := localOf(x.Source)
	if !ok {
		return false
	}
	if c, ok := g.cols[src]; ok {
		g.cols[x.Target] = c
		return true
	}
	if n := g.nums[src]; n != nil {
		g.nums[x.Target] = n
		return true
	}
	return false
}

// call is the comparison itself, with next the statement after it; nil when it is not the shape.
func (g *cmpRecog) call(x *ir.CallStmt, next ir.Stmt) *joinCmp {
	switch x.Func {
	case opLt, opLte, opGt, opGte, opNeq:
	default:
		return nil
	}
	if len(x.Args) != 2 {
		return nil
	}
	a0, ok0 := localOf(x.Args[0])
	a1, ok1 := localOf(x.Args[1])
	c0, c1 := g.cols[a0], g.cols[a1]
	if !ok0 || !ok1 || c0.key == nil || c1.key == nil || c0.inner == c1.inner || c0.key.Index != c1.key.Index {
		return nil
	}
	ne, ok := next.(*ir.NotEqualStmt)
	if !ok || !isFalseOperand(ne, x.Result) {
		return nil
	}
	return &joinCmp{op: x.Func, outerFirst: !c0.inner, keyIndex: c0.key.Index, key: c0.key}
}

// isFalseOperand: ne is `result != false`, in either operand order.
func isFalseOperand(ne *ir.NotEqualStmt, result ir.Local) bool {
	isRes := func(o ir.Operand) bool { l, ok := localOf(o); return ok && l == result }
	isFalse := func(o ir.Operand) bool {
		switch v := o.Value.(type) {
		case *ir.Bool:
			return !bool(*v)
		case ir.Bool:
			return !bool(v)
		}
		return false
	}
	return (isRes(ne.A) && isFalse(ne.B)) || (isRes(ne.B) && isFalse(ne.A))
}

// keep says whether an inner element with column value i can pass the comparison
// against an outer element with column value o.
func (c *joinCmp) keep(o, i int64) bool {
	a, b := i, o
	if c.outerFirst {
		a, b = o, i
	}
	switch c.op {
	case opLt:
		return a < b
	case opLte:
		return a <= b
	case opGt:
		return a > b
	case opGte:
		return a >= b
	}
	return a != b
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
	want, proceed, handled, err := r.joinHead(f, p)
	if !proceed {
		return handled, false, 0, err
	}
	kc, _ := f[p.innerKeyNum.Target].(ast.Number)
	if p.cmp != nil {
		if handled, stop, c, err = r.scanJoinCmp(f, p, set, kc, want, step); handled || err != nil {
			return handled, stop, c, err
		}
	}
	idx, err := r.joinIndexFor(set, kc, "")
	if err != nil {
		return false, false, 0, err
	}
	if !idx.usable {
		joinStats.nested.Add(1)
		return false, false, 0, nil
	}
	joinStats.narrowed.Add(1)
	if b := idx.buckets[want]; b != nil {
		for _, t := range b.terms {
			stop, c, err = step(t.Value, t.Value)
			if err != nil || stop {
				return true, stop, c, err
			}
		}
	}
	return true, false, 0, nil
}

// joinHead runs the three statements the naive loop runs first, once per outer
// element instead of once per pair (they are pure), and hashes the outer key.
// proceed is false when scanJoin is done with handled and err as returned here.
func (r *run) joinHead(f []val, p *joinPat) (want string, proceed, handled bool, err error) {
	var c int
	if c, err = r.stmt(f, p.outerKeyNum); err != nil || c != ctlDone {
		return "", false, false, err
	}
	if c, err = r.stmt(f, p.outerDot); err != nil {
		return "", false, false, err
	}
	if c != ctlDone {
		// outer[K] is undefined, so every inner entry would abandon its block.
		return "", false, true, nil
	}
	if c, err = r.stmt(f, p.innerKeyNum); err != nil || c != ctlDone {
		return "", false, false, err
	}
	want, ok := joinHash(f[p.outerDot.Target])
	if !ok {
		joinStats.nested.Add(1)
		return "", false, false, nil
	}
	return want, true, false, nil
}

// outerCmpValue is the outer element's comparison column as an int64. undefined
// is true when the outer element has no such column (every inner entry then
// abandons at the Dot); usable is false when it is not an int64.
func (r *run) outerCmpValue(f []val, p *joinPat, jn ast.Number) (o int64, undefined, usable bool) {
	outer, _ := localOf(p.outerDot.Source)
	ov := r.dot(f[outer], jn)
	if ov == nil {
		return 0, true, true
	}
	on, ok := ov.(ast.Number)
	if !ok {
		return 0, false, false
	}
	o, perr := strconv.ParseInt(string(on), 10, 64)
	return o, false, perr == nil
}

// scanJoinCmp narrows further by the comparison column. handled is false when
// the column is not all int64 (the equality-only join then runs); nothing has
// been entered in that case.
func (r *run) scanJoinCmp(f []val, p *joinPat, set termSet, kc ast.Number, want string, step func(k, v val) (bool, int, error)) (handled, stop bool, c int, err error) {
	jc, _ := r.p.strs[p.cmp.key.Index].(ast.String)
	jn := ast.Number(string(jc))
	o, undefined, usable := r.outerCmpValue(f, p, jn)
	if undefined {
		return true, false, 0, nil
	}
	if !usable {
		return false, false, 0, nil
	}
	idx, err := r.joinIndexFor(set, kc, jn)
	if err != nil {
		return false, false, 0, err
	}
	if !idx.usable {
		return false, false, 0, nil
	}
	joinStats.narrowed.Add(1)
	b := idx.buckets[want]
	if b == nil {
		return true, false, 0, nil
	}
	kMin, kMax := p.cmp.keep(o, b.min), p.cmp.keep(o, b.max)
	if !kMin && !kMax {
		joinStats.pruned.Add(1)
		return true, false, 0, nil
	}
	all := kMin && kMax && p.cmp.op != opNeq
	for i, t := range b.terms {
		if !all && !p.cmp.keep(o, b.js[i]) {
			continue
		}
		stop, c, err = step(t.Value, t.Value)
		if err != nil || stop {
			return true, stop, c, err
		}
	}
	return true, false, 0, nil
}

func (r *run) joinIndexFor(set termSet, kc, jc ast.Number) (*joinIndex, error) {
	key := joinKey{set, kc, jc}
	if idx, ok := r.jidx[key]; ok && idx.n == set.Len() {
		return idx, nil
	}
	idx := &joinIndex{n: set.Len(), usable: true, buckets: map[string]*joinBucket{}}
	var terr error
	_ = set.Iter(func(t *ast.Term) error {
		if terr = r.tick(); terr != nil {
			return terr
		}
		return r.joinAdd(idx, t, kc, jc)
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

// joinAdd files one element in the index, or marks the index unusable (and
// returns errStop) when the element's key or column is not hashable or int64.
func (r *run) joinAdd(idx *joinIndex, t *ast.Term, kc, jc ast.Number) error {
	v := r.dot(t.Value, kc)
	if v == nil {
		return nil // [K] undefined: this element can never satisfy the equality
	}
	h, ok := joinHash(v)
	if !ok {
		idx.usable = false
		return errStop
	}
	var jv int64
	if jc != "" {
		var skip bool
		jv, skip, ok = r.joinColumn(t, jc)
		if skip {
			return nil // [J] undefined: the comparison's Dot abandons the block
		}
		if !ok {
			idx.usable = false
			return errStop
		}
	}
	b := idx.buckets[h]
	if b == nil {
		b = &joinBucket{min: jv, max: jv}
		idx.buckets[h] = b
	}
	b.terms = append(b.terms, t)
	if jc != "" {
		b.js = append(b.js, jv)
		b.min, b.max = min(b.min, jv), max(b.max, jv)
	}
	return nil
}

// joinColumn reads element t's comparison column as an int64: skip when it is
// undefined, !ok when it is not an int64.
func (r *run) joinColumn(t *ast.Term, jc ast.Number) (jv int64, skip, ok bool) {
	cv := r.dot(t.Value, jc)
	if cv == nil {
		return 0, true, true
	}
	num, isNum := cv.(ast.Number)
	if !isNum {
		return 0, false, false
	}
	jv, err := strconv.ParseInt(string(num), 10, 64)
	return jv, false, err == nil
}
