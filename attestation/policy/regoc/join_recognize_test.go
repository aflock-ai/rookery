// jade:ring local

package regoc

import (
	"testing"

	"github.com/open-policy-agent/opa/v1/ir"
)

func lop(l ir.Local) ir.Operand { return ir.Operand{Value: l} }

// scanWithPrefix builds the block shape the recognizer expects, with the outer
// dot reading outerSrc and the two leading copies writing keyDst and valDst.
func scanWithPrefix(key, val, keyDst, valDst, outerSrc ir.Local) *ir.ScanStmt {
	const (
		n1, n2, d1, d2 = ir.Local(20), ir.Local(21), ir.Local(22), ir.Local(23)
	)
	return &ir.ScanStmt{Key: key, Value: val, Block: &ir.Block{Stmts: []ir.Stmt{
		&ir.AssignVarStmt{Source: lop(key), Target: keyDst},
		&ir.AssignVarStmt{Source: lop(val), Target: valDst},
		&ir.MakeNumberRefStmt{Index: 0, Target: n1},
		&ir.DotStmt{Source: lop(outerSrc), Key: lop(n1), Target: d1},
		&ir.MakeNumberRefStmt{Index: 0, Target: n2},
		&ir.DotStmt{Source: lop(valDst), Key: lop(n2), Target: d2},
		&ir.EqualStmt{A: lop(d1), B: lop(d2)},
	}}}
}

// The outer dot is evaluated before any candidate is entered, so it may not read
// a local the block's own leading copies write: neither the value copy (already
// excluded) nor the key copy (the review of #20332).
func TestRecognizeJoinRefusesOuterSourceWrittenByTheBlock(t *testing.T) {
	const key, val, outer = ir.Local(10), ir.Local(11), ir.Local(12)
	if recognizeJoin(scanWithPrefix(key, val, 30, 31, outer)) == nil {
		t.Fatal("control: the plain shape is no longer recognized")
	}
	if recognizeJoin(scanWithPrefix(key, val, 30, 31, 30)) != nil {
		t.Error("recognized an outer dot that reads the key-copy local")
	}
	if recognizeJoin(scanWithPrefix(key, val, 30, 31, 31)) != nil {
		t.Error("recognized an outer dot that reads the value-copy local")
	}
	if recognizeJoin(scanWithPrefix(key, val, 30, 31, key)) != nil || recognizeJoin(scanWithPrefix(key, val, 30, 31, val)) != nil {
		t.Error("recognized an outer dot that reads the scan's own key or value")
	}
}

// The recognizer's answers live on the Program, so compiling again does not
// grow anything process-wide.
func TestJoinPatternsBelongToTheProgram(t *testing.T) {
	p, q := &Program{}, &Program{}
	s := scanWithPrefix(10, 11, 30, 31, 12)
	if p.joinFor(s) == nil {
		t.Fatal("not recognized")
	}
	n := 0
	q.joinPats.Range(func(any, any) bool { n++; return true })
	if n != 0 {
		t.Errorf("another program's cache holds %d entries", n)
	}
	var m int
	p.joinPats.Range(func(any, any) bool { m++; return true })
	if m != 1 {
		t.Errorf("program cache holds %d entries, want 1", m)
	}
}
