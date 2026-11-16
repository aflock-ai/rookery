// jade:ring local

package regoc

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// The join's comparison pruning (join.go recognizeCmp, scanJoinCmp): a
// self-join that equates one column and then compares another, as build_trace's
// "same path read with two contents" rule does. Honest evidence has one content
// per path, so every bucket is pruned whole; tampered evidence still reports
// every differing pair.
func TestJoinCmpPrunesAndAgrees(t *testing.T) {
	ops := []string{"a[2] < b[2]", "a[2] > b[2]", "a[2] <= b[2]", "a[2] >= b[2]", "a[2] != b[2]", "b[2] < a[2]"}
	for _, op := range ops {
		src := "package t.join\n\nsrc[x] { x := input.rows[_] }\n\ndeny[msg] {\n\ta := src[_]\n\tb := src[_]\n\ta[1] == b[1]\n\t" + op + "\n\tmsg := sprintf(\"%v|%v\", [a, b])\n}\n"
		mods := []Module{{Name: "c.rego", Source: src}}
		eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
		prog := mustCompile(t, mods, eps)
		for name, digest := range map[string]func(i int) int{
			"honest":   func(int) int { return 7 },
			"tampered": func(i int) int { return 7 + i%3 },
		} {
			var rows []string
			for i := 0; i < 400; i++ {
				rows = append(rows, fmt.Sprintf("[%d,%d,%d]", i, i%40, digest(i)))
			}
			before := joinStats.pruned.Load()
			checkParity(t, prog, parityCase{name: op + "/" + name, mods: mods, eps: eps, input: rowsInput(rows)})
			pruned := joinStats.pruned.Load() - before
			if name == "honest" && op != "a[2] >= b[2]" && op != "a[2] <= b[2]" && pruned == 0 {
				t.Errorf("%s honest: no bucket was pruned", op)
			}
		}
	}
}

// A comparison the recognizer must not prune by (other columns on the two
// sides, an extra comparison first, a call that is not a comparison) still
// agrees with topdown and prunes nothing.
func TestJoinCmpNotRecognized(t *testing.T) {
	bodies := []string{
		"a[2] < b[1]",
		"count(a) > 0; a[2] < b[2]",
		"x := a[2]; y := b[2]; plus(x, y) > 3",
		"a[2] < b[2]; a[1] != b[1]",
	}
	for _, body := range bodies {
		src := "package t.join\n\nsrc[x] { x := input.rows[_] }\n\ndeny[msg] {\n\ta := src[_]\n\tb := src[_]\n\ta[1] == b[1]\n\t" + body + "\n\tmsg := sprintf(\"%v|%v\", [a, b])\n}\n"
		mods := []Module{{Name: "c.rego", Source: src}}
		eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
		prog := mustCompile(t, mods, eps)
		var rows []string
		for i := 0; i < 120; i++ {
			rows = append(rows, fmt.Sprintf("[%d,%d,%d]", i, i%12, i%3))
		}
		before := joinStats.pruned.Load()
		checkParity(t, prog, parityCase{name: body, mods: mods, eps: eps, input: rowsInput(rows)})
		if body != "a[2] < b[2]; a[1] != b[1]" && joinStats.pruned.Load() != before {
			t.Errorf("%q: pruned by a comparison the recognizer must refuse", body)
		}
	}
}

// 8000 reads of 800 paths, one digest each (the honest Maven shape): every
// bucket is pruned whole, so the join is a hash pass. Entered pairwise (joinOff)
// the same evaluation enters 80000 blocks.
func TestJoinCmpHonestShapeIsPrunedWhole(t *testing.T) {
	src := "package t.join\n\nsrc[x] { x := input.rows[_] }\n\ndeny[msg] {\n\ta := src[_]\n\tb := src[_]\n\ta[1] == b[1]\n\ta[2] < b[2]\n\tmsg := sprintf(\"%v|%v\", [a, b])\n}\n"
	mods := []Module{{Name: "c.rego", Source: src}}
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	prog := mustCompile(t, mods, eps)
	var rows []string
	for i := 0; i < 8000; i++ {
		rows = append(rows, fmt.Sprintf("[%d,%d,%d]", i, i%800, 5))
	}
	in := decode(t, rowsInput(rows))
	before := joinStats.pruned.Load()
	t0 := time.Now()
	res, err := prog.Eval(context.Background(), MapInput(in), Options{Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := len(res.Values[0].([]any)); n != 0 {
		t.Fatalf("honest evidence produced %d denies", n)
	}
	if pruned := joinStats.pruned.Load() - before; pruned != 8000 {
		t.Errorf("pruned %d scans, want one per outer element (8000)", pruned)
	}
	if d := time.Since(t0); d > 10*time.Second {
		t.Errorf("honest join took %v", d)
	}
}
