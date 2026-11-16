// jade:ring local

package regoc

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// Every spelling of a key the join could meet. Rego equality on numbers is
// numeric, so 1, 1.0, 1e0 and 1.0000 are one key; strings that look like
// numbers, "true" and true, and null are all different keys.
var (
	// hashableKeys are the spellings the join indexes (int64 integers, strings,
	// bools, null). Close neighbours at 2^53 and the int64 edges check that
	// Rego's number equality is not coarser than the hash.
	hashableKeys = []string{
		`0`, `-0`, `1`, `2`, `10`, `100`, `-1`,
		`9007199254740992`, `9007199254740993`, `9007199254740991`,
		`9223372036854775806`, `9223372036854775807`, `-9223372036854775808`, `-9223372036854775807`,
		`"1"`, `"0"`, `"-0"`, `"true"`, `"null"`, `"a"`, `"A"`, `""`, `"1.0"`,
		`true`, `false`, `null`,
	}
	// unhashableKeys must send the whole inner scan to the nested loop.
	unhashableKeys = []string{
		`1.0`, `1e0`, `1E0`, `1.0000`, `2.0`, `1e1`, `1e2`, `-0.0`, `0.0`, `0.5`, `5e-1`, `0.1`,
		`9007199254740993.0`, `9223372036854775808`, `-9223372036854775809`, `1e400`, `123456789012345678901234567890`,
		`[]`, `[1]`, `[1,2]`, `{}`, `{"k":1}`, `[[1]]`,
	}
)

func rowsInput(rows []string) string { return `{"rows":[` + strings.Join(rows, ",") + `]}` }

func joinProgs(t *testing.T) map[string]struct {
	mods []Module
	prog *Program
} {
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	out := map[string]struct {
		mods []Module
		prog *Program
	}{}
	for name, src := range map[string]string{"pattern": joinPolicy, "swapped": joinPolicySwapped, "triple": joinPolicyTriple, "keyedmsg": joinPolicyKeyedMsg} {
		mods := []Module{{Name: name + ".rego", Source: src}}
		out[name] = struct {
			mods []Module
			prog *Program
		}{mods, mustCompile(t, mods, eps)}
	}
	return out
}

// Joins nested inside other joins: three scans of one set, each pair joined.
const joinPolicyTriple = `package t.join

src[x] { x := input.rows[_] }

deny[msg] {
	a := src[_]
	b := src[_]
	a[1] == b[1]
	c := src[_]
	b[1] == c[1]
	a[2] < c[2]
	msg := sprintf("%v/%v/%v", [a, b, c])
}
`

// A key-only message: bounded deny set however many rows, for the large cases.
const joinPolicyKeyedMsg = `package t.join

src[x] { x := input.rows[_] }

deny[msg] {
	a := src[_]
	b := src[_]
	a[1] == b[1]
	a[2] < b[2]
	msg := sprintf("k=%v", [a[1]])
}
`

// Every ordered pair of spellings, one row each: hashable with hashable takes
// the index, anything else the nested loop. Identical deny sets either way.
func TestJoinEveryPairOfSpellings(t *testing.T) {
	progs := joinProgs(t)
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	all := append(append([]string{}, hashableKeys...), unhashableKeys...)
	before := joinStats.narrowed.Load()
	for _, name := range []string{"pattern", "swapped"} {
		p := progs[name]
		for _, x := range all {
			for _, y := range all {
				// Two rows differing in the third column so a[2] < b[2] can hold.
				in := rowsInput([]string{fmt.Sprintf("[%s,%s,1]", x, x), fmt.Sprintf("[%s,%s,2]", y, y)})
				checkParity(t, p.prog, parityCase{name: fmt.Sprintf("%s %s vs %s", name, x, y), mods: p.mods, eps: eps, input: in})
			}
		}
	}
	if joinStats.narrowed.Load() == before {
		t.Error("no pair took the narrowed path")
	}
}

// Random subsets of the hashable universe with heavy duplicates: always the
// index, never the nested loop, and the answer is topdown's.
func TestJoinHashableUniverseNeverFallsBack(t *testing.T) {
	progs := joinProgs(t)
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	rng := rand.New(rand.NewSource(101))
	nestedBefore := joinStats.nested.Load()
	narrowedBefore := joinStats.narrowed.Load()
	for i := 0; i < 400; i++ {
		var rows []string
		n := rng.Intn(40)
		pool := hashableKeys[:1+rng.Intn(len(hashableKeys))]
		for j := 0; j < n; j++ {
			k := pool[rng.Intn(len(pool))]
			rows = append(rows, fmt.Sprintf("[%d,%s,%d]", rng.Intn(3), k, rng.Intn(4)))
		}
		for _, name := range []string{"pattern", "swapped", "triple", "keyedmsg"} {
			p := progs[name]
			checkParity(t, p.prog, parityCase{name: fmt.Sprintf("%s#%d", name, i), mods: p.mods, eps: eps, input: rowsInput(rows)})
		}
	}
	if d := joinStats.nested.Load() - nestedBefore; d != 0 {
		t.Errorf("hashable-only inputs took the nested loop %d times", d)
	}
	if joinStats.narrowed.Load() == narrowedBefore {
		t.Error("hashable-only inputs never narrowed")
	}
}

// One unhashable key anywhere in the set sends every scan over it to the
// nested loop (whole collection, not per element).
func TestJoinOneUnhashableKeyFallsBackEverywhere(t *testing.T) {
	progs := joinProgs(t)
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	for _, bad := range unhashableKeys {
		rows := []string{`[0,1,1]`, `[0,1,2]`, `[0,"x",1]`, `[0,"x",2]`, fmt.Sprintf("[0,%s,3]", bad), `[0,2,1]`, `[0,2,5]`}
		before := joinStats.narrowed.Load()
		for name, p := range progs {
			if name == "swapped" {
				continue // joins on column 0, which holds integers here
			}
			checkParity(t, p.prog, parityCase{name: name + " with " + bad, mods: p.mods, eps: eps, input: rowsInput(rows)})
		}
		if joinStats.narrowed.Load() != before {
			t.Errorf("a set holding the unhashable key %s was narrowed", bad)
		}
	}
}

// Undefined keys, empty sets, short rows, non-array rows.
func TestJoinUndefinedAndEmpty(t *testing.T) {
	progs := joinProgs(t)
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	cases := [][]string{
		{},
		{`[0,1,1]`},
		{`[0]`, `[0,1]`, `[0,1,2]`, `[0,1,3]`},
		{`1`, `"s"`, `null`, `{"a":1}`, `[0,1,2]`, `[0,1,3]`},
		{`[0,null,1]`, `[0,null,2]`, `[0,false,1]`, `[0,false,2]`, `[0,"false",1]`},
	}
	for i, rows := range cases {
		for name, p := range progs {
			checkParity(t, p.prog, parityCase{name: fmt.Sprintf("%s#%d", name, i), mods: p.mods, eps: eps, input: rowsInput(rows)})
		}
	}
}

// Large and heavily duplicated: a few keys over thousands of rows, so buckets
// are big and most pairs match. Deny set is bounded by the keyed message.
func TestJoinHeavyDuplicates(t *testing.T) {
	progs := joinProgs(t)
	eps := []Entrypoint{{Package: joinPkg, Rule: "deny"}}
	rng := rand.New(rand.NewSource(5))
	n := 2500
	if testing.Short() {
		n = 300
	}
	for _, mix := range []string{"ints", "strings", "mixed-hashable"} {
		var rows []string
		for i := 0; i < n; i++ {
			var k string
			switch mix {
			case "ints":
				k = fmt.Sprint(rng.Intn(30))
			case "strings":
				k = fmt.Sprintf("%q", fmt.Sprint("k", rng.Intn(30)))
			default:
				k = hashableKeys[rng.Intn(len(hashableKeys))]
			}
			rows = append(rows, fmt.Sprintf("[%d,%s,%d]", i, k, rng.Intn(3)))
		}
		p := progs["keyedmsg"]
		checkParity(t, p.prog, parityCase{name: "heavy " + mix, mods: p.mods, eps: eps, input: rowsInput(rows)})
	}
}
