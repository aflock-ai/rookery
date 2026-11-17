// jade:ring local

package regoc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/open-policy-agent/opa/v1/topdown"
)

// Adobe's three build-step policies (../testdata/adobe_build, shared with the policy package tests, as the job signs
// them) over mutated command-run views: the same input as MapInput, a whole tape
// and a 2-chunked tape must equal topdown. The mutations are the shapes a hostile
// or damaged trace could take: dropped and retyped keys, ids out of range,
// negative, fractional, huge or strings, reordered and duplicated tables and
// processes, empty arrays, file operations as objects, columns, strings or
// nothing, unicode paths, and a src/ boundary that is almost there.

func adobeBuildMods(t testing.TB) ([]Module, []Entrypoint) {
	t.Helper()
	pkgs := map[string]string{"build.rego": "adobe.sekhmetws.build", "build_trace.rego": "adobe.sekhmetws.build_trace", "build_commands.rego": "adobe.sekhmetws.build_commands"}
	mods := make([]Module, 0, 3)
	eps := make([]Entrypoint, 0, 3)
	for _, n := range []string{"build.rego", "build_trace.rego", "build_commands.rego"} {
		b, err := os.ReadFile("../testdata/adobe_build/" + n)
		if err != nil {
			t.Fatal(err)
		}
		mods = append(mods, Module{Name: n, Source: string(b)})
		eps = append(eps, Entrypoint{Package: pkgs[n], Rule: "deny"})
	}
	return mods, eps
}

func baseTrace() map[string]any {
	n := func(i int) json.Number { return json.Number(fmt.Sprint(i)) }
	return map[string]any{
		"exitcode": n(0), "summary": map[string]any{"captureMode": "trace"}, "cmd": []any{"mvn", "-B"},
		"comms":    []any{"mvn", "java"},
		"paths":    []any{"/usr/bin/mvn", "/usr/bin/java", "/w/src/A.java", "/w/src/B.java", "/usr/bin/curl", "/w/target/x.class"},
		"cmdlines": []any{"mvn -B clean install"},
		"digests":  []any{map[string]any{"digests": map[string]any{"sha256": strings.Repeat("a", 64)}}, map[string]any{"digests": map[string]any{"sha256": strings.Repeat("b", 64)}}},
		"processes": []any{
			map[string]any{"processid": n(1), "commId": n(0), "execPathId": n(0), "cmdlineId": n(0), "openedFiles": []any{map[string]any{"pathId": n(2), "digestId": n(0)}}},
			map[string]any{"processid": n(2), "commId": n(1), "execPathId": n(1), "cmdlineId": n(0), "fileOps": map[string]any{"writes": []any{map[string]any{"path": "/w/target/x.class", "bytes": n(3)}}}},
		},
	}
}

var oddNumbers = []any{json.Number("-1"), json.Number("-5"), json.Number("999"), json.Number("1.5"), json.Number("1e30"), json.Number("99999999999999999999"),
	json.Number("1.0"), json.Number("0"), "x", "0", nil, true, []any{}, map[string]any{}}

var oddPaths = []any{"/w/src/é.java", "/w/xsrc/A.java", "/w/src", "src/", "/w/Src/A.java", "/w/src/\u0301.java", "/w/\u202esrc/A.java", "", "/w/src/日本語/ファイル.java", "a\nsrc/b"}

func mutateTrace(rng *rand.Rand, m map[string]any) {
	procs := func() []any { p, _ := m["processes"].([]any); return p }
	pick := func(xs []any) any { return xs[rng.Intn(len(xs))] }
	switch rng.Intn(14) {
	case 0: // drop a top-level key
		keys := []string{"exitcode", "summary", "cmd", "comms", "paths", "cmdlines", "digests", "processes"}
		delete(m, keys[rng.Intn(len(keys))])
	case 1: // retype a top-level key
		keys := []string{"exitcode", "summary", "cmd", "comms", "paths", "cmdlines", "digests", "processes"}
		m[keys[rng.Intn(len(keys))]] = pick(oddNumbers)
	case 2: // odd id on a process
		if ps := procs(); len(ps) > 0 {
			if p, ok := ps[rng.Intn(len(ps))].(map[string]any); ok {
				keys := []string{"processid", "commId", "execPathId", "cmdlineId"}
				p[keys[rng.Intn(len(keys))]] = pick(oddNumbers)
			}
		}
	case 3: // drop a key from a process
		if ps := procs(); len(ps) > 0 {
			if p, ok := ps[rng.Intn(len(ps))].(map[string]any); ok {
				keys := []string{"processid", "commId", "execPathId", "cmdlineId", "openedFiles", "fileOps"}
				delete(p, keys[rng.Intn(len(keys))])
			}
		}
	case 4: // reorder a table without fixing the ids
		for _, k := range []string{"paths", "comms", "digests", "cmdlines"} {
			if a, ok := m[k].([]any); ok && rng.Intn(2) == 0 {
				rng.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
			}
		}
	case 5: // duplicate a process
		if ps := procs(); len(ps) > 0 {
			m["processes"] = append(ps, ps[rng.Intn(len(ps))])
		}
	case 6: // a process writing, renaming, deleting in shapes both valid and not
		shapes := []any{
			map[string]any{"writes": []any{map[string]any{"path": pick(oddPaths)}}},
			map[string]any{"renames": []any{map[string]any{"oldPath": "/tmp/x", "newPath": pick(oddPaths)}}},
			map[string]any{"deletes": []any{map[string]any{"path": pick(oddPaths)}}},
			map[string]any{"writes": []any{[]any{json.Number("2"), json.Number("1"), json.Number("2"), json.Number("1"), json.Number("0")}}},
			map[string]any{"writes": []any{pick(oddPaths)}},
			map[string]any{"renames": []any{map[string]any{"path": "/w/src/A.java", "newPath": "/w/src/B.java"}}}, // function conflict
			map[string]any{"writes": pick(oddNumbers)},
			pick(oddNumbers),
		}
		m["processes"] = append(procs(), map[string]any{"processid": json.Number("7"), "commId": json.Number("0"), "execPathId": json.Number("1"), "cmdlineId": json.Number("0"), "fileOps": pick(shapes)})
	case 7: // opened files, two digests for one source path, or odd refs
		ref := func(p, d any) any { return map[string]any{"pathId": p, "digestId": d} }
		files := []any{ref(json.Number("2"), json.Number("0")), ref(json.Number("2"), json.Number("1")), ref(pick(oddNumbers), pick(oddNumbers)), ref(json.Number("3"), json.Number("-1")), pick(oddNumbers)}
		rng.Shuffle(len(files), func(i, j int) { files[i], files[j] = files[j], files[i] })
		m["processes"] = append(procs(), map[string]any{"processid": json.Number("8"), "commId": json.Number("0"), "execPathId": json.Number("1"), "cmdlineId": json.Number("0"), "openedFiles": files[:1+rng.Intn(len(files))]})
	case 8: // empty arrays
		for _, k := range []string{"processes", "paths", "comms", "digests", "cmdlines", "cmd"} {
			if rng.Intn(3) == 0 {
				m[k] = []any{}
			}
		}
	case 9: // odd path strings in the table
		if ps, ok := m["paths"].([]any); ok && len(ps) > 0 {
			ps[rng.Intn(len(ps))] = pick(oddPaths)
		}
	case 10: // an unapproved program
		m["processes"] = append(procs(), map[string]any{"processid": json.Number("9"), "commId": json.Number("0"), "execPathId": json.Number("4"), "cmdlineId": pick([]any{json.Number("-1"), json.Number("0"), json.Number("9")})})
	case 11: // digests of odd shape
		if ds, ok := m["digests"].([]any); ok && len(ds) > 0 {
			ds[rng.Intn(len(ds))] = pick([]any{map[string]any{}, map[string]any{"digests": map[string]any{}}, map[string]any{"digests": map[string]any{"sha256": json.Number("5")}}, "x", nil})
		}
	case 12: // exit code and summary
		m["exitcode"] = pick([]any{json.Number("2"), json.Number("0.0"), json.Number("1e0"), "0", nil})
		m["summary"] = pick([]any{map[string]any{"captureMode": "ptrace"}, map[string]any{"captureMode": "trace"}, map[string]any{}, "trace"})
	case 13: // cmd shape
		m["cmd"] = pick([]any{[]any{"mvn"}, []any{"sh", "-c"}, []any{}, []any{json.Number("1")}, "mvn"})
	}
}

// isStrictBuiltinTypeError is the one error class a fall-back may be: a builtin
// type error (eval_type_error) the interpreter raised under strict builtin
// errors, in a body topdown's index pruned. A panic, a conflict, cancellation or
// any other error is not a designed divergence and must not pass as one.
func isStrictBuiltinTypeError(err error) bool {
	var te *topdown.Error
	return errors.As(err, &te) && te.Code == topdown.TypeErr
}

// checkOrFallBack is checkParity except for the one divergence the adapter
// absorbs by design: the interpreter raises a strict builtin error in a rule body
// topdown's index pruned (evalbackend_compiled.go mapErr hands the case to
// topdown). That is counted as a fall-back and every tape variant must raise the
// same error; any other difference, including topdown erroring where the
// interpreter does not, is a mismatch.
func checkOrFallBack(t *testing.T, prog *Program, c parityCase) (fellBack bool) {
	t.Helper()
	in := decode(t, c.input)
	_, werr := topdownRef(context.Background(), c.mods, c.eps, in, "https://example.com/pt")
	got, gerr := prog.Eval(context.Background(), MapInput(in), Options{PredicateType: "https://example.com/pt", Strict: true})
	if werr == nil && gerr != nil {
		if !isStrictBuiltinTypeError(gerr) {
			t.Errorf("%s: topdown answered but the interpreter failed with something other than a strict builtin type error: %v", c.name, gerr)
			return true
		}
		t.Logf("handed back to topdown: %s: %v", c.name, gerr)
		checkTapeParity(t, prog, c, got, gerr)
		return true
	}
	checkParity(t, prog, c)
	return false
}

func TestAdobeBuildMutationsAgreeEverywhere(t *testing.T) {
	mods, eps := adobeBuildMods(t)
	prog := mustCompile(t, mods, eps)
	rng := rand.New(rand.NewSource(20261115))
	n, fellBack := 1500, 0
	if testing.Short() {
		n = 150
	}
	for i := 0; i < n; i++ {
		m := baseTrace()
		for k := 1 + rng.Intn(4); k > 0; k-- {
			mutateTrace(rng, m)
		}
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		if checkOrFallBack(t, prog, parityCase{name: fmt.Sprintf("mutation#%d", i), mods: mods, eps: eps, input: string(b)}) {
			fellBack++
		}
	}
	t.Logf("%d mutated traces, %d answered by the interpreter and equal to topdown on map and tape, %d handed back to topdown on a strict builtin error", n, n-fellBack, fellBack)
}

// FuzzAdobeBuildVsTopdown is the same, with the mutations drawn from the fuzzed seed.
func FuzzAdobeBuildVsTopdown(f *testing.F) {
	for s := uint64(0); s < 16; s++ {
		f.Add(s, uint8(s))
	}
	mods, eps := adobeBuildMods(f)
	var prog *Program
	f.Fuzz(func(t *testing.T, seed uint64, k uint8) {
		if prog == nil {
			prog = mustCompile(t, mods, eps)
		}
		rng := rand.New(rand.NewSource(int64(seed)))
		m := baseTrace()
		for j := 1 + int(k)%6; j > 0; j-- {
			mutateTrace(rng, m)
		}
		b, _ := json.Marshal(m)
		checkOrFallBack(t, prog, parityCase{name: fmt.Sprintf("seed=%d k=%d", seed, k), mods: mods, eps: eps, input: string(b)})
	})
}

// TestAdobeFuzzTimed is the long run of the mutation differential: it reads
// "<seconds> <seed>" from the untracked testdata/adobe_fuzz_budget.txt (absent
// means skip, so the ring never runs it), mutates on up to 8 cores until the
// time is up, and logs cumulative executions, hand-backs and mismatches. Each
// execution is one mutated trace through topdown, the interpreter over a map, a
// whole tape and a 2-chunked tape.
func TestAdobeFuzzTimed(t *testing.T) {
	raw, err := os.ReadFile("testdata/adobe_fuzz_budget.txt")
	if err != nil {
		t.Skip("no testdata/adobe_fuzz_budget.txt")
	}
	var secs int
	var seed int64
	if _, err := fmt.Sscan(string(raw), &secs, &seed); err != nil {
		t.Fatalf("bad budget file: %v", err)
	}
	host, _ := os.Hostname()
	for _, c := range host {
		seed = seed*31 + int64(c)
	}
	mods, eps := adobeBuildMods(t)
	prog := mustCompile(t, mods, eps)
	deadline := time.Now().Add(time.Duration(secs) * time.Second)
	var execs, handedBack atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < min(runtime.GOMAXPROCS(0), 8); w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(seed*1000003 + int64(w)))
			for time.Now().Before(deadline) && !t.Failed() {
				m := baseTrace()
				for k := 1 + rng.Intn(6); k > 0; k-- {
					mutateTrace(rng, m)
				}
				b, _ := json.Marshal(m)
				if checkOrFallBack(t, prog, parityCase{name: fmt.Sprintf("worker=%d exec=%d", w, execs.Load()), mods: mods, eps: eps, input: string(b)}) {
					handedBack.Add(1)
				}
				execs.Add(1)
			}
		}(w)
	}
	wg.Wait()
	t.Logf("ADOBEFUZZ seed=%d seconds=%d execs=%d handed_back=%d mismatches=%v", seed, secs, execs.Load(), handedBack.Load(), t.Failed())
}

// The fall-back exception is exactly strict builtin type errors, nothing wider.
func TestFallBackAcceptsOnlyStrictBuiltinTypeErrors(t *testing.T) {
	typeErr := &topdown.Error{Code: topdown.TypeErr, Message: "object.get: operand 1 must be object but got number"}
	for name, tc := range map[string]struct {
		err  error
		want bool
	}{
		"a strict builtin type error":                 {typeErr, true},
		"one wrapped with context":                    {fmt.Errorf("evaluating: %w", typeErr), true},
		"a conflict":                                  {&topdown.Error{Code: topdown.ConflictErr, Message: "complete rules must not produce multiple outputs"}, false},
		"an internal error":                           {&topdown.Error{Code: topdown.InternalErr, Message: "boom"}, false},
		"a plain error":                               {errors.New("something else"), false},
		"the unsupported-at-runtime sentinel (panic)": {fmt.Errorf("%w: panic: boom", ErrUnsupportedAtRuntime), false},
		"cancellation":                                {context.Canceled, false},
	} {
		if got := isStrictBuiltinTypeError(tc.err); got != tc.want {
			t.Errorf("%s: isStrictBuiltinTypeError = %v, want %v", name, got, tc.want)
		}
	}
}
