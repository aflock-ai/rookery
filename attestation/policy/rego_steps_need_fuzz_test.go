// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package policy

// #19083: an independent check on the selective step context. A pruning
// mistake is a false PASS (a deny that no longer fires), so rather than trust
// the analyzer's own tests, this builds random Rego modules over input.steps
// and random step evidence, and requires the full context and the selective
// one (with and without the shared conversion cache) to give the same verdict,
// the same deny messages and the same missing-field refusals.
//
// Three entry points share one generator:
//
//   - TestSelectiveStepsRandomParity runs generated cases for a wall-clock
//     budget (selectiveFuzzBudget). CI runs it for about a second; a long run
//     is `jade remote test --run TestSelectiveStepsRandomParity --count=N`,
//     each repetition drawing a fresh seed.
//   - FuzzSelectiveStepsParity feeds the generator's choices from fuzzer
//     bytes, so `go test -fuzz` can steer it. Its seed corpus runs in CI.
//   - FuzzSelectiveStepsModuleText fuzzes raw module text over fixed evidence,
//     seeded with every policy in the analyzer's test corpus.

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/log"
)

// choose is the generator's source of decisions: random numbers in the
// randomized test, fuzzer bytes in the native fuzz target.
type choose interface{ n(k int) int }

type randChoose struct{ r *rand.Rand }

func (c randChoose) n(k int) int { return c.r.Intn(k) }

type byteChoose struct {
	data []byte
	pos  int
}

func (c *byteChoose) n(k int) int {
	if c.pos >= len(c.data) {
		c.pos++
		return c.pos % k // exhausted: a fixed, varied tail
	}
	b := int(c.data[c.pos])
	c.pos++
	return b % k
}

func pick(c choose, options ...string) string { return options[c.n(len(options))] }

var (
	fzTypes   = []string{needTypeA, needTypeB, needTypeC, "https://example.com/needtest/none/v1"}
	fzFields  = []string{"verdict", "count", "items", "nested", "nope"}
	fzLits    = []string{`"ok"`, `"bad"`, `3`, `4`, `["x","y"]`, `"ref-1"`, `true`, `{"x": 1}`}
	fzCmps    = []string{"==", "!=", "<", ">"}
	fzSteps   = []string{"scan", "scan", "scan", "other"}
	fzIndexes = []string{"_", "0", "1", "i"}
)

func fzBody(c choose) map[string]interface{} {
	b := map[string]interface{}{}
	if c.n(5) != 0 {
		b["verdict"] = pick(c, "ok", "bad")
	}
	if c.n(3) != 0 {
		b["count"] = 3 + c.n(2)
	}
	if c.n(3) == 0 {
		b["items"] = []interface{}{"x", "y"}
	}
	if c.n(3) == 0 {
		b["nested"] = map[string]interface{}{"x": 1}
	}
	return b
}

// fzResults builds random evidence for the steps "scan" and "other".
func fzResults(c choose) map[string]StepResult {
	build := func(name string, nColl int) StepResult {
		var passed []PassedCollection
		for i := 0; i < nColl; i++ {
			var atts []attestation.CollectionAttestation
			seen := map[string]bool{}
			for j, n := 0, 1+c.n(3); j < n; j++ {
				t := fzTypes[c.n(3)]
				if seen[t] && c.n(4) != 0 {
					continue // mostly one body per type; a second one is ambiguous evidence
				}
				seen[t] = true
				atts = append(atts, needAtt(t, fzBody(c)))
			}
			if len(atts) == 0 {
				atts = append(atts, needAtt(needTypeA, fzBody(c)))
			}
			passed = append(passed, needCollection(fmt.Sprintf("ref-%d", i+1), atts...))
		}
		return StepResult{Step: name, Passed: passed}
	}
	return map[string]StepResult{"scan": build("scan", 1+c.n(3)), "other": build("other", 1+c.n(2))}
}

// genState tracks, while one rule body is built, the alias variables in
// scope and the future keywords the body needs.
type genState struct {
	defined map[string]bool // global rules/functions this module defines
	aliases []string
	every   bool
	in      bool
}

func (st *genState) alias(c choose) string {
	if len(st.aliases) == 0 {
		return ""
	}
	return st.aliases[c.n(len(st.aliases))]
}

func fzLit(c choose) string { return pick(c, fzLits...) }
func fzCmp(c choose) string { return pick(c, fzCmps...) }
func fzType(c choose) string {
	return fzTypes[c.n(len(fzTypes))]
}
func fzField(c choose) string { return pick(c, fzFields...) }
func fzStep(c choose) string  { return pick(c, fzSteps...) }

// genExpr returns one body expression (possibly several `;`-joined lines).
func genExpr(c choose, st *genState) string { //nolint:gocognit,gocyclo,funlen
	switch c.n(34) {
	case 0, 1, 2:
		return fmt.Sprintf(`input.steps.%s[%q].%s %s %s`, fzStep(c), fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 3, 4, 5:
		return fmt.Sprintf(`input.steps.%s.collections[%s].attestations[%q].%s %s %s`, fzStep(c), pick(c, fzIndexes...), fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 6:
		switch c.n(4) {
		case 0: // an attestation type by variable, through the collections view
			return fmt.Sprintf(`input.steps.scan.collections[%s].attestations[t3].%s %s %s`, pick(c, fzIndexes...), fzField(c), fzCmp(c), fzLit(c))
		case 1: // the attestations map used as a value
			return fmt.Sprintf(`count(input.steps.scan.collections[%s].attestations) %s %d`, pick(c, fzIndexes...), fzCmp(c), c.n(4))
		default:
			return fmt.Sprintf(`input.steps.scan.collections[%s].%s %s %s`, pick(c, fzIndexes...), pick(c, "reference", "name", "tsaTime", "nope"), fzCmp(c), pick(c, `"ref-1"`, `"ref-2"`, `"scan"`, `"x"`))
		}
	case 7:
		return fmt.Sprintf(`not input.steps.%s[%q].%s`, fzStep(c), fzType(c), fzField(c))
	case 8:
		return fmt.Sprintf(`not input.steps.scan.collections[_].attestations[%q].%s`, fzType(c), fzField(c))
	case 9: // variable step type
		return fmt.Sprintf(`k := %q; input.steps.scan[k].%s %s %s`, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 10: // unbound type variable
		return fmt.Sprintf(`input.steps.scan[t].%s %s %s`, fzField(c), fzCmp(c), fzLit(c))
	case 11: // computed type
		return fmt.Sprintf(`input.steps.scan[concat("", [%q, %q])].%s %s %s`, "https://example.com/needtest/", pick(c, "a/v1", "b/v1", "c/v1"), fzField(c), fzCmp(c), fzLit(c))
	case 12: // step by variable
		return fmt.Sprintf(`s := %q; input.steps[s][%q].%s %s %s`, fzStep(c), fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 13: // iterate steps
		return fmt.Sprintf(`input.steps[_][%q].%s %s %s`, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 14, 15, 16: // alias declaration
		name := pick(c, "c", "d", "e")
		for _, a := range st.aliases {
			if a == name {
				return fmt.Sprintf(`input.steps.scan[%q].verdict %s %s`, fzType(c), fzCmp(c), fzLit(c))
			}
		}
		st.aliases = append(st.aliases, name)
		var decl string
		switch c.n(4) {
		case 0:
			decl = fmt.Sprintf(`%s = input.steps.scan.collections[%s]`, name, pick(c, fzIndexes...))
		case 1:
			st.in = true
			decl = fmt.Sprintf(`some %s in input.steps.scan.collections`, name)
		default:
			decl = fmt.Sprintf(`%s := input.steps.scan.collections[%s]`, name, pick(c, fzIndexes...))
		}
		// A binding with no use proves nothing, so emit it with one.
		return decl + "\n  " + fzAliasUse(c, st)
	case 17, 18, 19: // alias use
		return fzAliasUse(c, st)
	case 20: // a rule-defined name used as the left of =
		if !st.defined["blk"] {
			return fmt.Sprintf(`input.steps.scan[%q].verdict == "ok"`, fzType(c))
		}
		return fmt.Sprintf(`blk = input.steps.scan.collections[%s]`, pick(c, fzIndexes...))
	case 21:
		if !st.defined["blk"] {
			return `input.attestation.id == "sha256:abc"`
		}
		return `count(blk) > 0`
	case 22:
		return fmt.Sprintf(`count(input.steps.%s) %s %d`, fzStep(c), fzCmp(c), c.n(4))
	case 23:
		return fmt.Sprintf(`x := input.steps; count(x) %s %d`, fzCmp(c), c.n(4))
	case 24:
		return fmt.Sprintf(`walk(input.steps.scan, [p, v]); v == %s`, fzLit(c))
	case 25:
		return fmt.Sprintf(`contains(json.marshal(input.steps.scan), %q)`, pick(c, "bad", "ok", "ref-2", "never"))
	case 26:
		return fmt.Sprintf(`object.get(input.steps.scan, %q, {}).%s %s %s`, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 27:
		if !st.defined["known"] {
			return `input.attestation.id == "sha256:abc"`
		}
		return `known[input]`
	case 28:
		return `x := input; x.attestation.id == "sha256:abc"`
	case 29:
		return fmt.Sprintf(`n := count([v | v := input.steps.scan.collections[_].attestations[%q].%s]); n %s %d`, fzType(c), fzField(c), fzCmp(c), c.n(4))
	case 30:
		st.every = true
		return fmt.Sprintf(`every e2 in input.steps.scan.collections { e2.attestations[%q].%s %s %s }`, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 31:
		return fmt.Sprintf(`y := input.steps.scan[%q].%s with input.attestation.id as "z"; y %s %s`, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 32:
		return fmt.Sprintf(`y := input.steps.scan[%q].%s with input.steps.scan as {}; y %s %s`, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	default:
		return fmt.Sprintf(`input.attestation.id %s "sha256:abc"`, pick(c, "==", "!="))
	}
}

// fzLiterals are Rego literals built from the evidence a module will run
// over, so a generated rule can hold exactly the value a pruned context would
// no longer contain: a whole collections entry, or the whole input.
type fzLiterals struct{ entry, input string }

func fzLiteralsFor(results map[string]StepResult) fzLiterals {
	deps := make([]string, 0, len(results))
	for _, name := range []string{"scan", "other"} {
		if _, ok := results[name]; ok {
			deps = append(deps, name)
		}
	}
	ctx, err := buildStepRegoContextNeeded(Step{Name: "gate", AttestationsFrom: deps}, results, nil, nil)
	if err != nil || ctx == nil {
		return fzLiterals{entry: `{}`, input: `{}`}
	}
	steps := map[string]interface{}{}
	for k, v := range ctx {
		if k != externalAttestationsContextKey && k != currentCollectionContextKey && k != preparedStepsContextKey {
			steps[k] = v
		}
	}
	lit := fzLiterals{entry: `{}`, input: `{}`}
	if scan, ok := steps["scan"].(map[string]interface{}); ok {
		if list, ok := scan[stepCollectionsKey].([]interface{}); ok && len(list) > 0 {
			if b, err := json.Marshal(list[0]); err == nil {
				lit.entry = string(b)
			}
		}
	}
	if b, err := json.Marshal(map[string]interface{}{"attestation": map[string]interface{}{"id": "sha256:abc"}, "steps": steps}); err == nil {
		lit.input = string(b)
	}
	return lit
}

// fzAliasUse returns a use of an alias in scope, or a plain check when none is.
func fzAliasUse(c choose, st *genState) string {
	a := st.alias(c)
	if a == "" {
		return `input.attestation.id == "sha256:abc"`
	}
	switch c.n(9) {
	case 0, 1:
		return fmt.Sprintf(`%s.attestations[%q].%s %s %s`, a, fzType(c), fzField(c), fzCmp(c), fzLit(c))
	case 2:
		return fmt.Sprintf(`%s.%s %s %s`, a, pick(c, "reference", "name", "tsaTime", "nope"), fzCmp(c), pick(c, `"ref-1"`, `"scan"`, `"x"`))
	case 3:
		return fmt.Sprintf(`count(%s.attestations) %s %d`, a, fzCmp(c), c.n(4))
	case 4:
		return fmt.Sprintf(`z := %s; z.reference == "ref-1"`, a)
	case 5:
		if !st.defined["helper"] {
			return fmt.Sprintf(`%s.reference == "ref-1"`, a)
		}
		return fmt.Sprintf(`helper(%s)`, a)
	case 6:
		return fmt.Sprintf(`k2 := %q; %s[k2] == "ref-1"`, pick(c, "reference", "name"), a)
	case 7:
		return fmt.Sprintf(`some t2; %s.attestations[t2].verdict == "ok"`, a)
	default:
		return fmt.Sprintf(`%s == input.steps.scan.collections[0]`, a)
	}
}

// genModule returns one Rego module in package pkg.
func genModule(c choose, pkg string, lit fzLiterals) string {
	var globals []string
	st := &genState{defined: map[string]bool{}}
	switch c.n(3) {
	case 0:
		globals = append(globals, `blk[x] { x := input.steps.scan.collections[1] }`)
		st.defined["blk"] = true
	case 1:
		globals = append(globals, `blk := `+lit.entry) // a complete rule equal to a real entry
		st.defined["blk"] = true
	}
	switch c.n(3) {
	case 0:
		globals = append(globals, `known := {{"attestation": {"id": "never"}, "steps": {}}}`)
		st.defined["known"] = true
	case 1:
		globals = append(globals, `known := {`+lit.input+`}`) // holds exactly the whole input
		st.defined["known"] = true
	}
	if c.n(3) == 0 {
		globals = append(globals, `helper(e) { e.reference == "ref-1" }`)
		st.defined["helper"] = true
	}
	if c.n(8) == 0 {
		globals = append(globals, `c := {"reference": "ref-1"}`)
	}
	var rules []string
	for r, nRules := 0, 1+c.n(2); r < nRules; r++ {
		st.aliases = nil
		var exprs []string
		for e, nExprs := 0, 1+c.n(2)+c.n(2); e < nExprs; e++ {
			exprs = append(exprs, genExpr(c, st))
		}
		msg := fmt.Sprintf(`"m%d"`, r)
		if c.n(6) == 0 {
			msg = fmt.Sprintf(`sprintf("v=%%v", [input.steps.scan[%q].%s])`, fzType(c), fzField(c))
		}
		rules = append(rules, fmt.Sprintf("deny[msg] {\n  %s\n  msg := %s\n}", strings.Join(exprs, "\n  "), msg))
	}
	var head []string
	head = append(head, "package "+pkg)
	if st.in || strings.Contains(strings.Join(rules, ""), "some ") {
		head = append(head, "import future.keywords.in")
	}
	if st.every {
		head = append(head, "import future.keywords.every")
	}
	return strings.Join(head, "\n") + "\n" + strings.Join(globals, "\n") + "\n" + strings.Join(rules, "\n") + "\n"
}

// fzStats counts what the generated cases exercised.
type fzStats struct {
	cases, pruned, fallback, denied, refused, passed, other atomic.Int64
}

// compareFullAndSelective evaluates the step's modules over the full context,
// the selective one, and the selective one with the shared conversion cache,
// and returns a description of any divergence.
func compareFullAndSelective(step Step, results map[string]StepResult, stats *fzStats) string {
	run := func(need *stepsNeed, prepared bool) (build string, verdicts []string) {
		ctx, err := buildStepRegoContextNeeded(step, results, nil, need)
		if err != nil {
			return "build error: " + err.Error(), nil
		}
		if prepared {
			ctx = withPreparedSteps(ctx)
		}
		for _, exp := range step.Attestations {
			verdicts = append(verdicts, fmt.Sprint(EvaluateRegoPolicy(imageAttestor(), exp.RegoPolicies, ctx)))
		}
		return "", verdicts
	}
	need := stepRegoNeed(step)
	fullBuild, full := run(nil, false)
	selBuild, sel := run(need, false)
	prepBuild, prep := run(need, true)
	if stats != nil {
		stats.cases.Add(1)
		if need.all {
			stats.fallback.Add(1)
		} else {
			stats.pruned.Add(1)
		}
		for _, v := range full {
			switch {
			case strings.Contains(v, "refusing"), strings.Contains(v, "refused"):
				stats.refused.Add(1)
			case strings.Contains(v, "policy denied"), strings.Contains(v, "rego policy evaluation failed"):
				stats.denied.Add(1)
			case v != "<nil>":
				stats.other.Add(1)
			default:
				stats.passed.Add(1)
			}
		}
	}
	if fullBuild != selBuild || fullBuild != prepBuild {
		return fmt.Sprintf("context build differs:\n full: %q\n selective: %q\n prepared: %q", fullBuild, selBuild, prepBuild)
	}
	for i := range full {
		if sortedLines(full[i]) != sortedLines(sel[i]) || sortedLines(full[i]) != sortedLines(prep[i]) {
			return fmt.Sprintf("verdict differs for expected attestation %d:\n full:      %s\n selective: %s\n prepared:  %s", i, full[i], sel[i], prep[i])
		}
	}
	return ""
}

var compileErrorDetail = regexp.MustCompile(`(rego_[a-z_]+_error): [^\n]*`)

// sortedLines orders a verdict's lines. OPA lists the errors of one failed
// compile (several unsafe variables, say) in map order, so the same module
// run twice can print them in two orders; the set of lines is what must match.
func sortedLines(s string) string {
	// A compile error fails the module before any input is read, so what it
	// says about the input cannot differ; its detail (a recursion cycle's path,
	// an unsafe variable list) can, run to run. Compare the code and position.
	s = compileErrorDetail.ReplaceAllString(s, "$1")
	lines := strings.Split(s, "\n")
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func fzStep0(modules []string) Step {
	step := Step{Name: "gate", AttestationsFrom: []string{"scan", "other"}}
	for i, m := range modules {
		step.Attestations = append(step.Attestations, Attestation{Type: "image", RegoPolicies: []RegoPolicy{{
			Name: fmt.Sprintf("fz%d.rego", i), Module: []byte(m)}}})
	}
	return step
}

func fzCase(c choose) (Step, map[string]StepResult, []string) {
	results := fzResults(c)
	lit := fzLiteralsFor(results)
	nMods := 1 + c.n(2)
	mods := make([]string, nMods)
	for i := range mods {
		mods[i] = genModule(c, fmt.Sprintf("fz%d", i), lit)
	}
	return fzStep0(mods), results, mods
}

func describeCase(mods []string, results map[string]StepResult) string {
	var b strings.Builder
	for i, m := range mods {
		fmt.Fprintf(&b, "--- module %d ---\n%s", i, m)
	}
	for name, r := range results {
		for _, pc := range r.Passed {
			for _, att := range pc.Collection.Collection.Attestations {
				j, _ := json.Marshal(att.Attestation)
				fmt.Fprintf(&b, "step %s %s %s %s\n", name, pc.Collection.Reference, att.Type, j)
			}
		}
	}
	return b.String()
}

func silenceLogs(t testing.TB) {
	t.Helper()
	prev := log.GetLogger()
	log.SetLogger(log.SilentLogger{})
	t.Cleanup(func() { log.SetLogger(prev) })
}

// selectiveFuzzBudget is how long TestSelectiveStepsRandomParity generates
// cases per repetition; SELECTIVE_FUZZ_SECONDS raises it for a long run.
func selectiveFuzzBudget() time.Duration {
	if v := os.Getenv("SELECTIVE_FUZZ_SECONDS"); v != "" {
		var s int
		if _, err := fmt.Sscan(v, &s); err == nil && s > 0 {
			return time.Duration(s) * time.Second
		}
	}
	if testing.Short() {
		return 300 * time.Millisecond
	}
	return time.Second
}

var fzTotals fzStats

func TestSelectiveStepsRandomParity(t *testing.T) {
	silenceLogs(t)
	seed := time.Now().UnixNano()
	r := rand.New(rand.NewSource(seed)) //nolint:gosec // test generator, not security
	var stats fzStats
	deadline := time.Now().Add(selectiveFuzzBudget())
	for time.Now().Before(deadline) {
		step, results, mods := fzCase(randChoose{r})
		if diff := compareFullAndSelective(step, results, &stats); diff != "" {
			t.Fatalf("DIVERGENCE (seed %d)\n%s\n%s", seed, diff, describeCase(mods, results))
		}
	}
	fzTotals.cases.Add(stats.cases.Load())
	fzTotals.pruned.Add(stats.pruned.Load())
	fzTotals.fallback.Add(stats.fallback.Load())
	fzTotals.denied.Add(stats.denied.Load())
	t.Logf("seed=%d cases=%d pruned=%d fallback=%d | per-attestation verdicts: denied=%d refused-missing=%d passed=%d other-errors=%d", seed, stats.cases.Load(), stats.pruned.Load(), stats.fallback.Load(), stats.denied.Load(), stats.refused.Load(), stats.passed.Load(), stats.other.Load())
	// A loaded machine can generate few cases in one budget, so the check that
	// the generator still reaches every path runs on the running total.
	if fzTotals.cases.Load() >= 300 && (fzTotals.pruned.Load() == 0 || fzTotals.fallback.Load() == 0 || fzTotals.denied.Load() == 0) {
		t.Fatalf("the generator no longer reaches every path: pruned=%d fallback=%d denied=%d", fzTotals.pruned.Load(), fzTotals.fallback.Load(), fzTotals.denied.Load())
	}
}

func FuzzSelectiveStepsParity(f *testing.F) {
	for _, seed := range [][]byte{{}, {1}, {7, 3, 9, 14, 17, 2}, {30, 30, 30}, {20, 21, 22, 23, 24}, {255, 128, 64, 32, 16, 8, 4, 2, 1}} {
		f.Add(seed)
	}
	r := rand.New(rand.NewSource(1)) //nolint:gosec // seed corpus filler
	for i := 0; i < 24; i++ {
		b := make([]byte, 48)
		r.Read(b)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		silenceLogs(t)
		step, results, mods := fzCase(&byteChoose{data: data})
		if diff := compareFullAndSelective(step, results, nil); diff != "" {
			t.Fatalf("DIVERGENCE\n%s\n%s", diff, describeCase(mods, results))
		}
	})
}

// FuzzSelectiveStepsModuleText fuzzes the module text itself over fixed
// evidence, seeded with every policy in the analyzer's tests.
func FuzzSelectiveStepsModuleText(f *testing.F) {
	for _, tc := range append(append(needCorpus(), needPartialCorpus()...), needAliasCorpus()...) {
		f.Add("package fzt\n" + tc.module)
	}
	f.Add("package A A.A[A]A.A[A]") // found by -fuzz: a recursion cycle's path is printed in map order
	f.Add("package B\nA{B&C}")      // found by -fuzz: two compile errors, listed in either order
	f.Fuzz(func(t *testing.T, module string) {
		silenceLogs(t)
		step := Step{Name: "gate", AttestationsFrom: []string{"scan"}, Attestations: []Attestation{{Type: "image", RegoPolicies: []RegoPolicy{{Name: "fzt.rego", Module: []byte(module)}}}}}
		if diff := compareFullAndSelective(step, needResults(), nil); diff != "" {
			t.Fatalf("DIVERGENCE\n%s\n--- module ---\n%s", diff, module)
		}
	})
}

// The generator's literals must match what a rule really sees, or the rules
// built from them could never expose a pruning mistake.
func TestSelectiveFuzzLiteralsMatchTheRealInput(t *testing.T) {
	silenceLogs(t)
	results := needResults()
	lit := fzLiteralsFor(results)
	if lit.input == `{}` || lit.entry == `{}` {
		t.Fatalf("the generator built no literals: %+v", lit)
	}
	for name, body := range map[string]string{
		"whole input":      `known := {` + lit.input + `}` + "\n" + `deny[msg] { known[input]; msg := "input matched" }`,
		"complete entry":   `blk := ` + lit.entry + "\n" + `deny[msg] { blk = input.steps.scan.collections[_]; msg := "entry matched" }`,
		"complete entry 2": `blk := ` + lit.entry + "\n" + `deny[msg] { c := input.steps.scan.collections[_]; blk == c; msg := "entry matched" }`,
	} {
		step := Step{Name: "gate", AttestationsFrom: []string{"scan"}, Attestations: []Attestation{{Type: "image", RegoPolicies: []RegoPolicy{{Name: "l.rego", Module: []byte("package fzl\n" + body)}}}}}
		ctx, err := buildStepRegoContextNeeded(step, results, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := fmt.Sprint(EvaluateRegoPolicy(imageAttestor(), step.Attestations[0].RegoPolicies, ctx))
		if diff := compareFullAndSelective(step, results, nil); diff != "" {
			t.Errorf("%s: full and selective contexts differ:\n%s", name, diff)
		}
		if !strings.Contains(got, "matched") {
			t.Errorf("%s: the literal does not match the real input, got %q\nliteral: %.300s", name, got, lit.input)
		}
	}
}
