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

// Differential test: the same policy over the eager input (today's strict
// conversion) and over the lazy input, comparing the deny result, the engine
// error text and the strict missing-field probe. The policies are inline shapes
// aimed at the places a lazy object can differ (iteration, walk, whole-object
// comparison and hashing, json.marshal of a subtree, big numbers, object.get,
// every/not/comprehensions) plus every .rego file the repository carries.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/open-policy-agent/opa/ast"
	"github.com/open-policy-agent/opa/rego"
	"github.com/stretchr/testify/require"
)

type lvResult struct {
	denies []string
	err    string
}

// lvEval runs every package's deny of the module set over in. A panic from a
// failed fault propagates to the caller (lazyGuard's job in production).
func lvEval(t *testing.T, in ast.Value, modules ...string) lvResult {
	t.Helper()
	pols := make([]RegoPolicy, len(modules))
	for i, m := range modules {
		pols[i] = RegoPolicy{Name: fmt.Sprintf("m%d", i), Module: []byte(m)}
	}
	return lvEvalPolicies(in, pols)
}

func lvEvalPolicies(in ast.Value, pols []RegoPolicy) lvResult {
	opts := []func(*rego.Rego){
		rego.ParsedInput(in),
		rego.Store(regoDataStore("https://example.com/t")),
		rego.Capabilities(restrictedCapabilities()),
		rego.StrictBuiltinErrors(true),
		rego.UnsafeBuiltins(map[string]struct{}{"http.send": {}, "opa.runtime": {}, "net.lookup_ip_addr": {}}),
	}
	query := ""
	seen := map[string]bool{}
	for _, p := range pols {
		mod, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil {
			return lvResult{err: "parse: " + err.Error()}
		}
		opts = append(opts, rego.ParsedModule(mod))
		path := mod.Package.Path.String() + ".deny"
		if !seen[path] {
			seen[path] = true
			query += path + "\n"
		}
	}
	opts = append(opts, rego.Query(query))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rs, err := rego.New(opts...).Eval(ctx)
	if err != nil {
		return lvResult{err: lvErrorText(err)}
	}
	var out []string
	for _, r := range rs {
		for _, e := range r.Expressions {
			items, _ := e.Value.([]interface{})
			for _, it := range items {
				b, _ := json.Marshal(it)
				out = append(out, string(b))
			}
		}
	}
	sort.Strings(out)
	return lvResult{denies: out}
}

// lvProbeFindings is strictProbes.eval over a parsed input.
func lvProbeFindings(pols []RegoPolicy, in ast.Value) (findings []string, err string) {
	probes := strictProbesCached(pols)
	if probes.err != nil {
		return nil, "probe build: " + probes.err.Error()
	}
	if probes.query == "" {
		return nil, ""
	}
	opts := []func(*rego.Rego){
		rego.ParsedInput(in),
		rego.Store(regoDataStore("https://example.com/t")),
		rego.Capabilities(restrictedCapabilities()),
		rego.StrictBuiltinErrors(true),
		rego.Query(probes.query),
	}
	for _, m := range probes.modules {
		opts = append(opts, rego.ParsedModule(m.Copy()))
	}
	rs, e := rego.New(opts...).Eval(context.Background())
	if e != nil {
		return nil, e.Error()
	}
	for _, r := range rs {
		for _, ex := range r.Expressions {
			if set, ok := ex.Value.([]interface{}); ok {
				for _, m := range set {
					findings = append(findings, fmt.Sprint(m))
				}
			}
		}
	}
	sort.Strings(findings)
	return findings, ""
}

const lvT = `"` + lvV02 + `"`

var lvShapes = map[string]string{
	"adobe stdout read": `package p
build_stdout := object.get(object.get(object.get(object.get(input, "steps", {}), "build", {}), ` + lvT + `, {}), "stdout", "")
ids := {id | m := regex.find_all_string_submatch_n("Successfully built ([0-9a-f]{12})", build_stdout, -1)[_]; id := m[1]}
deny[msg] { count(ids) == 0; msg := "no id" }
deny[msg] { count(ids) > 0; msg := sprintf("ids %v", [ids]) }
`,
	"ground read": `package p
deny[msg] { input.steps.build[` + lvT + `].stdout != "x"; msg := "stdout" }
`,
	"missing field under negation": `package p
deny[msg] { not input.steps.build[` + lvT + `].nosuchfield; msg := "absent" }
`,
	"missing field read": `package p
deny[msg] { input.steps.build[` + lvT + `].nosuchfield == 1; msg := "x" }
`,
	"iterate attestor types": `package p
deny[msg] { some t; input.steps.build[t]; t != "collections"; msg := sprintf("type %v", [t]) }
`,
	"iterate keys of a body": `package p
deny[msg] { some k; input.steps.build[` + lvT + `][k]; msg := sprintf("key %v", [k]) }
`,
	"iterate all values of a body": `package p
deny[msg] { v := input.steps.build[` + lvT + `][_]; is_number(v); msg := sprintf("num %v", [v]) }
`,
	"walk": `package p
deny[msg] { walk(input.steps.build, [p, v]); is_string(v); startswith(v, "Succ"); msg := sprintf("walk %v", [p]) }
`,
	"walk whole input": `package p
deny[msg] { walk(input, [p, v]); v == "sha256:abc"; msg := sprintf("walk %v", [p]) }
`,
	"json.marshal of a subtree": `package p
deny[msg] { s := json.marshal(input.steps.build[` + lvT + `].summary); contains(s, "12345678901234567890"); msg := s }
`,
	"json.marshal of a heavy subtree": `package p
deny[msg] { s := json.marshal(input.steps.build[` + lvT + `].paths); count(s) > 10; msg := "big" }
`,
	"whole object compare": `package p
deny[msg] { input.steps.build[` + lvT + `] == input.steps.build["` + lvV03 + `"]; msg := "same" }
deny[msg] { input.steps.build[` + lvT + `] != input.steps.build["` + lvV03 + `"]; msg := "differ" }
`,
	"whole object in a set": `package p
deny[msg] { s := {input.steps.build[` + lvT + `], input.steps.build["` + lvV03 + `"]}; msg := sprintf("n=%v", [count(s)]) }
`,
	"order of keys and values": `package p
deny[msg] { ks := [k | input.steps.build[` + lvT + `][k]]; msg := sprintf("%v", [ks]) }
deny[msg] { vs := [v | v := input.steps.build[` + lvT + `].summary[_]]; msg := sprintf("%v", [vs]) }
deny[msg] { ts := [t | input.steps.build[t]]; msg := sprintf("%v", [ts]) }
`,
	"count and object.keys": `package p
deny[msg] { msg := sprintf("%v %v", [count(input.steps.build[` + lvT + `]), object.keys(input.steps.build[` + lvT + `])]) }
`,
	"object.union and filter": `package p
deny[msg] { u := object.union(input.steps.build[` + lvT + `], {"extra": 1}); msg := sprintf("%v", [count(u)]) }
deny[msg] { f := object.filter(input.steps.build[` + lvT + `], ["stdout", "cmd"]); msg := json.marshal(f) }
`,
	"big number": `package p
deny[msg] { x := input.steps.build[` + lvT + `].summary.big; msg := sprintf("%v", [x]) }
deny[msg] { x := input.steps.build[` + lvT + `].summary.f; msg := sprintf("%v", [x]) }
`,
	"number arithmetic on exit code": `package p
deny[msg] { input.steps.build[` + lvT + `].exitcode + 1 == 1; msg := "zero" }
`,
	"every": `package p
deny[msg] { not every p in input.steps.build[` + lvT + `].paths { startswith(p, "/work") }; msg := "not all" }
`,
	"comprehension over processes": `package p
deny[msg] { pids := [p.pid | p := input.steps.build[` + lvT + `].processes[_]]; count(pids) > 5; msg := sprintf("%v", [sort(pids)[0]]) }
`,
	"collections view": `package p
deny[msg] { c := input.steps.build.collections[_]; c.attestations[` + lvT + `].exitcode == 0; msg := c.reference }
`,
	"collections view heavy": `package p
deny[msg] { c := input.steps.build.collections[_]; c.attestations[` + lvT + `].processes[_].pid == 1002; msg := "pid" }
`,
	"collections count": `package p
deny[msg] { count(input.steps.build.collections) > 0; msg := "has" }
`,
	"both views": `package p
deny[msg] { input.steps.build.collections[0].attestations[` + lvT + `].stdout == input.steps.build[` + lvT + `].stdout; msg := "agree" }
`,
	"existence of a step": `package p
deny[msg] { not input.steps.nosuch; msg := "no step" }
deny[msg] { input.steps.build; msg := "build exists" }
`,
	"defined check on a heavy member": `package p
deny[msg] { input.steps.build[` + lvT + `].processes; msg := "has processes" }
deny[msg] { not input.steps.build[` + lvT + `].cmdlines; msg := "no cmdlines" }
`,
	"builtin error under strict": `package p
deny[msg] { x := input.steps.build[` + lvT + `].exitcode / 0; msg := sprintf("%v", [x]) }
`,
	"wrong type to a builtin": `package p
deny[msg] { x := count(input.steps.build[` + lvT + `].exitcode); msg := sprintf("%v", [x]) }
`,
	"with whole input": `package p
r { input.steps.build[` + lvT + `].stdout == "swapped" }
deny[msg] { r with input as {"steps": {"build": {` + lvT + `: {"stdout": "swapped"}}}}; msg := "swapped" }
deny[msg] { input.steps.build[` + lvT + `].exitcode == 0; msg := "real" }
`,
	"input attestation": `package p
deny[msg] { input.attestation.own == 1; msg := "own" }
deny[msg] { input.collection.tsaTime; msg := "tsa" }
`,
}

// lvInputs returns, per scenario, the eager and the lazy native inputs.
func lvInputs(t testing.TB) map[string][2]interface{} {
	t.Helper()
	big, bigD := lvCompanion(300, "[INFO] Building\nSuccessfully built 0123456789ab\n")
	small, smallD := lvCompanion(4, "x")
	scenarios := map[string]map[string]StepResult{
		"light": {"build": {Passed: []PassedCollection{lvPassed("a", "build",
			[]attestation.CollectionAttestation{lvSkelAtt(bigD, true, ""), lvRaw("image", `{"id":"sha256:abc"}`)}, big)}}},
		"nolight": {"build": {Passed: []PassedCollection{lvPassed("a", "build",
			[]attestation.CollectionAttestation{lvSkelAtt(bigD, false, ""), lvRaw("image", `{"id":"sha256:abc"}`)}, big)}}},
		"two collections": {"build": {Passed: []PassedCollection{
			lvPassed("b", "build", []attestation.CollectionAttestation{lvSkelAtt(smallD, true, "")}, small),
			lvPassed("a", "build", []attestation.CollectionAttestation{lvSkelAtt(bigD, true, "")}, big)}}},
		"empty step": {},
	}
	out := map[string][2]interface{}{}
	for name, results := range scenarios {
		eager, err := buildStepContextChecked([]string{"build"}, results)
		require.NoError(t, err)
		lazy, err := lvLazyOnly([]string{"build"}, results, nil)
		require.NoError(t, err)
		attestor := map[string]interface{}{"own": json.Number("1")}
		out[name] = [2]interface{}{lvWrap(attestor, eager), lvWrap(attestor, lazy)}
	}
	// A bare attestor (no step context): the input is the body itself.
	raw := `{"a":1,"nested":{"b":[1,2,3],"s":"x"},"big":` + strings.Repeat("1", 40) + `,"arr":[{"k":1},{"k":2}]}`
	ev, err := decodeJSONValue([]byte(raw))
	require.NoError(t, err)
	lv, err := lazyBodyValue([]byte(raw), nil)
	require.NoError(t, err)
	out["bare attestor"] = [2]interface{}{ev, lv}
	return out
}

func TestPageFaultEvaluationMatchesEagerOverTheShapeCorpus(t *testing.T) {
	lvAllLazy(t)
	inputs := lvInputs(t)
	shapeNames := make([]string, 0, len(lvShapes))
	for n := range lvShapes {
		shapeNames = append(shapeNames, n)
	}
	sort.Strings(shapeNames)
	fired := 0
	for _, sname := range shapeNames {
		for iname, in := range inputs {
			t.Run(sname+"/"+iname, func(t *testing.T) {
				lvCompareOne(t, []RegoPolicy{{Name: "m0", Module: []byte(lvShapes[sname])}}, in)
			})
		}
		ev, err := ast.InterfaceToValue(inputs["light"][0])
		require.NoError(t, err)
		if r := lvEvalPolicies(ev, []RegoPolicy{{Name: "m0", Module: []byte(lvShapes[sname])}}); len(r.denies) > 0 {
			fired++
		}
	}
	// A differential over policies that never fire proves nothing.
	require.GreaterOrEqual(t, fired, len(shapeNames)*2/3, "most shapes must produce denies on the reference input")
}

// lvCompareOne asserts deny, error and probe agreement for one policy set and
// one (eager, lazy) native input pair. Each side gets its own conversion, as
// each evaluation does in production.
func lvCompareOne(t *testing.T, pols []RegoPolicy, in [2]interface{}) {
	t.Helper()
	ev, err := ast.InterfaceToValue(in[0])
	require.NoError(t, err)
	lv, err := lazyInputValue(in[1])
	require.NoError(t, err)

	if modulesUseInputWith(pols) {
		// The contract: such a set is evaluated over the strict input.
		lv, err = ast.InterfaceToValue(in[1])
		require.NoError(t, err)
	}
	want := lvEvalPolicies(ev, pols)
	got := lvEvalPolicies(lv, pols)
	require.Equal(t, want, got)

	// The probe reads the same lazy object the deny pass just used, as in
	// production: one object per evaluation, shared in sequence.
	lv2 := lv
	ef, eerr := lvProbeFindings(pols, ev)
	lf, lerr := lvProbeFindings(pols, lv2)
	require.Equal(t, ef, lf, "strict probe findings differ")
	require.Equal(t, eerr, lerr)
}

// Without the static fallback a `with input.<path>` policy leaks on stock OPA.
// This proves the differential can see that bug, so a green run above means
// something (OPA-DEEP-DIVE.md 1.4: 4 of 4 shapes diverged).
func TestPageFaultWithInputPathLeakIsVisibleWithoutTheFallback(t *testing.T) {
	lvAllLazy(t)
	in := lvInputs(t)["light"]
	pol := `package p
r { input.steps.build[` + lvT + `].stdout == "Z" }
deny[msg] { r with input.steps.build[` + lvT + `].stdout as "Z"; msg := sprintf("after %v", [input.steps.build[` + lvT + `].stdout]) }
`
	pols := []RegoPolicy{{Name: "m0", Module: []byte(pol)}}
	require.True(t, modulesUseInputWith(pols))
	ev, _ := ast.InterfaceToValue(in[0])
	lv, _ := lazyInputValue(in[1])
	require.NotEqual(t, lvEvalPolicies(ev, pols), lvEvalPolicies(lv, pols),
		"stock OPA is expected to leak the override through a lazy object; if this starts passing, OPA fixed Copy and the fallback can go")
	// With the fallback, strict input: identical.
	sv, _ := ast.InterfaceToValue(in[1])
	require.Equal(t, lvEvalPolicies(ev, pols), lvEvalPolicies(sv, pols))
}

// Every .rego file in the repository, over every scenario.
func TestPageFaultEvaluationMatchesEagerOverTheRepoPolicies(t *testing.T) {
	lvAllLazy(t)
	root, err := filepath.Abs("../../../..")
	require.NoError(t, err)
	if _, err := os.Stat(filepath.Join(root, "deploy", "dist", "rego")); err != nil {
		t.Skip("not inside the monorepo: no policy corpus to read")
	}
	var files []string
	for _, dir := range []string{"deploy", "kb/sim/policy", "bootstrap", "compliance", "judge-api/internal/bootstrapassets", "judge-api/pkg/pillarpolicy", "subtrees/rookery"} {
		_ = filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".rego") && !strings.Contains(p, "node_modules") {
				files = append(files, p)
			}
			return nil
		})
	}
	sort.Strings(files)
	require.NotEmpty(t, files)
	sets := lvRepoModuleSets(t, root, files)
	// A module of a multi-module set that does not compile alone (v4's
	// code-review-v02.rego reads v3's pred and signers) is only meaningful in
	// its set: alone, both sides would compare one compile error with another.
	companion := map[string]bool{}
	for _, set := range sets {
		for _, m := range set {
			if !lvCompiles([]RegoPolicy{m}) {
				companion[m.Name] = true
			}
		}
	}
	inputs := lvInputs(t)
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		if companion[rel] {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for iname, in := range inputs {
			t.Run(rel+"/"+iname, func(t *testing.T) {
				lvCompareOne(t, []RegoPolicy{{Name: rel, Module: src}}, in)
			})
		}
	}
	for _, set := range sets {
		names := make([]string, len(set))
		for i, m := range set {
			names[i] = m.Name
		}
		label := strings.Join(names, "+")
		require.True(t, lvCompiles(set), "the module set %s, as a policy embeds it, does not compile", label)
		for iname, in := range inputs {
			t.Run(label+"/"+iname, func(t *testing.T) {
				lvCompareOne(t, set, in)
			})
		}
	}
	t.Logf("%d repository policies (%d only in a set) and %d module sets x %d inputs", len(files), len(companion), len(sets), len(inputs))
}

// lvRepoModuleSets is every regopolicies list of two or more modules in a
// *.policy.json under root whose modules are all repository .rego files (by
// content), each module named by its file. Such a list is compiled as one
// module set in production, so it is evaluated as one here.
func lvRepoModuleSets(t *testing.T, root string, regoFiles []string) [][]RegoPolicy {
	t.Helper()
	byContent := map[string]string{}
	for _, f := range regoFiles {
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		rel, _ := filepath.Rel(root, f)
		if _, ok := byContent[string(src)]; !ok {
			byContent[string(src)] = rel
		}
	}
	var sets [][]RegoPolicy
	seen := map[string]bool{}
	var walk func(v interface{})
	walk = func(v interface{}) {
		switch x := v.(type) {
		case map[string]interface{}:
			if set := lvRepoModuleSet(x["regopolicies"], byContent); set != nil {
				key := ""
				for _, m := range set {
					key += m.Name + "\n"
				}
				if !seen[key] {
					seen[key] = true
					sets = append(sets, set)
				}
			}
			for _, k := range lvSortedKeys(x) {
				walk(x[k])
			}
		case []interface{}:
			for _, e := range x {
				walk(e)
			}
		}
	}
	err := filepath.WalkDir(filepath.Join(root, "deploy"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(p, ".policy.json") {
			return nil
		}
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		var doc interface{}
		require.NoError(t, json.Unmarshal(b, &doc), p)
		walk(doc)
		return nil
	})
	require.NoError(t, err)
	return sets
}

// lvRepoModuleSet is v, a regopolicies list, as a module set named by
// repository file, or nil when it holds under two modules or one that is not
// a repository file.
func lvRepoModuleSet(v interface{}, byContent map[string]string) []RegoPolicy {
	raw, ok := v.([]interface{})
	if !ok || len(raw) < 2 {
		return nil
	}
	b, _ := json.Marshal(raw)
	var pols []RegoPolicy
	if json.Unmarshal(b, &pols) != nil {
		return nil
	}
	set := make([]RegoPolicy, 0, len(pols))
	for _, p := range pols {
		name, ok := byContent[string(p.Module)]
		if !ok {
			return nil
		}
		set = append(set, RegoPolicy{Name: name, Module: p.Module})
	}
	return set
}

func lvSortedKeys(m map[string]interface{}) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// lvCompiles reports whether the module set compiles under the engine's
// capabilities.
func lvCompiles(pols []RegoPolicy) bool {
	mods := map[string]*ast.Module{}
	for i, p := range pols {
		m, err := ast.ParseModule(p.Name, string(p.Module))
		if err != nil {
			return false
		}
		mods[fmt.Sprintf("%d:%s", i, p.Name)] = m
	}
	c := ast.NewCompiler().WithCapabilities(restrictedCapabilities())
	c.Compile(mods)
	return !c.Failed()
}

// lvErrorText is an engine error as text, a multi-error compile failure with
// its errors sorted: the compiler reports them in no fixed order, and the
// order is not part of the verdict.
func lvErrorText(err error) string {
	var errs ast.Errors
	if errors.As(err, &errs) && len(errs) > 1 {
		lines := make([]string, len(errs))
		for i, e := range errs {
			lines[i] = e.Error()
		}
		sort.Strings(lines)
		return fmt.Sprintf("%d errors occurred:\n%s", len(lines), strings.Join(lines, "\n"))
	}
	return err.Error()
}
