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

package classmap

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
)

func complete(changes ...Change) Observed { return Observed{Complete: true, Changes: changes} }
func chg(p string) Change                 { return Change{Path: p, Status: "M"} }
func one(pattern string, classes ...string) ClassMap {
	return ClassMap{Entries: []Entry{{Pattern: pattern, Classes: classes}}}
}

func TestClassifyFailsClosedOnMalformedPattern(t *testing.T) {
	for _, bad := range []string{"[abc", "a\\", "", "/auth/**", "a//b", "a/../b", "{a,b}/x", "a/{b", "a}", "[!a]x", "dir/[!a-c]*", "x[!"} {
		got := one(bad, "critical").Classify(complete(chg("unrelated/file.go")))
		if !reflect.DeepEqual(got.Classes, []string{"critical"}) || got.Hits[0].Reason != ReasonMalformed {
			t.Errorf("pattern %q: %+v", bad, got)
		}
	}
	if got := one("[abc").Classify(complete(chg("x"))); len(got.Classes) != 0 {
		t.Errorf("a class-less malformed entry hit: %+v", got)
	}
}

func TestMalformedPatternMatchesEveryChangedPathAndNoneWhenThereAreNone(t *testing.T) {
	m := one("[abc", "critical")
	if got := m.Classify(complete()); len(got.Classes) != 0 || len(got.Hits) != 0 {
		t.Errorf("complete, no paths: %+v", got)
	}
	got := m.Classify(complete(chg("a.go"), chg("b.go")))
	if !reflect.DeepEqual(got.Classes, []string{"critical"}) || got.Hits[0].MatchedCount != 2 {
		t.Errorf("complete, two paths: %+v", got)
	}
	if got := m.Classify(Observed{}); !reflect.DeepEqual(got.Classes, []string{"critical"}) {
		t.Errorf("incomplete, no paths must still apply the class: %+v", got)
	}
}

func TestClassifyUsesOldAndNewPath(t *testing.T) {
	m := ClassMap{Entries: []Entry{{"auth/**", []string{"critical"}}, {"docs/**", []string{"docs"}}}}
	cases := []struct {
		name string
		in   Observed
		want []string
	}{
		{"rename out", complete(Change{Path: "misc/l.go", OldPath: "auth/l.go", Status: "R"}), []string{"critical"}},
		{"rename in", complete(Change{Path: "docs/a.md", OldPath: "misc/a.md", Status: "R"}), []string{"docs"}},
		{"delete plus add", complete(Change{Path: "auth/l.go", Status: "D"}, Change{Path: "misc/l.go", Status: "A"}), []string{"critical"}},
		{"neither", complete(Change{Path: "misc/b.go", OldPath: "misc/a.go", Status: "R"}), []string{}},
	}
	for _, c := range cases {
		if got := m.Classify(c.in).Classes; !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v want %v", c.name, got, c.want)
		}
	}
}

func TestClassifyIncompleteHitsEveryClassBearingEntry(t *testing.T) {
	m := ClassMap{Entries: []Entry{{"auth/**", []string{"critical"}}, {"deploy/**", []string{"ops", "critical"}}, {"x/**", nil}}}
	for _, o := range []Observed{{}, {Complete: false, Changes: []Change{chg("a")}}} {
		got := m.Classify(o)
		if !got.Incomplete || !reflect.DeepEqual(got.Classes, []string{"critical", "ops"}) || len(got.Hits) != 2 {
			t.Errorf("%+v -> %+v", o, got)
		}
	}
	if got := m.Classify(complete()); got.Incomplete || len(got.Classes) != 0 {
		t.Errorf("complete and empty: %+v", got)
	}
}

func TestClassifyIsCaseInsensitiveOnASCII(t *testing.T) {
	if got := one("auth/**/*.go", "c").Classify(complete(chg("Auth/Login.GO"))); len(got.Classes) != 1 {
		t.Errorf("path folding: %+v", got)
	}
	if got := one("AUTH/**", "c").Classify(complete(chg("auth/x"))); len(got.Classes) != 1 {
		t.Errorf("pattern folding: %+v", got)
	}
	if got := one("\u00c9/**", "c").Classify(complete(chg("\u00e9/x"))); len(got.Classes) != 0 {
		t.Errorf("non-ASCII folded: %+v", got)
	}
}

func TestClassifyMatchedPathsAreBounded(t *testing.T) {
	var changes []Change
	for i := 0; i < 45; i++ {
		changes = append(changes, chg(fmt.Sprintf("auth/f%02d.go", i)))
	}
	h := one("auth/**", "c").Classify(complete(changes...)).Hits[0]
	if h.MatchedCount != 45 || len(h.MatchedPaths) != MaxHitPaths || h.MatchedPaths[19] != "auth/f19.go" {
		t.Fatalf("%+v", h)
	}
}

func randomMap(rng *rand.Rand, n int) ClassMap {
	patterns := []string{"auth/**", "**/*.go", "deploy/*", "docs/**/*.md", "[bad", "{a,b}/x", "Auth/**", "src/**/test_*.py", "vendor/lib", "", "*"}
	classes := []string{"critical", "ops", "docs", "code"}
	var m ClassMap
	for i := 0; i < n; i++ {
		e := Entry{Pattern: patterns[rng.Intn(len(patterns))]}
		for _, c := range classes {
			if rng.Intn(3) == 0 {
				e.Classes = append(e.Classes, c)
			}
		}
		m.Entries = append(m.Entries, e)
	}
	return m
}

func randomObserved(rng *rand.Rand, n int, complete bool) Observed {
	paths := []string{"auth/a.go", "auth/x/y.go", "deploy/prod.yaml", "docs/a/b.md", "src/q/test_a.py", "Auth/B.go", "vendor/lib", "README.md"}
	o := Observed{Complete: complete}
	for i := 0; i < n; i++ {
		c := Change{Path: paths[rng.Intn(len(paths))], Status: "M"}
		if rng.Intn(4) == 0 {
			c.OldPath = paths[rng.Intn(len(paths))]
		}
		o.Changes = append(o.Changes, c)
	}
	return o
}

func TestAddedEntryNeverRemovesAClass(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 500; i++ {
		m := randomMap(rng, 1+rng.Intn(10))
		o := randomObserved(rng, 1+rng.Intn(20), rng.Intn(2) == 0)
		before := m.Classify(o)
		m.Entries = append(m.Entries, randomMap(rng, 1).Entries...)
		after := m.Classify(o)
		in := map[string]bool{}
		for _, c := range after.Classes {
			in[c] = true
		}
		for _, c := range before.Classes {
			if !in[c] {
				t.Fatalf("class %q lost: %v -> %v", c, before.Classes, after.Classes)
			}
		}
	}
}

func TestClassifyIgnoresEntryAndChangeOrder(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	m, o := randomMap(rng, 25), randomObserved(rng, 40, true)
	want, _ := json.Marshal(m.Classify(o))
	for i := 0; i < 20; i++ {
		rng.Shuffle(len(m.Entries), func(a, b int) { m.Entries[a], m.Entries[b] = m.Entries[b], m.Entries[a] })
		rng.Shuffle(len(o.Changes), func(a, b int) { o.Changes[a], o.Changes[b] = o.Changes[b], o.Changes[a] })
		if got, _ := json.Marshal(m.Classify(o)); string(got) != string(want) {
			t.Fatalf("order changed the output:\n%s\n%s", got, want)
		}
	}
}

func TestClassifyGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/classify_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf struct {
		Vectors []struct {
			Name     string          `json:"name"`
			Entries  []Entry         `json:"entries"`
			Observed Observed        `json:"observed"`
			Expected json.RawMessage `json:"expected"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Vectors) < 20 {
		t.Fatalf("only %d vectors", len(vf.Vectors))
	}
	for _, v := range vf.Vectors {
		var want, got any
		_ = json.Unmarshal(v.Expected, &want)
		b, _ := json.Marshal(ClassMap{Entries: v.Entries}.Classify(v.Observed))
		_ = json.Unmarshal(b, &got)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", v.Name, b, v.Expected)
		}
	}
}

func BenchmarkClassify500x2000(b *testing.B) {
	m := ClassMap{}
	for i := 0; i < 500; i++ {
		var p string
		switch i % 4 {
		case 0:
			p = fmt.Sprintf("svc%03d/**", i)
		case 1:
			p = fmt.Sprintf("**/mod%03d/*.go", i)
		case 2:
			p = fmt.Sprintf("deploy/env%03d/*/*.yaml", i)
		default:
			p = fmt.Sprintf("docs/%03d/**/*.md", i)
		}
		m.Entries = append(m.Entries, Entry{Pattern: p, Classes: []string{"c"}})
	}
	o := Observed{Complete: true}
	for i := 0; i < 2000; i++ {
		o.Changes = append(o.Changes, chg(fmt.Sprintf("svc%03d/pkg/sub%d/file%d.go", i%700, i%13, i)))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m.Classify(o)
	}
}

func TestLiteralPrefixOnlySkipsCertainMisses(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	atoms := []string{"a", "b", "ab", "*", "**", "?", "/", "[ab]", "x"}
	segs := []string{"a", "b", "ab", "x", "ba"}
	for i := 0; i < 20000; i++ {
		var p string
		for n := 1 + rng.Intn(5); n > 0; n-- {
			p += atoms[rng.Intn(len(atoms))]
		}
		var path string
		for n := 1 + rng.Intn(4); n > 0; n-- {
			if path != "" {
				path += "/"
			}
			path += segs[rng.Intn(len(segs))]
		}
		if buildinputs.MatchGlob(p, path) && !strings.HasPrefix(path, literalPrefix(p)) {
			t.Fatalf("prefix %q of %q would skip a match on %q", literalPrefix(p), p, path)
		}
	}
}

// A hit records the path that matched. A rename out of a pattern's area
// matched on its OLD path, so naming the new path ("auth/** matched misc/l.go")
// points a reader at a file the pattern does not cover.
func TestMatchedPathIsThePathThatMatched(t *testing.T) {
	rename := func(from, to string) Observed {
		return Observed{Complete: true, Changes: []Change{{Path: to, OldPath: from, Status: "R"}}}
	}
	cases := []struct {
		name    string
		pattern string
		obs     Observed
		want    []string
	}{
		{"rename out: the old path matched", "auth/**", rename("auth/l.go", "misc/l.go"), []string{"auth/l.go"}},
		{"rename in: the new path matched", "docs/**", rename("misc/a.md", "docs/a.md"), []string{"docs/a.md"}},
		{"rename within: both match, the new path is recorded", "auth/**", rename("auth/a.go", "auth/b.go"), []string{"auth/b.go"}},
		{"case: the original spelling is recorded", "auth/**", rename("Auth/L.go", "misc/l.go"), []string{"Auth/L.go"}},
		{"malformed pattern: every change, new path", "a/{b,c}", rename("x/old.go", "y/new.go"), []string{"y/new.go"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ClassMap{Entries: []Entry{{Pattern: c.pattern, Classes: []string{"k"}}}}.Classify(c.obs)
			if len(got.Hits) != 1 || !reflect.DeepEqual(got.Hits[0].MatchedPaths, c.want) {
				t.Fatalf("hits %+v, want matched_paths %v", got.Hits, c.want)
			}
		})
	}
}
