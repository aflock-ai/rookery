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
	"os"
	"reflect"
	"testing"
)

func TestTupleDigestIsOrderAndDuplicateIndependent(t *testing.T) {
	a := []Tuple{{"auth/**", "critical"}, {"deploy/**", "critical"}, {"docs/**", "docs"}}
	b := []Tuple{{"docs/**", "docs"}, {"deploy/**", "critical"}, {"auth/**", "critical"}, {"auth/**", "critical"}}
	if TupleDigest(a) != TupleDigest(b) {
		t.Fatal("digest depends on order or duplicates")
	}
	if TupleDigest(a) == TupleDigest(a[:2]) {
		t.Fatal("digest ignores a tuple")
	}
	// Netstring framing: no ambiguity between ("ab","c") and ("a","bc").
	if TupleDigest([]Tuple{{"ab", "c"}}) == TupleDigest([]Tuple{{"a", "bc"}}) {
		t.Fatal("ambiguous framing")
	}
}

func TestTuplesExpandsEveryClassOnce(t *testing.T) {
	m := ClassMap{Entries: []Entry{{"b/**", []string{"z", "y", "y"}}, {"a/**", nil}, {"b/**", []string{"y"}}}}
	want := []Tuple{{"b/**", "y"}, {"b/**", "z"}}
	if got := m.Tuples(); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestParseIsStrict(t *testing.T) {
	ok := `{"entries":[{"pattern":"auth/**","classes":["critical"]}]}`
	m, err := Parse([]byte(ok))
	if err != nil || len(m.Entries) != 1 || m.Digest() != TupleDigest([]Tuple{{"auth/**", "critical"}}) {
		t.Fatalf("ok map: %+v %v", m, err)
	}
	for name, bad := range map[string]string{
		"unknown member":   `{"entries":[],"extra":1}`,
		"unknown in entry": `{"entries":[{"pattern":"a","classes":["x"],"monitored":true}]}`,
		"trailing data":    ok + ` {}`,
		"empty class":      `{"entries":[{"pattern":"a","classes":[""]}]}`,
		"not json":         `entries`,
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

type vectorFile struct {
	Digest []struct {
		Name      string  `json:"name"`
		Tuples    []Tuple `json:"tuples"`
		Canonical string  `json:"canonical"`
		Digest    string  `json:"digest"`
	} `json:"digest"`
}

func TestDigestGoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	if len(vf.Digest) < 7 {
		t.Fatalf("vector file is too thin: %d digest vectors", len(vf.Digest))
	}
	for _, v := range vf.Digest {
		if c := string(canonicalTuples(v.Tuples)); c != v.Canonical {
			t.Errorf("%s canonical: got %q want %q", v.Name, c, v.Canonical)
		}
		if d := TupleDigest(v.Tuples); d != v.Digest {
			t.Errorf("%s digest: got %s want %s", v.Name, d, v.Digest)
		}
	}
}
