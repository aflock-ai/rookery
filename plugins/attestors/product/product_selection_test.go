// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"encoding/json"
	"strings"
	"testing"
)

// #25854: the include and exclude globs decide which written files become
// products, but the predicate cannot say which globs were in effect. The
// member that says so is `selection`. This change is the verifier half: a
// verifier accepts and keeps the member on both predicate representations,
// and the producer does not write it yet (#25866), because a cilock writing
// it into a compact parent was refused by the deployed verifier's closed key
// list (measured on 3c96aeb6, step local-ring).

// producedPredicate signs a small product set with the given options and
// returns the predicate bytes the producer wrote.
func producedPredicate(t *testing.T, opts ...Option) []byte {
	t.Helper()
	a := New(opts...)
	SetProductsForTesting(a, productSet(t, map[string]int{"dist": 3}))
	if err := a.buildTree(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// withMember adds a top-level member to a predicate, the way a producer that
// writes it would.
func withMember(t *testing.T, raw []byte, key string, value any) []byte {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	v, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	obj[key] = v
	out, err := json.Marshal(obj)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var representations = map[string][]Option{
	"inline":  nil,
	"compact": {WithCompactInventory(0)},
}

// Every selection a producer can write decodes on both representations and
// survives the verifier's decode and re-encode unchanged.
func TestSelection_VerifierAcceptsAndKeepsTheMember(t *testing.T) {
	selections := []Selection{
		{IncludeGlob: "*", ExcludeGlob: "**"},
		{IncludeGlob: "*", ExcludeGlob: "{**/,}node_modules/**"},
		{IncludeGlob: "dist/*", ExcludeGlob: ""},
		{IncludeGlob: "", ExcludeGlob: ""},
		{IncludeGlob: "*", ExcludeGlob: "", IncludeGlobSet: true},
		{IncludeGlob: "dist/*", ExcludeGlob: "*.map", IncludeGlobSet: true},
	}
	for name, opts := range representations {
		base := producedPredicate(t, opts...)
		if name == "compact" && !strings.Contains(string(base), `"inventory"`) {
			t.Fatalf("the compact case must exercise the closed parent decoder, got\n%.300s", base)
		}
		for _, want := range selections {
			raw := withMember(t, base, "selection", want)
			var a Attestor
			if err := json.Unmarshal(raw, &a); err != nil {
				t.Fatalf("%s: a predicate carrying selection %+v must decode: %v", name, want, err)
			}
			if got := a.Selection(); got == nil || *got != want {
				t.Fatalf("%s: decoded selection %+v, want %+v", name, got, want)
			}
			again, err := json.Marshal(&a)
			if err != nil {
				t.Fatal(err)
			}
			var b Attestor
			if err := json.Unmarshal(again, &b); err != nil {
				t.Fatalf("%s: re-encoded predicate must decode: %v", name, err)
			}
			if got := b.Selection(); got == nil || *got != want {
				t.Fatalf("%s: selection lost on re-encode: %+v, want %+v", name, got, want)
			}
		}
	}
}

// The compact parent's key list stays closed: accepting selection must not
// open it to anything else.
func TestSelection_CompactParentStillRefusesOtherKeys(t *testing.T) {
	base := producedPredicate(t, WithCompactInventory(0))
	for _, key := range []string{"selections", "Selection ", "globs", "includeGlob"} {
		var a Attestor
		if err := json.Unmarshal(withMember(t, base, key, Selection{IncludeGlob: "*"}), &a); err == nil {
			t.Errorf("a compact parent carrying %q must be refused", key)
		}
	}
}

// Until #25866, no glob option makes the producer write the member, so a
// verifier still running the closed key list keeps reading every predicate.
func TestSelection_ProducerDoesNotWriteItYet(t *testing.T) {
	optionSets := [][]Option{
		nil,
		{WithExcludeGlob("**")},
		{WithIncludeGlob("dist/*")},
		{WithIncludeGlobUserIntent(true)},
		{WithIncludeGlob("dist/*"), WithExcludeGlob("*.map"), WithIncludeGlobUserIntent(true)},
	}
	for name, rep := range representations {
		for _, opts := range optionSets {
			raw := producedPredicate(t, append(append([]Option(nil), opts...), rep...)...)
			if strings.Contains(string(raw), `"selection"`) {
				t.Fatalf("%s: the producer must not write selection before #25866, got\n%.300s", name, raw)
			}
		}
	}
}

// A reused Attestor decoding a predicate with no selection after one with a
// selection must not keep the earlier selection, and producing a tree after a
// decode must not sign the decoded one.
func TestSelection_DecodeAndProduceResetAnEarlierSelection(t *testing.T) {
	plain := producedPredicate(t)
	withSel := withMember(t, plain, "selection", Selection{IncludeGlob: "*", ExcludeGlob: "**"})
	var a Attestor
	if err := json.Unmarshal(withSel, &a); err != nil {
		t.Fatal(err)
	}
	if a.Selection() == nil {
		t.Fatal("first decode must restore the selection")
	}
	if err := json.Unmarshal(plain, &a); err != nil {
		t.Fatal(err)
	}
	if a.Selection() != nil {
		t.Fatalf("a predicate with no selection must decode to none, kept %+v", a.Selection())
	}

	b := New()
	if err := json.Unmarshal(withSel, b); err != nil {
		t.Fatal(err)
	}
	SetProductsForTesting(b, productSet(t, map[string]int{"dist": 2}))
	if err := b.buildTree(); err != nil {
		t.Fatal(err)
	}
	if b.Selection() != nil {
		t.Fatalf("a produced tree must not sign a selection left by a decode, got %+v", b.Selection())
	}
}

// Schema() describes the member, so a predicate carrying it validates against
// the attestor's own declared schema.
func TestSelection_SchemaDeclaresTheField(t *testing.T) {
	raw, err := json.Marshal(New().Schema())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"selection"`, `"includeGlob"`, `"excludeGlob"`, `"includeGlobSet"`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("schema must declare %s", want)
		}
	}
}
