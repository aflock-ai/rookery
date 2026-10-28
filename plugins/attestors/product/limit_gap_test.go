// jade:ring local
// Copyright 2026 TestifySec, Inc.
// SPDX-License-Identifier: Apache-2.0

package product

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
)

// #15872: parse-server 3.1.0 matched 11,115 products against the 10,000 cap and
// cilock refused the build, so detection got no attestation at all. A large
// build must never fail just because it is large: over the cap the run
// succeeds, records a NAMED gap in the predicate, and never drops a product
// without saying so.

// overLimitMessage runs buildTree, requires it to SUCCEED over the cap, and
// returns the operator warning it produced.
func overLimitMessage(t *testing.T, a *Attestor) string {
	t.Helper()
	if err := a.buildTree(); err != nil {
		t.Fatalf("a product set over the cap must not fail the build (#15872), got: %v", err)
	}
	msg := a.LimitWarning()
	if msg == "" {
		t.Fatal("over the cap, the attestor must explain what it did in a warning")
	}
	return msg
}

func gapOf(t *testing.T, a *Attestor) CoverageGap {
	t.Helper()
	gaps := a.CoverageGaps()
	if len(gaps) != 1 || gaps[0].Name != GapProductsOverLimit {
		t.Fatalf("want exactly one %q gap, got %+v", GapProductsOverLimit, gaps)
	}
	return gaps[0]
}

// The parse-server shape: 11,115 products, most under node_modules, default cap,
// compact profile (cilock's default). Every product stays in the tree and the
// detached inventory; the gap says the limit was crossed and nothing was lost.
func TestOverLimit_CompactRecordsEveryProductInTheInventory(t *testing.T) {
	a := New(WithCompactInventory(0))
	SetProductsForTesting(a, productSet(t, map[string]int{"work/node_modules": 10900, "work/lib": 215}))

	msg := overLimitMessage(t, a)
	if a.TreeSize != 11115 {
		t.Fatalf("compact must keep all 11,115 products in the tree, got %d", a.TreeSize)
	}
	if a.Inventory == nil || a.Inventory.State != "detached" || a.Inventory.FileCount != 11115 {
		t.Fatalf("the full list must sit in the detached product inventory, got %+v", a.Inventory)
	}
	g := gapOf(t, a)
	if g.Limit != DefaultMaxProducts || g.Matched != 11115 {
		t.Fatalf("gap must name the limit and what matched, got %+v", g)
	}
	if !strings.Contains(msg, a.Inventory.Digest) {
		t.Errorf("the warning must name the inventory digest it bound the products to:\n%s", msg)
	}

	// The gap is signed: it survives the predicate round trip a verifier does.
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"coverageGaps"`) {
		t.Fatalf("the gap must be in the signed predicate:\n%.400s", raw)
	}
	var back Attestor
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatalf("a compact parent carrying a gap must decode: %v", err)
	}
	if got := back.CoverageGaps(); len(got) != 1 || got[0] != g {
		t.Fatalf("decoded gap %+v, want %+v", got, g)
	}
}

// Without a detached inventory there is nowhere to put the overflow. Keeping a
// subset would sign a truncated product set under the unchanged product/v0.3
// contract, and a legacy verifier ignores coverageGaps, so it would read as
// complete. The legacy profile still refuses -- with the full message standard.
func TestOverLimit_LegacyStillRefuses(t *testing.T) {
	a := New(WithMaxProducts(100))
	SetProductsForTesting(a, productSet(t, map[string]int{"node_modules": 400, "dist": 3}))
	err := a.buildTree()
	if err == nil {
		t.Fatal("legacy overflow must refuse rather than sign a truncated product set")
	}
	msg := err.Error()
	for _, want := range []string{"403", "refused", MaxProductsEnv, "--" + registry.AttestorFlagName(Name, optMaxProducts),
		"default 10000", attestation.LargeBuildsProductsAnchor, "node_modules/**"} {
		if !strings.Contains(msg, want) {
			t.Errorf("refusal must contain %q:\n%s", want, msg)
		}
	}
	if raw, _ := json.Marshal(a); strings.Contains(string(raw), "coverageGaps") {
		t.Error("a refused run records no gap")
	}
}

func TestOverLimit_UnderTheCapRecordsNoGap(t *testing.T) {
	a := New(WithMaxProducts(100))
	SetProductsForTesting(a, productSet(t, map[string]int{"dist": 50}))
	if err := a.buildTree(); err != nil {
		t.Fatal(err)
	}
	if len(a.CoverageGaps()) != 0 || a.LimitWarning() != "" {
		t.Fatalf("no gap and no warning under the cap, got %+v %q", a.CoverageGaps(), a.LimitWarning())
	}
	raw, _ := json.Marshal(a)
	if strings.Contains(string(raw), "coverageGaps") {
		t.Fatal("a predicate under the cap must be byte-identical to before: no coverageGaps key")
	}
}

// Cole's standard for every limit message: the exact setting (env AND flag)
// with its current and default value, what the overflow costs, and the doc.
func TestOverLimit_WarningNamesTheSettingTheCostAndTheDoc(t *testing.T) {
	for name, a := range map[string]*Attestor{
		"compact":        New(WithMaxProducts(100), WithCompactInventory(0)),
		"compact-inline": New(WithMaxProducts(100), WithCompactInventory(1<<20)),
	} {
		SetProductsForTesting(a, productSet(t, map[string]int{"node_modules": 400}))
		msg := overLimitMessage(t, a)
		for _, want := range []string{
			MaxProductsEnv,
			"--" + registry.AttestorFlagName(Name, optMaxProducts),
			"limit 100",
			"default 10000",
			attestation.LargeBuildsProductsAnchor,
			GapProductsOverLimit,
		} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: warning must contain %q:\n%s", name, want, msg)
			}
		}
		if lines := strings.Count(msg, "\n") + 1; lines > 8 {
			t.Errorf("%s: keep the warning to a few lines, got %d:\n%s", name, lines, msg)
		}
	}
}

// Compact, but few enough products to stay inline: the warning must not claim
// they went to an inventory that was never written.
func TestOverLimit_InlineCompactSaysWhereTheProductsAre(t *testing.T) {
	a := New(WithMaxProducts(2), WithCompactInventory(1<<20))
	SetProductsForTesting(a, productSet(t, map[string]int{"dist": 5}))
	msg := overLimitMessage(t, a)
	if a.Inventory != nil {
		t.Fatal("precondition: five leaves fit the inline budget")
	}
	if strings.Contains(msg, "inventory") || !strings.Contains(msg, "recorded in the attestation") {
		t.Fatalf("the warning must say the products are inline:\n%s", msg)
	}
}
