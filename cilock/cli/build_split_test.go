// jade:ring local

// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
)

func splitTarget(name string, depends ...string) buildinputs.Target {
	return buildinputs.Target{Name: name, Inputs: []string{"**"}, Command: []string{"make", name}, Product: "out/" + strings.ToLower(name), Depends: depends}
}

func keptNames(p buildinputs.Policy) string {
	out := make([]string, 0, len(p.Targets))
	for _, t := range p.Targets {
		out = append(out, t.Name)
	}
	return strings.Join(out, ",")
}

func faultNames(fs []targetFault) string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.Target)
	}
	return strings.Join(out, ",")
}

// Lane 0's baseline: one drafted name a policy refuses stopped all seven
// binaries. The other six are kept, and the bad one is reported with why.
func TestSplitPolicyKeepsEveryTargetThatCanBeJudged(t *testing.T) {
	var p buildinputs.Policy
	for i := range 6 {
		p.Targets = append(p.Targets, splitTarget(fmt.Sprintf("bin%d", i)))
	}
	p.Targets = append(p.Targets, splitTarget("Bin-Seven"))
	kept, faults := splitPolicy(p)
	if keptNames(kept) != "bin0,bin1,bin2,bin3,bin4,bin5" || faultNames(faults) != "Bin-Seven" {
		t.Fatalf("kept %s, faults %v", keptNames(kept), faults)
	}
	if !strings.Contains(faults[0].Why, "lowercase") {
		t.Fatalf("the fault does not say why: %q", faults[0].Why)
	}
	if err := kept.Validate(); err != nil {
		t.Fatalf("the kept policy is not valid: %v", err)
	}
}

func TestSplitPolicyDropsWhatCannotBeBuilt(t *testing.T) {
	bad := splitTarget("bad")
	bad.Product = "/abs"
	p := buildinputs.Policy{Targets: []buildinputs.Target{
		splitTarget("ok"),
		bad,
		splitTarget("needs-bad", "bad"),
		splitTarget("needs-needs-bad", "needs-bad"),
		splitTarget("needs-ghost", "ghost"),
		splitTarget("cyc-a", "cyc-b"),
		splitTarget("cyc-b", "cyc-a"),
		splitTarget("after-cycle", "cyc-a"),
		splitTarget("twice"),
		splitTarget("twice"),
		splitTarget("needs-ok", "ok"),
	}}
	kept, faults := splitPolicy(p)
	if keptNames(kept) != "ok,needs-ok" {
		t.Fatalf("kept %s", keptNames(kept))
	}
	want := "bad,needs-bad,needs-needs-bad,needs-ghost,cyc-a,cyc-b,after-cycle,twice"
	if got := faultNames(faults); got != want {
		t.Fatalf("faults %s, want %s", got, want)
	}
	for _, f := range faults {
		if f.Why == "" {
			t.Errorf("%s has no reason", f.Target)
		}
	}
	if err := kept.Validate(); err != nil {
		t.Fatalf("the kept policy is not valid: %v", err)
	}
}

// A dependent's product that contains, equals or sits inside the product of
// a target it builds on (directly or through another) would take the
// dependency's copied bytes as its own, or write into a product that is
// already done (#21614). It is refused at planning time; the producer and
// unrelated targets are kept.
func TestSplitPolicyRefusesADependentWhoseProductOverlapsADependency(t *testing.T) {
	with := func(name, product string, depends ...string) buildinputs.Target {
		tg := splitTarget(name, depends...)
		tg.Product = product
		return tg
	}
	p := buildinputs.Policy{Targets: []buildinputs.Target{
		with("lib", "dist/lib.a"),
		with("over", "dist", "lib"),              // contains the dependency's product
		with("same", "dist/lib.a", "lib"),        // the same path
		with("under", "dist/lib.a/x", "lib"),     // inside it
		with("case", "DIST", "lib"),              // the same directory on a case-folding filesystem
		with("mid", "out/mid", "lib"),            // no overlap: kept
		with("trans", "dist/sub", "mid"),         // overlaps neither mid nor lib's file: kept
		with("trans-over", "dist", "mid"),        // overlaps lib through mid
		with("sibling", "dist/lib.a.sig", "lib"), // shares a name prefix, not a path: kept
		with("after", "out/after", "over"),       // depends on a refused target
		with("unrelated", "dist"),                // overlaps, but builds on nothing: kept
	}}
	kept, faults := splitPolicy(p)
	if got := keptNames(kept); got != "lib,mid,trans,sibling,unrelated" {
		t.Fatalf("kept %s", got)
	}
	if got := faultNames(faults); got != "over,same,under,case,trans-over,after" {
		t.Fatalf("faults %s", got)
	}
	for _, f := range faults[:5] {
		if !strings.Contains(f.Why, `"lib"`) || !strings.Contains(f.Why, "dist/lib.a") {
			t.Errorf("%s does not name the dependency and its product: %q", f.Target, f.Why)
		}
	}
	if err := kept.Validate(); err != nil {
		t.Fatalf("the kept policy is not valid: %v", err)
	}
}
