// jade:ring local
// Copyright 2026 The Rookery Contributors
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

package commandrun

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The network paths an eBPF trace cannot record (no accept or receive probe)
// leave its files and its processes complete: a network gap says nothing
// about which files the build read (formal/vuln-verdict B38).
func TestCoverageDimensions_NetworkGapLeavesFilesAndExecComplete(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts()},
	})
	if c.Complete {
		t.Fatal("the overall bit must stay false while any gap is recorded")
	}
	d := c.Dimensions
	if d == nil {
		t.Fatal("no coverage.dimensions")
	}
	if !d.Files.Complete || len(d.Files.Gaps) != 0 {
		t.Errorf("files = %+v, want complete with no gaps", d.Files)
	}
	if !d.Exec.Complete || len(d.Exec.Gaps) != 0 {
		t.Errorf("exec = %+v, want complete with no gaps", d.Exec)
	}
	if d.Network.Complete || !slices.Equal(d.Network.Gaps, []string{GapNetworkPathsUnobserved}) {
		t.Errorf("network = %+v, want incomplete with [%s]", d.Network, GapNetworkPathsUnobserved)
	}
}

// A lost event whose type is unknown (a missed probe hit, a ring-buffer drop,
// an event userspace discarded) may have been an open, an exec or a connect:
// it makes every dimension incomplete.
func TestCoverageDimensions_LostEventsOfUnknownTypeHitEveryDimension(t *testing.T) {
	for name, d := range map[string]TraceDiagnostics{
		GapProbeEventsMissed: {EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts(), ProbeEventsMissed: 3},
		GapEventsDropped:     {EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts(), RingbufOpenatDrops: 2},
		GapEventsRejected:    {EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts(), EventsRejectedByUserspace: 5},
	} {
		t.Run(name, func(t *testing.T) {
			c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive}, Diagnostics: d})
			for dim, dc := range map[string]DimensionCoverage{DimensionFiles: c.Dimensions.Files, DimensionExec: c.Dimensions.Exec, DimensionNetwork: c.Dimensions.Network, DimensionProducts: c.Dimensions.Products} {
				if dc.Complete || !slices.Contains(dc.Gaps, name) {
					t.Errorf("%s = %+v, want incomplete listing %s", dim, dc, name)
				}
			}
		})
	}
}

// A file gap is a file gap only: an unhashed open does not make the process
// tree or the network incomplete.
func TestCoverageDimensions_FileGapStaysInFiles(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts(), UnhashedOpensTotal: 4},
	})
	d := c.Dimensions
	if d.Files.Complete || !slices.Equal(d.Files.Gaps, []string{GapOpensUnhashed}) {
		t.Errorf("files = %+v, want [%s]", d.Files, GapOpensUnhashed)
	}
	if !d.Exec.Complete {
		t.Errorf("exec = %+v, want complete", d.Exec)
	}
	if slices.Contains(d.Network.Gaps, GapOpensUnhashed) {
		t.Errorf("network lists %s: %+v", GapOpensUnhashed, d.Network)
	}
}

// A kind with no stated dimension fails closed: it breaks all four.
func TestCoverageDimensions_UnknownKindFailsClosed(t *testing.T) {
	if got := gapKindDimensions("no-such-kind"); !slices.Equal(got, CoverageDimensionNames()) {
		t.Fatalf("unknown kind -> %v, want every dimension %v", got, CoverageDimensionNames())
	}
	d := coverageDimensions([]TraceGap{{Kind: "no-such-kind"}})
	if d.Files.Complete || d.Exec.Complete || d.Network.Complete || d.Products.Complete {
		t.Fatalf("unknown kind left a dimension complete: %+v", d)
	}
}

// Every gap kind this package emits states its dimensions in
// gapDimensionTable, so a new kind cannot land without that decision. The
// kinds are read from the Gap* constants of trace_coverage.go.
func TestCoverageDimensions_EveryGapKindIsMapped(t *testing.T) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "trace_coverage.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var kinds []string
	ast.Inspect(f, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range vs.Names {
			if !strings.HasPrefix(name.Name, "Gap") || i >= len(vs.Values) {
				continue
			}
			if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				s, _ := strconv.Unquote(lit.Value)
				kinds = append(kinds, s)
			}
		}
		return true
	})
	if len(kinds) < 40 {
		t.Fatalf("found %d Gap* constants; the parse is wrong", len(kinds))
	}
	for _, k := range kinds {
		e, ok := gapDimensionTable[k]
		if !ok {
			t.Errorf("gap kind %q has no entry in gapDimensionTable", k)
			continue
		}
		if len(e.dims) == 0 || e.why == "" {
			t.Errorf("gap kind %q: entry %+v needs at least one dimension and a reason", k, e)
		}
		for _, dm := range e.dims {
			if !slices.Contains(CoverageDimensionNames(), dm) {
				t.Errorf("gap kind %q: unknown dimension %q", k, dm)
			}
		}
	}
}

// coverage.dimensions is written with every dimension and every complete
// bit, so a false never reads as absent.
func TestCoverageDimensions_Serialized(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{Backend: TraceBackendEBPF, Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{OpenWitnessAttached: true, Capture: observedReceipts()}})
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back struct {
		Dimensions map[string]struct {
			Complete *bool    `json:"complete"`
			Gaps     []string `json:"gaps"`
		} `json:"dimensions"`
	}
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	for _, dm := range CoverageDimensionNames() {
		v, ok := back.Dimensions[dm]
		if !ok || v.Complete == nil {
			t.Errorf("dimensions.%s.complete not serialized: %s", dm, b)
		}
	}
	if !*back.Dimensions[DimensionFiles].Complete || *back.Dimensions[DimensionNetwork].Complete {
		t.Errorf("dimensions = %s, want files complete and network not", b)
	}
}

// A product the run cannot be shown to have written (products-unverified on
// overlayfs, which keeps no inode generation) says nothing about which files
// the build read: it makes products incomplete (H10), never files (H4).
func TestCoverageDimensions_ProductGapsAreProductsOnly(t *testing.T) {
	c := deriveTraceCoverage(traceCoverageInput{
		Backend:     TraceBackendEBPF,
		Fanotify:    fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts(), ProductsUnverified: 3, ProductsUnproven: 1},
	})
	d := c.Dimensions
	if !d.Files.Complete || !d.Exec.Complete {
		t.Fatalf("files %+v exec %+v: a product gap must leave both complete", d.Files, d.Exec)
	}
	if d.Products.Complete || !slices.Contains(d.Products.Gaps, GapProductsUnverified) || !slices.Contains(d.Products.Gaps, GapProductsUnproven) {
		t.Fatalf("products = %+v, want incomplete with both product gaps", d.Products)
	}
}

// Cache patterns that removed every traced write leave a run that signs no
// product though it wrote files (#15864). That is a products gap and nothing
// else: the trace saw every open and exec.
func TestCoverageDimensions_CacheRemovedEveryProductIsProductsOnly(t *testing.T) {
	base := traceCoverageInput{
		Backend:  TraceBackendEBPF,
		Fanotify: fanotifyOutcome{State: fanotifyActive},
		Diagnostics: TraceDiagnostics{
			EBPFSendHookAttached: true, OpenWitnessAttached: true, Capture: observedReceipts(),
			ProductsExcludedAsCache: 302,
		},
	}
	// Excluded writes with products left over are the normal shape of a good
	// build (CMakeFiles outnumbers the binaries 100:1): no gap.
	if c := deriveTraceCoverage(base); slices.ContainsFunc(c.Gaps, func(g TraceGap) bool { return g.Kind == GapProductsExcludedByCachePattern }) {
		t.Fatalf("gaps %+v: an exclusion that left products must not be a gap", c.Gaps)
	}

	base.Diagnostics.ProductsAllExcludedAsCache = true
	c := deriveTraceCoverage(base)
	var got *TraceGap
	for i := range c.Gaps {
		if c.Gaps[i].Kind == GapProductsExcludedByCachePattern {
			got = &c.Gaps[i]
		}
	}
	if got == nil || got.Count != 302 {
		t.Fatalf("gaps %+v, want %s with count 302", c.Gaps, GapProductsExcludedByCachePattern)
	}
	if c.Complete {
		t.Fatal("a trace whose cache patterns removed every product must not read complete")
	}
	d := c.Dimensions
	if !d.Files.Complete || !d.Exec.Complete {
		t.Fatalf("files %+v exec %+v: a product gap must leave both complete", d.Files, d.Exec)
	}
	if d.Products.Complete || !slices.Contains(d.Products.Gaps, GapProductsExcludedByCachePattern) {
		t.Fatalf("products = %+v, want incomplete with %s", d.Products, GapProductsExcludedByCachePattern)
	}
}
