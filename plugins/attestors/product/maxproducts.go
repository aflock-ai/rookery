// Copyright 2026 TestifySec, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package product

import (
	"fmt"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/fileinventory"
	"github.com/aflock-ai/rookery/attestation/pathenc"
	"github.com/aflock-ai/rookery/attestation/registry"
	inclusionproof "github.com/aflock-ai/rookery/plugins/attestors/inclusion-proof"
)

// maxContributorsShown bounds the "largest contributors" list. Three is enough
// to identify the offender without turning a diagnostic into a wall of paths.
const maxContributorsShown = 3

// dominantChildShare is how much of a directory's product count must sit in a
// single child before the report descends into that child. A `web/` group that
// is 99% `web/node_modules/` should be reported as `web/node_modules/`, because
// that is the directory the operator would actually exclude — but a `src/` group
// spread evenly across ten children should stay reported as `src/`.
const dominantChildShare = 0.8

// maxContributorDepth stops the descent from printing an entire path. Three
// segments names a dependency or build directory in every layout we have seen.
const maxContributorDepth = 3

// GapProductsOverLimit names the coverage gap a product set over
// --attestor-product-max-products records in the predicate (#15872).
const GapProductsOverLimit = "products-over-limit"

// MaxProductsEnv sets the product count limit when the flag is not given. The
// CLI resolves it (flag > env > DefaultMaxProducts); it is declared here so
// every message about the limit names the same variable the CLI reads.
const MaxProductsEnv = "CILOCK_MAX_PRODUCTS"

// CoverageGap is a limit the run crossed, signed in the predicate so a policy
// can see it. Every matched product is still recorded: a gap is only ever
// written where nothing was dropped (see applyProductLimit).
type CoverageGap struct {
	Name    string `json:"name" jsonschema:"enum=products-over-limit"`
	Limit   int    `json:"limit" jsonschema:"minimum=1"`
	Matched int    `json:"matched" jsonschema:"minimum=0"`
}

// CoverageGaps returns the gaps this predicate records.
func (a *Attestor) CoverageGaps() []CoverageGap { return append([]CoverageGap(nil), a.coverageGaps...) }

// LimitWarning is the operator message for a crossed limit, or "".
func (a *Attestor) LimitWarning() string { return a.limitWarning }

// applyProductLimit handles a product set over the limit (#15872).
//
// With a detached inventory (cilock's default compact profile) the run
// continues and EVERY product is recorded: the per-file list lives in the
// signed inventory companion, not in the statement, so the limit's original
// reason -- envelope size -- no longer applies. The predicate records a named
// gap saying the count crossed the limit, which usually means a dependency
// tree was recorded as deliverables.
//
// Without one (the legacy profile, or a set past the inventory's own entry
// ceiling) the run is refused, as before. Keeping a subset would sign a
// truncated product set under the unchanged product/v0.3 contract, and a
// legacy verifier that ignores coverageGaps would read it as complete.
func (a *Attestor) applyProductLimit(pairs []productPair) error {
	a.coverageGaps, a.limitWarning, a.limitContributors, a.limitDependencies = nil, "", nil, nil
	if a.maxProducts <= 0 || len(pairs) <= a.maxProducts {
		return nil
	}
	paths := make([]string, 0, len(pairs))
	for _, p := range pairs {
		paths = append(paths, p.normalized)
	}
	a.limitContributors = topContributors(paths)
	a.limitDependencies = dependencyContributors(paths, a.limitWorkdir())
	a.coverageGaps = []CoverageGap{{Name: GapProductsOverLimit, Limit: a.maxProducts, Matched: len(pairs)}}
	if a.compactInventory && len(pairs) <= fileinventory.MaxEntries {
		return nil
	}
	reason := "without a detached product inventory (the legacy evidence profile) the products past the limit " +
		"could not be recorded, and a truncated set must not be signed as complete"
	if a.compactInventory {
		reason = fmt.Sprintf("the product inventory holds at most %d entries", fileinventory.MaxEntries)
	}
	msg := a.overLimitMessage(fmt.Sprintf("  impact: the run is refused and no attestation is written: %s.\n", reason))
	a.coverageGaps = nil
	return fmt.Errorf("%s", msg)
}

// overLimitWarning renders the gap for an operator once the tree and the
// inventory digest are final.
func (a *Attestor) overLimitWarning() string {
	if len(a.coverageGaps) == 0 {
		return ""
	}
	g := a.coverageGaps[0]
	impact := fmt.Sprintf("  impact: none lost. All %d are recorded in the attestation; the predicate records gap %q.\n", g.Matched, g.Name)
	if a.Inventory != nil && a.Inventory.Digest != "" {
		impact = fmt.Sprintf("  impact: none lost. All %d are in the signed product inventory (sha256 %s, written beside --outfile as <outfile>-product-inventory.json); the predicate records gap %q.\n",
			g.Matched, a.Inventory.Digest, g.Name)
	}
	return a.overLimitMessage(impact)
}

// overLimitMessage is the shared shape of every product-limit message: the
// counts with the setting (env var and flag, current and default value), what
// the overflow cost, the likely cause with a ready exclude command, and the
// guide section.
func (a *Attestor) overLimitMessage(impact string) string {
	g := a.coverageGaps[0]
	maxFlag := "--" + registry.AttestorFlagName(Name, optMaxProducts)
	excludeFlag := "--" + registry.AttestorFlagName(Name, optExcludeGlob)
	var b strings.Builder
	fmt.Fprintf(&b, "product attestor: %d files matched, over the product count limit (limit %d, default %d; set %s or %s, 0 = no limit).\n",
		g.Matched, g.Limit, DefaultMaxProducts, MaxProductsEnv, maxFlag)
	b.WriteString(impact)
	needed := neededContributors(a.limitContributors, g.Matched, g.Limit)
	if holder, ok := holdingWorkdir(needed, a.limitWorkdir()); ok {
		a.writeWorkdirCause(&b, holder, g, excludeFlag)
	} else if glob := suggestedExcludeGlob(needed); glob != "" {
		fmt.Fprintf(&b, "  cause: usually a dependency tree recorded as output; exclude it with %s '%s'\n", excludeFlag, glob)
	} else if len(a.limitContributors) > 0 {
		// Unsafe names are diagnostics, never command text: quoted, and no
		// ready-made command is offered for them.
		fmt.Fprintf(&b, "  cause: largest contributor %q (%d files); its name has characters a shell would act on, so no ready-made command is offered.\n",
			a.limitContributors[0].dir, a.limitContributors[0].count)
	}
	fmt.Fprintf(&b, "  see %s", attestation.LargeBuildsProductsAnchor)
	return b.String()
}

// writeWorkdirCause renders the cause line when the directory the counts
// point at also holds the working directory: a traced build under a home
// directory, with a dependency tree installed inside it. `<dir>/**` would
// exclude the build's own output, so it is named, never offered.
func (a *Attestor) writeWorkdirCause(b *strings.Builder, holder contributor, g CoverageGap, excludeFlag string) {
	where := "the file system root"
	if holder.dir != "" && holder.dir != "/" {
		where = fmt.Sprintf("%q", holder.dir)
	}
	glob := dependencyExcludeGlob(a.limitDependencies)
	if glob == "" {
		includeFlag := "--" + registry.AttestorFlagName(Name, optIncludeGlob)
		fmt.Fprintf(b, "  cause: most of these files are under %s, which also holds the working directory, so no ready-made "+
			"exclude is offered: excluding it would drop the build's own output. Exclude the folder that holds the "+
			"dependencies, or select what the build ships with %s.\n", where, includeFlag)
		return
	}
	fmt.Fprintf(b, "  cause: usually a dependency tree recorded as output. Most of these files are under %s, "+
		"which also holds the working directory, so excluding all of it would drop the build's own output.\n", where)
	fmt.Fprintf(b, "  dependency folders seen: %s; exclude them with %s '%s'%s\n",
		describeContributors(a.limitDependencies), excludeFlag, glob, remainingNote(a.limitDependencies, g))
}

type contributor struct {
	dir   string
	count int
}

// dependencyDirNames are directory names that package managers and build
// tools fill with dependencies. A product under one of them is almost always
// an installed dependency recorded as output, so the over-limit hint can name
// them and offer to exclude them by name, which keeps the build's own output
// even when they sit inside the working directory.
var dependencyDirNames = map[string]bool{
	"node_modules":     true,
	".npm":             true,
	".yarn":            true,
	".pnpm-store":      true,
	"bower_components": true,
	".venv":            true,
	"site-packages":    true,
	".gradle":          true,
	".m2":              true,
}

// dependencyContributors counts products by the outermost dependency directory
// name on their path (count-descending, then name), so `a/node_modules/b/node_modules/c`
// counts once, for node_modules. A name the working directory itself sits
// under is skipped: excluding it by name would exclude the working directory.
func dependencyContributors(paths []string, workdir string) []contributor {
	onWorkdir := make(map[string]bool)
	for _, seg := range strings.Split(workdir, "/") {
		if dependencyDirNames[seg] {
			onWorkdir[seg] = true
		}
	}
	counts := make(map[string]int)
	for _, p := range paths {
		segs := strings.Split(p, "/")
		for _, seg := range segs[:len(segs)-1] {
			if dependencyDirNames[seg] && !onWorkdir[seg] {
				counts[seg]++
				break
			}
		}
	}
	out := make([]contributor, 0, len(counts))
	for name, n := range counts {
		out = append(out, contributor{dir: name, count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].dir < out[j].dir
	})
	return out
}

// describeContributors lists "node_modules (11338 files), .npm (1)".
func describeContributors(cs []contributor) string {
	parts := make([]string, 0, len(cs))
	for i, c := range cs {
		if i == 0 {
			parts = append(parts, fmt.Sprintf("%s (%d files)", c.dir, c.count))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", c.dir, c.count))
	}
	return strings.Join(parts, ", ")
}

// remainingNote says when excluding the named dependency folders would still
// leave the set over the limit, so the operator is not surprised by a second
// warning.
func remainingNote(cs []contributor, g CoverageGap) string {
	left := g.Matched
	for _, c := range cs {
		left -= c.count
	}
	if left <= g.Limit {
		return ""
	}
	return fmt.Sprintf(" (that leaves %d, still over the limit of %d)", left, g.Limit)
}

// dependencyExcludeGlob renders an exclude pattern that matches the named
// dependency directories anywhere on an absolute traced path:
// `**/node_modules/**`, or `{**/node_modules/**,**/.npm/**}` for several. The
// names come from dependencyDirNames, never from the build, so they are safe
// as command text.
//
// Not `{**/,}node_modules/**`: gobwas/glob compiles that single-alternative
// prefix form to a pattern that matches nothing, absolute or relative, and
// `{**/,}{node_modules,.npm}/**` matches only relative paths
// (TestDependencyExcludeGlobMatchesTracedPaths pins this).
func dependencyExcludeGlob(cs []contributor) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		parts = append(parts, "**/"+c.dir+"/**")
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return "{" + strings.Join(parts, ",") + "}"
	}
}

// holdingWorkdir returns the first contributor whose `<dir>/**` would also
// exclude the working directory (it is the working directory or one of its
// ancestors). workdir is "" when the products are workdir-relative (walk mode),
// where no contributor can hold it.
func holdingWorkdir(cs []contributor, workdir string) (contributor, bool) {
	if workdir == "" {
		return contributor{}, false
	}
	for _, c := range cs {
		if c.dir == "" || c.dir == "/" || c.dir == workdir || strings.HasPrefix(workdir, c.dir+"/") {
			return c, true
		}
	}
	return contributor{}, false
}

// limitWorkdir is the working directory in the form trace-mode product keys
// use (recorded, slash-separated, no trailing slash), or "" in walk mode,
// whose keys are relative to it.
func (a *Attestor) limitWorkdir() string {
	if a.traceAbsWorkdir == "" {
		return ""
	}
	w := strings.TrimRight(inclusionproof.NormalizePath(pathenc.Recorded(a.traceAbsWorkdir)), "/")
	if w == "" {
		// The filesystem root trims to nothing, which is the walk-mode sentinel: keep it as "/" so a traced
		// build started at / is still protected from an exclude that would drop its own output.
		return "/"
	}
	return w
}

// neededContributors returns the shortest prefix of the (count-descending)
// safe contributors whose exclusion brings total at or under limit, so the
// suggested fix drops no directory it does not need to: a 36-file tests/ next
// to a 15,953-file .venv/ may hold the very report the step records. When the
// listed contributors cannot reach the limit together, all of them are
// returned; the message also offers raising the limit.
func neededContributors(cs []contributor, total, limit int) []contributor {
	var out []contributor
	remaining := total
	for _, c := range cs {
		if !shellSafePath(c.dir) {
			continue
		}
		out = append(out, c)
		remaining -= c.count
		if remaining <= limit {
			break
		}
	}
	return out
}

// shellSafePath reports whether a path may be interpolated into the suggested
// command.
//
// THIS IS AN ALLOWLIST ON PURPOSE. The paths come from the build's own output,
// which in a supply-chain tool is data an attacker may influence, and the output
// is a command we invite the operator to paste into a shell. A blocklist of
// "dangerous characters" is the wrong shape: it has to be complete to be
// correct, and the input it must catch is by construction the unusual one nobody
// enumerated. So: letters, digits, and the four punctuation characters real
// directory names need. Everything else is data, not command text.
//
// A leading '-' is rejected separately. It is shell-inert, but it turns the path
// into something the receiving program may read as a flag.
func shellSafePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "-") {
		return false
	}
	for _, r := range p {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '.' || r == '_' || r == '-' || r == '/':
		default:
			return false
		}
	}
	// ".." would let the pasted suggestion reach outside the workspace.
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return false
		}
	}
	return true
}

// suggestedExcludeGlob renders a copy-pasteable glob covering the contributors
// that are safe to interpolate. It returns "" when none are, so the caller omits
// the command rather than emitting one the operator must audit before using.
//
// A single directory gets a plain pattern; several get the brace form, which is
// what gobwas/glob accepts and what the exclude-glob flag already compiles.
func suggestedExcludeGlob(cs []contributor) string {
	parts := make([]string, 0, len(cs))
	for _, c := range cs {
		if !shellSafePath(c.dir) {
			continue
		}
		parts = append(parts, c.dir+"/**")
	}
	switch len(parts) {
	case 0:
		return ""
	case 1:
		return parts[0]
	default:
		return "{" + strings.Join(parts, ",") + "}"
	}
}

// topContributors ranks directories by how many products they hold.
//
// It reports the directory an operator would actually exclude, which is not
// always the top-level one: a monorepo whose products are 40,000 files under
// `web/node_modules/` should be told `web/node_modules`, not `web`. So a group
// descends into its child whenever that child holds nearly all of it.
//
// One pass builds every directory prefix count up to maxContributorDepth, and
// the descent then reads that map. This runs on the pathological input by
// construction — the check exists for the 83,000-file case, so anything
// quadratic in the path count would hang exactly when it is needed.
func topContributors(paths []string) []contributor {
	// prefixCount[d] = how many paths live under directory d.
	prefixCount := make(map[string]int, len(paths))
	// children[d] = the set of immediate child directories of d that hold products.
	children := make(map[string]map[string]struct{})

	for _, p := range paths {
		segs := strings.Split(p, "/")
		// segs[len-1] is the file name, so directories run to len(segs)-1.
		limit := min(len(segs)-1, maxContributorDepth)
		for depth := 1; depth <= limit; depth++ {
			dir := strings.Join(segs[:depth], "/")
			prefixCount[dir]++
			if depth > 1 {
				parent := strings.Join(segs[:depth-1], "/")
				if children[parent] == nil {
					children[parent] = make(map[string]struct{})
				}
				children[parent][dir] = struct{}{}
			}
		}
	}

	// Rank the top-level directories, then descend each one.
	out := make([]contributor, 0, 8)
	for dir, n := range prefixCount {
		if strings.Contains(dir, "/") {
			continue // only depth-1 roots seed the ranking
		}
		label, count := descend(dir, n, prefixCount, children)
		out = append(out, contributor{dir: label, count: count})
	}

	// Count descending, then path ascending so the output is deterministic
	// for equal counts — an error message that reorders between runs is a
	// diff nobody can read.
	sort.Slice(out, func(i, j int) bool {
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].dir < out[j].dir
	})
	if len(out) > maxContributorsShown {
		out = out[:maxContributorsShown]
	}
	return out
}

// descend walks from dir into its dominant child for as long as one child holds
// at least dominantChildShare of the current directory's products.
func descend(dir string, count int, prefixCount map[string]int, children map[string]map[string]struct{}) (string, int) {
	for depth := 1; depth < maxContributorDepth; depth++ {
		best, bestN := "", 0
		for child := range children[dir] {
			if n := prefixCount[child]; n > bestN || (n == bestN && child < best) {
				best, bestN = child, n
			}
		}
		if best == "" || count == 0 || float64(bestN)/float64(count) < dominantChildShare {
			break
		}
		dir, count = best, bestN
	}
	return dir, count
}
