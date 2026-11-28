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

package cli

// What a repository assignment change is, and how it is reported
// (docs/design/planned/cilock-policy-bind-ux.md). Everything here reads: it
// compares two rows the gate answered and words the difference. It never
// writes, and it never decides that something applied: a change is done only
// when a row read from the gate shows it.

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// assignmentChange is the state `policy bind pushgate` waits for: release on
// in mode and, when replaces is set, that release off.
type assignmentChange struct {
	release  string
	mode     string
	replaces string
}

// has reports whether the row carries release in any mode. A row whose
// release list the gate could not read carries nothing we can claim.
func (a *gateAssignment) has(release string) bool {
	if a == nil || a.ReleasesUnreadable {
		return false
	}
	for _, r := range a.Releases {
		if r.ReleaseID == release {
			return true
		}
	}
	return false
}

// done is the whole change: the release in the mode, and the replaced one
// gone. holds is checked first, so an unreadable row is never "gone".
func (c assignmentChange) done(a *gateAssignment) bool {
	return a.holds(c.release, c.mode) && (c.replaces == "" || !a.has(c.replaces))
}

// partial is the half a Gates page that only adds leaves behind: the new
// release is on in its mode and the replaced one is still on.
func (c assignmentChange) partial(a *gateAssignment) bool {
	return c.replaces != "" && a.holds(c.release, c.mode) && a.has(c.replaces)
}

// describe names the state in one phrase, for the wait line and the timeout.
func (c assignmentChange) describe() string {
	if c.replaces == "" {
		return fmt.Sprintf("%s in %s", c.release, c.mode)
	}
	return fmt.Sprintf("%s in %s and %s removed", c.release, c.mode, c.replaces)
}

// modeMove is one release whose mode changed between two reads.
type modeMove struct {
	ReleaseID string
	From      string
	To        string
}

// assignmentDelta is what changed between two reads of the same repository.
type assignmentDelta struct {
	Added   []gateRelease
	Removed []gateRelease
	Moved   []modeMove
}

// diffAssignments compares the releases of two rows, each sorted by release id
// so the report does not depend on the order the gate listed them in.
func diffAssignments(before, after *gateAssignment) assignmentDelta {
	var d assignmentDelta
	if before == nil || after == nil {
		return d
	}
	was := map[string]gateRelease{}
	for _, r := range before.Releases {
		was[r.ReleaseID] = r
	}
	now := map[string]bool{}
	for _, r := range after.Releases {
		now[r.ReleaseID] = true
		old, ok := was[r.ReleaseID]
		switch {
		case !ok:
			d.Added = append(d.Added, r)
		case old.Mode != r.Mode:
			d.Moved = append(d.Moved, modeMove{ReleaseID: r.ReleaseID, From: old.Mode, To: r.Mode})
		}
	}
	for _, r := range before.Releases {
		if !now[r.ReleaseID] {
			d.Removed = append(d.Removed, r)
		}
	}
	sort.Slice(d.Added, func(i, j int) bool { return d.Added[i].ReleaseID < d.Added[j].ReleaseID })
	sort.Slice(d.Removed, func(i, j int) bool { return d.Removed[i].ReleaseID < d.Removed[j].ReleaseID })
	sort.Slice(d.Moved, func(i, j int) bool { return d.Moved[i].ReleaseID < d.Moved[j].ReleaseID })
	return d
}

// gateReleaseLabel is how a person knows a release: the definition's name and the
// release's tag, read from the platform. It is display only; the gate's own
// release id is the identity.
type gateReleaseLabel struct {
	Definition string
	Tag        string
}

// releaseLabeler looks labels up for release ids. It returns what it could
// find and never fails the command that asked: a missing label is a "-".
type releaseLabeler func(ctx context.Context, ids []string) map[string]gateReleaseLabel

func labelCells(labels map[string]gateReleaseLabel, id string) (definition, tag string) {
	l, ok := labels[id]
	if !ok {
		return "-", "-"
	}
	return cell(l.Definition), cell(l.Tag)
}

func sortedReleases(rs []gateRelease) []gateRelease {
	out := append([]gateRelease(nil), rs...)
	sort.Slice(out, func(i, j int) bool { return out[i].ReleaseID < out[j].ReleaseID })
	return out
}

// releaseIDs lists the release ids a row carries, sorted, for a label lookup.
func releaseIDs(rows ...[]gateRelease) []string {
	seen := map[string]bool{}
	var ids []string
	for _, rs := range rows {
		for _, r := range rs {
			if !seen[r.ReleaseID] {
				seen[r.ReleaseID] = true
				ids = append(ids, r.ReleaseID)
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// printApplied reports a change the gate now shows. The first line keeps the
// words a script may already match on; the rest says what the person's
// approval did: the generation it was recorded in, every release now assigned
// with its mode, and each release it took off.
func printApplied(out io.Writer, c assignmentChange, before, after *gateAssignment, labels map[string]gateReleaseLabel) {
	repo := cell(after.ConnectionID)
	if c.replaces == "" {
		_, _ = fmt.Fprintf(out, "Assigned: %s is on %s in %s, recorded in generation %d.\n", c.release, repo, c.mode, after.Generation)
	} else {
		_, _ = fmt.Fprintf(out, "Assigned: %s is on %s in %s and %s is off, recorded in generation %d.\n", c.release, repo, c.mode, c.replaces, after.Generation)
	}
	_, _ = fmt.Fprintf(out, "Generation %d (was %d).\n", after.Generation, before.Generation)

	_, _ = fmt.Fprintf(out, "\nReleases now assigned to %s:\n", repo)
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for _, r := range sortedReleases(after.Releases) {
		def, tag := labelCells(labels, r.ReleaseID)
		_, _ = fmt.Fprintf(tw, "  %s\t%s %s\t%s\n", cell(r.ReleaseID), def, tag, cell(r.Mode))
	}
	_ = tw.Flush()

	d := diffAssignments(before, after)
	if len(d.Removed) > 0 {
		_, _ = fmt.Fprintf(out, "\nRemoved:\n")
		tw = tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, r := range d.Removed {
			def, tag := labelCells(labels, r.ReleaseID)
			_, _ = fmt.Fprintf(tw, "  %s\t%s %s\twas %s\n", cell(r.ReleaseID), def, tag, cell(r.Mode))
		}
		_ = tw.Flush()
	}
	if len(d.Moved) > 0 {
		_, _ = fmt.Fprintf(out, "\nMode changed:\n")
		for _, m := range d.Moved {
			_, _ = fmt.Fprintf(out, "  %s  %s -> %s\n", cell(m.ReleaseID), cell(m.From), cell(m.To))
		}
	}
}

// partialHint is said when the new release is on and the replaced one is not
// yet off. The review does not remove a release itself today, so the honest
// next step is to say where the person takes it off.
func partialHint(out io.Writer, c assignmentChange, a *gateAssignment) {
	_, _ = fmt.Fprintf(out, "%s is on in %s (generation %d) but %s is still on. Still waiting for it to be taken off; "+
		"if the review you approved only added the new release, turn the old one off from this repository's row on the Gates page.\n",
		c.release, c.mode, a.Generation, c.replaces)
}

// idsOfChange is every release id a report may name: what the repository
// carries now and what it carried before.
func idsOfChange(before, after *gateAssignment) []string {
	var b, a []gateRelease
	if before != nil {
		b = before.Releases
	}
	if after != nil {
		a = after.Releases
	}
	return releaseIDs(a, b)
}

// currentReleasesText lists the ids a row carries, for an error message.
func currentReleasesText(a *gateAssignment) string {
	if a == nil || len(a.Releases) == 0 {
		return "no release"
	}
	parts := make([]string, 0, len(a.Releases))
	for _, r := range sortedReleases(a.Releases) {
		parts = append(parts, cell(r.ReleaseID)+" ("+cell(r.Mode)+")")
	}
	return strings.Join(parts, ", ")
}
