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

package cli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

// The state a bind waits for, with and without a replaced release
// (docs/design/planned/cilock-policy-bind-ux.md, sections A and B). These run
// against scripted reads of the gate; the helpers (script, ok, fails, rel,
// assignmentWith, waitRelease, otherRel) are policy_assignment_read_test.go's.

const oldRelease = "99999999-8888-4777-8666-555555555555"

func runChange(t *testing.T, s *script, c assignmentChange, timeout time.Duration, labels releaseLabeler) (string, int, error) {
	t.Helper()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	opened := 0
	var out bytes.Buffer
	err := waitForChange(context.Background(), &out, c, assignmentWait{
		read:     s.read,
		open:     func() { opened++ },
		labels:   labels,
		interval: 5 * time.Second,
		timeout:  timeout,
		now:      func() time.Time { return now },
		sleep:    func(_ context.Context, d time.Duration) error { now = now.Add(d); return nil },
	})
	return out.String(), opened, err
}

var swap = assignmentChange{release: waitRelease, mode: "block", replaces: oldRelease}

func TestAChangeIsDoneOnlyWhenTheNewReleaseIsOnAndTheOldOneIsOff(t *testing.T) {
	cases := map[string]struct {
		row           *gateAssignment
		done, partial bool
	}{
		"only the old one":                       {assignmentWith(1, rel(oldRelease, "warn")), false, false},
		"only the new one":                       {assignmentWith(2, rel(waitRelease, "block")), true, false},
		"both on (the review only added)":        {assignmentWith(3, rel(oldRelease, "warn"), rel(waitRelease, "block")), false, true},
		"the new one in the other mode, old on":  {assignmentWith(4, rel(oldRelease, "warn"), rel(waitRelease, "warn")), false, false},
		"the new one in the other mode, old off": {assignmentWith(5, rel(waitRelease, "warn")), false, false},
		"an unreadable list is never gone":       {&gateAssignment{Generation: 6, ReleasesUnreadable: true}, false, false},
		"no answer":                              {nil, false, false},
	}
	for name, c := range cases {
		if got := swap.done(c.row); got != c.done {
			t.Errorf("%s: done = %v, want %v", name, got, c.done)
		}
		if got := swap.partial(c.row); got != c.partial {
			t.Errorf("%s: partial = %v, want %v", name, got, c.partial)
		}
	}
	// With nothing to replace the old rule is unchanged: the release in the mode.
	plain := assignmentChange{release: waitRelease, mode: "block"}
	if !plain.done(assignmentWith(1, rel(oldRelease, "warn"), rel(waitRelease, "block"))) {
		t.Error("a plain change is done once the release is on in the mode, whatever else is on")
	}
	if plain.partial(assignmentWith(1, rel(oldRelease, "warn"), rel(waitRelease, "block"))) {
		t.Error("a plain change has no half")
	}
}

func TestDiffAssignmentsNamesWhatWasAddedRemovedAndMoved(t *testing.T) {
	before := assignmentWith(7, rel(oldRelease, "warn"), rel(otherRel, "warn"))
	after := assignmentWith(9, rel(waitRelease, "block"), rel(otherRel, "block"))
	d := diffAssignments(before, after)
	if len(d.Added) != 1 || d.Added[0].ReleaseID != waitRelease {
		t.Errorf("added = %+v", d.Added)
	}
	if len(d.Removed) != 1 || d.Removed[0].ReleaseID != oldRelease || d.Removed[0].Mode != "warn" {
		t.Errorf("removed = %+v", d.Removed)
	}
	if len(d.Moved) != 1 || d.Moved[0] != (modeMove{ReleaseID: otherRel, From: "warn", To: "block"}) {
		t.Errorf("moved = %+v", d.Moved)
	}
	if d := diffAssignments(nil, after); len(d.Added)+len(d.Removed)+len(d.Moved) != 0 {
		t.Errorf("a missing side has no delta: %+v", d)
	}
}

// The review may only add the new release (the Gates sheet does not take a
// release off today). The command must not call that done, must say what is
// left, and must finish once the old release is off.
func TestReplaceKeepsWaitingThroughTheHalfThatOnlyAddsThenReportsTheRemoval(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){
		ok(assignmentWith(7, rel(oldRelease, "warn"))),
		ok(assignmentWith(7, rel(oldRelease, "warn"))),
		ok(assignmentWith(8, rel(oldRelease, "warn"), rel(waitRelease, "block"))), // the add landed
		ok(assignmentWith(8, rel(oldRelease, "warn"), rel(waitRelease, "block"))), // nothing new: say nothing twice
		ok(assignmentWith(9, rel(waitRelease, "block"))),                          // the removal landed
	}}
	out, opened, err := runChange(t, s, swap, time.Minute, nil)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if opened != 1 || s.reads != 5 {
		t.Fatalf("opened %d, read %d times; want 1 and 5", opened, s.reads)
	}
	if n := strings.Count(out, "is still on"); n != 1 {
		t.Errorf("the half-done state is reported %d times, want once:\n%s", n, out)
	}
	for _, want := range []string{
		"Assigned: " + waitRelease + " is on github.com/testifysec/judge in block and " + oldRelease + " is off, recorded in generation 9.",
		"Generation 9 (was 7).",
		"Removed:", oldRelease, "was warn",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out[strings.Index(out, "Assigned:"):], "recorded in generation 8") {
		t.Errorf("generation 8 was only half of the change:\n%s", out)
	}
}

func TestReplaceThatAlreadyHoldsOpensNothing(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){ok(assignmentWith(12, rel(waitRelease, "block")))}}
	out, opened, err := runChange(t, s, swap, time.Minute, nil)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if opened != 0 || s.reads != 1 {
		t.Fatalf("opened %d, read %d times; want 0 and 1", opened, s.reads)
	}
	if !strings.Contains(out, "Already assigned") || !strings.Contains(out, oldRelease+" is not") || !strings.Contains(out, "generation 12") {
		t.Fatalf("output:\n%s", out)
	}
}

// Nothing to replace: asking a person to approve an add they did not type is
// worse than stopping.
func TestReplaceRefusesAtOnceWhenNeitherReleaseIsOnAndOpensNothing(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){ok(assignmentWith(3, rel(otherRel, "warn")))}}
	out, opened, err := runChange(t, s, swap, time.Hour, nil)
	if code := exitCodeFor(err); code != 64 {
		t.Fatalf("exit %d (%v), want 64\n%s", code, err, out)
	}
	for _, want := range []string{"nothing to replace", oldRelease, otherRel, "drop --replaces"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err lacks %q: %v", want, err)
		}
	}
	if opened != 0 || s.reads != 1 {
		t.Fatalf("opened %d, read %d times; want 0 and 1", opened, s.reads)
	}
}

func TestReplaceTimesOutNamingTheReleaseThatIsStillOn(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){
		ok(assignmentWith(7, rel(oldRelease, "warn"))),
		ok(assignmentWith(8, rel(oldRelease, "warn"), rel(waitRelease, "block"))),
	}}
	out, _, err := runChange(t, s, swap, 30*time.Second, nil)
	if code := exitCodeFor(err); code != 1 {
		t.Fatalf("exit %d (%v), want 1\n%s", code, err, out)
	}
	for _, want := range []string{"timed out without observing the requested release and mode", "replaced release removed", "generation 8", oldRelease + " still on"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err lacks %q: %v", want, err)
		}
	}
}

// A release that is already on in the other mode is not "nothing to replace":
// the change is a mode move plus a removal.
func TestReplaceOfARepositoryThatHoldsTheNewReleaseInTheOtherModeProceeds(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){
		ok(assignmentWith(4, rel(waitRelease, "warn"))),
		ok(assignmentWith(5, rel(waitRelease, "block"))),
	}}
	out, opened, err := runChange(t, s, swap, time.Minute, nil)
	if err != nil || opened != 1 {
		t.Fatalf("err = %v, opened %d\n%s", err, opened, out)
	}
	if !strings.Contains(out, "Mode changed:") || !strings.Contains(out, "warn -> block") {
		t.Fatalf("output lacks the mode move:\n%s", out)
	}
}

// Names are display only: they come from the platform, may be missing, and
// never change the outcome.
func TestAppliedReportShowsNamesWhenTheLabelerHasThemAndIdsWhenItDoesNot(t *testing.T) {
	answers := []func() (*gateAssignment, error){
		ok(assignmentWith(7, rel(oldRelease, "warn"))),
		ok(assignmentWith(8, rel(waitRelease, "block"))),
	}
	var asked []string
	out, _, err := runChange(t, &script{answers: answers}, swap, time.Minute, func(_ context.Context, ids []string) map[string]gateReleaseLabel {
		asked = ids
		return map[string]gateReleaseLabel{waitRelease: {Definition: "judge-trivy", Tag: "v2"}, oldRelease: {Definition: "judge-trivy", Tag: "v1"}}
	})
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	if !strings.Contains(out, "judge-trivy v2") || !strings.Contains(out, "judge-trivy v1") {
		t.Errorf("names missing:\n%s", out)
	}
	if strings.Join(asked, ",") != oldRelease+","+waitRelease && strings.Join(asked, ",") != waitRelease+","+oldRelease {
		t.Errorf("asked for %v, want the two releases the report names", asked)
	}

	out, _, err = runChange(t, &script{answers: answers}, swap, time.Minute, func(context.Context, []string) map[string]gateReleaseLabel { return nil })
	if err != nil {
		t.Fatalf("a labeler that finds nothing must not fail the bind: %v\n%s", err, out)
	}
	if !strings.Contains(out, waitRelease) || !strings.Contains(out, "was warn") {
		t.Errorf("ids missing when no names are found:\n%s", out)
	}
}

// The unknown-outcome and timeout paths of a plain bind are unchanged by
// routing it through waitForChange.
func TestAPlainChangeStillStopsAtOnceWhenTheOutcomeCannotBeKnown(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){ok(assignmentWith(1)), fails(assignmentUnknown("the gate answered 503"))}}
	out, _, err := runChange(t, s, assignmentChange{release: waitRelease, mode: "block"}, time.Hour, nil)
	if code := exitCodeFor(err); code != 2 || s.reads != 2 {
		t.Fatalf("exit %d, %d reads (%v)\n%s", code, s.reads, err, out)
	}
}

// waitForAssignment is the plain bind's wait: waitForChange without a replaced
// release. The command itself calls waitForChange; the readback tests keep
// this spelling.
func waitForAssignment(ctx context.Context, out io.Writer, release, mode string, w assignmentWait) error { //nolint:unparam // every readback test assigns waitRelease
	return waitForChange(ctx, out, assignmentChange{release: release, mode: mode}, w)
}
