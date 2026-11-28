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
	"strings"
	"testing"
	"time"
)

// The four tests here use only names that exist on main before this change,
// so they compile there and fail on an assertion: they are the red step of
// docs/design/planned/cilock-policy-bind-ux.md. Every other test of the change
// needs a symbol the change adds.

// The bind waits for the person's approval unless told not to: Cole ran it
// twice on 2026-11-28 and it exited 0 both times with nothing changed.
func TestBindPushgateWaitsByDefault(t *testing.T) {
	f := PolicyBindPushgateCmd().Flags().Lookup("wait")
	if f == nil {
		t.Fatal("policy bind pushgate has no --wait")
	}
	if f.DefValue != "true" {
		t.Fatalf("--wait defaults to %q; the bind must wait for the approval and report the gate's row unless --wait=false", f.DefValue)
	}
}

// Swapping one release for another was two ceremonies and two commands, with
// both releases gating every push in between.
func TestBindPushgateTakesAReplacesFlag(t *testing.T) {
	if PolicyBindPushgateCmd().Flags().Lookup("replaces") == nil {
		t.Fatal("policy bind pushgate has no --replaces")
	}
}

func TestPolicyHasAnAssignmentsCommand(t *testing.T) {
	for _, c := range PolicyCmd().Commands() {
		if c.Name() == "assignments" {
			return
		}
	}
	t.Fatal("cilock policy has no assignments command")
}

// A confirmed bind says what the approval did: the generation it was recorded
// in, every release now assigned with its mode.
func TestWaitReportsTheGenerationAndEveryReleaseWithItsMode(t *testing.T) {
	s := &script{answers: []func() (*gateAssignment, error){
		ok(assignmentWith(7, rel(otherRel, "warn"))),
		ok(assignmentWith(8, rel(otherRel, "warn"), rel(waitRelease, "block"))),
	}}
	out, _, err := runWait(t, s, time.Minute)
	if err != nil {
		t.Fatalf("err = %v\n%s", err, out)
	}
	for _, want := range []string{
		"Generation 8 (was 7).",
		"Releases now assigned to github.com/testifysec/judge:",
		otherRel, "warn", waitRelease, "block",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}
