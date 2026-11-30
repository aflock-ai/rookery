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
	"io"
	"strings"

	"github.com/aflock-ai/rookery/attestation/buildinputs"
)

// targetFault is a target the policy names that cannot be judged or run.
type targetFault struct {
	Target string `json:"target"`
	Why    string `json:"why"`
}

// splitPolicy keeps every target that can be judged on its own and reports
// the rest, so one bad target never stops the others (a drafted name with a
// capital letter used to stop all seven binaries of a repository). A target
// is dropped when it is invalid by itself, when its name appears twice, when
// it is part of a dependency cycle, when its product overlaps the product of
// a target it builds on, or when it depends on a target that is undefined or
// dropped. The kept policy is valid.
func splitPolicy(p buildinputs.Policy) (buildinputs.Policy, []targetFault) {
	byName := map[string]buildinputs.Target{}
	for _, t := range p.Targets {
		byName[t.Name] = t
	}
	bad := standaloneFaults(p.Targets)
	markCycles(p.Targets, byName, bad)
	markOverlaps(p.Targets, byName, bad)
	for changed := true; changed; {
		changed = dependencyFaults(p.Targets, byName, bad)
	}
	var kept buildinputs.Policy
	var faults []targetFault
	reported := map[string]bool{}
	for _, t := range p.Targets {
		if why, dropped := bad[t.Name]; dropped {
			if !reported[t.Name] {
				faults = append(faults, targetFault{Target: t.Name, Why: why})
				reported[t.Name] = true
			}
			continue
		}
		kept.Targets = append(kept.Targets, t)
	}
	return kept, faults
}

// standaloneFaults is every target that cannot be judged by itself: a name
// the policy holds twice, or a target invalid with its dependencies set aside.
func standaloneFaults(targets []buildinputs.Target) map[string]string {
	bad := map[string]string{}
	count := map[string]int{}
	for _, t := range targets {
		count[t.Name]++
	}
	for _, t := range targets {
		alone := t
		alone.Depends = nil
		if count[t.Name] > 1 {
			bad[t.Name] = "the name appears more than once in the policy"
		} else if err := (buildinputs.Policy{Targets: []buildinputs.Target{alone}}).Validate(); err != nil {
			bad[t.Name] = err.Error()
		}
	}
	return bad
}

// dependencyFaults drops, once, every kept target that depends on a target
// the policy does not define or that is dropped, and reports whether it
// dropped any; the caller repeats it until nothing changes.
func dependencyFaults(targets []buildinputs.Target, byName map[string]buildinputs.Target, bad map[string]string) bool {
	changed := false
	for _, t := range targets {
		if _, dropped := bad[t.Name]; dropped {
			continue
		}
		if why := dependencyFault(t, byName, bad); why != "" {
			bad[t.Name] = why
			changed = true
		}
	}
	return changed
}

func dependencyFault(t buildinputs.Target, byName map[string]buildinputs.Target, bad map[string]string) string {
	for _, d := range t.Depends {
		if _, defined := byName[d]; !defined {
			return fmt.Sprintf("depends on %q, which the policy does not define", d)
		}
		if why, dropped := bad[d]; dropped {
			return fmt.Sprintf("depends on %q, which cannot be built: %s", d, why)
		}
	}
	return ""
}

// markCycles marks every target that reaches itself through its
// dependencies.
func markCycles(targets []buildinputs.Target, byName map[string]buildinputs.Target, bad map[string]string) {
	for _, t := range targets {
		seen := map[string]bool{}
		stack := append([]string(nil), t.Depends...)
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if n == t.Name {
				if _, already := bad[t.Name]; !already {
					bad[t.Name] = "the target is part of a dependency cycle"
				}
				break
			}
			if seen[n] {
				continue
			}
			seen[n] = true
			stack = append(stack, byName[n].Depends...)
		}
	}
}

// markOverlaps marks every target whose product overlaps the product of a
// target it depends on, directly or through another (#21614). A dependent
// builds with its dependencies' products copied into its tree: a product
// that contains one (dist over dist/lib.a) would sign the dependency's bytes
// as its own, and one inside or equal to it writes into a product that is
// already done. Paths are compared case-folded, since a case-insensitive
// filesystem holds DIST and dist/lib.a in one directory.
func markOverlaps(targets []buildinputs.Target, byName map[string]buildinputs.Target, bad map[string]string) {
	for _, t := range targets {
		if _, dropped := bad[t.Name]; dropped {
			continue
		}
		seen := map[string]bool{}
		stack := append([]string(nil), t.Depends...)
		for len(stack) > 0 {
			n := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			d, defined := byName[n]
			if seen[n] || !defined {
				continue
			}
			seen[n] = true
			if productsOverlap(t.Product, d.Product) {
				bad[t.Name] = fmt.Sprintf("its product %q overlaps the product %q of %q, which it builds on", t.Product, d.Product, n)
				break
			}
			stack = append(stack, d.Depends...)
		}
	}
}

// productsOverlap reports whether one repository path is the other or lies
// under it, case-folded.
func productsOverlap(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	return a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/")
}

func printFaults(w io.Writer, faults []targetFault) {
	for _, f := range faults {
		say(w, "  %-24s %-18s %s\n", f.Target, "not judged", f.Why)
	}
}

func firstFault(faults []targetFault) targetFault {
	if len(faults) == 0 {
		return targetFault{}
	}
	return faults[0]
}

// faultsError is the run's failure when any target could not be judged,
// raised only after every other target was judged or run.
func faultsError(faults []targetFault) error {
	if len(faults) == 0 {
		return nil
	}
	names := make([]string, 0, len(faults))
	for _, f := range faults {
		names = append(names, f.Target)
	}
	return fmt.Errorf("%d target(s) in the policy cannot be judged: %s", len(faults), strings.Join(names, ", "))
}
