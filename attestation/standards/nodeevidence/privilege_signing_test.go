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

package nodeevidence

import (
	"slices"
	"strings"
	"testing"
)

// developmentSigned is the refusal code contract A4a names.
const developmentSigned = "observer-development-signed"

func refusesDevelopment(got []string) bool {
	return slices.ContainsFunc(got, func(s string) bool { return strings.HasPrefix(s, developmentSigned+":") })
}

// A development-signed observer ran only because this Mac is in our ES
// profile. The default policy must not credit it (macos-alps2-es-appattest.md
// section 5); only a policy that names development does.
func TestVerifyB5RefusesADevelopmentObserverUnlessThePolicyNamesIt(t *testing.T) {
	for _, tc := range []struct {
		name     string
		signing  string
		accepted []string
		credit   bool
	}{
		{"development under the default policy", ObserverSigningDevelopment, nil, false},
		{"development under an empty list", ObserverSigningDevelopment, []string{}, false},
		{"development under a developer-id policy", ObserverSigningDevelopment, []string{ObserverSigningDeveloperID}, false},
		{"development under the dogfood policy", ObserverSigningDevelopment, []string{ObserverSigningDeveloperID, ObserverSigningDevelopment}, true},
		{"developer-id under the default policy", ObserverSigningDeveloperID, nil, true},
		{"developer-id under the dogfood policy", ObserverSigningDeveloperID, []string{ObserverSigningDeveloperID, ObserverSigningDevelopment}, true},
		// The list is the accepted set: naming only development narrows.
		{"developer-id under a development-only policy", ObserverSigningDeveloperID, []string{ObserverSigningDevelopment}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newDarwin(t)
			c.lp.Observer.Signing = tc.signing
			c.sign(t)
			c.p.AcceptedObserverSigning = tc.accepted
			got := readbackFailures(Verify(c.in, c.p))
			if (len(got) == 0) != tc.credit {
				t.Fatalf("B5 failures %q, want credit=%t", got, tc.credit)
			}
			if !tc.credit && tc.signing == ObserverSigningDevelopment && !refusesDevelopment(got) {
				t.Fatalf("B5 refused %q without naming %s", got, developmentSigned)
			}
		})
	}
}

// Every value outside the enum is refused, whatever the policy lists: the
// verifier decodes without a schema validator, so the check is the enum.
func TestVerifyB5RefusesAnUnknownObserverSigning(t *testing.T) {
	for _, s := range []string{"", "Development", "Developer-ID", "developer-id ", "developer_id", "ad-hoc", "development,developer-id", "apple-distribution"} {
		t.Run(s, func(t *testing.T) {
			c := newDarwin(t)
			c.lp.Observer.Signing = s
			c.sign(t)
			c.p.AcceptedObserverSigning = []string{ObserverSigningDeveloperID, ObserverSigningDevelopment, s}
			if got := readbackFailures(Verify(c.in, c.p)); len(got) == 0 {
				t.Fatalf("B5 credited observer signing %q", s)
			}
		})
	}
}

// v1 still verifies, as v1, and every v1 statement is a development
// observer's: v1's node knew only the Apple Development requirement.
func TestVerifyB5ReadsV1AsADevelopmentObserver(t *testing.T) {
	v1 := func(t *testing.T, c *darwinCase, mut func(map[string]any)) {
		t.Helper()
		m := asMap(t, c.lp)
		delete(m["observer"].(map[string]any), "signing")
		delete(m, "root_pid")
		delete(m, "root_execs")
		delete(m, "root_execs_omitted")
		mut(m)
		c.ps.PredicateType = PrivilegePredicateTypeV1
		c.in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", c.ps, m)
	}
	t.Run("default policy refuses it as development", func(t *testing.T) {
		c := newDarwin(t)
		v1(t, c, func(map[string]any) {})
		if got := readbackFailures(Verify(c.in, c.p)); !refusesDevelopment(got) {
			t.Fatalf("B5 failures %q, want %s", got, developmentSigned)
		}
	})
	// v1 names no root and no exec chain, so even the dogfood policy, which
	// credits its development observer, refuses it on those two rows alone.
	t.Run("dogfood policy credits its signing, never its descent or chain", func(t *testing.T) {
		c := newDarwin(t)
		v1(t, c, func(map[string]any) {})
		c.p.AcceptedObserverSigning = []string{ObserverSigningDeveloperID, ObserverSigningDevelopment}
		got := readbackFailures(Verify(c.in, c.p))
		if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, "agent pid not under the job") }) ||
			slices.ContainsFunc(got, func(s string) bool { return !strings.Contains(s, "root_pid") && !strings.Contains(s, "exec chain") }) {
			t.Fatalf("a v1 statement under the dogfood policy: B5 failures %q, want only its missing root and chain", got)
		}
	})
	t.Run("a v1 statement claiming developer-id is refused", func(t *testing.T) {
		c := newDarwin(t)
		v1(t, c, func(m map[string]any) { m["observer"].(map[string]any)["signing"] = ObserverSigningDeveloperID })
		c.p.AcceptedObserverSigning = []string{ObserverSigningDeveloperID, ObserverSigningDevelopment}
		if got := readbackFailures(Verify(c.in, c.p)); len(got) == 0 {
			t.Fatal("B5 credited a v1 statement that carries a signing class v1 does not have")
		}
	})
	t.Run("a v2 statement without signing is refused", func(t *testing.T) {
		c := newDarwin(t)
		m := asMap(t, c.lp)
		delete(m["observer"].(map[string]any), "signing")
		c.in.Privilege[0] = signPrivilege(t, "nodeevidence-test-node", c.ps, m)
		c.p.AcceptedObserverSigning = []string{ObserverSigningDeveloperID, ObserverSigningDevelopment}
		if got := readbackFailures(Verify(c.in, c.p)); len(got) == 0 {
			t.Fatal("B5 credited a v2 statement with no observer signing")
		}
	})
}
