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
	"time"

	"github.com/aflock-ai/rookery/attestation/intoto"
)

// redigest recomputes boundary_sha256 so a profile change is tested on its own
// merits rather than failing only because the stored digest went stale.
func redigest(t *testing.T, lb *LaunchBoundary) {
	t.Helper()
	d, err := BoundaryDigest(lb.Profile)
	if err != nil {
		t.Fatal(err)
	}
	lb.Profile.BoundarySHA256 = d
}

func addDirective(t *testing.T, lb *LaunchBoundary, key, value string) {
	d := &lb.Profile.Dropins[0]
	d.Directives = append(d.Directives, Directive{"Service", key, value})
	redigest(t, lb)
}

// dropKeys removes every directive with one of keys from the drop-in.
func dropKeys(t *testing.T, lb *LaunchBoundary, keys ...string) {
	d := &lb.Profile.Dropins[0]
	d.Directives = slices.DeleteFunc(d.Directives, func(x Directive) bool { return slices.Contains(keys, x.Key) })
	redigest(t, lb)
}

// setWorkspace replaces the drop-in's workspace pair.
func setWorkspace(t *testing.T, lb *LaunchBoundary, wd, rw string) {
	dropKeys(t, lb, "WorkingDirectory", "ReadWritePaths")
	addDirective(t, lb, "WorkingDirectory", wd)
	addDirective(t, lb, "ReadWritePaths", rw)
}

func TestVerifyRefuses(t *testing.T) {
	cases := []struct {
		name string
		want Check
		mut  func(t *testing.T, in *Inputs, lb *LaunchBoundary, p *Policy)
	}{
		// B2
		{"registration for another key", CheckRegistration, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Registration.Subjects[SubjectNodeKey] = hex64("0")
		}},
		{"node registered by another tenant", CheckRegistration, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Registration.Predicate.Node.TenantID = "66666666-7777-8888-9999-000000000000"
		}},
		{"collection tenant unknown", CheckRegistration, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { in.Collection.TenantID = "" }},
		{"registration revoked", CheckRegistration, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Registration.Revocation = RevocationRevoked
		}},
		// B3
		{"software node key", CheckTPMAttested, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Registration.Predicate.AttestationFormat = "NONE"
			in.Registration.Predicate.Custody = "software"
		}},
		{"exportable node key", CheckTPMAttested, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			a := *in.Registration.Predicate.Key.Attributes
			a.FixedTPM = false
			in.Registration.Predicate.Key.Attributes = &a
		}},
		{"unapproved node (EK trust not accepted)", CheckTPMAttested, func(_ *testing.T, _ *Inputs, _ *LaunchBoundary, p *Policy) {
			p.AcceptedEKTrust = []string{"manufacturer-chain"}
		}},
		{"allowlist EK with no approver", CheckTPMAttested, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Registration.Predicate.EK.ApprovedBy = nil
		}},
		// B4
		{"receipt for a different boundary digest", CheckProfile, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Profile.BoundarySHA256 = hex64("7") }},
		{"unpublished template", CheckProfile, func(_ *testing.T, _ *Inputs, _ *LaunchBoundary, p *Policy) {
			p.PublishedTemplates = []string{hex64("7")}
		}},
		{"published template with an unpublished drop-in set", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins = append(lb.Profile.Dropins, Dropin{Path: "/etc/systemd/system/cilock-agent@.service.d/99-x.conf",
				SHA256: hex64("6"), Directives: []Directive{{"Service", "ReadWritePaths", "/"}}})
			redigest(t, lb)
		}},
		{"drop-in adds ReadWritePaths", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "ReadWritePaths", "/home")
		}},
		{"drop-in sets PrivateNetwork=no", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "PrivateNetwork", "no")
		}},
		// enable-agent never writes BindPaths, so none is admitted at all.
		{"BindPaths over a denied path", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "BindPaths", "/run/user/1500:/workspace/x")
		}},
		{"BindPaths onto a denied path", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "BindPaths", "-/tmp/x:/run/dbus/sock:rbind")
		}},
		{"BindPaths of the root", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "BindPaths", "/:/host")
		}},
		{"BindPaths above a denied path", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "BindPaths", "/run:/workspace/run")
		}},
		{"a workspace key the policy does not admit", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, p *Policy) {
			p.AllowedDropinKeys = []string{"Service.User"}
		}},
		{"BindPaths admitted by a policy, which has no value rule for it", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, p *Policy) {
			p.AllowedDropinKeys = append(p.AllowedDropinKeys, "Service.BindPaths")
			addDirective(t, lb, "BindPaths", "/srv/a2cprobe/ws")
		}},
		// The workspace: WorkingDirectory and ReadWritePaths, once each, equal,
		// and one clean path under a workspace root.
		{"ReadWritePaths of a second path", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/a2cprobe/ws", "/srv/other")
		}},
		{"ReadWritePaths twice", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/a2cprobe/ws", "/srv/a2cprobe/ws")
			addDirective(t, lb, "ReadWritePaths", "/srv/other")
		}},
		{"ReadWritePaths without WorkingDirectory", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			dropKeys(t, lb, "WorkingDirectory")
		}},
		{"WorkingDirectory without ReadWritePaths", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			dropKeys(t, lb, "ReadWritePaths")
		}},
		{"ReadWritePaths lists two paths", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/a /srv/b", "/srv/a /srv/b")
		}},
		{"ReadWritePaths with an ignore-missing prefix", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "-/srv/a2cprobe/ws", "-/srv/a2cprobe/ws")
		}},
		{"ReadWritePaths with a no-chase prefix", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/a2cprobe/ws", "+/srv/a2cprobe/ws")
		}},
		{"WorkingDirectory in the home of the unit's user", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "~", "/srv/a2cprobe/ws")
		}},
		{"the workspace is a denied path", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/run/dbus", "/run/dbus")
		}},
		{"the workspace is a workspace root", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv", "/srv")
		}},
		{"the workspace climbs out of its root", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/../run", "/srv/../run")
		}},
		{"the workspace names a unit specifier", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/%h", "/srv/%h")
		}},
		{"a workspace with no mount at it (B4m)", CheckMounts, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			setWorkspace(t, lb, "/srv/elsewhere", "/srv/elsewhere")
		}},
		// The drop-in itself: one file, at the path enable-agent writes, naming
		// the unit's own instance as its user, once.
		{"User is not the unit's instance", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins[0].Directives[0].Value = "agent2"
			redigest(t, lb)
		}},
		{"User twice", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			addDirective(t, lb, "User", "agent1")
		}},
		{"no User", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins[0].Directives = lb.Profile.Dropins[0].Directives[1:]
			redigest(t, lb)
		}},
		{"a User= in another section", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins[0].Directives[0].Section = "Unit"
			redigest(t, lb)
		}},
		{"no drop-in", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins = nil
			redigest(t, lb)
		}},
		{"the drop-in at another path", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins[0].Path = "/run/systemd/system/cilock-agent@agent1.service.d/10-agent.conf"
			redigest(t, lb)
		}},
		{"a second drop-in naming only the user", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins = append(lb.Profile.Dropins, Dropin{Path: "/etc/systemd/system/cilock-agent@agent1.service.d/20-more.conf",
				SHA256: hex64("6"), Directives: []Directive{{"Service", "User", "agent1"}}})
			redigest(t, lb)
		}},
		{"a unit outside the launcher", CheckProfile, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Unit = "sshd.service"
			redigest(t, lb)
		}},
		{"drop-in makes the agent root", CheckReadback, func(t *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Profile.Dropins[0].Directives[0].Value = "root"
			redigest(t, lb)
			lb.Readback[4].Value = "0"
		}},
		// B5
		{"new privileges allowed", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Readback[0].Value = "0" }},
		{"bounding set not empty", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Readback[1].Value = "00000000a80425fb"
		}},
		{"process uid is not the agent uid", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Readback[4].Value = "1000" }},
		{"fact duplicated with a contradicting value", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Readback = append(lb.Readback, Fact{FactNoNewPrivs, "0", StatusObserved, "shim:/proc/self/status"})
		}},
		{"another fact failed", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Readback = append(lb.Readback, Fact{"seccomp", "2", StatusFailed, "node:/proc/status"})
		}},
		{"denied path reachable", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Mounts.Agent = append(lb.Mounts.Agent, AgentMount{ID: 900, Parent: 332, Dev: "0:29", Root: "/", Point: "/run"})
		}},
		{"no denied paths resolved", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Mounts.DeniedReal = nil }},
		{"egress not none", CheckReadback, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Egress.Mode = "proxy-socket" }},
		// B6
		{"agent runs as root", CheckAgentMeasured, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Agent.UID = 0
			lb.Readback[4].Value = "0"
		}},
		// B7
		{"genuine receipt cited by an unsandboxed run", CheckSessionBinding, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Collection.LeafSPKISHA256 = hex64("5")
		}},
		{"receipt subject and body disagree on the session key", CheckSessionBinding, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Session.KeySHA256 = hex64("5")
		}},
		{"collection signed before the launch", CheckSessionBinding, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Collection.TimestampedAt = lb.Launch.StartedAt.Add(-time.Second)
		}},
		{"collection signed after the launch ended", CheckSessionBinding, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			end := lb.Launch.StartedAt.Add(time.Minute)
			lb.Launch.EndedAt = &end
		}},
		{"open launch with no clock", CheckSessionBinding, func(_ *testing.T, _ *Inputs, _ *LaunchBoundary, p *Policy) { p.Now = time.Time{} }},
		// B8
		{"timestamp outside the node registration's validity", CheckRegistration, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Receipt.TimestampedAt = in.Registration.Predicate.Valid.NotAfter.Add(time.Hour)
		}},
		{"receipt time after the registration expired", CheckReceiptTime, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Receipt.TimestampedAt = in.Registration.Predicate.Valid.NotAfter.Add(time.Hour)
		}},
		{"back-dated receipt (before the launch)", CheckReceiptTime, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			in.Receipt.TimestampedAt = lb.Launch.StartedAt.Add(-time.Minute)
		}},
		// B9
		{"shared-uid launch", CheckCoverage, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Launch.UIDExclusive = false }},
		{"same-uid process outside the unit", CheckCoverage, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) {
			lb.Coverage.SameUIDOutsideUnit = "present"
		}},
		{"coverage silent", CheckCoverage, func(_ *testing.T, in *Inputs, lb *LaunchBoundary, _ *Policy) { lb.Coverage = Coverage{} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, p := valid(t)
			st, lb := openStatement(t, in)
			tc.mut(t, &in, &lb, &p)
			resign(t, &in, st, lb)
			r := Verify(in, p)
			if r.Credited {
				t.Fatalf("credited; want %s to fail", tc.want)
			}
			got := make([]Check, 0, len(r.Failed))
			for _, f := range r.Failed {
				got = append(got, f.Check)
				if f.Reason == "" {
					t.Errorf("%s failed with no reason", f.Check)
				}
			}
			found := false
			for _, c := range got {
				found = found || c == tc.want
			}
			if !found {
				t.Fatalf("failed %v; want %s among them", got, tc.want)
			}
		})
	}
}

// The zero value is the failing answer: nothing read, nothing credited.
func TestVerifyZeroValueCreditsNothing(t *testing.T) {
	r := Verify(Inputs{}, Policy{})
	if r.Credited {
		t.Fatal("zero inputs credited")
	}
	seen := map[Check]bool{}
	for _, f := range r.Failed {
		seen[f.Check] = true
	}
	for _, c := range []Check{CheckReceiptSignature, CheckRegistration, CheckTPMAttested, CheckProfile, CheckReadback,
		CheckAgentMeasured, CheckSessionBinding, CheckReceiptTime, CheckCoverage} {
		if !seen[c] {
			t.Errorf("%s did not fail on zero input", c)
		}
	}
}

// B1 reads only a verified launch-boundary statement that names its signer.
func TestVerifyRefusesTheStatement(t *testing.T) {
	for name, mut := range map[string]func(*intoto.Statement){
		"node-key subject names another key": func(st *intoto.Statement) { st.Subject[1].Digest["sha256"] = hex64("0") },
		"node-key subject twice":             func(st *intoto.Statement) { st.Subject = append(st.Subject, st.Subject[1]) },
		"another predicate type":             func(st *intoto.Statement) { st.PredicateType = RegistrationPredicateType },
	} {
		t.Run(name, func(t *testing.T) {
			in, p := valid(t)
			st, lb := openStatement(t, in)
			mut(&st)
			resign(t, &in, st, lb)
			if r := Verify(in, p); r.Credited || r.Failed[0].Check != CheckReceiptSignature {
				t.Fatalf("want B1 first, got %+v", r.Failed)
			}
		})
	}
}

func TestVerifyCreditsTheValidInput(t *testing.T) {
	in, p := valid(t)
	r := Verify(in, p)
	if !r.Credited || len(r.Failed) != 0 {
		t.Fatalf("valid input not credited: %+v", r.Failed)
	}
	if r.EKTrust != "tenant-ekpub-allowlist" {
		t.Fatalf("EKTrust = %q", r.EKTrust)
	}
}

// A registration that did not verify under the anchor, with the reason named
// (judge#15295): B2 states each reason, B1 says the receipt was not checked,
// and no B3-B9 row restates a receipt nobody could open. Still refused.
func TestVerifyUnverifiedRegistrationNamesItsReasonAlone(t *testing.T) {
	in, p := valid(t)
	in.Registration.SignerChainsToAnchor = false
	in.Registration.Unverified = []string{"reason one", "reason two"}
	r := Verify(in, p)
	if r.Credited {
		t.Fatal("an unverified registration was credited")
	}
	want := []Failure{
		{Check: CheckRegistration, Reason: "reason one"},
		{Check: CheckRegistration, Reason: "reason two"},
		{Check: CheckReceiptSignature, Reason: "the receipt is not checked: the node registration did not verify, so it names no node key to check it under"},
	}
	if !slices.Equal(r.Failed, want) {
		t.Fatalf("failed %+v, want exactly %+v", r.Failed, want)
	}

	// No reason recorded (a vector, no evidence): every check still runs.
	in.Registration.Unverified = nil
	if r := Verify(in, p); r.Credited || !slices.ContainsFunc(r.Failed, func(f Failure) bool {
		return f.Check == CheckRegistration && strings.Contains(f.Reason, "pinned platform anchor")
	}) {
		t.Fatalf("an unanchored registration with no reason: %+v", r.Failed)
	}
}
