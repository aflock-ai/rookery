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
	"strings"
	"testing"
)

// The platform-verified NitroTPM value is additive: the allowlist value an
// existing node carries is still credited, and the verified value is credited
// under a policy that lists it, with the same approver rule
// (docs/design/planned/nitrotpm-ekpub-verification.md section 5).
func TestEKTrustAWSVerifiedIsAdditive(t *testing.T) {
	for _, trust := range []string{EKTrustTenantAllowlist, EKTrustAWSEC2Verified} {
		t.Run(trust, func(t *testing.T) {
			in, p := valid(t)
			p.AcceptedEKTrust = []string{EKTrustManufacturerChain, EKTrustTenantAllowlist, EKTrustAWSEC2Verified}
			in.Registration.Predicate.EK.Trust = trust
			r := Verify(in, p)
			if !r.Credited || r.EKTrust != trust {
				t.Fatalf("%s not credited: %+v", trust, r.Failed)
			}
		})
	}
}

func TestEKTrustAWSVerifiedRefusals(t *testing.T) {
	cases := map[string]struct {
		mut  func(*Inputs, *Policy)
		want string
	}{
		"a policy that does not list it": {func(_ *Inputs, p *Policy) {
			p.AcceptedEKTrust = []string{EKTrustManufacturerChain, EKTrustTenantAllowlist}
		}, "not accepted"},
		"no approver":                  {func(in *Inputs, _ *Policy) { in.Registration.Predicate.EK.ApprovedBy = nil }, "names no approver"},
		"an approver with no identity": {func(in *Inputs, _ *Policy) { in.Registration.Predicate.EK.ApprovedBy.IdentityID = "" }, "names no approver"},
		"the manual comparand":         {func(in *Inputs, _ *Policy) { in.Registration.Predicate.EK.Comparand = "manual" }, "aws-ec2-api"},
		"no comparand":                 {func(in *Inputs, _ *Policy) { in.Registration.Predicate.EK.Comparand = "" }, "aws-ec2-api"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			in, p := valid(t)
			p.AcceptedEKTrust = []string{EKTrustManufacturerChain, EKTrustTenantAllowlist, EKTrustAWSEC2Verified}
			in.Registration.Predicate.EK.Trust = EKTrustAWSEC2Verified
			in.Registration.Predicate.EK.Comparand = "aws-ec2-api"
			a := *in.Registration.Predicate.EK.ApprovedBy
			in.Registration.Predicate.EK.ApprovedBy = &a
			c.mut(&in, &p)
			r := Verify(in, p)
			if r.Credited {
				t.Fatal("credited")
			}
			found := false
			for _, f := range r.Failed {
				found = found || (f.Check == CheckTPMAttested && strings.Contains(f.Reason, c.want))
			}
			if !found {
				t.Fatalf("want a B3 failure naming %q, got %+v", c.want, r.Failed)
			}
		})
	}
}
