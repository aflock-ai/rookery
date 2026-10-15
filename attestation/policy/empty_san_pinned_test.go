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

package policy

import (
	"testing"

	"github.com/sigstore/fulcio/pkg/certificate"
	"github.com/stretchr/testify/require"
)

// An empty SAN list means "this SAN is absent". Under
// RejectEmptyConstraintEmptyField that reading holds when the same constraint
// names the signer on another field, and fails closed when nothing does
// (docs/design/cert-constraint-empty-san-means-absent.md, Adobe POC F-P11: a
// Jenkins functionary pins the job URI and must refuse any cert with an email).

func TestPinsIdentity_OnlyANamedSignerCounts(t *testing.T) {
	cases := map[string]struct {
		cc   CertConstraint
		want bool
	}{
		"zero value":                 {CertConstraint{}, false},
		"common name *":              {CertConstraint{CommonName: "*"}, false},
		"common name literal":        {CertConstraint{CommonName: "build"}, true},
		"email *":                    {CertConstraint{Emails: []string{"*"}}, false},
		"email * among values":       {CertConstraint{Emails: []string{"a@x", "*"}}, false},
		"email blank entries":        {CertConstraint{Emails: []string{"", ""}}, false},
		"email literal":              {CertConstraint{Emails: []string{"a@x"}}, true},
		"uri glob":                   {CertConstraint{URIs: []string{"https://ci/job/*"}}, true},
		"dns literal":                {CertConstraint{DNSNames: []string{"build.example"}}, true},
		"organization literal":       {CertConstraint{Organizations: []string{"Acme"}}, true},
		"roots only":                 {CertConstraint{Roots: []string{"r"}}, false},
		"roots * and every list *":   {CertConstraint{CommonName: "*", DNSNames: []string{"*"}, Emails: []string{"*"}, Organizations: []string{"*"}, URIs: []string{"*"}, Roots: []string{"*"}}, false},
		"extension only":             {CertConstraint{Extensions: certificate.Extensions{Issuer: "https://issuer"}}, false},
		"policy OID only":            {CertConstraint{RequiredPolicyOIDs: []string{"1.2.3"}}, false},
		"assurance level only":       {CertConstraint{MinAssuranceLevel: "aal2"}, false},
		"uri pin beside empty email": {CertConstraint{URIs: []string{"https://ci/job/x/"}, Emails: []string{}}, true},
	}
	for name, c := range cases {
		require.Equal(t, c.want, c.cc.pinsIdentity(), name)
	}
}

func TestEmptySAN_PinnedMeansAbsent(t *testing.T) {
	withHardening(t, EnforcedHardening())

	require.NoError(t, checkSANConstraint("email", nil, nil, true),
		"pinned elsewhere, an empty email list accepts a cert with no email")
	require.NoError(t, checkSANConstraint("email", []string{}, []string{""}, true),
		"a blank cert value is no value")

	// The attacker's moves against the relaxed case: present a value the empty
	// list forbids, in any position, alone or with blanks around it.
	for _, vals := range [][]string{{"person@example.com"}, {"", "person@example.com"}, {"a@x", "b@x"}} {
		require.Error(t, checkSANConstraint("email", nil, vals, true), "%q", vals)
		require.Error(t, checkSANConstraint("email", []string{""}, vals, true), "%q", vals)
	}

	// Nothing pins: the R3_181 refusal stands.
	require.ErrorContains(t, checkSANConstraint("email", nil, nil, false), "empty email constraint matched an empty cert field")
	require.Error(t, checkCertConstraint("email", nil, nil), "the single-field check stays strict")
}

// With the flag off nothing changes: the unpinned case still warns and
// passes, and the pinned case passes without the warning.
func TestEmptySAN_WarnModeUnchanged(t *testing.T) {
	withHardening(t, HardeningOptions{})
	require.NoError(t, checkSANConstraint("email", nil, nil, false))
	require.NoError(t, checkSANConstraint("email", nil, nil, true))
	require.Error(t, checkSANConstraint("email", nil, []string{"a@x"}, true))
}
