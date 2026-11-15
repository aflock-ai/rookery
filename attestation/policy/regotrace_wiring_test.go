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

	"github.com/stretchr/testify/require"
)

// EnforceRegoTraceUndefined adds the observer beside the probe rules behind
// the same entry point: a read one helper away is refused with the flag on
// and admitted with it off (today's verdict), and an inline read is refused
// either way.
func TestTraceWiring_FlagSwapsTheCheck(t *testing.T) {
	helper := `package p
deny[msg] { nonlow; msg := "non-low" }
nonlow { v := input.vulns[_]; v.sev != "low" }`
	inline := `package p
deny[msg] { v := input.vulns[_]; v.sev != "low"; msg := "non-low" }`
	pol := func(m string) []RegoPolicy { return []RegoPolicy{{Name: "m0", Module: []byte(m)}} }
	att := rawAttestationFor(`{"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`)

	for _, on := range []bool{false, true} {
		h := Hardening()
		h.EnforceRegoTraceUndefined = on
		withHardening(t, h)
		forgetStrictCaches(t)
		inlineErr := EvaluateRegoPolicyForPredicateType(att, tracePT, pol(inline))
		require.Error(t, inlineErr, "flag=%v", on)
		require.ErrorContains(t, inlineErr, "#9820")
		forgetStrictCaches(t)
		helperErr := EvaluateRegoPolicyForPredicateType(att, tracePT, pol(helper))
		if on {
			require.Error(t, helperErr)
			require.ErrorContains(t, helperErr, "#9820")
		} else {
			require.NoError(t, helperErr)
		}
	}
}
