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

// EnforceRegoTraceUndefined must hold on every admit path. The lazy input
// path (page-fault input, lazyview_eval.go) called the probe check directly,
// so with it on the flag was silently ignored. The case below is one only the
// observer refuses: the missing read sits in a helper the probe check does not
// follow.
func TestTraceWiring_EveryAdmitPath(t *testing.T) {
	const helper = `package p
deny[msg] { nonlow; msg := "non-low" }
nonlow { v := input.vulns[_]; v.sev != "low" }`
	att := rawAttestationFor(`{"vulns":[{"id":"a","sev":"low"},{"id":"b"}]}`)
	policies := []RegoPolicy{{Name: "m0", Module: []byte(helper)}}

	for _, flag := range []bool{false, true} {
		for _, lazy := range []bool{false, true} {
			h := Hardening()
			h.EnforceRegoTraceUndefined = flag
			withHardening(t, h)
			lazyInputEnabled.Store(lazy)
			forgetStrictCaches(t)
			err := EvaluateRegoPolicyForPredicateType(att, tracePT, policies)
			lazyInputEnabled.Store(false)
			if !flag {
				require.NoError(t, err, "flag off, lazy=%v keeps today's verdict", lazy)
				continue
			}
			require.Error(t, err, "flag on, lazy=%v must refuse", lazy)
			require.ErrorContains(t, err, "#9820")
		}
	}
}
