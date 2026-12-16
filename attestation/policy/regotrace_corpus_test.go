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
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The policies under deploy/dist/rego, each with an input it admits. The
// observer and the probe check must both admit them: a refusal here is a false
// refusal on a policy the platform ships. (The VSA replay corpus is tenant
// data and is not in the repository.)
func TestTraceShippedPoliciesAreAdmitted(t *testing.T) {
	for _, c := range []struct{ policy, input string }{
		{"commandrun-exit-zero.rego", `{"exitcode":0,"cmd":["make"]}`},
		{"commandrun-exit-zero.rego", `{"attestation":{"exitcode":0}}`},
		{"product-nonempty.rego", `{"treeSize":12}`},
		{"commandrun-keyguard.rego", `{"_meta":{"keyGuard":{"applied":true,"dumpable":false}}}`},
		{"commandrun-keyguard.rego", `{"attestation":{"_meta":{"keyGuard":{"applied":true,"dumpable":false}}}}`},
		{"release-tag-at-commit.rego", `{"commithash":"0123456789abcdef0123456789abcdef01234567","tags":[{"name":"v4.7.0","target":"0123456789abcdef0123456789abcdef01234567"}],"refs":[]}`},
		{"material-conflicts-explained.rego", `{"hashAlgorithm":"sha256","treeSize":0,"leaves":[]}`},
		{"material-conflicts-explained.rego", `{"attestation":{"conflicts":[{"path":"/tmp/go-build1/b002/_pkg_.a","fileDigests":["aa","bb"],"source":"trace-own-write"},{"path":"/c.count","fileDigests":["aa","bb"],"source":"trace-write-open"}]}}`},
		{"release-gate-nilaway-judge-api.rego", `{"cmd":["jade","test","--check","nilaway-judge-api","--no-fetch","--nilaway-base","v4.7.0"],"exitcode":0}`},
	} {
		t.Run(c.policy+" "+c.input[:min(len(c.input), 30)], func(t *testing.T) {
			module, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "dist", "rego", c.policy))
			require.NoError(t, err)
			var input interface{}
			require.NoError(t, json.Unmarshal([]byte(c.input), &input))
			policies := []RegoPolicy{{Name: c.policy, Module: module}}
			ctx := context.Background()
			forgetStrictCaches(t)
			require.NoError(t, evaluateRegoInput(ctx, input, policies, "x", tracePT))
			require.NoError(t, refuseUndefinedDenyReads(ctx, policies, input, tracePT))
			require.NoError(t, refuseUndefinedByTrace(ctx, policies, input, tracePT, reachedMode))
		})
	}
}
