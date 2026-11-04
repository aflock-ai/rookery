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
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/require"
)

// The context a run builds says human only for --human with no node signer:
// a default run and a node-signed launch, --human or not, never do.
func TestRunRecordsTheHumanSignerOnlyForTheBrowserLogin(t *testing.T) {
	for name, c := range map[string]struct {
		human bool
		ns    *nodeSigner
		want  bool
	}{
		"--human":                     {human: true, want: true},
		"default signer":              {},
		"node-signed launch":          {ns: &nodeSigner{}},
		"node-signed launch, --human": {human: true, ns: &nodeSigner{}},
	} {
		ctx, err := attestation.NewContext("run", nil, humanSignerOptions(c.human, c.ns)...)
		require.NoError(t, err, name)
		require.Equal(t, c.want, ctx.HumanSigner(), name)
	}
}
