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

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/registry"
	"github.com/stretchr/testify/require"
)

// The owner daemon's ci_run reads cilock's own registry. Every registered
// option flag is split at each of its dashes into an attestor and an option:
// the split the registry made is admitted and every other one is refused, so
// a request cannot reach one attestor's flag under another's name.
func TestCIRegistryAdmitsExactlyTheRegisteredPairs(t *testing.T) {
	cfg, err := ownerDaemonConfig(nil, wiringPlatform, "test", "unix:/run/user/1000/cilockd/mcp.sock", 1000)
	require.NoError(t, err)
	has := cfg.CI.Attestors
	require.NotNil(t, has, "the owner daemon's ci_run checks the registry")

	pairs := map[[2]string]bool{}
	for _, e := range attestation.RegistrationEntries() {
		require.True(t, has(e.Name, ""), "%s is registered", e.Name)
		for _, o := range e.Options {
			pairs[[2]string{e.Name, o.Name()}] = true
		}
	}
	require.True(t, pairs[[2]string{"git-changes", "target-ref"}], "git-changes is linked, so the ambiguous case below is real")
	ambiguous := 0
	for p := range pairs {
		rest := strings.TrimPrefix(registry.AttestorFlagName(p[0], p[1]), registry.AttestorFlagPrefix+"-")
		for i := range len(rest) {
			if rest[i] != '-' {
				continue
			}
			split := [2]string{rest[:i], rest[i+1:]}
			require.Equal(t, pairs[split], has(split[0], split[1]), "%s split as %q", rest, split)
			if split != p && has(split[0], "") {
				ambiguous++
			}
		}
	}
	require.Positive(t, ambiguous, "some flag also splits into another registered attestor's name")
	require.False(t, has("git", "changes-target-ref"))
	require.False(t, has("no-such-attestor", ""))
	require.False(t, has("git-changes", "no-such-option"))
}
