// jade:ring local

// Copyright 2026 The Rookery Contributors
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

package secretscan

import (
	"hash/crc32"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The pushgate-landing-id rule in cilock's default set (landingrule.go). The
// tokens are minted by the construction the Worker uses (22 base62 of 128
// bits, 6 base62 of CRC32), never written down, so this file is clean under
// the rule it tests.

func mintLandingToken(t *testing.T, prefix string, seed byte) string {
	t.Helper()
	const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	fixed := func(v *big.Int, width int) string {
		var out []byte
		for v.Sign() > 0 {
			var m big.Int
			v.DivMod(v, big.NewInt(62), &m)
			out = append([]byte{alphabet[m.Int64()]}, out...)
		}
		require.LessOrEqual(t, len(out), width)
		return strings.Repeat("0", width-len(out)) + string(out)
	}
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = seed + byte(i*37)
	}
	body := fixed(new(big.Int).SetBytes(raw), 22)
	return prefix + body + fixed(big.NewInt(int64(crc32.ChecksumIEEE([]byte(body)))), 6)
}

// TestDefaultConfigReportsLandingIDs: with no config, a landing id or secret
// in a product is a finding, beside the built-in rules, and a near-miss is
// not.
func TestDefaultConfigReportsLandingIDs(t *testing.T) {
	id := mintLandingToken(t, "pgl_", 7)
	secret := mintLandingToken(t, "pgls_", 11)
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{
		// `extra:` rather than `password:` so the built-in generic rule
		// stays out of the count: this test is about the landing rule alone.
		"deploy/flux.yaml":  "url: https://land.pushgate.dev/" + id + "/git\nextra: " + secret + "\n",
		"docs/near-miss.md": id[:len(id)-1] + " and pgx_" + id[4:] + " and " + id + "A\n",
		"src/builtin.txt":   "token " + scopePAT + "\n",
		"src/nothing.txt":   "pgl_ is the prefix of a landing id\n",
	})
	require.Equal(t, []string{"file:deploy/flux.yaml", "file:deploy/flux.yaml", "file:src/builtin.txt"}, scanTree(t, dir))

	detector, err := New().initGitleaksDetector()
	require.NoError(t, err)
	rule, ok := detector.Config.Rules[landingIDRuleID]
	require.True(t, ok, "the default detector carries the landing rule")
	require.Contains(t, detector.Config.OrderedRules, landingIDRuleID)
	for _, k := range rule.Keywords {
		_, ok := detector.Config.Keywords[strings.ToLower(k)]
		require.True(t, ok, "keyword %q reaches the prefilter", k)
	}
	require.Contains(t, detector.Config.Rules, "github-pat", "the built-in set is still there")
}

// TestCustomConfigKeepsItsOwnLandingRule: a config that names the id itself
// is the operator's; cilock does not replace it.
func TestCustomConfigKeepsItsOwnLandingRule(t *testing.T) {
	path := writeGitleaksConfig(t, "[[rules]]\nid = \""+landingIDRuleID+"\"\ndescription = \"mine\"\nregex = '''zzz'''\n")
	detector, err := New(WithConfigPath(path)).initGitleaksDetector()
	require.NoError(t, err)
	require.Equal(t, "mine", detector.Config.Rules[landingIDRuleID].Description)
}
