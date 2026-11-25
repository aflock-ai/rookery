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

package nix

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRedactURL(t *testing.T) {
	for _, c := range []struct {
		in, want string
		removed  []string
	}{
		{"https://alice:hunter2@cache.example.org/nix", "https://cache.example.org/nix", []string{redactedUserinfo}},
		{"https://cache2.example.org?token=abc123&priority=10", "https://cache2.example.org", []string{redactedQuery}},
		{"s3://bucket?profile=x", "s3://bucket", []string{redactedQuery}},
		{"ssh://deploy:topsecret@host.example.org", "ssh://host.example.org", []string{redactedUserinfo}},
		{"https://u:p@h.example.org/p?x=1#frag", "https://h.example.org/p", []string{redactedQuery, redactedUserinfo}},
		{"https://cache.example.org/nix", "https://cache.example.org/nix", nil},
		{"auto", "auto", nil},
		{"daemon", "daemon", nil},
		{"/nix/store/abc-name", "/nix/store/abc-name", nil},
		{"local?root=/alt", "local", []string{redactedQuery}},
	} {
		got, removed := redactURL(c.in)
		require.Equal(t, c.want, got, c.in)
		require.Equal(t, c.removed, removed, c.in)
	}
}

func TestRedactURLListCleansEveryEntryAndNamesWhatWasRemovedOnce(t *testing.T) {
	got, removed := redactURLList("https://a:b@one.example.org https://two.example.org?k=v https://c:d@three.example.org?k=v auto")
	require.Equal(t, "https://one.example.org https://two.example.org https://three.example.org auto", got)
	require.ElementsMatch(t, []string{redactedUserinfo, redactedQuery}, removed)

	got, removed = redactURLList("")
	require.Empty(t, got)
	require.Empty(t, removed)
}

// schemeOf names a selector without its host or query: it is what gaps and logs may say.
func TestSchemeOfNeverIncludesAHost(t *testing.T) {
	for in, want := range map[string]string{
		"ssh://deploy@host.example.org": "ssh",
		"https://cache.example.org":     "https",
		"local?root=/alt":               "local",
		"daemon":                        "daemon",
		"":                              "",
	} {
		require.Equal(t, want, schemeOf(in), in)
	}
}
