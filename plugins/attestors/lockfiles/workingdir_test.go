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

package lockfiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAttest_SearchesWorkingDir: cilock never chdirs into --workingdir, so
// every search mode must resolve against ctx.WorkingDir() and record names
// relative to it (#13101). The working dir is a temp dir, never the test
// process's cwd, and its name carries a glob metacharacter that must be
// matched literally.
func TestAttest_SearchesWorkingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "ws[1]")
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "uv.lock"), []byte("root"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sub", "Cargo.lock"), []byte("sub"), 0o600))
	// A sibling the unquoted pattern ws[1] would match. Nothing in it may be
	// recorded.
	sibling := filepath.Join(filepath.Dir(dir), "ws1")
	require.NoError(t, os.MkdirAll(filepath.Join(sibling, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sibling, "go.sum"), []byte("sibling"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(sibling, "sub", "go.sum"), []byte("sibling"), 0o600))

	for _, tc := range []struct {
		searchPaths string
		want        []string
	}{
		{"", []string{"uv.lock"}},
		{"recursive", []string{"uv.lock", filepath.Join("sub", "Cargo.lock")}},
		{"sub", []string{filepath.Join("sub", "Cargo.lock")}},
	} {
		ctx, err := attestation.NewContext("test", nil, attestation.WithWorkingDir(dir))
		require.NoError(t, err)
		a := &Attestor{SearchPaths: tc.searchPaths}
		require.NoError(t, a.Attest(ctx))
		var got []string
		for _, lf := range a.Lockfiles {
			got = append(got, lf.Filename)
		}
		assert.ElementsMatch(t, tc.want, got, "SearchPaths=%q", tc.searchPaths)
	}
}

// TestGlobQuote_MatchesOnlyItself: a quoted name matches itself and not the
// name its metacharacters would otherwise admit. The quoting uses character
// classes on every OS, so this exercises the Windows path too (Windows has no
// glob escape character).
func TestGlobQuote_MatchesOnlyItself(t *testing.T) {
	for _, tc := range []struct{ name, impostor string }{
		{"ws[1]", "ws1"},
		{"a*b", "axxb"},
		{"a?b", "axb"},
		{"[x]", "x"},
		{"a]b", ""},
		{"plain", ""},
	} {
		q := globQuote(tc.name)
		ok, err := filepath.Match(q, tc.name)
		require.NoError(t, err, "pattern %q", q)
		assert.True(t, ok, "globQuote(%q)=%q must match itself", tc.name, q)
		if tc.impostor != "" {
			ok, err = filepath.Match(q, tc.impostor)
			require.NoError(t, err)
			assert.False(t, ok, "globQuote(%q)=%q must not match %q", tc.name, q, tc.impostor)
		}
	}
}
