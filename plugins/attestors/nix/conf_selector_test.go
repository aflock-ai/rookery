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
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// The effective store selector follows configuration precedence: system, then
// user, then NIX_CONFIG, and the last assignment wins. A
// superseded value is not the selector. It is kept as written, before its URL
// is cleaned, because it decides whether a query may be made.
func TestStoreSelectorFollowsPrecedence(t *testing.T) {
	for _, c := range []struct {
		name         string
		sys, userCfg string
		env          string
		want         string
	}{
		{"env overrides a bad system value", "store = local?root=/alt\n", "", "store = daemon", "daemon"},
		{"user overrides a bad system value", "store = ssh://h.example.org\n", "store = auto\n", "", "auto"},
		{"env makes a good value bad", "store = local\n", "", "store = local?root=/alt", "local?root=/alt"},
		{"an empty later value resets", "store = ssh://h.example.org\n", "", "store =", ""},
		{"only the system value", "store = ssh://h.example.org\n", "", "", "ssh://h.example.org"},
		{"credentials are not cleaned from the selector it keeps", "store = ssh://u:p@h.example.org?k=v\n", "", "", "ssh://u:p@h.example.org?k=v"},
		{"nothing set", "", "", "", ""},
	} {
		env := map[string]string{}
		if c.env != "" {
			env["NIX_CONFIG"] = c.env
		}
		if c.userCfg != "" {
			uf := filepath.Join(t.TempDir(), "u.conf")
			writeConf(t, uf, c.userCfg)
			env["NIX_USER_CONF_FILES"] = uf
		}
		sys := t.TempDir()
		if c.sys != "" {
			writeConf(t, filepath.Join(sys, "nix.conf"), c.sys)
		}
		tr, gaps := trustAt(t, sys, env)
		require.Empty(t, gaps, c.name)
		require.Equal(t, c.want, tr.storeSel, c.name)
	}
}

// The kept selector never reaches the record: its URL is cleaned there.
func TestStoreSelectorIsNotRecordedWithItsCredentials(t *testing.T) {
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"), "store = ssh://u:p@h.example.org?k=v\n")
	tr, _ := trustAt(t, sys, nil)
	b, err := json.Marshal(tr)
	require.NoError(t, err)
	require.NotContains(t, string(b), "u:p")
	require.NotContains(t, string(b), "k=v")
	require.Equal(t, []nv{{"store", "ssh://h.example.org"}}, linesOf(tr, tr.Sources[0].Path))
}

// store is a single value, not a list, so Nix has no extra-store: it refuses the line. What Nix refuses is not
// a selector, and the read is not complete.
func TestExtraStoreIsNotASelector(t *testing.T) {
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"), "store = local\n")
	tr, gaps := trustAt(t, sys, map[string]string{"NIX_CONFIG": "extra-store = ssh://h.example.org"})
	require.False(t, tr.complete)
	require.Contains(t, strings.Join(gaps, "\n"), "extra-store")
	require.Equal(t, "local", tr.storeSel, "the selector Nix would have used is the one it was given")
}
