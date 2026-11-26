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

// The effective store selector follows configuration
// precedence: system, then user, then NIX_CONFIG, the last assignment wins and
// extra- appends. A superseded value is not the selector.
func TestStoreSelectorFollowsPrecedence(t *testing.T) {
	type tc struct {
		name         string
		sys, userCfg string
		env          string
		tied         bool
	}
	for _, c := range []tc{
		{"env overrides a bad system value", "store = local?root=/alt\n", "", "store = daemon", true},
		{"user overrides a bad system value", "store = ssh://h.example.org\n", "store = auto\n", "", true},
		{"env makes a good value bad", "store = local\n", "", "store = local?root=/alt", false},
		{"extra-store is refused, so the read is incomplete and nothing is asked", "store = local\n", "", "extra-store = ssh://h.example.org", false},
		{"an empty later value resets", "store = ssh://h.example.org\n", "", "store =", true},
		{"only the system value", "store = ssh://h.example.org\n", "", "", false},
	} {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		env := map[string]string{}
		if c.env != "" {
			env["NIX_CONFIG"] = c.env
		}
		if c.userCfg != "" {
			uf := filepath.Join(t.TempDir(), "u.conf")
			writeConf(t, uf, c.userCfg)
			env["NIX_USER_CONF_FILES"] = uf
		}
		a := withStore(f, env)
		writeConf(t, filepath.Join(a.confDir, "nix.conf"), c.sys)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		if c.tied {
			require.NotEmpty(t, a.ClosureDigest, c.name)
		} else {
			require.Empty(t, a.ClosureDigest, c.name)
			require.Zero(t, f.requisiteCalls, c.name)
		}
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
