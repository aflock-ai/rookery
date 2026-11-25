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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

//nolint:misspell // Nix's own word
func TestReadTrustSystemFile(t *testing.T) {
	sys := t.TempDir()
	conf := "# a comment\nsubstituters = https://cache.example.org   # trailing comment\nsandbox = true\nmax-jobs=8\ntrusted-users=root @wheel\n"
	writeConf(t, filepath.Join(sys, "nix.conf"), conf)
	tr, gaps := trustAt(t, sys, nil)
	require.Empty(t, gaps)
	require.True(t, tr.complete)
	sum := sha256.Sum256([]byte(conf))
	require.Equal(t, []ConfFile{{
		Path: filepath.Join(sys, "nix.conf"), SHA256: hex.EncodeToString(sum[:]), Scope: "system", Size: int64(len(conf)),
	}}, tr.Sources)
	require.Equal(t, []nv{{"substituters", "https://cache.example.org"}, {"trusted-users", "root @wheel"}}, linesOf(tr, filepath.Join(sys, "nix.conf")))
}

// Sources are listed in the order Nix applies them, so a later one overrides an earlier one.
func TestSourcesAreInApplicationOrder(t *testing.T) {
	sys := t.TempDir()
	hi, lo := filepath.Join(t.TempDir(), "hi.conf"), filepath.Join(t.TempDir(), "lo.conf")
	writeConf(t, filepath.Join(sys, "nix.conf"), "require-sigs = true\n")
	writeConf(t, hi, "require-sigs = false\n")
	writeConf(t, lo, "require-sigs = true\n")
	// NIX_USER_CONF_FILES lists the highest-priority file first; Nix applies the last first.
	tr, _ := trustAt(t, sys, map[string]string{"NIX_USER_CONF_FILES": hi + string(os.PathListSeparator) + lo, "NIX_CONFIG": "require-sigs = true"})
	require.Equal(t, []string{filepath.Join(sys, "nix.conf"), lo, hi, "NIX_CONFIG"}, paths(tr.Sources))
	require.Equal(t, []string{"system", "user", "user", "env"}, []string{tr.Sources[0].Scope, tr.Sources[1].Scope, tr.Sources[2].Scope, tr.Sources[3].Scope})
}

func TestReadTrustXDGDefaults(t *testing.T) {
	home := t.TempDir()
	writeConf(t, filepath.Join(home, ".config", "nix", "nix.conf"), "require-sigs = false\n")
	empty := t.TempDir()
	get := func(k string) (string, bool) {
		switch k {
		case "HOME":
			return home, true
		case "XDG_CONFIG_DIRS":
			return empty, true
		}
		return "", false
	}
	tr, _ := readTrust(get, t.TempDir(), t.TempDir())
	require.Equal(t, []string{filepath.Join(home, ".config", "nix", "nix.conf")}, paths(tr.Sources))
	require.Equal(t, []nv{{"require-sigs", "false"}}, linesOf(tr, tr.Sources[0].Path))
}

func TestReadTrustIncludes(t *testing.T) {
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"), "include extra.conf\n!include missing.conf\nrequire-sigs = true\n")
	writeConf(t, filepath.Join(sys, "extra.conf"), "trusted-public-keys = k-1:AAAA\n")
	tr, gaps := trustAt(t, sys, nil)
	require.Empty(t, gaps)
	require.True(t, tr.complete)
	require.Equal(t, []string{filepath.Join(sys, "nix.conf"), filepath.Join(sys, "extra.conf")}, paths(tr.Sources))
	require.Equal(t, []nv{{"require-sigs", "true"}}, linesOf(tr, tr.Sources[0].Path))
	require.Equal(t, []nv{{"trusted-public-keys", "k-1:AAAA"}}, linesOf(tr, tr.Sources[1].Path))
}

func TestReadTrustAbsentFilesAreNormal(t *testing.T) {
	tr, gaps := trustAt(t, t.TempDir(), nil)
	require.Empty(t, gaps)
	require.True(t, tr.complete)
	require.NotNil(t, tr.Sources)
	require.Empty(t, tr.Sources)
}

// The attestor records the configuration it read and no longer says
// what the effective settings are. Each source keeps its trust-relevant lines
// as written; a policy interprets them.
//
//nolint:misspell // Nix's own word
func TestSourcesRecordTrustLinesAsWritten(t *testing.T) {
	sys := t.TempDir()
	conf := "# comment\n" +
		"sandbox = true\n" +
		"substituters = https://a.example.org https://u:pw@b.example.org?token=zz   # trailing\n" +
		"extra-substituters = https://c.example.org\n" +
		"trusted-public-keys = k-1:AAAA\n" +
		"extra-trusted-public-keys = k-2:BBBB\n" +
		"require-sigs = true\n" +
		"trusted-users = root @builders\n" +
		"store = auto\n" +
		"extra-store = local\n" +
		"plugin-files = /opt/p.so\n" +
		"substituters =\n" +
		"include more.conf\n"
	writeConf(t, filepath.Join(sys, "nix.conf"), conf)
	writeConf(t, filepath.Join(sys, "more.conf"), "extra-trusted-users = alice\nmax-jobs = 4\n")
	user := filepath.Join(t.TempDir(), "u.conf")
	writeConf(t, user, "trusted-users = root\nextra-trusted-substituters = https://d.example.org\n")

	tr, gaps := trustAt(t, sys, map[string]string{"NIX_USER_CONF_FILES": user, "NIX_CONFIG": "require-sigs = false\nextra-plugin-files = /x.so"})
	require.Empty(t, gaps)
	require.True(t, tr.complete)
	require.Len(t, tr.Sources, 4, "system file, its include, the user file, NIX_CONFIG")

	byPath := map[string]ConfFile{}
	for _, s := range tr.Sources {
		byPath[s.Path] = s
	}
	s := byPath[filepath.Join(sys, "nix.conf")]
	require.Equal(t, "system", s.Scope)
	require.EqualValues(t, len(conf), s.Size)
	require.NotEmpty(t, s.SHA256)
	require.Equal(t, []nv{
		{"substituters", "https://a.example.org https://b.example.org"},
		{"extra-substituters", "https://c.example.org"},
		{"trusted-public-keys", "k-1:AAAA"},
		{"extra-trusted-public-keys", "k-2:BBBB"},
		{"require-sigs", "true"},
		{"trusted-users", "root @builders"},
		{"store", "auto"},
		{"extra-store", "local"},
		{"plugin-files", "/opt/p.so"},
		{"substituters", ""},
	}, linesOf(tr, s.Path), "as written, in order, duplicates and the explicit empty one kept; unrelated keys left out")

	inc := byPath[filepath.Join(sys, "more.conf")]
	require.Equal(t, "system", inc.Scope)
	require.Equal(t, []nv{{"extra-trusted-users", "alice"}}, linesOf(tr, inc.Path))

	u := byPath[user]
	require.Equal(t, "user", u.Scope)
	require.Equal(t, []nv{{"trusted-users", "root"}, {"extra-trusted-substituters", "https://d.example.org"}}, linesOf(tr, u.Path))

	e := byPath["NIX_CONFIG"]
	require.Equal(t, "env", e.Scope)
	require.Equal(t, []nv{{"require-sigs", "false"}, {"extra-plugin-files", "/x.so"}}, linesOf(tr, e.Path))
	require.NotEmpty(t, e.SHA256)

	require.Contains(t, tr.Redactions, "substituters: userinfo removed")
	require.Contains(t, tr.Redactions, "substituters: query dropped")

	// No effective-settings summary is recorded any more.
	b, err := json.Marshal(tr)
	require.NoError(t, err)
	for _, gone := range []string{`"client"`, `"daemon"`, `"daemonSource"`, `"daemonUnknown"`, "hunter2", "pw@", "token"} {
		require.NotContains(t, string(b), gone)
	}
}

func TestRedirectsAreRecorded(t *testing.T) {
	sys := t.TempDir()
	uf := filepath.Join(t.TempDir(), "u.conf")
	tr, _ := trustAt(t, sys, map[string]string{"NIX_CONF_DIR": sys, "NIX_USER_CONF_FILES": uf, "NIX_CONFIG": "x = y", "NIX_REMOTE": "ssh://u:p@h.example.org?k=v"})
	require.Equal(t, []Redirect{
		{Var: "NIX_CONF_DIR", Set: true, Value: sys},
		{Var: "NIX_USER_CONF_FILES", Set: true, Value: uf},
		{Var: "NIX_CONFIG", Set: true},
		{Var: "NIX_REMOTE", Set: true, Value: "ssh://h.example.org"},
		{Var: "NIX_DAEMON_SOCKET_PATH"}, {Var: "NIX_STORE_DIR"}, {Var: "NIX_STATE_DIR"},
	}, tr.Redirects, "NIX_CONFIG's text is its own source; only its presence is a redirect; credentials are removed")

	tr, _ = trustAt(t, sys, nil)
	require.Equal(t, []Redirect{{Var: "NIX_CONF_DIR"}, {Var: "NIX_USER_CONF_FILES"}, {Var: "NIX_CONFIG"}, {Var: "NIX_REMOTE"}, {Var: "NIX_DAEMON_SOCKET_PATH"}, {Var: "NIX_STORE_DIR"}, {Var: "NIX_STATE_DIR"}}, tr.Redirects)
}

// The variables that point Nix at a daemon or a store tree are recorded with the
// others that redirect configuration, whether they are set, and by what value.
func TestStoreSelectorVariablesAreRedirects(t *testing.T) {
	require.Equal(t, []string{"NIX_DAEMON_SOCKET_PATH", "NIX_STORE_DIR", "NIX_STATE_DIR"}, storeSelectors)
	for _, v := range storeSelectors {
		require.Contains(t, redirecting, v)
		tr, _ := trustAt(t, t.TempDir(), map[string]string{v: "/run/other/path"})
		var got Redirect
		for _, r := range tr.Redirects {
			if r.Var == v {
				got = r
			}
		}
		require.Equal(t, Redirect{Var: v, Set: true, Value: "/run/other/path"}, got)
	}
}
