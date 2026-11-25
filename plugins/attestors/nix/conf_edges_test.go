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

// Lines are recorded in the order Nix applied them. An
// include's lines are where the include is, so the last line for a key is the
// one that won, whichever file it was written in.
func TestLinesAreInApplicationOrderAroundAnInclude(t *testing.T) {
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"), "require-sigs = false\ninclude inc.conf\nrequire-sigs = false\ntrusted-users = root\n")
	writeConf(t, filepath.Join(sys, "inc.conf"), "require-sigs = true\nextra-trusted-users = alice\n")
	tr, gaps := trustAt(t, sys, nil)
	require.Empty(t, gaps)
	require.Equal(t, []string{filepath.Join(sys, "nix.conf"), filepath.Join(sys, "inc.conf")}, paths(tr.Sources))

	seq := make([]string, 0, len(tr.Lines))
	for _, l := range tr.Lines {
		seq = append(seq, filepath.Base(tr.Sources[l.Source].Path)+":"+l.Name+"="+l.Value)
	}
	require.Equal(t, []string{
		"nix.conf:require-sigs=false",
		"inc.conf:require-sigs=true",
		"inc.conf:extra-trusted-users=alice",
		"nix.conf:require-sigs=false",
		"nix.conf:trusted-users=root",
	}, seq, "reading the lines in order reproduces Nix's evaluation: the parent's later assignment wins")

	last := ""
	for _, l := range tr.Lines {
		if l.Name == "require-sigs" {
			last = l.Value
		}
	}
	require.Equal(t, "false", last)

	b, err := json.Marshal(tr)
	require.NoError(t, err)
	// A source no longer carries lines of its own: one ordered list does.
	var back struct {
		Sources []map[string]any `json:"sources"`
	}
	require.NoError(t, json.Unmarshal(b, &back))
	for _, s := range back.Sources {
		require.NotContains(t, s, "lines")
	}
}

// A variable set to nothing is not the same as one that is
// not set. NIX_USER_CONF_FILES= switches user configuration off.
func TestExplicitlyEmptyVariablesAreNotUnset(t *testing.T) {
	home := t.TempDir()
	writeConf(t, filepath.Join(home, ".config", "nix", "nix.conf"), "require-sigs = false\n")
	sys := t.TempDir()

	// Unset: the user's default file is read.
	tr, _ := trustAt(t, sys, map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config")})
	require.Len(t, tr.Sources, 1)
	require.Equal(t, "user", tr.Sources[0].Scope)

	// Set to nothing: no user file is read, and the record says the variable was set.
	tr, gaps := trustAt(t, sys, map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "NIX_USER_CONF_FILES": ""})
	require.Empty(t, gaps)
	require.True(t, tr.complete)
	require.Empty(t, tr.Sources, "NIX_USER_CONF_FILES= disables user configuration")
	require.Empty(t, tr.Lines)
	var got Redirect
	for _, r := range tr.Redirects {
		if r.Var == "NIX_USER_CONF_FILES" {
			got = r
		}
	}
	require.Equal(t, Redirect{Var: "NIX_USER_CONF_FILES", Set: true}, got)

	// NIX_CONFIG= is set, with no text of its own.
	tr, _ = trustAt(t, sys, map[string]string{"NIX_CONFIG": ""})
	for _, r := range tr.Redirects {
		if r.Var == "NIX_CONFIG" {
			require.True(t, r.Set)
		}
	}
	require.Empty(t, tr.Sources)

	// A value Nix's reading of which is not determined is not guessed at.
	for _, v := range []string{"NIX_CONF_DIR", "XDG_CONFIG_HOME"} {
		tr, gaps = trustAt(t, sys, map[string]string{v: ""})
		require.False(t, tr.complete, v)
		require.Contains(t, strings.Join(gaps, "\n"), v)
	}
}

// A substituter or flake input URL can carry a password or
// a token. None of it may reach the signed predicate.
//
//nolint:misspell // Nix's own word
func TestURLSecretsAreNotRecorded(t *testing.T) {
	sys := t.TempDir()
	writeConf(t, filepath.Join(sys, "nix.conf"),
		"substituters = https://alice:hunter2@cache.example.org/nix https://cache2.example.org?token=abc123&priority=10 s3://bucket?profile=x\n"+
			"extra-trusted-substituters = https://bob:pw@c3.example.org\n"+
			"store = ssh://deploy:topsecret@host.example.org\n"+
			"require-sigs = true\n")
	tr, _ := trustAt(t, sys, map[string]string{"HOME": t.TempDir(), "NIX_REMOTE": "ssh://r:rpw@remote.example.org?k=v"})

	b, err := json.Marshal(tr)
	require.NoError(t, err)
	for _, secret := range []string{"hunter2", "alice", "abc123", "token", "pw@", "bob", "topsecret", "deploy", "profile=x", "priority", "rpw", "k=v"} {
		require.NotContains(t, string(b), secret, "the predicate must not carry %q", secret)
	}
	require.Equal(t, []nv{
		{"substituters", "https://cache.example.org/nix https://cache2.example.org s3://bucket"},
		{"extra-trusted-substituters", "https://c3.example.org"},
		{"store", "ssh://host.example.org"},
		{"require-sigs", "true"},
	}, linesOf(tr, tr.Sources[0].Path))
	require.Contains(t, tr.Redactions, "substituters: userinfo removed")
	require.Contains(t, tr.Redactions, "substituters: query dropped")
	require.Contains(t, tr.Redactions, "trusted-substituters: userinfo removed")
	require.Contains(t, tr.Redactions, "store: userinfo removed")

	// The same through NIX_CONFIG.
	tr, _ = trustAt(t, t.TempDir(), map[string]string{"NIX_CONFIG": "extra-substituters = https://u:p@env.example.org?k=v"})
	b, _ = json.Marshal(tr)
	require.NotContains(t, string(b), "u:p")
	require.NotContains(t, string(b), "k=v")
	require.Equal(t, []nv{{"extra-substituters", "https://env.example.org"}}, linesOf(tr, tr.Sources[0].Path))

	// A URL with nothing to remove is recorded as written, and says nothing was redacted.
	sys2 := t.TempDir()
	writeConf(t, filepath.Join(sys2, "nix.conf"), "substituters = https://cache.example.org auto\n")
	tr, _ = trustAt(t, sys2, nil)
	require.Equal(t, []nv{{"substituters", "https://cache.example.org auto"}}, linesOf(tr, tr.Sources[0].Path))
	require.Empty(t, tr.Redactions)
}
