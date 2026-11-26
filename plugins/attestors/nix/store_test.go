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
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// With a remote store the queried store and the hashed
// filesystem are not the same thing, so no closure is claimed.
func TestRemoteStoreWithholdsTheClosure(t *testing.T) {
	for name, remote := range map[string]string{"ssh": "ssh://builder.example.org", "ssh-ng": "ssh-ng://b.example.org", "unix socket": "unix:///run/other.sock", "chroot": "local?root=/tmp/x", "https": "https://cache.example.org"} {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		a := withStore(f, map[string]string{"NIX_REMOTE": remote})
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.Empty(t, a.ClosureDigest, name)
		require.NotContains(t, a.Subjects(), SubjectClosure, name)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "not tied to this host's filesystem", name)
		require.NotContains(t, strings.Join(a.Gaps, "\n"), "builder.example.org", "a remote's host is not recorded")
		require.Zero(t, f.requisiteCalls, "%s: nothing is asked of a store that is not the one hashed", name)
	}

	// A store chosen in the configuration is the same.
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqs[root] = nil
	f.claimTruth(root)
	a := withStore(f, map[string]string{"NIX_CONFIG": "store = ssh-ng://u@h.example.org"})
	a.profileFlag = root
	attest(t, a, t.TempDir())
	require.Empty(t, a.ClosureDigest)
	require.Zero(t, f.requisiteCalls)

	// Local, daemon and automatic selection are this host's store.
	for _, local := range []string{"", "local", "auto", "daemon"} {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		a := withStore(f, map[string]string{"NIX_REMOTE": local})
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.NotEmpty(t, a.ClosureDigest, "NIX_REMOTE=%q", local)
	}
}

// The store selector is judged as written. A query on
// "local" (root=, store=, state=) makes nix-store answer about another tree.
func TestStoreSelectorWithParametersIsUntied(t *testing.T) {
	cases := map[string]map[string]string{
		"NIX_CONFIG local root":     {"NIX_CONFIG": "store = local?root=/alt"},
		"NIX_CONFIG daemon store=":  {"NIX_CONFIG": "store = daemon?store=/alt/nix/store"},
		"NIX_CONFIG auto state":     {"NIX_CONFIG": "store = auto?state=/alt/state&real=/alt/real"},
		"NIX_REMOTE local root":     {"NIX_REMOTE": "local?root=/alt"},
		"NIX_REMOTE with a trailer": {"NIX_REMOTE": "daemon?root=/alt"},
	}
	for name, env := range cases {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		a := withStore(f, env)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.Zero(t, f.requisiteCalls, name)
		require.Empty(t, a.ClosureDigest, name)
		require.NotContains(t, a.Subjects(), SubjectClosure, name)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "not tied to this host's filesystem", name)
		require.NotContains(t, strings.Join(a.Gaps, "\n"), "/alt", name)
	}

	// The same through nix.conf.
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqs[root] = nil
	f.claimTruth(root)
	a := withStore(f, nil)
	writeConf(t, filepath.Join(a.confDir, "nix.conf"), "store = local?root=/alt\n")
	a.profileFlag = root
	attest(t, a, t.TempDir())
	require.Zero(t, f.requisiteCalls)
	require.NotContains(t, a.Subjects(), SubjectClosure)

	// Plain selectors are this host's store.
	for _, ok := range []string{"local", "daemon", "auto"} {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		a := withStore(f, map[string]string{"NIX_CONFIG": "store = " + ok})
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.NotEmpty(t, a.ClosureDigest, ok)
	}
}

// A daemon or state or store directory a build points
// elsewhere is not the store whose paths are hashed. No selector is interpreted:
// any of these set means no closure.
func TestDaemonSocketAndStoreDirectoriesAreUntied(t *testing.T) {
	for _, v := range []string{"NIX_DAEMON_SOCKET_PATH", "NIX_STORE_DIR", "NIX_STATE_DIR"} {
		for _, remote := range []string{"", "daemon"} {
			f := newFakeStore(t)
			root := f.obj("profile", "p")
			f.reqs[root] = nil
			f.claimTruth(root)
			env := map[string]string{v: "/run/other/path"}
			if remote != "" {
				env["NIX_REMOTE"] = remote
			}
			a := withStore(f, env)
			a.profileFlag = root
			attest(t, a, t.TempDir())

			label := v + " with NIX_REMOTE=" + remote
			require.Zero(t, f.requisiteCalls, label)
			require.Empty(t, a.ClosureDigest, label)
			require.NotContains(t, a.Subjects(), SubjectClosure, label)
			require.Contains(t, strings.Join(a.Gaps, "\n"), v, label)
			var got Redirect
			for _, r := range a.Conf.Redirects {
				if r.Var == v {
					got = r
				}
			}
			require.True(t, got.Set, label)
		}
	}
}

// store is a single value; extra-store is a line Nix refuses, so the configuration was not read whole and
// no closure is claimed, whatever it points at.
func TestExtraStoreWithholdsTheClosure(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqs[root] = nil
	f.claimTruth(root)
	a := withStore(f, map[string]string{"NIX_CONFIG": "extra-store = local?root=/alt"})
	a.profileFlag = root
	attest(t, a, t.TempDir())
	require.Zero(t, f.requisiteCalls)
	require.Empty(t, a.ClosureDigest)
	require.NotContains(t, a.Subjects(), SubjectClosure)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "extra-store")
}

// NIX_REMOTE is only what the store setting defaults to. A store chosen in the configuration replaces it, in
// either direction: a step that exports a remote NIX_REMOTE and selects the local store reads the local one,
// and one that exports a local NIX_REMOTE and selects a remote store in the configuration does not.
func TestStoreSettingReplacesNIXREMOTE(t *testing.T) {
	for name, c := range map[string]struct {
		remote, conf string
		tied         bool
	}{
		"remote default, local chosen":          {"ssh://builder.example.org", "store = local", true},
		"remote default, daemon chosen":         {"ssh://builder.example.org", "store = daemon", true},
		"local default, remote chosen":          {"local", "store = ssh://builder.example.org", false},
		"remote default, nothing chosen":        {"ssh://builder.example.org", "sandbox = true", false},
		"remote default, chosen then cleared":   {"ssh://builder.example.org", "store = local\nstore =", true},
		"remote default, remote chosen again":   {"ssh://builder.example.org", "store = ssh://other.example.org", false},
		"local default, parameters in the conf": {"local", "store = local?root=/alt", false},
	} {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		a := withStore(f, map[string]string{"NIX_REMOTE": c.remote, "NIX_CONFIG": c.conf})
		a.profileFlag = root
		attest(t, a, t.TempDir())
		if c.tied {
			require.NotEmpty(t, a.ClosureDigest, name)
			require.Contains(t, a.Subjects(), SubjectClosure, name)
		} else {
			require.Empty(t, a.ClosureDigest, name)
			require.Zero(t, f.requisiteCalls, name)
		}
	}
}
