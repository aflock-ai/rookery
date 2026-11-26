//go:build unix

// jade:ring nightly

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
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var generationLink = regexp.MustCompile(`-[0-9]+-link$`)

// hostDefaultProfile is where a multi-user Nix host keeps the system profile; the test looks there.
const hostDefaultProfile = "/nix/var/nix/profiles/default"

// realProfiles are the profiles on this host that resolve into the store: the
// system default, then any other under /nix/var/nix/profiles (not the numbered
// generation links, not other users' profiles), at most three.
func realProfiles() []string {
	root := hostDefaultProfile[:strings.LastIndex(hostDefaultProfile, "/")]
	var out []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable directory is skipped, not a failure
		}
		if d.IsDir() {
			if d.Name() == "per-user" || strings.Count(strings.TrimPrefix(p, root), "/") > 3 {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink == 0 || generationLink.MatchString(p) {
			return nil
		}
		if real, err := filepath.EvalSymlinks(p); err == nil && strings.HasPrefix(real, DefaultStoreDir+"/") {
			out = append(out, p)
		}
		return nil
	})
	sort.Strings(out)
	// The default profile first, when there is one.
	sort.SliceStable(out, func(i, j int) bool { return out[i] == hostDefaultProfile && out[j] != hostDefaultProfile })
	return out[:min(len(out), 3)]
}

// TestRealNixHostClosure runs the attestor against the profiles of a real
// multi-user Nix host: the runner's own nix-store, the real closure, every path
// hashed from the store. It skips where there is no root-owned nix-store at the
// fixed locations. Every recomputed narHash must equal the database's.
func TestRealNixHostClosure(t *testing.T) {
	if _, err := trustedNixStore(defaultNixStoreCandidates, DefaultStoreDir, verifyNixStore); err != nil {
		t.Skipf("no root-owned nix-store at the fixed locations: %v", err)
	}
	profiles := realProfiles()
	if len(profiles) == 0 {
		t.Skip("no profile under /nix/var/nix/profiles resolves into the store")
	}
	for _, prof := range profiles {
		t.Run(strings.TrimPrefix(prof, "/nix/var/nix/profiles/"), func(t *testing.T) {
			a := New()
			a.profileFlag = prof
			// The host's own environment, less PATH and the Nix configuration variables: the profile named is
			// the environment under test.
			a.getenv = func(k string) (string, bool) {
				if k == "HOME" || k == "NIX_REMOTE" {
					return os.LookupEnv(k)
				}
				return "", false
			}
			start := time.Now()
			attest(t, a, t.TempDir())
			took := time.Since(start)

			t.Logf("profile %s -> %s", prof, a.Profile.StorePath)
			t.Logf("nix %q via %s", a.NixVersion, a.NixStore.Path)
			t.Logf("closure: %d paths, %d NAR bytes (%.2f GiB), %d mismatches, attest wall time %s",
				a.ClosureCount, a.NarBytes, float64(a.NarBytes)/(1<<30), a.NarHashMismatches, took.Round(time.Millisecond))
			t.Logf("closureDigest %s", a.ClosureDigest)
			for _, g := range a.Gaps {
				t.Logf("gap: %s", g)
			}

			require.NotNil(t, a.NixStore, "the runner's nix-store answered")
			require.NotEmpty(t, a.NixVersion)
			require.Positive(t, a.ClosureCount)
			require.NotEmpty(t, a.ClosureDigest)
			require.Contains(t, a.Subjects(), SubjectClosure)
			require.Zero(t, a.NarHashMismatches)
			for _, e := range a.Closure {
				require.Empty(t, e.Error, e.Path)
				require.NotEmpty(t, e.NarHash, "the database has a narHash for %s", e.Path)
				require.Equal(t, e.NarHash, e.NarHashRecomputed, "recomputed narHash differs from the database's for %s", e.Path)
				require.False(t, e.NarHashMismatch, e.Path)
			}
			for _, g := range a.Gaps {
				require.NotContains(t, g, "closure", "a gap about the closure: %s", g)
			}
		})
	}
}

// TestRealNixHostWithTheShellProfileSetup runs the attestor as a step would
// run on a standard multi-user host: NIX_PROFILES as nix-daemon.sh sets it, the
// system default profile and ~/.nix-profile, for a user who has no
// ~/.nix-profile. The host must still produce a closure, and the absent
// profile must be in the record, not dropped.
func TestRealNixHostWithTheShellProfileSetup(t *testing.T) {
	if _, err := trustedNixStore(defaultNixStoreCandidates, DefaultStoreDir, verifyNixStore); err != nil {
		t.Skipf("no root-owned nix-store at the fixed locations: %v", err)
	}
	if _, err := os.Stat(hostDefaultProfile); err != nil {
		t.Skipf("no system default profile: %v", err)
	}
	home := t.TempDir() // a user with no ~/.nix-profile
	absent := filepath.Join(home, ".nix-profile")
	if _, err := os.Lstat(absent); err == nil {
		t.Fatalf("%s exists", absent)
	}

	a := New()
	a.getenv = func(k string) (string, bool) {
		switch k {
		case "NIX_PROFILES":
			return hostDefaultProfile + " " + absent, true
		case "HOME":
			return home, true
		}
		return "", false
	}
	attest(t, a, t.TempDir())

	t.Logf("roots %v, missingProfiles %v, %d closure paths, digest %s", a.Roots, a.MissingProfiles, a.ClosureCount, a.ClosureDigest)
	for _, g := range a.Gaps {
		t.Logf("gap: %s", g)
	}
	require.Positive(t, a.ClosureCount)
	require.NotEmpty(t, a.ClosureDigest)
	require.Contains(t, a.Subjects(), SubjectClosure)
	require.Equal(t, []string{absent}, a.MissingProfiles)
	require.Zero(t, a.NarHashMismatches)
	require.Equal(t, SourceNixProfiles, a.Profile.Source)
}
