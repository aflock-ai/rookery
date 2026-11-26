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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

func TestAttestRecomputesEveryNarHashAndFlagsTheDatabase(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "root-bytes")
	good := f.obj("hello-2.12", "hello")
	lied := f.obj("openssl-3.0", "openssl bytes as they are now")
	nohash := f.obj("glibc-2.38", "glibc")

	f.reqs[root] = []string{good, lied, nohash}
	goodHex := f.claimTruth(good)
	f.claimTruth(root)
	// The database says something else for "lied": the hash of different bytes.
	other := filepath.Join(t.TempDir(), "other")
	require.NoError(t, os.WriteFile(other, []byte("the bytes the database remembers"), 0o644))
	oh, _, err := narHash(other, narOptions{})
	require.NoError(t, err)
	f.hash[lied] = "sha256:" + hex.EncodeToString(oh)
	// "nohash" has no database row at all.

	prof := profileLink(t, t.TempDir(), "default", root)
	a := withStore(f, nil)
	a.profileFlag = prof
	work := t.TempDir()
	attest(t, a, work)

	require.Empty(t, a.Conf.Sources)
	require.Equal(t, "nix-store (Nix) 2.18.1", a.NixVersion)
	require.Equal(t, &Profile{Path: prof, Source: SourceFlag, StorePath: root}, a.Profile)
	require.Equal(t, []string{root}, a.Roots)
	require.Equal(t, f.dir, a.StoreDir)
	require.Equal(t, 4, a.ClosureCount)
	require.Equal(t, 2, a.NarHashMismatches)

	byPath := map[string]ClosurePath{}
	for i, e := range a.Closure {
		byPath[e.Path] = e
		if i > 0 {
			require.Less(t, a.Closure[i-1].Path, e.Path, "closure is sorted by path")
		}
	}
	g := byPath[good]
	require.Equal(t, goodHex, g.NarHash)
	require.Equal(t, goodHex, g.NarHashRecomputed)
	require.False(t, g.NarHashMismatch)
	require.Positive(t, g.NarSize)

	l := byPath[lied]
	require.Equal(t, hex.EncodeToString(oh), l.NarHash)
	require.NotEmpty(t, l.NarHashRecomputed)
	require.NotEqual(t, l.NarHash, l.NarHashRecomputed)
	require.True(t, l.NarHashMismatch)

	n := byPath[nohash]
	require.Empty(t, n.NarHash)
	require.NotEmpty(t, n.NarHashRecomputed)
	require.True(t, n.NarHashMismatch, "no database claim is not a match")

	// The digest covers the recomputed hashes, not the claimed ones.
	var sb strings.Builder
	for _, e := range a.Closure {
		sb.WriteString(e.Path + " " + e.NarHashRecomputed + "\n")
	}
	sum := sha256.Sum256([]byte(sb.String()))
	require.Equal(t, hex.EncodeToString(sum[:]), a.ClosureDigest)

	require.Contains(t, strings.Join(a.Gaps, "\n"), "gave no narHash for 1 closure paths")
	require.Equal(t, cryptoutil.DigestSet{{Hash: crypto.SHA256}: a.ClosureDigest}, a.Subjects()[SubjectClosure])
	require.NotContains(t, a.Subjects(), SubjectFlakeLock, "no flake.lock in the working directory")

	// The predicate marshals and names the facts under stable keys.
	b, err := json.Marshal(a)
	require.NoError(t, err)
	var back map[string]any
	require.NoError(t, json.Unmarshal(b, &back))
	for _, k := range []string{"closureDigest", "closureCount", "narHashMismatches", "closure", "nixConf", "profile", "storeDir", "roots", "nixVersion"} {
		require.Contains(t, back, k)
	}
	c0 := back["closure"].([]any)[0].(map[string]any)
	for _, k := range []string{"path", "narHash", "narHashRecomputed", "narHashMismatch"} {
		require.Contains(t, c0, k)
	}
}

// The point of section 9.1: a path whose NAME is unchanged but whose bytes
// changed after the database recorded its hash is reported, not trusted.
func TestAttestCatchesBytesChangedUnderTheSameName(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	dep := f.obj("node-24.22.2", "genuine node")
	f.reqs[root] = []string{dep}
	f.claimTruth(root)
	f.claimTruth(dep)
	require.NoError(t, os.WriteFile(dep, []byte("tampered node"), 0o644))

	a := withStore(f, nil)
	a.profileFlag = root
	attest(t, a, t.TempDir())

	require.Equal(t, 1, a.NarHashMismatches)
	var got ClosurePath
	for _, e := range a.Closure {
		if e.Path == dep {
			got = e
		}
	}
	require.True(t, got.NarHashMismatch)
	require.Equal(t, filepath.Base(dep), filepath.Base(got.Path))
	// The digest moves with the bytes, so a verifier comparing digests sees it.
	b := withStore(f, nil)
	b.profileFlag = root
	attest(t, b, t.TempDir())
	require.Equal(t, a.ClosureDigest, b.ClosureDigest)
	require.NoError(t, os.WriteFile(dep, []byte("tampered again"), 0o644))
	c := withStore(f, nil)
	c.profileFlag = root
	attest(t, c, t.TempDir())
	require.NotEqual(t, a.ClosureDigest, c.ClosureDigest)
}

func TestAttestNeverHashesWhatIsNotAStorePath(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	secret := filepath.Join(t.TempDir(), "secret")
	require.NoError(t, os.WriteFile(secret, []byte("x"), 0o644))
	f.reqs[root] = []string{secret, f.dir + "/../escape", f.dir + "/short-name", f.dir + "/" + fmt.Sprintf("%032d-a/b", 9)}
	f.claimTruth(root)

	a := withStore(f, nil)
	a.profileFlag = root
	attest(t, a, t.TempDir())
	require.Equal(t, 1, a.ClosureCount, "only the root is a store path")
	require.Contains(t, strings.Join(a.Gaps, "\n"), "4 closure entries are not store paths")
}

func TestAttestGapWhenAPathCannotBeHashed(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	gone := f.obj("gone-1.0", "g")
	f.reqs[root] = []string{gone}
	f.claimTruth(root)
	f.claimTruth(gone)
	require.NoError(t, os.Remove(gone))

	a := withStore(f, nil)
	a.profileFlag = root
	attest(t, a, t.TempDir())

	require.Equal(t, 2, a.ClosureCount)
	require.Empty(t, a.ClosureDigest, "a digest over a partial closure would read as a whole one")
	require.NotContains(t, a.Subjects(), SubjectClosure)
	var errs int
	for _, e := range a.Closure {
		if e.Error != "" {
			errs++
			require.Empty(t, e.NarHashRecomputed)
			require.False(t, e.NarHashMismatch)
		}
	}
	require.Equal(t, 1, errs)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "1 closure paths could not be hashed")
}

func TestAttestDatabaseBatchFailureFallsBackToOnePathAtATime(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	a1 := f.obj("a-1", "1")
	b1 := f.obj("b-1", "2")
	f.reqs[root] = []string{a1, b1}
	f.claimTruth(root)
	f.claimTruth(a1)
	// b1 is unknown to the database, which fails any call that includes it.

	a := withStore(f, nil)
	a.profileFlag = root
	attest(t, a, t.TempDir())
	byPath := map[string]ClosurePath{}
	for _, e := range a.Closure {
		byPath[e.Path] = e
	}
	require.NotEmpty(t, byPath[a1].NarHash, "the known paths keep their claim")
	require.False(t, byPath[a1].NarHashMismatch)
	require.Empty(t, byPath[b1].NarHash)
	require.True(t, byPath[b1].NarHashMismatch)
}

func TestAttestWithoutNixStoreIsAGapNotAnError(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	a := New()
	a.storeDir = f.dir
	a.profileFlag = root
	a.getenv = quietEnv(t, nil)
	a.confDir = t.TempDir()
	a.nixStoreBin = func() (string, error) { return "", errors.New("not found") }
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "flake.lock"), []byte(`{"nodes":{"root":{}},"root":"root","version":7}`), 0o644))
	attest(t, a, work)

	require.Empty(t, a.Closure)
	require.NotNil(t, a.Closure, "closure marshals as [], not null")
	require.Empty(t, a.ClosureDigest)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "no trusted nix-store")
	require.Contains(t, a.Subjects(), SubjectFlakeLock)
	require.NotContains(t, a.Subjects(), SubjectClosure)
	require.Equal(t, []string{root}, a.Roots)
}

func TestAttestClosureQueryFailureIsAGap(t *testing.T) {
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqEr = errors.New("cannot connect to the daemon")
	a := withStore(f, nil)
	a.profileFlag = root
	attest(t, a, t.TempDir())
	require.Empty(t, a.Closure)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "cannot connect to the daemon")
}

// A closure whose requisites were partly rejected, or that
// lacks a root, or is empty, is not the closure. The diagnostics stay; the
// digest and the subject do not.
func TestIncompleteClosureHasNoDigestOrSubject(t *testing.T) {
	t.Run("a rejected requisite", func(t *testing.T) {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		dep := f.obj("dep-1", "d")
		f.reqs[root] = []string{dep, "/etc/passwd"}
		f.claimTruth(root)
		f.claimTruth(dep)
		a := withStore(f, nil)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.Equal(t, 2, a.ClosureCount, "the surviving paths are still recorded")
		require.Contains(t, strings.Join(a.Gaps, "\n"), "are not store paths")
		require.Empty(t, a.ClosureDigest)
		require.NotContains(t, a.Subjects(), SubjectClosure)
	})
	t.Run("a requested root missing from the answer", func(t *testing.T) {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		other := f.obj("other-1", "o")
		f.reqs[root] = []string{other}
		f.claimTruth(root)
		f.claimTruth(other)
		f.dropRoot = true
		a := withStore(f, nil)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.Contains(t, strings.Join(a.Gaps, "\n"), "does not list its own root")
		require.Empty(t, a.ClosureDigest)
		require.NotContains(t, a.Subjects(), SubjectClosure)
	})
	t.Run("an empty answer", func(t *testing.T) {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		f.emptyAnswer = true
		a := withStore(f, nil)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.Empty(t, a.ClosureDigest)
		require.NotContains(t, a.Subjects(), SubjectClosure)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "no paths")
	})
	t.Run("a complete closure still has both", func(t *testing.T) {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		a := withStore(f, nil)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.NotEmpty(t, a.ClosureDigest)
		require.Contains(t, a.Subjects(), SubjectClosure)
	})
}

// A configuration input Nix would read that cannot be
// read in full leaves the effective settings unknowable, so no closure is
// claimed.
func TestUnreadableConfigurationWithholdsTheClosure(t *testing.T) {
	big := func(t *testing.T) string {
		p := filepath.Join(t.TempDir(), "big.conf")
		pad := strings.Repeat("# padding padding padding padding padding padding padding\n", (maxConfBytes/58)+10)
		writeConf(t, p, pad+"store = ssh://h.example.org\n")
		fi, err := os.Stat(p)
		require.NoError(t, err)
		require.Greater(t, fi.Size(), int64(maxConfBytes))
		return p
	}
	type tc struct {
		name  string
		setup func(t *testing.T, a *Attestor, env map[string]string)
		names string
	}
	for _, c := range []tc{
		{"oversized user file carrying a remote selector", func(t *testing.T, a *Attestor, env map[string]string) { env["NIX_USER_CONF_FILES"] = big(t) }, "big.conf"},
		{"system file is a directory", func(t *testing.T, a *Attestor, env map[string]string) {
			require.NoError(t, os.Mkdir(filepath.Join(a.confDir, "nix.conf"), 0o755))
		}, "nix.conf"},
		{"malformed include", func(t *testing.T, a *Attestor, env map[string]string) {
			writeConf(t, filepath.Join(a.confDir, "nix.conf"), "include\n")
		}, "include"},
		{"missing required include", func(t *testing.T, a *Attestor, env map[string]string) {
			writeConf(t, filepath.Join(a.confDir, "nix.conf"), "include gone.conf\n")
		}, "gone.conf"},
		{"a line that is not an assignment", func(t *testing.T, a *Attestor, env map[string]string) {
			writeConf(t, filepath.Join(a.confDir, "nix.conf"), "this is not a setting\n")
		}, "not a setting"},
		{"include cycle", func(t *testing.T, a *Attestor, env map[string]string) {
			writeConf(t, filepath.Join(a.confDir, "nix.conf"), "include nix.conf\n")
		}, "nest deeper"},
		{"unusable NIX_CONF_DIR", func(t *testing.T, a *Attestor, env map[string]string) { env["NIX_CONF_DIR"] = "   " }, "NIX_CONF_DIR"},
		{"unusable NIX_USER_CONF_FILES", func(t *testing.T, a *Attestor, env map[string]string) { env["NIX_USER_CONF_FILES"] = "\t " }, "NIX_USER_CONF_FILES"},
	} {
		f := newFakeStore(t)
		root := f.obj("profile", "p")
		f.reqs[root] = nil
		f.claimTruth(root)
		env := map[string]string{}
		a := withStore(f, env)
		c.setup(t, a, env)
		a.getenv = quietEnv(t, env)
		a.profileFlag = root
		attest(t, a, t.TempDir())
		require.Zero(t, f.requisiteCalls, c.name)
		require.Empty(t, a.ClosureDigest, c.name)
		require.Empty(t, a.Closure, c.name)
		require.NotContains(t, a.Subjects(), SubjectClosure, c.name)
		require.Contains(t, strings.Join(a.Gaps, "\n"), c.names, c.name)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "configuration was not read completely", c.name)
	}

	// Absent files are normal: Nix ignores them.
	f := newFakeStore(t)
	root := f.obj("profile", "p")
	f.reqs[root] = nil
	f.claimTruth(root)
	a := withStore(f, map[string]string{"NIX_USER_CONF_FILES": filepath.Join(t.TempDir(), "absent.conf")})
	a.profileFlag = root
	attest(t, a, t.TempDir())
	require.NotEmpty(t, a.ClosureDigest)
}

// A profile named with --attestor-nix-profile
// that is not there withholds the closure. The entries of NIX_PROFILES are
// candidates: nix-daemon.sh sets it to the system profile and ~/.nix-profile,
// and the second is absent on a healthy host. A missing one is not dropped
// silently: the record lists it in missingProfiles.
func TestMissingProfiles(t *testing.T) {
	f := newFakeStore(t)
	valid := f.obj("valid-profile", "v")
	f.reqs[valid] = nil
	f.claimTruth(valid)
	prof := profileLink(t, t.TempDir(), "default", valid)
	absent := filepath.Join(t.TempDir(), ".nix-profile")

	t.Run("the flag is explicit", func(t *testing.T) {
		a := withStore(f, nil)
		a.profileFlag = absent
		attest(t, a, t.TempDir())
		require.Empty(t, a.Roots, "nothing takes the place of a profile the flag named")
		require.Empty(t, a.ClosureDigest)
		require.NotContains(t, a.Subjects(), SubjectClosure)
		require.Contains(t, strings.Join(a.Gaps, "\n"), absent)
	})

	t.Run("NIX_PROFILES as nix-daemon.sh sets it", func(t *testing.T) {
		a := withStore(f, map[string]string{"NIX_PROFILES": prof + " " + absent})
		attest(t, a, t.TempDir())
		require.Equal(t, []string{valid}, a.Roots)
		require.NotEmpty(t, a.ClosureDigest, "a healthy host with no ~/.nix-profile records a closure")
		require.Contains(t, a.Subjects(), SubjectClosure)
		require.Equal(t, []string{absent}, a.MissingProfiles, "the absent profile is recorded, not dropped")
		require.NotContains(t, strings.Join(a.Gaps, "\n"), "closure")
	})

	t.Run("nothing missing is an empty list, not an absent field", func(t *testing.T) {
		a := withStore(f, map[string]string{"NIX_PROFILES": prof})
		attest(t, a, t.TempDir())
		require.NotNil(t, a.MissingProfiles)
		require.Empty(t, a.MissingProfiles)
		b, err := json.Marshal(a)
		require.NoError(t, err)
		require.Contains(t, string(b), `"missingProfiles":[]`)
	})
}
