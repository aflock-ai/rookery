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
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// profileStore is a store directory the tests declare through NIX_STORE_DIR, with the objects made in it.
type profileStore struct {
	t   *testing.T
	dir string
	n   int
}

func newProfileStore(t *testing.T) *profileStore {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dir := filepath.Join(base, "store")
	require.NoError(t, os.MkdirAll(dir, 0o755))
	return &profileStore{t: t, dir: dir}
}

// obj makes a store object: a directory named as a store object is.
func (s *profileStore) obj(name string) string {
	s.t.Helper()
	s.n++
	p := filepath.Join(s.dir, fmt.Sprintf("%032d-%s", s.n, name))
	require.NoError(s.t, os.MkdirAll(filepath.Join(p, "bin"), 0o755))
	return p
}

func (s *profileStore) attestor(env map[string]string) *Attestor {
	a := New()
	e := map[string]string{"NIX_STORE_DIR": s.dir}
	for k, v := range env {
		e[k] = v
	}
	a.getenv = quietEnv(s.t, e)
	a.confDir = s.t.TempDir()
	return a
}

// The profile is the store object its links lead to, and the record says which store that is because an
// object of that shape was found in it.
func TestProfileIsTheStoreObjectItResolvesTo(t *testing.T) {
	s := newProfileStore(t)
	env := s.obj("user-environment")
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	require.NoError(t, os.Symlink(filepath.Join(dir, "profile-3-link"), profile))
	require.NoError(t, os.Symlink(env, filepath.Join(dir, "profile-3-link")))

	a := s.attestor(nil)
	a.profileFlag = profile
	attest(t, a, t.TempDir())
	require.Equal(t, []string{env}, a.Roots)
	require.Equal(t, &Profile{Path: profile, Source: SourceFlag, StorePath: env}, a.Profile)
	require.Equal(t, s.dir, a.StoreDir, "an object with a store object's name exists directly under it")
}

// The filesystem applies ".." after the names before it are followed: through "alias", a link to another
// directory, "alias/../x" is next to alias's target. No text of a link is joined or cleaned by the attestor.
func TestDotDotThroughALinkedDirectoryIsResolvedByTheFilesystem(t *testing.T) {
	s := newProfileStore(t)
	right, wrong := s.obj("env-right"), s.obj("env-wrong")
	base := t.TempDir()
	here := filepath.Join(base, "here")
	elsewhere := filepath.Join(base, "elsewhere", "deeper")
	require.NoError(t, os.MkdirAll(here, 0o755))
	require.NoError(t, os.MkdirAll(elsewhere, 0o755))
	require.NoError(t, os.Symlink(elsewhere, filepath.Join(here, "alias")))
	// Physically alias/.. is base/elsewhere; lexically it is here.
	require.NoError(t, os.Symlink(right, filepath.Join(base, "elsewhere", "x")))
	require.NoError(t, os.Symlink(wrong, filepath.Join(here, "x")))
	require.NoError(t, os.Symlink("alias/../x", filepath.Join(here, "profile")))

	a := s.attestor(nil)
	a.profileFlag = filepath.Join(here, "profile")
	attest(t, a, t.TempDir())
	require.Equal(t, []string{right}, a.Roots)
}

// A profile that exists and does not resolve is a failure with a gap, not an absence and not a reason to look
// for another profile: nothing stands in for it, whatever else is on the host.
func TestBrokenProfileIsAFailureNotAFallback(t *testing.T) {
	s := newProfileStore(t)
	home := t.TempDir()
	require.NoError(t, os.Symlink(filepath.Join(home, "gone"), filepath.Join(home, ".nix-profile")))
	system := filepath.Join(t.TempDir(), "default")
	require.NoError(t, os.Symlink(s.obj("system-profile"), system))

	a := s.attestor(map[string]string{"HOME": home, "NIX_PROFILES": system + " " + filepath.Join(home, ".nix-profile")})
	attest(t, a, t.TempDir())
	require.Equal(t, []string{filepath.Join(s.dir, filepath.Base(mustReadlink(t, system)))}, a.Roots, "the profile that resolves is used")
	require.True(t, a.rootsIncomplete)
	require.Empty(t, a.MissingProfiles, "it exists, so it is not missing")
	require.Contains(t, strings.Join(a.Gaps, "\n"), ".nix-profile")

	// With nothing else to use there is nothing at all: not the host's system profile, not a PATH root.
	b := s.attestor(map[string]string{"HOME": home, "NIX_PROFILES": filepath.Join(home, ".nix-profile")})
	attest(t, b, t.TempDir())
	require.Empty(t, b.Roots)
	require.Nil(t, b.Profile)
	require.True(t, b.rootsIncomplete)
}

func mustReadlink(t *testing.T, p string) string {
	t.Helper()
	r, err := os.Readlink(p)
	require.NoError(t, err)
	return r
}

// What the profile leads to is refused unless it is a store object: outside the store directory, in it but not
// an object of it, not directly under it, or named like no store object.
func TestProfileThatLeadsOutsideTheStoreIsRefused(t *testing.T) {
	s := newProfileStore(t)
	outside := t.TempDir()
	notShaped := filepath.Join(s.dir, "plain-name")
	require.NoError(t, os.MkdirAll(notShaped, 0o755))
	deeper := filepath.Join(s.obj("env"), "bin")
	for name, target := range map[string]string{
		"outside the store":            outside,
		"in the store, not an object":  notShaped,
		"inside an object, not at one": deeper,
	} {
		link := filepath.Join(t.TempDir(), "profile")
		require.NoError(t, os.Symlink(target, link))
		a := s.attestor(nil)
		a.profileFlag = link
		attest(t, a, t.TempDir())
		require.Empty(t, a.Roots, name)
		require.Nil(t, a.Profile, name)
		require.True(t, a.rootsIncomplete, name)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "store object", name)
	}
}

// A store that is declared nowhere is the default prefix, and the record names the store only when an object
// was actually found under it: a profile that is not under /nix/store is a gap that says how to declare another.
func TestStoreDirIsNotAssumedForAProfileOutsideIt(t *testing.T) {
	s := newProfileStore(t)
	link := filepath.Join(t.TempDir(), "profile")
	require.NoError(t, os.Symlink(s.obj("env"), link))
	a := New()
	a.getenv = quietEnv(t, nil)
	a.confDir = t.TempDir()
	a.profileFlag = link
	attest(t, a, t.TempDir())
	require.Empty(t, a.Roots)
	require.Empty(t, a.StoreDir)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "NIX_STORE_DIR")
}

// A profile that is not there is a gap when the flag named it, a recorded absence when the environment did,
// and the profiles that are there are used either way. Nothing is searched for in their place.
func TestAbsentProfiles(t *testing.T) {
	s := newProfileStore(t)
	there := filepath.Join(t.TempDir(), "there")
	require.NoError(t, os.Symlink(s.obj("env"), there))
	gone := filepath.Join(t.TempDir(), "gone")

	a := s.attestor(map[string]string{"NIX_PROFILES": there + " " + gone})
	attest(t, a, t.TempDir())
	require.Len(t, a.Roots, 1)
	require.Equal(t, []string{gone}, a.MissingProfiles)
	require.False(t, a.rootsIncomplete)
	require.Equal(t, there, a.Profile.Path)

	b := s.attestor(map[string]string{"NIX_PROFILES": there})
	b.profileFlag = gone
	attest(t, b, t.TempDir())
	require.Empty(t, b.Roots, "the flag names a profile that is not there; NIX_PROFILES does not take its place")
	require.True(t, b.rootsIncomplete)
	require.Contains(t, strings.Join(b.Gaps, "\n"), "does not exist")
}

// A relative profile is placed in the step's working directory, whatever directory cilock was started from,
// and with no working directory it is not guessed.
func TestRelativeProfileIsPlacedInTheStepDirectory(t *testing.T) {
	s := newProfileStore(t)
	base := t.TempDir()
	launch, wd := filepath.Join(base, "launch"), filepath.Join(base, "step")
	require.NoError(t, os.MkdirAll(launch, 0o755))
	require.NoError(t, os.MkdirAll(wd, 0o755))
	t.Chdir(launch)
	decoy, real := s.obj("decoy"), s.obj("real")
	require.NoError(t, os.Symlink(decoy, filepath.Join(launch, "profile")))
	require.NoError(t, os.Symlink(real, filepath.Join(wd, "profile")))

	a := s.attestor(nil)
	a.profileFlag = "profile"
	attest(t, a, wd)
	require.Equal(t, []string{real}, a.Roots)

	b := s.attestor(nil)
	b.profileFlag = "profile"
	require.Empty(t, b.resolveRoots(""))
	require.True(t, b.rootsIncomplete)
	require.Contains(t, strings.Join(b.Gaps, "\n"), "working directory")
}

// A link switched between the first resolution and the second is not recorded as either of its targets.
func TestProfileThatChangesWhileItIsReadIsNotRecorded(t *testing.T) {
	s := newProfileStore(t)
	one, two := s.obj("env-1"), s.obj("env-2")
	link := filepath.Join(t.TempDir(), "profile")
	require.NoError(t, os.Symlink(one, link))

	a := s.attestor(nil)
	a.profileFlag = link
	a.afterProfileResolved = func() {
		require.NoError(t, os.Remove(link))
		require.NoError(t, os.Symlink(two, link))
	}
	require.Empty(t, a.resolveRoots(""))
	require.True(t, a.rootsIncomplete)
	require.Nil(t, a.Profile)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "changed while")
}

// Only absence is absence. A profile that exists and cannot be looked at is a gap, and not "missing".
func TestProfileThatCannotBeLookedAtIsAGapNotMissing(t *testing.T) {
	s := newProfileStore(t)
	private := filepath.Join(t.TempDir(), "private")
	require.NoError(t, os.Mkdir(private, 0o755))
	profile := filepath.Join(private, "profile")
	require.NoError(t, os.Symlink(s.obj("env"), profile))
	require.NoError(t, os.Chmod(private, 0o000))
	t.Cleanup(func() { _ = os.Chmod(private, 0o755) })
	if _, err := os.Lstat(profile); err == nil {
		t.Skip("this user looks inside a directory with no permissions, so there is no unreadable profile to make")
	}

	a := s.attestor(map[string]string{"NIX_PROFILES": profile})
	a.resolveRoots("")
	require.Empty(t, a.MissingProfiles, "it exists, so it is not missing")
	require.True(t, a.rootsIncomplete)
	require.Contains(t, strings.Join(a.Gaps, "\n"), profile)
}

// Every profile that resolved is recorded with its own store object, whatever order they came in: a system
// profile and a user profile are both facts about the environment.
func TestEveryResolvedProfileIsRecorded(t *testing.T) {
	s := newProfileStore(t)
	system, user := s.obj("system-profile"), s.obj("user-profile")
	dir := t.TempDir()
	sysLink, userLink := filepath.Join(dir, "default"), filepath.Join(dir, "profile")
	require.NoError(t, os.Symlink(system, sysLink))
	require.NoError(t, os.Symlink(user, userLink))

	a := s.attestor(map[string]string{"NIX_PROFILES": sysLink + " " + userLink})
	attest(t, a, t.TempDir())
	require.Equal(t, []Profile{
		{Path: sysLink, Source: SourceNixProfiles, StorePath: system},
		{Path: userLink, Source: SourceNixProfiles, StorePath: user},
	}, a.Profiles)
	require.Equal(t, &Profile{Path: userLink, Source: SourceNixProfiles, StorePath: user}, a.Profile, "the last is the one the shell setup puts first in effect")
	require.ElementsMatch(t, []string{system, user}, a.Roots)
}

// The store directory is read as the filesystem reads it, ".." included: a declared "link/../store" is the
// directory the link's target lies beside, and the roots are objects of that directory.
func TestDeclaredStoreDirectoryIsResolvedByTheFilesystem(t *testing.T) {
	base := t.TempDir()
	elsewhere := filepath.Join(base, "elsewhere")
	real1 := filepath.Join(elsewhere, "real1")
	require.NoError(t, os.MkdirAll(real1, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(base, "store"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(elsewhere, "store"), 0o755))
	require.NoError(t, os.Symlink(real1, filepath.Join(base, "current")))
	// Physically current/.. is elsewhere; lexically it is base.
	declared := filepath.Join(base, "current") + "/../store"
	object := filepath.Join(elsewhere, "store", fmt.Sprintf("%032d-env", 1))
	require.NoError(t, os.MkdirAll(object, 0o755))
	decoy := filepath.Join(base, "store", fmt.Sprintf("%032d-env", 1))
	require.NoError(t, os.MkdirAll(decoy, 0o755))
	link := filepath.Join(t.TempDir(), "profile")
	require.NoError(t, os.Symlink(object, link))

	a := New()
	a.getenv = quietEnv(t, map[string]string{"NIX_STORE_DIR": declared})
	a.confDir = t.TempDir()
	a.profileFlag = link
	attest(t, a, t.TempDir())
	phys, err := filepath.EvalSymlinks(filepath.Join(elsewhere, "store"))
	require.NoError(t, err)
	physObject, err := filepath.EvalSymlinks(object)
	require.NoError(t, err)
	require.Equal(t, []string{physObject}, a.Roots)
	require.Equal(t, phys, a.StoreDir)
}

// The profile ends at the first store object its links reach, whatever that object is: a store object that is
// itself a link to another is the root, because it is what the profile names and what Nix registers.
func TestProfileStopsAtAStoreObjectThatIsALink(t *testing.T) {
	s := newProfileStore(t)
	b := s.obj("env-b")
	a := filepath.Join(s.dir, fmt.Sprintf("%032d-env-a", 99))
	require.NoError(t, os.Symlink(b, a))
	dir := t.TempDir()
	profile := filepath.Join(dir, "profile")
	require.NoError(t, os.Symlink(a, profile))

	at := s.attestor(nil)
	at.profileFlag = profile
	attest(t, at, t.TempDir())
	require.Equal(t, []string{a}, at.Roots, "A, not B")
	require.Equal(t, a, at.Profile.StorePath)

	// A link in the store that leads nowhere is not an object that exists.
	dangling := filepath.Join(s.dir, fmt.Sprintf("%032d-env-gone", 98))
	require.NoError(t, os.Symlink(filepath.Join(dir, "nothing"), dangling))
	l2 := filepath.Join(dir, "profile2")
	require.NoError(t, os.Symlink(dangling, l2))
	bt := s.attestor(nil)
	bt.profileFlag = l2
	require.Equal(t, []string{dangling}, bt.resolveRoots(""), "the object exists as a link; what it leads to is not followed")
}

// ".." is applied by the filesystem, after the links before it are followed, in the profile's own name and in
// the text of a relative link: nothing is cleaned or joined as text.
func TestDotDotIsAppliedAfterTheLinksBeforeIt(t *testing.T) {
	s := newProfileStore(t)
	right, wrong := s.obj("env-right"), s.obj("env-wrong")
	base := t.TempDir()
	here := filepath.Join(base, "here")
	elsewhere := filepath.Join(base, "elsewhere", "deeper")
	require.NoError(t, os.MkdirAll(here, 0o755))
	require.NoError(t, os.MkdirAll(elsewhere, 0o755))
	require.NoError(t, os.Symlink(elsewhere, filepath.Join(here, "alias")))
	// Physically alias/.. is base/elsewhere; lexically it is here.
	require.NoError(t, os.Symlink(right, filepath.Join(base, "elsewhere", "x")))
	require.NoError(t, os.Symlink(wrong, filepath.Join(here, "x")))
	require.NoError(t, os.Symlink(right, filepath.Join(base, "elsewhere", "named")))
	require.NoError(t, os.Symlink(wrong, filepath.Join(here, "named")))

	for name, flag := range map[string]string{
		"in the profile's own name":      here + "/alias/../named", // not Join: Join would clean the ".."
		"in the text of a relative link": mustLink(t, filepath.Join(here, "profile"), "alias/../x"),
		"../ after a linked component":   mustLink(t, filepath.Join(here, "alias", "up"), "../x"),
	} {
		a := s.attestor(nil)
		a.profileFlag = flag
		attest(t, a, t.TempDir())
		require.Equal(t, []string{right}, a.Roots, name)
	}
}

func mustLink(t *testing.T, at, text string) string {
	t.Helper()
	require.NoError(t, os.Symlink(text, at))
	return at
}

// A loop of links, and a name that is no name, are refused.
func TestProfileLoopsAndNonNamesAreRefused(t *testing.T) {
	s := newProfileStore(t)
	dir := t.TempDir()
	one, two := filepath.Join(dir, "one"), filepath.Join(dir, "two")
	require.NoError(t, os.Symlink(two, one))
	require.NoError(t, os.Symlink(one, two))
	for name, flag := range map[string]string{
		"a loop":                      one,
		"a name that ends in ..":      filepath.Join(dir, "sub", ".."),
		"a name that ends in a dot":   dir + "/.",
		"a name that ends in a slash": dir + "/",
	} {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
		a := s.attestor(nil)
		a.profileFlag = flag
		attest(t, a, t.TempDir())
		require.Empty(t, a.Roots, name)
		require.True(t, a.rootsIncomplete, name)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "store object", name)
	}
}

// The store directory is resolved once for the attestation: a store alias switched afterwards does not move
// the store the roots were judged against away from the one that is recorded.
func TestStoreDirectoryIsResolvedOncePerAttestation(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	one, two := filepath.Join(base, "one"), filepath.Join(base, "two")
	require.NoError(t, os.MkdirAll(one, 0o755))
	require.NoError(t, os.MkdirAll(two, 0o755))
	alias := filepath.Join(base, "store")
	require.NoError(t, os.Symlink(one, alias))

	a := New()
	a.getenv = quietEnv(t, map[string]string{"NIX_STORE_DIR": alias})
	a.confDir = t.TempDir()
	first := a.store()
	require.Equal(t, one, first)
	require.NoError(t, os.Remove(alias))
	require.NoError(t, os.Symlink(two, alias))
	require.Equal(t, first, a.store(), "the same answer for the rest of the attestation")

	a.reset()
	require.Equal(t, two, a.store(), "a new attestation resolves it again")
}
