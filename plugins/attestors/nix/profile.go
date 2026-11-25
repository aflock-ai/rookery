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
)

func (a *Attestor) env(k string) string {
	v, _ := a.lookup(k)
	return v
}

// profileCand is a profile to try. explicit is true when the caller named it with the flag, so that its not
// being there is a fact about the record and not an ordinary absence.
type profileCand struct {
	path, source string
	explicit     bool
}

// candidates are the profile links to try: the flag alone, else every NIX_PROFILES entry. Nothing else is
// searched for: not the home profile, not PATH, not the system default.
func (a *Attestor) candidates() []profileCand {
	if a.profileFlag != "" {
		return []profileCand{{a.profileFlag, SourceFlag, true}}
	}
	var cands []profileCand
	for _, p := range strings.Fields(a.env("NIX_PROFILES")) {
		cands = append(cands, profileCand{p, SourceNixProfiles, false})
	}
	return cands
}

// resolve returns the store object c leads to and records it as the profile. The filesystem does the walking,
// through every link and every ".." in the order it reads them (filepath.EvalSymlinks); what comes out is then
// required to be an object directly under the store directory, with the name a store object has. absent is true
// only when the path does not exist. A path that exists and cannot be looked at, one that does not resolve, one
// that leads outside the store and one that changes while it is read are each a gap and leave the roots
// incomplete: none of them is absence, and none is replaced by another profile.
func (a *Attestor) resolve(c profileCand, wd string) (object string, ok, absent bool) {
	fail := func(format string, args ...any) (string, bool, bool) {
		a.gap(format, args...)
		a.rootsIncomplete = true
		return "", false, false
	}
	path, placed := profilePath(wd, c.path)
	if !placed {
		return fail("profile %s is a relative path and the step's working directory is not known", c.path)
	}
	if _, err := os.Lstat(path); err != nil {
		if os.IsNotExist(err) {
			return "", false, true
		}
		return fail("profile %s could not be looked at: %v", path, err)
	}
	object, err := walkProfile(path, a.store())
	if err != nil {
		return fail("profile %s does not lead to a store object under %s: %v (set NIX_STORE_DIR when Nix is built with another prefix)", path, a.store(), err)
	}
	if a.afterProfileResolved != nil {
		a.afterProfileResolved()
	}
	if again, err := walkProfile(path, a.store()); err != nil || again != object {
		return fail("profile %s changed while it was being read", path)
	}
	a.Profile = &Profile{Path: path, Source: c.source, StorePath: object}
	a.Profiles = append(a.Profiles, *a.Profile)
	a.StoreDir = a.store()
	return object, true, false
}

// maxProfileHops bounds the walk, so a loop of links ends.
const maxProfileHops = 40

// walkProfile follows the links from path to the first store object and returns it, whatever that object is
// itself: a store object that is a link is the object, and is not followed. The filesystem does all the
// normalising. The directory part of every name is resolved with filepath.EvalSymlinks, which follows each link
// before it applies the ".." after it; the name's last element is then put back on that physical directory by
// concatenation. No path is Cleaned or Joined at any point, because both apply ".." to the text, which is not
// what the filesystem does through a link. The directory part is taken from the text by hand for that
// reason: filepath.Dir cleans.
func walkProfile(path, storeDir string) (string, error) {
	cur := path
	for hop := 0; hop < maxProfileHops; hop++ {
		dirText, leaf := splitLast(cur)
		switch leaf {
		case "", ".", "..":
			return "", fmt.Errorf("%q does not end in a name", cur)
		}
		parent, err := filepath.EvalSymlinks(dirText)
		if err != nil {
			return "", err
		}
		full := parent + string(os.PathSeparator) + leaf
		if parent == storeDir {
			return full, checkStoreObject(full, leaf)
		}
		fi, err := os.Lstat(full)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return "", fmt.Errorf("%s is not in the store", full)
		}
		target, err := os.Readlink(full)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			cur = target
		} else {
			cur = parent + string(os.PathSeparator) + target
		}
	}
	return "", fmt.Errorf("more than %d links", maxProfileHops)
}

// splitLast splits text at its last separator without cleaning either part: the directory text, and the last
// element. A name with no separator is in the working directory.
func splitLast(text string) (dir, leaf string) {
	i := strings.LastIndexByte(text, os.PathSeparator)
	switch {
	case i < 0:
		return ".", text
	case i == 0:
		return string(os.PathSeparator), text[1:]
	}
	return text[:i], text[i+1:]
}

// checkStoreObject says whether full, found directly under the store directory, is a store object: it exists
// (as itself, not as what it leads to) and its name has the shape of one.
func checkStoreObject(full, leaf string) error {
	if !storeBase.MatchString(leaf) {
		return fmt.Errorf("%s does not have a store object's name", leaf)
	}
	if _, err := os.Lstat(full); err != nil {
		return err
	}
	return nil
}

// profilePath places a profile in the step's working directory when it is relative, as stepPath does, but joins
// by concatenation and cleans nothing: a ".." in the name is for the filesystem to apply after the links
// before it, not for the text to apply.
func profilePath(wd, p string) (string, bool) {
	switch {
	case filepath.IsAbs(p):
		return p, true
	case wd == "":
		return p, false
	}
	return wd + string(os.PathSeparator) + p, true
}

// placed is path as stepPath places it, or as given when that is not possible (the gap says why).
func (a *Attestor) placed(wd, p string) string {
	if q, ok := stepPath(wd, p); ok {
		return q
	}
	return p
}

// resolveRoots finds the profile and the store objects the closure starts from: the profile the flag names, or
// the NIX_PROFILES entries that resolve. An entry that does not exist is recorded in MissingProfiles, because the
// shell setup Nix installs names ~/.nix-profile whether or not it exists. A profile the flag names that does not
// resolve leaves nothing, and a profile that exists and fails leaves the record incomplete. No other profile is
// put in the place of one that failed.
func (a *Attestor) resolveRoots(wd string) []string {
	var roots []string
	before := len(a.Gaps)
	for _, c := range a.candidates() {
		gaps, incomplete := len(a.Gaps), a.rootsIncomplete
		object, ok, absent := a.resolve(c, wd)
		switch {
		case ok:
			roots = append(roots, object)
		case c.explicit:
			// A profile the caller asked for that is not there leaves nothing to take its place.
			if absent && len(a.Gaps) == gaps {
				a.gap("profile %s named by %s does not exist", c.path, c.source)
			}
			a.rootsIncomplete = true
		case absent:
			a.rootsIncomplete = incomplete
			a.MissingProfiles = append(a.MissingProfiles, a.placed(wd, c.path))
		}
	}
	if len(roots) == 0 && len(a.Gaps) == before {
		a.gap("no Nix profile: none named by the flag or NIX_PROFILES")
	}
	return sortedUnique(roots)
}
