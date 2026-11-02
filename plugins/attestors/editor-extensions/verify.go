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

package editorextensions

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
)

// Verdict is the verifier's answer for one extension, or for one gap outside
// any extension.
type Verdict string

const (
	// Match: every file equals an upstream release and nothing is extra.
	Match Verdict = "MATCH"
	// Tampered: a file differs, an extra file exists, or, on a complete
	// inventory, an upstream file is missing.
	Tampered Verdict = "TAMPERED"
	// UnknownVersion: the id is indexed but this version is not. An indexed
	// id claims every upstream version, so this one never shipped.
	UnknownVersion Verdict = "UNKNOWN_VERSION"
	// Unindexed: the id is not in the reference, or that version and
	// platform has no file list.
	Unindexed Verdict = "UNINDEXED"
	// Incomplete: no identity, a gap outside any extension, or gaps that
	// leave only missing files, so no MATCH can be claimed.
	Incomplete Verdict = "INCOMPLETE"
)

// installerFile is written into the extension dir by the installer from the
// VSIX's extension.vsixmanifest; it is not one of the VSIX extension/ entries.
const installerFile = ".vsixmanifest"

// Reference is the upstream file lists the inventory is checked against:
// per id, per version and target platform, every VSIX extension/ entry with
// that prefix stripped, mapped to its sha256.
type Reference struct {
	Extensions []ReferenceExtension `json:"extensions"`
}

type ReferenceExtension struct {
	ID       string             `json:"id"`
	Releases []ReferenceRelease `json:"releases"`
}

type ReferenceRelease struct {
	Version        string            `json:"version"`
	TargetPlatform string            `json:"target_platform"`
	Files          map[string]string `json:"files"`
}

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// LoadReference decodes and validates a reference. Unknown fields, an id or
// release listed twice, a release with no files, a path that is not a clean
// relative slash path, and a digest that is not lowercase sha256 hex are all
// refused: an ambiguous reference would let the same install read as MATCH
// against one entry and TAMPERED against another.
func LoadReference(r io.Reader) (*Reference, error) {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	var ref Reference
	if err := dec.Decode(&ref); err != nil {
		return nil, fmt.Errorf("reference: %w", err)
	}
	// More() is false at a stray closing delimiter and on a read error, so
	// only a second decode that reaches io.EOF proves the input ended.
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("reference: data after the JSON object, or a read error: %v", err)
	}
	ids := map[string]bool{}
	for i := range ref.Extensions {
		e := &ref.Extensions[i]
		e.ID = strings.ToLower(e.ID)
		if e.ID == "" || ids[e.ID] {
			return nil, fmt.Errorf("reference: extension id %q is empty or listed twice", e.ID)
		}
		ids[e.ID] = true
		releases := map[[2]string]bool{}
		for j := range e.Releases {
			rel := &e.Releases[j]
			rel.TargetPlatform = normPlatform(rel.TargetPlatform)
			key := [2]string{rel.Version, rel.TargetPlatform}
			if rel.Version == "" || releases[key] {
				return nil, fmt.Errorf("reference: %s release %q %q is empty or listed twice", e.ID, rel.Version, rel.TargetPlatform)
			}
			releases[key] = true
			if err := validateFiles(e.ID, rel); err != nil {
				return nil, err
			}
		}
	}
	return &ref, nil
}

func validateFiles(id string, rel *ReferenceRelease) error {
	if len(rel.Files) == 0 {
		return fmt.Errorf("reference: %s@%s has no files", id, rel.Version)
	}
	for p, d := range rel.Files {
		if p == "" || p != path.Clean(p) || path.IsAbs(p) || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, `\`) {
			return fmt.Errorf("reference: %s@%s path %q is not a clean relative slash path", id, rel.Version, p)
		}
		if !sha256Hex.MatchString(d) {
			return fmt.Errorf("reference: %s@%s %s digest %q is not lowercase sha256 hex", id, rel.Version, p, d)
		}
	}
	return nil
}

// Result is one verdict. An extension result names the extension; a gap
// result names only Path.
type Result struct {
	Editor         string   `json:"editor,omitempty"`
	Dir            string   `json:"dir,omitempty"`
	ID             string   `json:"id,omitempty"`
	Version        string   `json:"version,omitempty"`
	TargetPlatform string   `json:"target_platform,omitempty"`
	Path           string   `json:"path,omitempty"`
	Verdict        Verdict  `json:"verdict"`
	Reason         string   `json:"reason"`
	Differ         []string `json:"differ,omitempty"`
	Extra          []string `json:"extra,omitempty"`
	Missing        []string `json:"missing,omitempty"`
}

// Check gives one result per extension, plus an INCOMPLETE result for each
// gap outside any extension. A nil inventory is a single INCOMPLETE result:
// missing evidence is never read as nothing installed.
func Check(inv *Attestor, ref *Reference) []Result {
	if inv == nil {
		return []Result{{Verdict: Incomplete, Reason: "no editor-extensions inventory"}}
	}
	if why := rootsIncomplete(inv.Roots); why != "" {
		return []Result{{Verdict: Incomplete, Reason: why}}
	}
	byID := map[string]ReferenceExtension{}
	if ref != nil {
		for _, e := range ref.Extensions {
			byID[e.ID] = e
		}
	}
	rootPath := map[string]string{}
	for _, r := range inv.Roots {
		rootPath[r.Editor] = r.Path
	}
	out := make([]Result, 0, len(inv.Extensions))
	var extDirs []string
	for _, ext := range inv.Extensions {
		if p, ok := rootPath[ext.Editor]; ok {
			extDirs = append(extDirs, p+"/"+ext.Dir)
		}
		out = append(out, checkExtension(ext, byID))
	}
	for _, g := range inv.Gaps {
		inside := false
		for _, d := range extDirs {
			if g.Path == d || strings.HasPrefix(g.Path, d+"/") {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, Result{Path: g.Path, Verdict: Incomplete, Reason: "not inventoried: " + g.Reason})
		}
	}
	return out
}

// rootsIncomplete is why inv.Roots does not prove the walk ran: the
// attestor records every editor root exactly once, present or not, so an
// inventory missing one (never run, or cut short) cannot say what is
// installed there.
func rootsIncomplete(roots []Root) string {
	seen := map[string]int{}
	for _, r := range roots {
		seen[r.Editor]++
	}
	for _, er := range editorRoots {
		if seen[er.Editor] != 1 {
			return fmt.Sprintf("the inventory records editor root %q %d times, not once; it does not show the walk ran", er.Editor, seen[er.Editor])
		}
	}
	if len(roots) != len(editorRoots) {
		return fmt.Sprintf("the inventory records %d editor roots, not the %d this attestor walks", len(roots), len(editorRoots))
	}
	return ""
}

// NotAffected is the claim "every result is MATCH".
func NotAffected(results []Result) bool {
	for _, r := range results {
		if r.Verdict != Match {
			return false
		}
	}
	return true
}

func checkExtension(ext Extension, byID map[string]ReferenceExtension) Result {
	res := Result{Editor: ext.Editor, Dir: ext.Dir, ID: ext.ID, Version: ext.Version, TargetPlatform: ext.TargetPlatform}
	if ext.ID == "" || ext.Version == "" {
		res.Verdict, res.Reason = Incomplete, "no identity: package.json missing or unreadable"
		return res
	}
	indexed, ok := byID[ext.ID]
	if !ok {
		res.Verdict, res.Reason = Unindexed, "id not in the reference"
		return res
	}
	rel, versionKnown := findRelease(indexed, ext)
	switch {
	case !versionKnown:
		res.Verdict, res.Reason = UnknownVersion, "the reference indexes this id but not this version"
		return res
	case rel == nil:
		res.Verdict, res.Reason = Unindexed, fmt.Sprintf("no file list for this version on platform %q", ext.TargetPlatform)
		return res
	}
	compareFiles(&res, ext, rel)
	switch {
	case len(res.Differ) > 0 || len(res.Extra) > 0:
		res.Verdict, res.Reason = Tampered, "files differ from, or are not in, the upstream release"
	case !ext.Complete:
		res.Verdict, res.Reason = Incomplete, "the inventory of this extension has gaps, so a missing file may only be unread"
	case len(res.Missing) > 0:
		res.Verdict, res.Reason = Tampered, "upstream files are missing from a complete inventory"
	default:
		res.Verdict, res.Reason = Match, "every file equals the upstream release"
	}
	return res
}

// findRelease returns the release for ext's version and platform, and
// whether the version is indexed on any platform.
func findRelease(indexed ReferenceExtension, ext Extension) (*ReferenceRelease, bool) {
	var rel *ReferenceRelease
	versionKnown := false
	for i := range indexed.Releases {
		r := &indexed.Releases[i]
		if r.Version != ext.Version {
			continue
		}
		versionKnown = true
		if r.TargetPlatform == ext.TargetPlatform {
			rel = r
		}
	}
	return rel, versionKnown
}

// compareFiles fills res's Differ, Extra and Missing lists.
func compareFiles(res *Result, ext Extension, rel *ReferenceRelease) {
	seen := map[string]bool{}
	for _, f := range ext.Files {
		seen[f.Path] = true
		want, listed := rel.Files[f.Path]
		switch {
		case !listed && f.Path == installerFile && f.Symlink == "":
		case !listed:
			res.Extra = append(res.Extra, f.Path)
		case f.Symlink != "" || f.SHA256 != want:
			res.Differ = append(res.Differ, f.Path)
		}
	}
	for p := range rel.Files {
		if !seen[p] {
			res.Missing = append(res.Missing, p)
		}
	}
	sort.Strings(res.Missing)
}
