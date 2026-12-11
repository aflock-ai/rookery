// Copyright 2025 The Witness Contributors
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

package secretscan

import (
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// LocationsSubjectOrdinal is the predicate's "locations" value: each location
// is "<kind>:<n>", the n-th of this attestor's subjects of that kind in sorted
// key order.
const LocationsSubjectOrdinal = "subject-ordinal"

// typeV01 is the type a v0.1 statement namespaces this attestor's subjects
// under since the rename (attestation/legacy.go resolves secretscan/v0.1 to
// it); statements from before it carry LegacyV01Type.
const typeV01 = "https://aflock.ai/attestations/cred-leak/v0.1"

// A build chooses its file names, so a name can carry a credential, and the
// predicate is signed and stored. So the predicate names a read by its kind
// and its place among this attestor's subjects of that kind, never by its
// path, and never by a digest of its bytes either: a file that holds nothing
// but a credential would make that digest a check on a guessed credential, in
// every denial that prints a location (#25595,
// docs/design/planned/cred-leak-location-carries-no-path.md).

// commitID is a git object id as git prints it, sha1 or sha256.
var commitID = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// locationKind is the part of a location a subject key fixes: its kind, plus
// the commit for committed bytes. Keys are "product:<path>", "file:<rel>",
// "index:<rel>" and "commit:<sha>:<rel>".
func locationKind(key string) string {
	kind, rest, _ := strings.Cut(key, ":")
	if kind == string(blobFromCommit) {
		if commit, _, ok := strings.Cut(rest, ":"); ok && commitID.MatchString(commit) {
			kind += ":" + commit
		}
	}
	return kind
}

// locations maps every subject key to its location, "<kind>:<n>": the read is
// the n-th, counting from 1, of this attestor's subjects of that kind in
// sorted key order. A reader holding the statement's subjects recovers the
// read; one holding only the predicate or a verdict learns the kind and
// nothing about the name or the bytes. Every read is a subject (scanContent,
// scanProducts), so every read has a location, and no two share one.
func (a *Attestor) locations() map[string]string {
	keys := make([]string, 0, len(a.subjects))
	for key := range a.subjects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	seen := map[string]int{}
	out := make(map[string]string, len(keys))
	for _, key := range keys {
		kind := locationKind(key)
		seen[kind]++
		out[key] = kind + ":" + strconv.Itoa(seen[kind])
	}
	return out
}

// locate writes each read's location everywhere the predicate names a read:
// findings, parsed reports, digest disagreements and diff baselines. A key
// that is not a subject (nothing was read) gets its kind and "unread", never
// its path.
func (a *Attestor) locate() {
	a.Locations = LocationsSubjectOrdinal
	locs := a.locations()
	at := func(key string) string {
		if loc, ok := locs[key]; ok {
			return loc
		}
		return locationKind(key) + ":unread"
	}
	for i := range a.Findings {
		if f := &a.Findings[i]; !strings.HasPrefix(f.source, "attestation:") {
			f.Location = at(f.source)
		}
	}
	for i := range a.ConsumedReports {
		a.ConsumedReports[i].Path = at("product:" + a.ConsumedReports[i].path)
	}
	for i := range a.productDigestMismatches {
		a.productDigestMismatches[i].Path = at(a.productDigestMismatches[i].key)
	}
	if a.baselines != nil {
		located := make(map[string][]string, len(a.baselines))
		for key, oids := range a.baselines {
			located[at(key)] = oids
		}
		a.locatedBaselines = located
	}
}

// ResolveLocation returns the subject key ("product:<path>", ...) that a
// location names, given the predicate's "locations" value and the names of
// the statement's subjects, which carry this attestor's keys under its type
// ("<type>/<key>"). A predicate with no "locations" comes from a producer
// before #25595, whose location is the key itself. An attestation location,
// one no subject answers, or a scheme this reader does not know resolves to
// nothing.
func ResolveLocation(scheme, location string, statementSubjects []string) (string, bool) {
	var keys []string
	for _, name := range statementSubjects {
		for _, typ := range []string{Type, typeV01, LegacyV01Type} {
			if key, ok := strings.CutPrefix(name, typ+"/"); ok {
				keys = append(keys, key)
			}
		}
	}
	switch scheme {
	case "":
		return location, slices.Contains(keys, location)
	case LocationsSubjectOrdinal:
	default:
		// A scheme this reader does not know: guessing either encoding could
		// name the wrong file.
		return "", false
	}
	i := strings.LastIndexByte(location, ':')
	if i < 0 {
		return "", false
	}
	n, err := strconv.Atoi(location[i+1:])
	if err != nil || n < 1 {
		return "", false
	}
	var same []string
	for _, key := range keys {
		if locationKind(key) == location[:i] {
			same = append(same, key)
		}
	}
	if n > len(same) {
		return "", false
	}
	sort.Strings(same)
	return same[n-1], true
}
