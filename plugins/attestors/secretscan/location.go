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
	"unicode/utf8"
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

// LocationField names the part of the predicate a location was read from.
// Under "subject-ordinal" every field holds "<kind>:<n>". In a predicate from
// before #25595 a finding's location and a baseline key are the subject key,
// while a consumed report and a digest disagreement hold the bare product
// path, so the field decides how an old location reads.
type LocationField string

const (
	FieldFinding               LocationField = "findings[].location"
	FieldBaseline              LocationField = "scope.baselines"
	FieldConsumedReport        LocationField = "consumedReports[].path"
	FieldProductDigestMismatch LocationField = "scope.productDigestMismatches[].path"
)

// ResolveLocation is ResolveFieldLocation for a finding's location.
func ResolveLocation(scheme, location string, statementSubjects []string) (string, bool) {
	return ResolveFieldLocation(scheme, FieldFinding, location, statementSubjects)
}

// fieldKind is the one kind of read a field can name, or "" for any; ok is
// false for a field this reader does not know.
func fieldKind(field LocationField) (kind string, ok bool) {
	switch field {
	case FieldFinding, FieldBaseline:
		return "", true
	case FieldConsumedReport, FieldProductDigestMismatch:
		return "product", true
	}
	return "", false
}

// attestorKeys is the subject keys among a statement's subject names that
// carry this attestor's type; mixed is true when they carry more than one of
// its type names, so no one producer's count covers them all.
func attestorKeys(statementSubjects []string) (keys []string, mixed bool) {
	seen := ""
	for _, name := range statementSubjects {
		for _, typ := range []string{Type, typeV01, LegacyV01Type} {
			if key, ok := strings.CutPrefix(name, typ+"/"); ok {
				keys = append(keys, key)
				mixed = mixed || (seen != "" && seen != typ)
				seen = typ
			}
		}
	}
	return keys, mixed
}

// mayBeRewritten reports whether a subject key may not be the name the
// producer wrote. JSON replaces each byte of a name that is not UTF-8 with
// U+FFFD, so a stored name holding U+FFFD may stand for other bytes, two
// files can store as one name ("\x80.env" and "�.env"), and the stored
// names may sort apart from the raw ones the producer counted (#25649).
// strings.ContainsRune with utf8.RuneError matches an invalid byte too.
func mayBeRewritten(key string) bool {
	return strings.ContainsRune(key, utf8.RuneError)
}

// keysOfKind is the keys of one location kind in the producer's order; ok is
// false when the order or a name in it cannot be known (mayBeRewritten).
func keysOfKind(keys []string, kind string) (same []string, ok bool) {
	for _, key := range keys {
		if locationKind(key) != kind {
			continue
		}
		if mayBeRewritten(key) {
			return nil, false
		}
		same = append(same, key)
	}
	sort.Strings(same)
	// A key listed twice could be counted once or twice.
	if len(slices.Compact(slices.Clone(same))) != len(same) {
		return nil, false
	}
	return same, true
}

// ResolveFieldLocation returns the subject key ("product:<path>", ...) that a
// location from the given field names, given the predicate's "locations"
// value and the names of the statement's subjects, which carry this
// attestor's keys under its type ("<type>/<key>"). A predicate with no
// "locations" comes from a producer before #25595. A consumed report or a
// digest disagreement names only a product. An attestation location, one no
// subject answers, a scheme or field this reader does not know, and any
// location whose kind holds a name that is not UTF-8 or holds U+FFFD
// resolve to nothing: the file it names cannot be told apart. So does an
// ordinal locate would not write ("01", "+1"), and any ordinal when the
// subjects list a key twice or carry more than one of this attestor's type
// names, since no one producer's count covers them.
func ResolveFieldLocation(scheme string, field LocationField, location string, statementSubjects []string) (string, bool) {
	only, ok := fieldKind(field)
	if !ok {
		return "", false
	}
	keys, mixed := attestorKeys(statementSubjects)
	switch scheme {
	case "":
		key := location
		if only != "" {
			key = only + ":" + location
		}
		if mayBeRewritten(key) || !slices.Contains(keys, key) {
			return "", false
		}
		return key, true
	case LocationsSubjectOrdinal:
	default:
		// A scheme this reader does not know: guessing either encoding could
		// name the wrong file.
		return "", false
	}
	i := strings.LastIndexByte(location, ':')
	if mixed || i < 0 || (only != "" && location[:i] != only) {
		return "", false
	}
	n, ok := ordinal(location[i+1:])
	if !ok {
		return "", false
	}
	same, ok := keysOfKind(keys, location[:i])
	if !ok || n > len(same) {
		return "", false
	}
	return same[n-1], true
}

// ordinal reads n of "<kind>:<n>" only as locate writes it: Atoi alone also
// reads "+1" and "01".
func ordinal(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || strconv.Itoa(n) != s {
		return 0, false
	}
	return n, true
}
