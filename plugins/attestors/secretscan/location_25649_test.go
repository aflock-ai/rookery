// jade:ring local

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

// #25649: ResolveLocation must name the right file for every field that
// carries a location, from a predicate of either encoding, and from the
// statement as a reader actually holds it: after JSON serialization.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/intoto"
	"github.com/stretchr/testify/require"
)

// storedSubjectNames serializes the statement a collection of ctx would sign
// and returns its subject names as a reader decodes them.
func storedSubjectNames(t *testing.T, ctx *attestation.AttestationContext) []string {
	t.Helper()
	collection := attestation.NewCollection("test", ctx.CompletedAttestors())
	statement, err := intoto.NewStatementV1(attestation.CollectionType, []byte(`{}`), collection.Subjects())
	require.NoError(t, err)
	body, err := json.Marshal(statement)
	require.NoError(t, err)
	var decoded intoto.Statement
	require.NoError(t, json.Unmarshal(body, &decoded))
	names := make([]string, 0, len(decoded.Subject))
	for _, s := range decoded.Subject {
		names = append(names, s.Name)
	}
	return names
}

// TestLegacyLocationsResolvePerField_25649: before #25595 a finding's
// location and a baseline key were the subject key, while a consumed report
// and a digest disagreement held the bare product path.
func TestLegacyLocationsResolvePerField_25649(t *testing.T) {
	names := []string{
		Type + "/product:gitleaks.sarif",
		Type + "/product:changed.env",
		Type + "/product:product:odd.env",
		Type + "/file:go.sum",
		"https://aflock.ai/attestations/git/v0.1/product:other.sarif",
	}
	cases := []struct {
		field    LocationField
		location string
		want     string
		ok       bool
	}{
		{FieldFinding, "product:changed.env", "product:changed.env", true},
		{FieldFinding, "file:go.sum", "file:go.sum", true},
		{FieldFinding, "changed.env", "", false},
		{FieldBaseline, "file:go.sum", "file:go.sum", true},
		{FieldBaseline, "go.sum", "", false},
		{FieldConsumedReport, "gitleaks.sarif", "product:gitleaks.sarif", true},
		{FieldConsumedReport, "product:gitleaks.sarif", "", false}, // names the file "product:gitleaks.sarif"
		{FieldConsumedReport, "product:odd.env", "product:product:odd.env", true},
		{FieldConsumedReport, "other.sarif", "", false}, // another attestor's subject
		{FieldConsumedReport, "go.sum", "", false},      // a file subject, not a product
		{FieldProductDigestMismatch, "changed.env", "product:changed.env", true},
		{FieldProductDigestMismatch, "missing.env", "", false},
		{FieldProductDigestMismatch, "", "", false},
		{"someLaterField", "changed.env", "", false},
		{"someLaterField", "product:changed.env", "", false},
	}
	for _, c := range cases {
		key, ok := ResolveFieldLocation("", c.field, c.location, names)
		require.Equal(t, c.ok, ok, "%s %q", c.field, c.location)
		require.Equal(t, c.want, key, "%s %q", c.field, c.location)
	}
	key, ok := ResolveLocation("", "file:go.sum", names)
	require.True(t, ok)
	require.Equal(t, "file:go.sum", key, "ResolveLocation is the finding field")
}

// TestOrdinalLocationsResolvePerField_25649: under subject-ordinal every
// field holds "<kind>:<n>", and a report or a digest disagreement can only
// ever name a product.
func TestOrdinalLocationsResolvePerField_25649(t *testing.T) {
	commit := strings.Repeat("ab", 20)
	names := []string{
		Type + "/product:b.sarif",
		Type + "/product:a.env",
		Type + "/file:go.sum",
		Type + "/index:go.sum",
		Type + "/commit:" + commit + ":go.sum",
	}
	cases := []struct {
		field    LocationField
		location string
		want     string
		ok       bool
	}{
		{FieldFinding, "product:2", "product:b.sarif", true},
		{FieldFinding, "commit:" + commit + ":1", "commit:" + commit + ":go.sum", true},
		{FieldBaseline, "file:1", "file:go.sum", true},
		{FieldBaseline, "index:1", "index:go.sum", true},
		{FieldConsumedReport, "product:2", "product:b.sarif", true},
		{FieldConsumedReport, "file:1", "", false},
		{FieldConsumedReport, "index:1", "", false},
		{FieldConsumedReport, "product:unread", "", false},
		{FieldConsumedReport, "b.sarif", "", false},
		{FieldProductDigestMismatch, "product:1", "product:a.env", true},
		{FieldProductDigestMismatch, "commit:" + commit + ":1", "", false},
		{FieldProductDigestMismatch, "product:3", "", false},
		{FieldProductDigestMismatch, "product:0", "", false},
		{"someLaterField", "product:1", "", false},
	}
	for _, c := range cases {
		key, ok := ResolveFieldLocation(LocationsSubjectOrdinal, c.field, c.location, names)
		require.Equal(t, c.ok, ok, "%s %q", c.field, c.location)
		require.Equal(t, c.want, key, "%s %q", c.field, c.location)
	}
	_, ok := ResolveFieldLocation("some-later-scheme", FieldConsumedReport, "product:1", names)
	require.False(t, ok)
}

// TestEveryFieldResolvesFromTheStoredStatement_25649: a producer's own
// reports, digest disagreements and baselines resolve, through the stored
// statement, to the subject each was written for.
func TestEveryFieldResolvesFromTheStoredStatement_25649(t *testing.T) {
	t.Run("products", func(t *testing.T) {
		dir := t.TempDir()
		files := map[string]string{
			"a.env":          "token=" + namePAT + "\n",
			"gitleaks.sarif": gitleaksReport(namePAT),
			"changed.env":    "token=" + namePAT + "\nmore\n",
		}
		writeFiles(t, dir, files)
		products := map[string]attestation.Product{}
		for rel, body := range files {
			products[rel] = recordedAs(body)
		}
		products["changed.env"] = recordedAs("earlier\n")
		scan, ctx := runFixedProductsCtx(t, dir, products)
		names := storedSubjectNames(t, ctx)

		require.Len(t, scan.ConsumedReports, 1)
		key, ok := ResolveFieldLocation(scan.Locations, FieldConsumedReport, scan.ConsumedReports[0].Path, names)
		require.True(t, ok)
		require.Equal(t, "product:gitleaks.sarif", key)

		require.Len(t, scan.Scope.ProductDigestMismatches, 1)
		key, ok = ResolveFieldLocation(scan.Locations, FieldProductDigestMismatch, scan.Scope.ProductDigestMismatches[0].Path, names)
		require.True(t, ok)
		require.Equal(t, "product:changed.env", key)
	})

	t.Run("diff baselines", func(t *testing.T) {
		old := "a\ntoken=" + scopePAT + "\n"
		dir, base := addedLinesRepo(t, map[string]string{"one.env": old, "two.env": "a\n"})
		same := old + "b\n"
		writeFiles(t, dir, map[string]string{"one.env": same, "two.env": same})
		gitRun(t, dir, "commit", "-q", "-am", "same bytes, different bases")
		scan, ctx := runFixedProductsCtx(t, dir, nil, WithScope("diff:"+base), WithScanAttestations(false))
		names := storedSubjectNames(t, ctx)

		resolved := map[string]bool{}
		for loc := range scan.Scope.Baselines {
			key, ok := ResolveFieldLocation(scan.Locations, FieldBaseline, loc, names)
			require.True(t, ok, "%s resolves to no subject of %v", loc, names)
			resolved[key] = true
		}
		require.Equal(t, map[string]bool{"file:one.env": true, "file:two.env": true}, resolved)
	})
}

// TestRewrittenNamesResolveToNothing_25649: JSON replaces each byte of a name
// that is not UTF-8 with U+FFFD. Two files then store as one name, and the
// stored names sort apart from the raw ones the producer counted, so a reader
// cannot know which file an ordinal of that kind names. It resolves nothing
// rather than the wrong file, and the producer's order is the one deployed
// producers already sign.
func TestRewrittenNamesResolveToNothing_25649(t *testing.T) {
	dir := t.TempDir()
	secret := "token=" + namePAT + "\n"
	files := map[string]string{
		"\x80.env": secret,
		"�.env":    "clean\n", // stores as the same name, other bytes
		"é.env":    secret,
		"z.env":    secret,
	}
	products := map[string]attestation.Product{}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(dir, rel), []byte(body), 0o600); err != nil {
			t.Skipf("this file system refuses the name %q: %v", rel, err)
		}
		products[rel] = recordedAs(body)
	}
	scan, ctx := runFixedProductsCtx(t, dir, products, WithScanAttestations(false))
	require.Equal(t, map[string]string{
		"product:z.env":    "product:1",
		"product:\x80.env": "product:2",
		"product:é.env":    "product:3",
	}, predicateLocations(scan), "ordinals count raw keys in byte order, as before #25649")

	collection := attestation.NewCollection("test", ctx.CompletedAttestors())
	subjects := collection.Subjects()
	live := make([]string, 0, len(subjects))
	for name := range subjects {
		live = append(live, name)
	}
	stored := storedSubjectNames(t, ctx)
	for _, f := range scan.Findings {
		for _, names := range [][]string{stored, live} {
			key, ok := ResolveLocation(scan.Locations, f.Location, names)
			require.False(t, ok, "%s resolved to %q, but its kind holds a name JSON may rewrite", f.Location, key)
			require.Empty(t, key)
		}
	}

	// Another kind is unaffected, and an old producer's key is refused alike.
	names := []string{Type + "/file:\x80", Type + "/file:a", Type + "/product:b", Type + "/product:�"}
	key, ok := ResolveFieldLocation(LocationsSubjectOrdinal, FieldConsumedReport, "product:1", names)
	require.False(t, ok, "product:1 is b in raw order and � once stored: %q", key)
	key, ok = ResolveFieldLocation(LocationsSubjectOrdinal, FieldBaseline, "file:1", names)
	require.False(t, ok, "%q", key)
	key, ok = ResolveFieldLocation(LocationsSubjectOrdinal, FieldFinding, "file:1", []string{Type + "/file:a", Type + "/product:\x80"})
	require.True(t, ok)
	require.Equal(t, "file:a", key)
	for _, loc := range []string{"product:�", "product:\x80"} {
		_, ok = ResolveFieldLocation("", FieldFinding, loc, []string{Type + "/" + loc})
		require.False(t, ok, "legacy %q", loc)
	}
	_, ok = ResolveFieldLocation("", FieldConsumedReport, "\x80", []string{Type + "/product:\x80"})
	require.False(t, ok)
}

// TestOnlyCanonicalOrdinalsResolve_25649: a producer writes an ordinal as
// strconv.Itoa does, and counts its own subjects once, under its own type. A
// location in any other spelling, or a statement whose subjects of a kind
// could be counted two ways, is one this reader does not understand, so it
// resolves to nothing rather than to a file the producer may not have meant.
func TestOnlyCanonicalOrdinalsResolve_25649(t *testing.T) {
	names := []string{Type + "/product:a", Type + "/product:b", Type + "/file:c"}
	for _, field := range []LocationField{FieldFinding, FieldBaseline, FieldConsumedReport, FieldProductDigestMismatch} {
		key, ok := ResolveFieldLocation(LocationsSubjectOrdinal, field, "product:2", names)
		require.True(t, ok, "%s product:2", field)
		require.Equal(t, "product:b", key)
		for _, n := range []string{
			"+1", "+2", "01", "02", "001", "0", "00", "-0", "-1", " 1", "1 ", "\t1", "1\n",
			"1.0", "0x1", "1e0", "1_0", "١", "１", "", "+", "-",
			"18446744073709551617", "9223372036854775808",
		} {
			key, ok := ResolveFieldLocation(LocationsSubjectOrdinal, field, "product:"+n, names)
			require.False(t, ok, "%s %q resolved to %q", field, "product:"+n, key)
			require.Empty(t, key)
		}
	}
	for _, loc := range []string{"product", ":1", "product:", "product::1", "product:1:", "PRODUCT:1", " product:1"} {
		key, ok := ResolveLocation(LocationsSubjectOrdinal, loc, names)
		require.False(t, ok, "%q resolved to %q", loc, key)
	}

	// One key twice, or one attestor's subjects under two of its type names:
	// either count could be the producer's, so no ordinal of that kind resolves.
	for name, subjects := range map[string][]string{
		"repeated key":   {Type + "/product:a", Type + "/product:a", Type + "/product:b"},
		"two types":      {typeV01 + "/product:a", Type + "/product:b", Type + "/product:c"},
		"legacy and new": {LegacyV01Type + "/product:a", Type + "/product:b"},
	} {
		for _, loc := range []string{"product:1", "product:2"} {
			key, ok := ResolveLocation(LocationsSubjectOrdinal, loc, subjects)
			require.False(t, ok, "%s: %s resolved to %q", name, loc, key)
		}
	}
	// A legacy location names its key outright, so neither ambiguity moves it.
	key, ok := ResolveLocation("", "product:b", []string{typeV01 + "/product:a", Type + "/product:b", Type + "/product:b"})
	require.True(t, ok)
	require.Equal(t, "product:b", key)
}
