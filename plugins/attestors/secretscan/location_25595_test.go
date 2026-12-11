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

// #25595: a build chooses its file names. One that writes a credential into a
// file's name and contents has the scanner find the credential, and the
// signed predicate must then carry no part of the name, and no digest of the
// bytes either (docs/design/planned/cred-leak-location-carries-no-path.md).

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/attestation/log"
	"github.com/stretchr/testify/require"
)

// namePATBody has no hex character, so no run of it can turn up inside a
// digest by chance and make the test flaky.
const namePATBody = "GhIjKlMnOpQrStUvWxYz" + "gHiJkLmNoPqRsTuV"

var namePAT = "gh" + "p_" + namePATBody

// locationForm is every location the predicate may carry: a fixed kind (and
// the commit, for committed bytes) and the read's place among the subjects of
// that kind, or the name of the attestor a finding sits in.
var locationForm = regexp.MustCompile(`^(((product|file|index)|commit:[0-9a-f]{40}([0-9a-f]{24})?):[1-9][0-9]*|attestation:[a-z0-9-]+)$`)

// requireNoNameText marshals the predicate and fails on any 5-byte run of the
// planted credential, and on any location outside locationForm.
func requireNoNameText(t *testing.T, scan *Attestor) {
	t.Helper()
	body, err := json.Marshal(scan)
	require.NoError(t, err)
	doc := string(body)
	for i := 0; i+5 <= len(namePATBody); i++ {
		if run := namePATBody[i : i+5]; strings.Contains(doc, run) {
			t.Fatalf("the predicate carries %q, part of the credential in a file name:\n%s", run, doc)
		}
	}
	for _, f := range scan.Findings {
		require.Regexp(t, locationForm, f.Location)
	}
	require.Equal(t, LocationsSubjectOrdinal, scan.Locations, "the predicate says how its locations read")
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func predicateLocations(a *Attestor) map[string]string {
	out := map[string]string{}
	for _, f := range a.Findings {
		out[f.source] = f.Location
	}
	return out
}

// runFixedProducts runs secretscan over products recorded with the digests
// the test chooses.
func runFixedProducts(t *testing.T, dir string, products map[string]attestation.Product, opts ...Option) *Attestor {
	t.Helper()
	scan, _ := runFixedProductsCtx(t, dir, products, opts...)
	return scan
}

func runFixedProductsCtx(t *testing.T, dir string, products map[string]attestation.Product, opts ...Option) (*Attestor, *attestation.AttestationContext) {
	t.Helper()
	scan := New(opts...)
	ctx, err := attestation.NewContext("test",
		[]attestation.Attestor{&fixedProducts{products: products}, scan},
		attestation.WithWorkingDir(dir),
		attestation.WithHashes([]cryptoutil.DigestValue{{Hash: crypto.SHA256}}))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	return scan, ctx
}

func recordedAs(body string) attestation.Product {
	return attestation.Product{MimeType: "text/plain", Digest: cryptoutil.DigestSet{
		{Hash: crypto.SHA256}: sha256Hex([]byte(body)),
	}}
}

// TestProductNameNeverReachesThePredicate_25595 covers the product routes: a
// finding's location, a parsed scanner report and a digest disagreement.
func TestProductNameNeverReachesThePredicate_25595(t *testing.T) {
	dir := t.TempDir()
	plain := "creds-" + namePAT + ".env"
	report := "report-" + namePAT + ".sarif"
	changed := "changed-" + namePAT + ".env"
	files := map[string]string{
		plain:   namePAT + "\n", // nothing but the credential
		report:  gitleaksReport(namePAT),
		changed: "token=" + namePAT + "\nmore\n",
	}
	writeFiles(t, dir, files)
	products := map[string]attestation.Product{}
	for rel, body := range files {
		products[rel] = recordedAs(body)
	}
	// The product attestor recorded other bytes than the scan reads.
	products[changed] = recordedAs("earlier\n")

	scan := runFixedProducts(t, dir, products)

	require.NotEmpty(t, scan.Findings, "precondition: the planted credential is found")
	require.Len(t, scan.ConsumedReports, 1, "precondition: the report is parsed")
	require.NotNil(t, scan.Scope, "precondition: the disagreement is recorded")
	require.Len(t, scan.Scope.ProductDigestMismatches, 1)
	requireNoNameText(t, scan)

	// Subjects in key order: changed-, creds-, report-.
	require.Equal(t, "product:2", predicateLocations(scan)["product:"+plain],
		"a file holding only the credential is named by its place, never by a digest of it")
	require.Equal(t, "product:3", scan.ConsumedReports[0].Path)
	require.Equal(t, "product:1", scan.Scope.ProductDigestMismatches[0].Path)
}

// TestRepositoryNameNeverReachesThePredicate_25595 covers the diff scope: a
// committed, a staged and a working-tree copy of a file whose name carries
// the credential, each compared with the base copy of that path.
func TestRepositoryNameNeverReachesThePredicate_25595(t *testing.T) {
	name := "keys/" + namePAT + ".env"
	dir, base := addedLinesRepo(t, map[string]string{name: "a\n"})
	writeFiles(t, dir, map[string]string{name: "a\ntoken=" + namePAT + "\n"})
	gitRun(t, dir, "commit", "-q", "-am", "add a secret")
	writeFiles(t, dir, map[string]string{name: "a\ntoken=" + namePAT + "\nstaged\n"})
	gitRun(t, dir, "add", "-A")
	writeFiles(t, dir, map[string]string{name: "a\ntoken=" + namePAT + "\nstaged\ndisk\n"})

	scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))

	kinds := map[string]bool{}
	for _, f := range scan.Findings {
		kind, _, _ := strings.Cut(f.Location, ":")
		kinds[kind] = true
	}
	require.Equal(t, map[string]bool{"commit": true, "index": true, "file": true}, kinds,
		"precondition: the commit, the index and the disk copy each report the credential; got %+v", scan.Findings)
	require.Len(t, scan.Scope.Baselines, 3, "precondition: each read was compared with the base")
	requireNoNameText(t, scan)
	commit := gitRun(t, dir, "rev-parse", "HEAD")
	require.Equal(t, map[string]string{
		"commit:" + commit + ":" + name: "commit:" + commit + ":1",
		"index:" + name:                 "index:1",
		"file:" + name:                  "file:1",
	}, predicateLocations(scan))
}

// TestStepLogStillNamesTheFile_25595: the predicate drops the path, the
// operator's own log keeps it, so a finding stays actionable.
func TestStepLogStillNamesTheFile_25595(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "app.env"), []byte("token="+namePAT+"\n"), 0o600))
	rec := &recordingLogger{}
	prev := log.GetLogger()
	log.SetLogger(rec)
	t.Cleanup(func() { log.SetLogger(prev) })

	scan := runScan(t, dir, WithScanAttestations(false))
	require.NotEmpty(t, scan.Findings)
	require.Equal(t, "product:1", scan.Findings[0].Location)

	rec.mu.Lock()
	defer rec.mu.Unlock()
	logged := false
	for _, l := range rec.lines {
		if strings.Contains(l, "finding(s) at product:app.env") {
			logged = true
		}
	}
	require.True(t, logged, "the step log names the file; lines: %q", rec.lines)
}

// TestIdenticalReadsKeepTheirOwnLocations_25595: two reads of one kind with
// the same bytes each keep their own location, so a finding, a baseline and
// a digest disagreement each name one read, and nothing depends on map order.
func TestIdenticalReadsKeepTheirOwnLocations_25595(t *testing.T) {
	t.Run("products", func(t *testing.T) {
		dir := t.TempDir()
		body := "token=" + namePAT + "\n"
		writeFiles(t, dir, map[string]string{"a.env": body, "b.env": body})
		// Each recorded other bytes, so each is a disagreement.
		products := map[string]attestation.Product{"a.env": recordedAs("earlier a\n"), "b.env": recordedAs("earlier b\n")}
		for run := 0; run < 5; run++ {
			scan := runFixedProducts(t, dir, products)
			require.Equal(t, map[string]string{"product:a.env": "product:1", "product:b.env": "product:2"}, predicateLocations(scan))
			ms := scan.Scope.ProductDigestMismatches
			require.Len(t, ms, 2)
			require.Equal(t, []string{"product:1", "product:2"}, []string{ms[0].Path, ms[1].Path})
			require.Equal(t, products["a.env"].Digest, ms[0].Recorded, "sorted by product, never by run order")
			requireNoNameText(t, scan)
		}
	})

	t.Run("diff baselines", func(t *testing.T) {
		old := "a\ntoken=" + scopePAT + "\n"
		dir, base := addedLinesRepo(t, map[string]string{"one.env": old, "two.env": "a\n"})
		same := old + "b\n"
		writeFiles(t, dir, map[string]string{"one.env": same, "two.env": same})
		gitRun(t, dir, "commit", "-q", "-am", "same bytes, different bases")

		scan := runScanOnly(t, dir, WithScope("diff:"+base), WithScanAttestations(false))
		// The working-tree copies are read; the identical committed copies
		// are not read again.
		require.Equal(t, map[string][]string{
			"file:1": {gitRun(t, dir, "rev-parse", base+":one.env")},
			"file:2": {gitRun(t, dir, "rev-parse", base+":two.env")},
		}, scan.Scope.Baselines, "each read keeps its own base")
		require.Equal(t, map[string]string{"file:two.env": "file:2"}, predicateLocations(scan),
			"only the file whose base lacked the secret reports it")
	})
}

// TestEveryLocationResolvesFromTheStatement_25595: a reader holding only the
// signed statement finds the file each finding names, for a product and for a
// working-tree file a diff scope read.
func TestEveryLocationResolvesFromTheStatement_25595(t *testing.T) {
	dir, base := addedLinesRepo(t, map[string]string{"main.go": "package main\n"})
	productBody := "token=" + namePAT + "\n"
	writeFiles(t, dir, map[string]string{
		"a.env": productBody,
		"b.env": "other=" + scopePAT + "\n",
	})
	scan, ctx := runFixedProductsCtx(t, dir, map[string]attestation.Product{"a.env": recordedAs(productBody)},
		WithScope("diff:"+base), WithScanAttestations(false))

	collection := attestation.NewCollection("test", ctx.CompletedAttestors())
	subjects := collection.Subjects()
	names := make([]string, 0, len(subjects))
	for name := range subjects {
		names = append(names, name)
	}
	var predicate struct {
		Locations string `json:"locations"`
		Findings  []struct {
			Location string `json:"location"`
		} `json:"findings"`
	}
	body, err := json.Marshal(scan)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(body, &predicate))

	resolved := map[string]bool{}
	for _, f := range predicate.Findings {
		key, ok := ResolveLocation(predicate.Locations, f.Location, names)
		require.True(t, ok, "%s resolves to no subject of %v", f.Location, names)
		resolved[key] = true
	}
	require.Equal(t, map[string]bool{"product:a.env": true, "file:b.env": true}, resolved)
}

// TestOldAndNewLocationsResolveApart_25595: "product:1" named the file "1"
// before #25595 and names the first product subject after it. The predicate's
// "locations" field is what tells them apart.
func TestOldAndNewLocationsResolveApart_25595(t *testing.T) {
	names := []string{Type + "/product:0", Type + "/product:1", "https://aflock.ai/attestations/git/v0.1/product:00"}

	key, ok := ResolveLocation("", "product:1", names)
	require.True(t, ok)
	require.Equal(t, "product:1", key, "an older producer's location is the subject key")

	key, ok = ResolveLocation(LocationsSubjectOrdinal, "product:1", names)
	require.True(t, ok)
	require.Equal(t, "product:0", key, "an ordinal counts this attestor's subjects of the kind, in key order")

	_, ok = ResolveLocation(LocationsSubjectOrdinal, "product:3", names)
	require.False(t, ok, "past the last subject of the kind")
	_, ok = ResolveLocation(LocationsSubjectOrdinal, "attestation:git", names)
	require.False(t, ok, "an attestation location names no file")
	_, ok = ResolveLocation("some-later-scheme", "product:1", names)
	require.False(t, ok, "a scheme the reader does not know resolves to nothing, never to the file named 1")

	sha256Commit := strings.Repeat("ab", 32)
	key, ok = ResolveLocation(LocationsSubjectOrdinal, "commit:"+sha256Commit+":1",
		[]string{Type + "/commit:" + sha256Commit + ":src/a.go"})
	require.True(t, ok, "a sha256 repository's commit id is a commit kind too")
	require.Equal(t, "commit:"+sha256Commit+":src/a.go", key)
	require.Regexp(t, locationForm, "commit:"+sha256Commit+":1")
}
