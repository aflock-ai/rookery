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

package complianceevidence

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/detection"
	"github.com/aflock-ai/rookery/attestation/producttest"
)

var png = []byte("\x89PNG\r\n\x1a\nfake-image-bytes")

func manifest(t *testing.T, items ...ManifestItem) []byte {
	t.Helper()
	b, err := json.Marshal(Manifest{Items: items})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func shot(path string) ManifestItem {
	return ManifestItem{Path: path, Kind: KindScreenshot, Source: "https://github.com/testifysec/judge/pull/9278", Title: "PR 9278"}
}

func hexSHA(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func attest(t *testing.T, ctx *attestation.AttestationContext, control string) (*Attestor, error) {
	t.Helper()
	a := New()
	if control != "" {
		a.Controls = []string{control}
	}
	return a, a.Attest(ctx)
}

func TestEmbedsExactBytesWithDigest(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"evidence/pr.png": png,
		DefaultManifest:   manifest(t, shot("evidence/pr.png")),
	})
	a, err := attest(t, ctx, "Code integration testing")
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	if len(a.Items) != 1 {
		t.Fatalf("items = %d, want 1", len(a.Items))
	}
	it := a.Items[0]
	if !bytes.Equal(it.Content, png) {
		t.Fatalf("content not embedded verbatim")
	}
	if it.SHA256 != hexSHA(png) || it.Size != int64(len(png)) {
		t.Fatalf("sha/size = %s/%d", it.SHA256, it.Size)
	}
	if it.Kind != KindScreenshot || it.Source == "" || it.MediaType != "image/png" {
		t.Fatalf("metadata lost: %+v", it)
	}
	if a.Controls[0] != "Code integration testing" || a.CollectedAt.IsZero() {
		t.Fatalf("predicate header: %+v", a.Predicate)
	}
}

// The predicate is what lands in Archivista; its JSON must carry the bytes,
// not only a digest, or the evidence is not retrievable from the store.
func TestPredicateJSONCarriesContent(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	a, err := attest(t, ctx, "c")
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var back Predicate
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Items[0].Content, png) {
		t.Fatalf("content did not round-trip through JSON: %s", out)
	}
}

func TestRequiresControl(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	if _, err := attest(t, ctx, ""); err == nil {
		t.Fatal("attested without a control")
	}
}

func TestRefusesItemThatIsNotAProductOfThisRun(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		DefaultManifest: manifest(t, shot("/etc/hosts")),
	})
	if _, err := attest(t, ctx, "c"); err == nil || !strings.Contains(err.Error(), "not a product") {
		t.Fatalf("err = %v, want not-a-product refusal", err)
	}
}

func TestRefusesFileChangedAfterProductDigest(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	if err := os.WriteFile(ctx.ResolvePath("pr.png"), []byte("swapped"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := attest(t, ctx, "c"); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("err = %v, want changed-after-digest refusal", err)
	}
}

func TestFailsOverSizeCapInsteadOfTruncating(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	a := New()
	a.Controls = []string{"c"}
	a.maxBytes = int64(len(png) - 1)
	if err := a.Attest(ctx); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("err = %v, want size-cap refusal", err)
	}
}

// Evidence at exactly the default cap must still produce an exported
// statement under cilock's limit: base64 grows the bytes by a third, so a cap
// that ignores the encoding passes here and is refused at signing. One byte
// over the cap is refused by the attestor itself.
func TestDefaultCapFitsTheStatementLimit(t *testing.T) {
	big := bytes.Repeat([]byte{0xff}, DefaultMaxBytes)
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"big.png":       big,
		DefaultManifest: manifest(t, shot("big.png")),
	})
	a, err := attest(t, ctx, "Code integration testing")
	if err != nil {
		t.Fatalf("evidence at the default cap was refused: %v", err)
	}
	predicate, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	subjects, err := json.Marshal(a.Subjects())
	if err != nil {
		t.Fatal(err)
	}
	const header = 1 << 10 // _type, predicateType and the JSON around them
	if got := len(predicate) + len(subjects) + header; got > StatementLimit {
		t.Fatalf("statement at the default cap is about %d bytes, over the %d-byte limit", got, StatementLimit)
	}

	over := producttest.Context(t, "image/png", map[string][]byte{
		"big.png":       append(big, 0),
		DefaultManifest: manifest(t, shot("big.png")),
	})
	if _, err := attest(t, over, "c"); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("one byte over the default cap: err = %v, want the cap refusal", err)
	}
}

func TestRequiresManifestAndItems(t *testing.T) {
	noManifest := producttest.Context(t, "image/png", map[string][]byte{"pr.png": png})
	if _, err := attest(t, noManifest, "c"); err == nil {
		t.Fatal("attested with no manifest product")
	}
	empty := producttest.Context(t, "application/json", map[string][]byte{DefaultManifest: manifest(t)})
	if _, err := attest(t, empty, "c"); err == nil {
		t.Fatal("attested an empty manifest")
	}
	bad := shot("pr.png")
	bad.Kind = "selfie"
	badKind := producttest.Context(t, "image/png", map[string][]byte{"pr.png": png, DefaultManifest: manifest(t, bad)})
	if _, err := attest(t, badKind, "c"); err == nil {
		t.Fatal("attested an unknown kind")
	}
}

// Subjects let an auditor find every record for one control, and find the
// record that carries one exact file by its hash.
func TestSubjectsNameControlAndEachItem(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	a, err := attest(t, ctx, "Code integration testing")
	if err != nil {
		t.Fatal(err)
	}
	subj := a.Subjects()
	if _, ok := subj["compliance-control:Code integration testing"]; !ok {
		t.Fatalf("no control subject in %v", subj)
	}
	ds, ok := subj["compliance-evidence:pr.png"]
	if !ok {
		t.Fatalf("no item subject in %v", subj)
	}
	for _, v := range ds {
		if v != hexSHA(png) {
			t.Fatalf("item subject digest %s, want content sha256", v)
		}
	}
}

// Bindings use the same subject keys and sha256(value) digests as the
// github-review and aws-iid attestors, so evidence joins the commit, PR,
// repository and account records already in the store.
func TestBindingSubjectsMatchExistingAttestorConventions(t *testing.T) {
	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	a := New()
	a.Controls = []string{"soc2:CC8.1", "secureframe:Code integration testing"}
	a.Audit = "soc2-2026"
	if err := a.SetAssets([]string{
		"commitsha=0e85ef6ad1e5564e0fdb27c02635494fbce393d5",
		"repo=testifysec/judge",
		"pr=testifysec/judge#9278",
		"accountid=178674732984",
	}); err != nil {
		t.Fatal(err)
	}
	a.References = []string{"af61fe1b4d877598feac368dcd554e75e9d98de647b6bc3f4e8a791590178242"}
	if err := a.Attest(ctx); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"compliance-control:soc2:CC8.1":                           "soc2:CC8.1",
		"compliance-control:secureframe:Code integration testing": "secureframe:Code integration testing",
		"audit:soc2-2026": "soc2-2026",
		"commitsha:0e85ef6ad1e5564e0fdb27c02635494fbce393d5": "0e85ef6ad1e5564e0fdb27c02635494fbce393d5",
		"repo:testifysec/judge":                              "testifysec/judge",
		"pr:testifysec/judge#9278":                           "9278",
		"accountid:178674732984":                             "178674732984",
		"attestation:af61fe1b4d877598feac368dcd554e75e9d98de647b6bc3f4e8a791590178242": "af61fe1b4d877598feac368dcd554e75e9d98de647b6bc3f4e8a791590178242",
	}
	subj := a.Subjects()
	for key, value := range want {
		ds, ok := subj[key]
		if !ok {
			t.Errorf("missing subject %s", key)
			continue
		}
		for _, got := range ds {
			if got != hexSHA([]byte(value)) {
				t.Errorf("%s digest = %s, want sha256(%q)", key, got, value)
			}
		}
	}
}

// Evidence about a commit or account must never vouch for it: a policy that
// passed over a screenshot would otherwise yield a VSA naming the commit.
func TestBindingKeysAreLookupOnly(t *testing.T) {
	base := Type + "/"
	for prefix := range assetTypes {
		if attestation.SubjectVouches(base + prefix + ":x") {
			t.Errorf("asset key %s: vouches, want lookup-only", prefix)
		}
	}
	for _, key := range []string{"compliance-control:x", "audit:x", "attestation:x"} {
		if attestation.SubjectVouches(base + key) {
			t.Errorf("%s vouches, want lookup-only", key)
		}
	}
	if !attestation.SubjectVouches(base + "compliance-evidence:pr.png") {
		t.Error("the embedded-evidence key must vouch")
	}
}

func TestRejectsUnknownAssetTypeAndMalformedPR(t *testing.T) {
	for _, bad := range []string{"acountid=1", "repo", "pr=testifysec/judge", "repo="} {
		if err := New().SetAssets([]string{bad}); err == nil {
			t.Errorf("accepted asset %q", bad)
		}
	}
}

func TestRegisteredWithOptions(t *testing.T) {
	entry, ok := attestation.FactoryByName(Name)
	if !ok {
		t.Fatalf("%s not registered", Name)
	}
	if got := entry().Type(); got != Type {
		t.Fatalf("type = %s", got)
	}
}

// The detector.yaml contract is what the catalog and verifiers read. It must
// name this attestor's type, run type and export behaviour, and declare a
// prefix for every subject key the attestor can emit, including one per asset
// type, so a new asset type cannot ship undeclared.
func TestDetectorContractDeclaresEverySubjectPrefix(t *testing.T) {
	d, err := detection.ParseDetectorYAML(detectorYAML)
	if err != nil {
		t.Fatal(err)
	}
	c := d.Contract
	if c == nil {
		t.Fatal("detector.yaml has no contract")
	}
	if c.PredicateType != Type || c.RunType != string(RunType) || c.Exports == nil || *c.Exports != New().Export() || !c.SchemaRequired {
		t.Fatalf("contract %+v does not match the attestor", c)
	}
	declared := map[string]bool{}
	for _, s := range c.Subjects {
		declared[s.Prefix] = true
	}

	ctx := producttest.Context(t, "image/png", map[string][]byte{
		"pr.png":        png,
		DefaultManifest: manifest(t, shot("pr.png")),
	})
	a, err := attest(t, ctx, "Code integration testing")
	if err != nil {
		t.Fatal(err)
	}
	a.Audit = "SOC 2 Type 1"
	a.References = []string{"b0b54350"}
	for typ := range assetTypes {
		id := "x"
		if typ == "pr" {
			id = "testifysec/judge#1"
		}
		a.Assets = append(a.Assets, Asset{Type: typ, ID: id})
	}
	emitted := map[string]bool{}
	for key := range a.Subjects() {
		prefix, _, _ := strings.Cut(key, ":")
		emitted[prefix+":"] = true
	}
	for p := range emitted {
		if !declared[p] {
			t.Errorf("subject prefix %q is emitted but not declared in the contract", p)
		}
	}
	for p := range declared {
		if !emitted[p] {
			t.Errorf("contract declares %q, which the attestor never emits", p)
		}
	}
}
