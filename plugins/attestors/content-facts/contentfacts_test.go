// jade:ring local
// Copyright 2026 The Aflock Authors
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

package contentfacts

import (
	"archive/zip"
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/aflock-ai/rookery/plugins/attestors/commandrun"
	"github.com/aflock-ai/rookery/plugins/attestors/product"
	"github.com/invopop/jsonschema"
)

func digestSet(b []byte) cryptoutil.DigestSet {
	s := sha256.Sum256(b)
	return cryptoutil.DigestSet{cryptoutil.DigestValue{Hash: crypto.SHA256}: hex.EncodeToString(s[:])}
}

// run builds the command-run and product attestors a traced build would have
// left (reads: recorded path -> bytes the trace hashed; products: recorded key
// -> bytes hashed) and runs the attestor's computation over them.
func run(t *testing.T, wd string, reads map[string][]byte, products map[string][]byte) *ContentFacts {
	t.Helper()
	opened := map[string]cryptoutil.DigestSet{}
	for p, b := range reads {
		opened[p] = digestSet(b)
	}
	cr := &commandrun.CommandRun{Processes: []commandrun.ProcessInfo{{ProcessID: 2, OpenedFiles: opened}}}
	pa := product.New()
	pm := map[string]attestation.Product{}
	for k, b := range products {
		pm[k] = attestation.Product{Digest: digestSet(b)}
	}
	product.SetProductsForTesting(pa, pm)
	if err := product.BuildTreeForTesting(pa); err != nil {
		t.Fatal(err)
	}
	rs, ps, why := inputs(cr, pa, wd)
	if why != "" {
		return incomplete(why)
	}
	return ScanContent(rs, ps, ScanLimits{})
}

func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func hexOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Go's time/tzdata embeds the zoneinfo zip, stored: a binary built with it
// carries the zone file's bytes (data present in the product, so the read is
// NOT build environment); the same program without the import does not.
func TestGoEmbeddedTzdata(t *testing.T) {
	zone := zoneFile(t, "America/New_York")
	if SniffClass(zone) != ClassData {
		t.Fatalf("a zoneinfo entry is not classed data: %q", SniffClass(zone))
	}
	wd := t.TempDir()
	zp := filepath.Join(wd, "usr/share/zoneinfo/America/New_York")
	write(t, zp, zone)
	src := "package main\n\nimport (\n\t\"fmt\"\n\t\"time\"\n%s)\n\nfunc main() {\n\tl, _ := time.LoadLocation(\"America/New_York\")\n\tfmt.Println(time.Now().In(l))\n}\n"
	for _, tc := range []struct {
		name, imp string
		embeds    bool
	}{{"with time/tzdata", "\t_ \"time/tzdata\"\n", true}, {"without", "", false}} {
		bin := filepath.Join(wd, "out", strings.ReplaceAll(tc.name, "/", "_"))
		goBuild(t, strings.Replace(src, "%s", tc.imp, 1), bin)
		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		f := run(t, wd, map[string][]byte{zp: zone}, map[string][]byte{bin: b})
		k := hexOf(zone)
		if !f.Complete || !f.Checked[k] || f.InProduct[k] != tc.embeds {
			t.Errorf("%s: complete=%v (%s) checked=%v inProduct=%v, want %v", tc.name, f.Complete, f.Reason, f.Checked[k], f.InProduct[k], tc.embeds)
		}
		if !reflect.DeepEqual(f.ProductDigests, []string{hexOf(b)}) {
			t.Errorf("%s: productDigests %v", tc.name, f.ProductDigests)
		}
	}
}

// Archive products through the attestor: an npm tgz, a wheel, a container
// image tar; a read whose bytes are a member is in the product, an unrelated
// locale table is not. An xz product cannot be searched: nothing is checked.
func TestArchiveProducts(t *testing.T) {
	wd := t.TempDir()
	zone, loc := scTZif(), scGlibcLocale(5)
	reads := map[string][]byte{filepath.Join(wd, "zi/UTC"): zone, filepath.Join(wd, "loc/LC_CTYPE"): loc}
	for p, b := range reads {
		write(t, p, b)
	}
	member := append(bytes.Repeat([]byte("m"), 300), zone...)
	for name, b := range map[string][]byte{
		"pkg-1.0.0.tgz":        scGz(t, scTarOf(t, map[string][]byte{"package/tz.bin": member})),
		"pkg-1.0-py3-none.whl": scZipOf(t, false, map[string][]byte{"pkg/tz.bin": member}),
		"image.tar":            scTarOf(t, map[string][]byte{"blobs/sha256/l1": scGz(t, scTarOf(t, map[string][]byte{"usr/share/zoneinfo/UTC": member}))}),
	} {
		p := filepath.Join(wd, "dist", name)
		write(t, p, b)
		f := run(t, wd, reads, map[string][]byte{p: b})
		if !f.Complete || !f.InProduct[hexOf(zone)] || f.InProduct[hexOf(loc)] || !f.Checked[hexOf(loc)] {
			t.Errorf("%s: complete=%v (%s) inProduct=%v", name, f.Complete, f.Reason, f.InProduct)
		}
	}
	xz := append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, make([]byte, 64)...)
	p := filepath.Join(wd, "dist", "pkg.tar.xz")
	write(t, p, xz)
	f := run(t, wd, reads, map[string][]byte{p: xz})
	if f.Complete || len(f.Checked) != 0 || !strings.Contains(f.Reason, "xz") {
		t.Errorf("xz product: complete=%v checked=%v reason=%q", f.Complete, f.Checked, f.Reason)
	}
}

// A read file changed since the trace hashed it gets no fact; a relative
// recorded name resolves against the working directory; every product is
// scanned, not only the first.
func TestReadsAndProductsByRecordedName(t *testing.T) {
	wd := t.TempDir()
	zone, loc := scTZif(), scGlibcLocale(6)
	write(t, filepath.Join(wd, "rel/zone"), zone)
	changed := filepath.Join(wd, "LC_TIME")
	write(t, changed, []byte("rewritten after the trace hashed it, long enough"))
	a, b := []byte("first product"), append([]byte("second "), zone...)
	write(t, filepath.Join(wd, "a"), a)
	write(t, filepath.Join(wd, "b"), b)
	f := run(t, wd, map[string][]byte{"rel/zone": zone, changed: loc}, map[string][]byte{"a": a, "b": b})
	if !f.Complete || !f.InProduct[hexOf(zone)] {
		t.Errorf("relative read: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct)
	}
	if _, ok := f.Class[hexOf(loc)]; ok || f.Checked[hexOf(loc)] {
		t.Error("a read whose bytes changed since the trace has a fact")
	}
	want := []string{hexOf(a), hexOf(b)}
	sort.Strings(want)
	if !reflect.DeepEqual(f.ProductDigests, want) {
		t.Errorf("productDigests %v, want %v", f.ProductDigests, want)
	}
}

// Without a traced command-run or a product attestor nothing is known, and the
// attestor still succeeds: it never fails the build.
func TestAttestFailsClosedAndNeverErrors(t *testing.T) {
	ctx, err := attestation.NewContext("build", nil)
	if err != nil {
		t.Fatal(err)
	}
	a := New()
	if err := a.Attest(ctx); err != nil {
		t.Fatalf("Attest returned %v", err)
	}
	if a.Complete || a.Reason == "" || a.Scanner != ScannerVersion {
		t.Errorf("complete=%v reason=%q scanner=%q", a.Complete, a.Reason, a.Scanner)
	}
	if _, _, why := inputs(&commandrun.CommandRun{}, nil, ""); why == "" {
		t.Error("an untraced command-run was accepted")
	}
	cr := &commandrun.CommandRun{Processes: []commandrun.ProcessInfo{{ProcessID: 1}}}
	if _, _, why := inputs(cr, nil, ""); why == "" {
		t.Error("a missing product attestor was accepted")
	}
	if f := run(t, t.TempDir(), map[string][]byte{"/x": scTZif()}, nil); f.Complete {
		t.Error("an empty product set left the scan complete")
	}
}

// The predicate is exactly the ContentFacts JSON the engine reads, plus
// productDigests and scanner; empty maps are {} and never null.
func TestPredicateShape(t *testing.T) {
	a := New()
	a.ContentFacts = *incomplete("why")
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	want := []string{"checked", "class", "complete", "inProduct", "productDigests", "reason", "scanner", "size"}
	if !reflect.DeepEqual(keys, want) {
		t.Errorf("predicate keys %v, want %v", keys, want)
	}
	for _, k := range []string{"class", "size", "inProduct", "checked"} {
		if string(m[k]) != "{}" {
			t.Errorf("%s = %s", k, m[k])
		}
	}
	if string(m["productDigests"]) != "[]" {
		t.Errorf("productDigests = %s", m["productDigests"])
	}
}

func goTool(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go toolchain on this host")
	}
	return p
}

func goBuild(t *testing.T, src, out string) {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "main.go"), []byte(src))
	write(t, filepath.Join(dir, "go.mod"), []byte("module m\n\ngo 1.21\n"))
	cmd := exec.Command(goTool(t), "build", "-trimpath", "-o", out, ".") // #nosec G204 -- test
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=-mod=mod", "GOWORK=off")
	if o, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, o)
	}
}

// zoneFile is one entry of GOROOT/lib/time/zoneinfo.zip, the data time/tzdata embeds.
func zoneFile(t *testing.T, name string) []byte {
	t.Helper()
	out, err := exec.Command(goTool(t), "env", "GOROOT").Output() // #nosec G204 -- test
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(filepath.Join(strings.TrimSpace(string(out)), "lib", "time", "zoneinfo.zip"))
	if err != nil {
		t.Fatalf("no zoneinfo.zip in GOROOT: %v", err)
	}
	defer func() { _ = zr.Close() }()
	for _, f := range zr.File {
		if f.Name != name {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rc.Close() }()
		var b bytes.Buffer
		if _, err := b.ReadFrom(rc); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	t.Fatalf("no %s in zoneinfo.zip", name)
	return nil
}

// fakeRun stands in for a traced command-run in a real attestation context.
type fakeRun struct{ cr *commandrun.CommandRun }

func (f *fakeRun) Name() string                                 { return commandrun.Name }
func (f *fakeRun) Type() string                                 { return commandrun.Type }
func (f *fakeRun) RunType() attestation.RunType                 { return attestation.ExecuteRunType }
func (f *fakeRun) Attest(*attestation.AttestationContext) error { return nil }
func (f *fakeRun) Schema() *jsonschema.Schema                   { return nil }
func (f *fakeRun) Data() *commandrun.CommandRun                 { return f.cr }

// Through RunAttestors: content-facts finds the completed command-run and the
// product attestor (walk mode over the working directory) on its own.
func TestAttestFindsCommandRunAndProducts(t *testing.T) {
	wd, rd := t.TempDir(), t.TempDir()
	zone := scTZif()
	zp := filepath.Join(rd, "UTC")
	write(t, zp, zone)
	write(t, filepath.Join(wd, "app"), append([]byte("binary "), zone...))
	cr := &commandrun.CommandRun{Processes: []commandrun.ProcessInfo{{ProcessID: 2, OpenedFiles: map[string]cryptoutil.DigestSet{zp: digestSet(zone)}}}}
	cf := New()
	ctx, err := attestation.NewContext("build", []attestation.Attestor{&fakeRun{cr: cr}, product.New(), cf}, attestation.WithWorkingDir(wd))
	if err != nil {
		t.Fatal(err)
	}
	if err := ctx.RunAttestors(); err != nil {
		t.Fatal(err)
	}
	if !cf.Complete || !cf.InProduct[hexOf(zone)] || len(cf.ProductDigests) != 1 {
		t.Errorf("complete=%v (%s) inProduct=%v productDigests=%v", cf.Complete, cf.Reason, cf.InProduct, cf.ProductDigests)
	}
}

// Scanner v0.4 records class and size only for the files it searches for (data
// and text-config): a code or unknown read leaves no fact, and every
// searched file is checked.
func TestOnlySearchedClassesAreRecorded(t *testing.T) {
	wd := t.TempDir()
	zone := scTZif()
	code := append([]byte("\x7fELF"), make([]byte, 64)...)
	unknown := []byte("package main\n\nfunc main() {}\n")
	cnf := []byte("[openssl_init]\nproviders = provider_sect\n")
	app := []byte("a product holding none of the reads")
	reads := map[string][]byte{"zone": zone, "code": code, "main.go": unknown, "openssl.cnf": cnf}
	for p, b := range reads {
		write(t, filepath.Join(wd, p), b)
	}
	write(t, filepath.Join(wd, "app"), app)
	f := run(t, wd, reads, map[string][]byte{"app": app})
	if !f.Complete || f.Scanner != "contentfacts/v0.4" {
		t.Fatalf("complete=%v (%s) scanner=%q", f.Complete, f.Reason, f.Scanner)
	}
	for name, b := range map[string][]byte{"code": code, "main.go": unknown} {
		if _, ok := f.Class[hexOf(b)]; ok {
			t.Errorf("%s: class recorded for a file the scan never searches for", name)
		}
		if _, ok := f.Size[hexOf(b)]; ok || f.Checked[hexOf(b)] {
			t.Errorf("%s: size or checked recorded", name)
		}
	}
	for name, c := range map[string]struct {
		b     []byte
		class ContentClass
		check bool
	}{"zone": {zone, ClassData, true}, "openssl.cnf": {cnf, ClassText, true}} {
		k := hexOf(c.b)
		if f.Class[k] != c.class || f.Size[k] != len(c.b) || f.Checked[k] != c.check {
			t.Errorf("%s: class %q size %d checked %v, want %q %d %v", name, f.Class[k], f.Size[k], f.Checked[k], c.class, len(c.b), c.check)
		}
	}
	if len(f.Class) != 2 || len(f.Size) != 2 {
		t.Errorf("class %v size %v: want exactly the data and config reads", f.Class, f.Size)
	}
}
