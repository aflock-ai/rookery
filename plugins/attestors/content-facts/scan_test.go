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

// The engine's content test table (vulnhash-build go/pkg/vulnhash/startcfg_test.go,
// SniffClass and ScanContent cases at commit 30fb13f1), with products passed
// as signed digests. A case here that disagrees with the engine is a fork.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scTZif() []byte {
	b := []byte("TZif2")
	b = append(b, make([]byte, 15)...)
	return append(b, bytes.Repeat([]byte{0x01, 0x02, 0x03}, 40)...)
}

func scGlibcLocale(n int) []byte {
	b := make([]byte, 8+4*n+64)
	binary.LittleEndian.PutUint32(b[0:], 0x20090720)
	binary.LittleEndian.PutUint32(b[4:], uint32(n)) //nolint:gosec // test sizes
	for i := 0; i < n; i++ {
		binary.LittleEndian.PutUint32(b[8+4*i:], uint32(8+4*n+i)) //nolint:gosec // test sizes
	}
	return b
}

func scOpensslCnf() []byte {
	return []byte("#\n# OpenSSL example configuration file.\nHOME = .\nopenssl_conf = openssl_init\n\n[ openssl_init ]\nproviders = provider_sect\n\n[ provider_sect ]\ndefault = default_sect\n")
}

// ---- ScanContent ----

func key(h [32]byte) string { return hex.EncodeToString(h[:]) }

func scReadFile(t *testing.T, dir, name string, b []byte) ReadFile {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return ReadFile{Hash: sha256.Sum256(b), Path: p}
}

// scProduct writes a product file and returns it as a signed digest plus its name.
func scProduct(t *testing.T, name string, b []byte) Product {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return Product{Digest: sha256.Sum256(b), Paths: []string{p}}
}

func TestSniffClass(t *testing.T) {
	pyc := append([]byte{0xcb, 0x0d, 0x0d, 0x0a}, make([]byte, 60)...)
	macho := append([]byte{0xcf, 0xfa, 0xed, 0xfe}, make([]byte, 60)...)
	tests := []struct {
		name string
		b    []byte
		want ContentClass
	}{
		{"tzif", scTZif(), ClassData},
		{"glibc locale category", scGlibcLocale(8), ClassData},
		{"glibc locale category with an offset past the end", func() []byte { b := scGlibcLocale(8); binary.LittleEndian.PutUint32(b[12:], 1<<20); return b }(), ClassUnknown},
		{"gettext mo little endian", append([]byte{0xde, 0x12, 0x04, 0x95}, make([]byte, 60)...), ClassData},
		{"ld.so.cache", append([]byte("glibc-ld.so.cache1.1"), make([]byte, 40)...), ClassData},
		{"openssl.cnf", scOpensslCnf(), ClassText},
		{"comment-only config (gai.conf)", []byte("# Configuration for getaddrinfo(3).\n#\n#label ::1/128       0\n#label ::/0          1\n\n"), ClassText},
		{"a comment and one directive", []byte("# header\nlabel ::1/128 0\n"), ClassUnknown},
		{"preprocessor-only header", []byte("#ifndef X_H\n#define X_H 1\n#define FOO_VERSION \"1.2.3\"\n#endif\n"), ClassUnknown},
		{"sudoers includedir", []byte("# managed\n#includedir /etc/sudoers.d\n"), ClassUnknown},
		{"sudoers include with a space after the hash", []byte("# managed\n# include /etc/sudoers.local\n"), ClassUnknown},
		{"cloud-config", []byte("#cloud-config\npackages: [x]\n"), ClassUnknown},
		{"cloud-boothook", []byte("#cloud-boothook\n#!/bin/sh\n"), ClassUnknown},
		{"a comment that merely mentions a directive", []byte("# the include of x is described elsewhere\n# a define macro is described below\n"), ClassText},
		{"include before a section", []byte("#include /etc/x\n[a]\nk = v\n"), ClassUnknown},
		{"cloud-config before a section", []byte("#cloud-config\n[a]\nk = v\n"), ClassUnknown},
		{"uppercase is not a directive (cpp and sudoers are case-sensitive)", []byte("# managed\n#DEFINE X 1\n"), ClassText},
		{"capitalised prose that starts with a directive word (gai.conf)", []byte("# Configuration\n#    If set to yes, each call will check\n#    Version 2 is described below\n"), ClassText},
		{"tab after the hash", []byte("#\tdefine X 1\n"), ClassUnknown},
		{"double hash", []byte("##define X 1\n"), ClassUnknown},
		{"include_next", []byte("#include_next <x.h>\n"), ClassUnknown},
		{"elif", []byte("# x\n#elif Y\n"), ClassUnknown},
		{"directive after a semicolon comment", []byte("; ini\n#pragma once\n"), ClassUnknown},
		{"cloud-init template", []byte("## template: jinja\n# x\n"), ClassUnknown},
		{"comment hiding the word", []byte("#/**/define X 1\n"), ClassUnknown},
		{"compdef", []byte("#compdef foo\n# x\n"), ClassUnknown},
		{"lowercase prose that starts with a directive word is refused (fail closed)", []byte("# if you want a label, add one\n"), ClassUnknown},
		{"lone CR hides code after a comment", []byte("# note\rimport os\ros.system('id')\n"), ClassUnknown},
		{"lone CR in INI", []byte("[a]\nk = 1\rimport os\n"), ClassUnknown},
		{"lone CR before a directive", []byte("#x\r#define X 1\n"), ClassUnknown},
		{"lone CR in a locale.alias header", []byte("# Locale name alias data base.\rrm -rf x\nbokmal nb_NO\n"), ClassUnknown},
		{"CRLF text config", []byte("[a]\r\nk = v\r\n"), ClassText},
		{"control character in a comment", []byte("# a\x01b\n"), ClassUnknown},
		{"config with a plain double-quoted DN value", []byte("[a]\nsubject = \"/CN=openssl-cmp-test\"\n"), ClassText},
		{"config with a quoted string holding a command", []byte("[a]\nk = \"$(id)\"\n"), ClassUnknown},
		{"config with a single-quoted value", []byte("[a]\nk = 'x'\n"), ClassUnknown},
		{"backslash continuation hides a statement", []byte("[ ]\nx = 1 \\\n; os.system('id')\n"), ClassUnknown},
		{"backslash in a section line", []byte("[a] \\\nk = v\n"), ClassUnknown},
		{"semicolon after a space is a statement separator, not a comment", []byte("[a]\nx = 1 ; os.system(id)\n"), ClassUnknown},
		{"a hash comment still ends a value", []byte("[a]\nx = 1 # a; b\n"), ClassText},
		{"U+2028 line separator", []byte("# x\u2028code\n"), ClassUnknown},
		{"NEL in a comment", []byte("# x\u0085code\n"), ClassUnknown},
		{"config with a statement separator", []byte("[a]\nk = 1; rm -rf x\n"), ClassUnknown},
		{"config with a pipe", []byte("[a]\nk = a | sh\n"), ClassUnknown},
		{"config with a spaced eval call", []byte("[a]\nx = eval (\"1\")\n"), ClassUnknown},
		{"a spaced parenthesis of plain words is prose here, indistinguishable from a call (accepted, stated in the design note)", []byte("[a]\nx = os.system (id)\n"), ClassText},
		{"one-line minified script led by a semicolon", []byte(";(function(){var a=1;window.x=a})();"), ClassUnknown},
		{"one comment line", []byte("# only one\n"), ClassUnknown},
		{"a comment line over 200 bytes", []byte("# a\n# " + strings.Repeat("x", 200) + "\n"), ClassUnknown},
		{"two short comment lines", []byte("# a\n# b\n"), ClassText},
		{"semicolon comment lines are not comment-only (a leading semicolon is code to JS, Perl, Lua, Tcl)", []byte("; a\n; b\n"), ClassUnknown},
		{"INI starting with a short line and CRLF is not bytecode", []byte("; \r\n[app]\r\nk = v\r\n"), ClassText},
		{"bytecode word followed by CRLF is code", append([]byte{0xcb, 0x0d, '\r', '\n'}, make([]byte, 40)...), ClassCode},
		{"comment-only with a shebang", []byte("#!/bin/sh\n# nothing\n"), ClassCode},
		{"only blank lines", []byte("\n\n   \n"), ClassUnknown},
		{"elf", append([]byte("\x7fELF"), make([]byte, 60)...), ClassCode},
		{"mach-o", macho, ClassCode},
		{"pe", append([]byte("MZ"), make([]byte, 60)...), ClassCode},
		{"shebang", []byte("#!/usr/bin/env python3\nprint(1)\n"), ClassCode},
		{"pyc", pyc, ClassCode},
		{"wasm", append([]byte("\x00asm"), make([]byte, 60)...), ClassCode},
		{"java class", append([]byte{0xca, 0xfe, 0xba, 0xbe}, make([]byte, 60)...), ClassCode},
		{"ar archive", append([]byte("!<arch>\n"), make([]byte, 60)...), ClassCode},
		{"zip", append([]byte("PK\x03\x04"), make([]byte, 60)...), ClassCode},
		// source with no magic is NOT config: a constants module has key = value lines and a section-free body
		{"python constants", []byte("A = 1\nB = 2\nC = 'x'\n"), ClassUnknown},
		{"python import", []byte("[x]\nimport os\nA = 1\n"), ClassUnknown},
		{"INI whose semicolon line is a script call", []byte("[a]\n;system(\"id\")\nk = v\n"), ClassUnknown},
		{"INI whose semicolon line is a statement", []byte("[a]\n;x = 1 | sh\nk = v\n"), ClassUnknown},
		{"INI with a prose semicolon comment", []byte("[a]\n; the default is on\nk = v\n"), ClassText},
		{"config with a call", []byte("[a]\nk = f(1)\n"), ClassUnknown},
		{"config with a call after a space is prose, not a call", []byte("[a]\ncountryName = Country Name (2 letter code)\n"), ClassText},
		{"section header with a trailing comment", []byte("[insta] # CMP using Insta Demo CA\nk = v\n"), ClassText},
		{"section header with something other than a comment after it", []byte("[insta] k = v\n"), ClassUnknown},
		{"config with a shell substitution", []byte("[a]\nk = $(id)\n"), ClassUnknown},
		{"config with braces", []byte("[a]\nk = ${HOME}/x\n"), ClassUnknown},
		{"config with a backtick", []byte("[a]\nk = `id`\n"), ClassUnknown},
		{"config with a trailing comment holding parentheses", []byte("[a]\nserial = $dir/tsaserial\t# The current serial number (mandatory)\n"), ClassText},
		{"config whose comment hides a call", []byte("[a]\nk = f(1) # (note)\n"), ClassUnknown},
		{"a two-column table without the glibc header", []byte("# Locale name alias data\nbokmal nb_NO.ISO-8859-1\n"), ClassUnknown},
		{"glibc locale.alias", []byte("# Locale name alias data base.\n# Copyright\n\nbokmal\t\tnb_NO.ISO-8859-1\ncatalan\t\tca_ES.ISO-8859-1\n"), ClassData},
		{"locale.alias with a three-field line", []byte("# Locale name alias data base.\nbokmal nb_NO x\n"), ClassUnknown},
		{"locale.alias with a command-looking field", []byte("# Locale name alias data base.\nbokmal $(id)\n"), ClassUnknown},
		{"tzif with a reserved byte set", func() []byte { b := scTZif(); b[10] = 1; return b }(), ClassUnknown},
		{"tzif too short for a header", append([]byte("TZif2"), make([]byte, 25)...), ClassUnknown},
		{"empty", nil, ClassUnknown},
		{"binary noise", bytes.Repeat([]byte{0x00, 0xff, 0x13}, 40), ClassUnknown},
	}
	for _, tc := range tests {
		if got := SniffClass(tc.b); got != tc.want {
			t.Errorf("%s: class %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestScanContentVerbatimOccurrence(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	loc := scReadFile(t, rd, "LC_CTYPE", scGlibcLocale(9))
	cnf := scReadFile(t, rd, "openssl.cnf", scOpensslCnf())
	app := scProduct(t, "app", append(append(append(bytes.Repeat([]byte("code"), 100), scTZif()...), scOpensslCnf()...), []byte("tail")...))
	f := ScanContent([]ReadFile{zone, loc, cnf}, []Product{app}, ScanLimits{})
	if !f.Complete {
		t.Fatalf("scan incomplete: %s", f.Reason)
	}
	if !f.InProduct[key(zone.Hash)] || !f.Checked[key(zone.Hash)] {
		t.Errorf("embedded zone: inProduct=%v checked=%v", f.InProduct[key(zone.Hash)], f.Checked[key(zone.Hash)])
	}
	if f.InProduct[key(loc.Hash)] || !f.Checked[key(loc.Hash)] {
		t.Errorf("absent locale: inProduct=%v checked=%v", f.InProduct[key(loc.Hash)], f.Checked[key(loc.Hash)])
	}
	if !f.InProduct[key(cnf.Hash)] || f.Class[key(cnf.Hash)] != ClassText {
		t.Errorf("embedded config text: inProduct=%v class=%q", f.InProduct[key(cnf.Hash)], f.Class[key(cnf.Hash)])
	}
	if f.Class[key(zone.Hash)] != ClassData || f.Class[key(loc.Hash)] != ClassData {
		t.Errorf("classes %v", f.Class)
	}
	if len(f.ProductDigests) != 1 || f.ProductDigests[0] != key(app.Digest) || f.Scanner != ScannerVersion {
		t.Errorf("productDigests %v scanner %q", f.ProductDigests, f.Scanner)
	}
}

func scGz(t *testing.T, b []byte) []byte {
	t.Helper()
	var o bytes.Buffer
	w := gzip.NewWriter(&o)
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

func scTarOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var o bytes.Buffer
	w := tar.NewWriter(&o)
	for n, b := range files {
		if err := w.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

func scZipOf(t *testing.T, store bool, files map[string][]byte) []byte {
	t.Helper()
	var o bytes.Buffer
	w := zip.NewWriter(&o)
	for n, b := range files {
		m := zip.Deflate
		if store {
			m = zip.Store
		}
		fw, err := w.CreateHeader(&zip.FileHeader{Name: n, Method: m})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

// Containers are expanded: a tgz (npm pack), a wheel (zip, deflated), a stored
// zip, a gzip, a tar.gz inside a tar inside a gzip, and an image-style tar of
// gzipped layers hold their members' bytes, not the file's.
func TestScanContentExpandsArchives(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	other := scReadFile(t, rd, "LC_X", scGlibcLocale(7))
	member := append(bytes.Repeat([]byte("js"), 500), scTZif()...)
	for name, b := range map[string][]byte{
		"pkg.tgz": scGz(t, scTarOf(t, map[string][]byte{"package/dist/x.js": member})),
		"pkg.whl": scZipOf(t, false, map[string][]byte{"pkg/data.bin": member}),
		"pkg.zip": scZipOf(t, true, map[string][]byte{"pkg/data.bin": member}),
		"one.gz":  scGz(t, member),
		"nest.gz": scGz(t, scTarOf(t, map[string][]byte{"inner.tgz": scGz(t, scTarOf(t, map[string][]byte{"a": member}))})),
		"image.tar": scTarOf(t, map[string][]byte{
			"manifest.json":  []byte(`[{"Layers":["blobs/sha256/a","blobs/sha256/b"]}]`),
			"blobs/sha256/a": scGz(t, scTarOf(t, map[string][]byte{"etc/hostname": []byte("x")})),
			"blobs/sha256/b": scGz(t, scTarOf(t, map[string][]byte{"usr/share/zoneinfo/UTC": member})),
		}),
	} {
		f := ScanContent([]ReadFile{zone, other}, []Product{scProduct(t, name, b)}, ScanLimits{})
		if !f.Complete || !f.InProduct[key(zone.Hash)] || f.InProduct[key(other.Hash)] || !f.Checked[key(other.Hash)] {
			t.Errorf("%s: complete=%v (%s) zone in=%v other in=%v", name, f.Complete, f.Reason, f.InProduct[key(zone.Hash)], f.InProduct[key(other.Hash)])
		}
	}
}

// An impossible content check says so: a container this scanner does not
// expand, a corrupt archive, an expansion past the limits, an unreadable
// product. The scan is incomplete and no hash is Checked.
func TestScanContentIncompleteFailsClosed(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	big := append(bytes.Repeat([]byte{'w'}, 1<<16), 'x')
	cases := map[string]struct {
		product []byte
		lim     ScanLimits
	}{
		"xz":                {append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, make([]byte, 100)...), ScanLimits{}},
		"zstd":              {append([]byte{0x28, 0xb5, 0x2f, 0xfd}, make([]byte, 100)...), ScanLimits{}},
		"pzstd skippable":   {append([]byte{0x50, 0x2a, 0x4d, 0x18}, make([]byte, 100)...), ScanLimits{}},
		"zstd skippable 5f": {append([]byte{0x5f, 0x2a, 0x4d, 0x18}, make([]byte, 100)...), ScanLimits{}},
		"bzip2":             {append([]byte("BZh9"), make([]byte, 100)...), ScanLimits{}},
		"7z":                {append([]byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, make([]byte, 100)...), ScanLimits{}},
		"lz4":               {append([]byte{0x04, 0x22, 0x4d, 0x18}, make([]byte, 100)...), ScanLimits{}},
		"lz4 legacy":        {append([]byte{0x02, 0x21, 0x4c, 0x18}, make([]byte, 100)...), ScanLimits{}},
		"deb":               {append([]byte("!<arch>\n"), make([]byte, 100)...), ScanLimits{}},
		"rpm":               {append([]byte{0xed, 0xab, 0xee, 0xdb}, make([]byte, 100)...), ScanLimits{}},
		"cpio":              {append([]byte("070701"), make([]byte, 100)...), ScanLimits{}},
		"cpio crc":          {append([]byte("070702"), make([]byte, 100)...), ScanLimits{}},
		"binary cpio":       {append([]byte{0xc7, 0x71}, make([]byte, 100)...), ScanLimits{}},
		"cab":               {append([]byte("MSCF"), make([]byte, 100)...), ScanLimits{}},
		"compress":          {append([]byte{0x1f, 0x9d}, make([]byte, 100)...), ScanLimits{}},
		"squashfs":          {append([]byte("hsqs"), make([]byte, 100)...), ScanLimits{}},
		"rar":               {append([]byte("Rar!"), make([]byte, 100)...), ScanLimits{}},
		"lzip":              {append([]byte("LZIP"), make([]byte, 100)...), ScanLimits{}},
		"xz in a tgz":       {scGz(t, scTarOf(t, map[string][]byte{"a.xz": append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, make([]byte, 100)...)})), ScanLimits{}},
		"truncated gz":      {scGz(t, big)[:20], ScanLimits{}},
		"corrupt zip":       {append([]byte("PK\x03\x04"), make([]byte, 40)...), ScanLimits{}},
		"too deep":          {scGz(t, scGz(t, scGz(t, scGz(t, scGz(t, []byte("x")))))), ScanLimits{}},
		"expansion cap":     {scGz(t, big), ScanLimits{MaxExpanded: 1 << 10}},
		"member cap":        {scGz(t, big), ScanLimits{MaxMember: 1 << 10}},
		"joined gzip cap":   {append(scGz(t, bytes.Repeat([]byte("a"), 600)), scGz(t, bytes.Repeat([]byte("b"), 600))...), ScanLimits{MaxMember: 1000}},
		"tar member cap":    {scTarOf(t, map[string][]byte{"big": big}), ScanLimits{MaxMember: 1 << 10}},
		"product cap":       {big, ScanLimits{MaxProductBytes: 1 << 10}},
		"work cap":          {big, ScanLimits{MaxWork: 100}},
	}
	for name, c := range cases {
		f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "p", c.product)}, c.lim)
		if f.Complete || f.Reason == "" || f.Checked[key(zone.Hash)] || len(f.InProduct) != 0 {
			t.Errorf("%s: complete=%v reason=%q checked=%v", name, f.Complete, f.Reason, f.Checked[key(zone.Hash)])
		}
	}
	gone := Product{Digest: sha256.Sum256([]byte("x")), Paths: []string{filepath.Join(t.TempDir(), "gone")}}
	if f := ScanContent([]ReadFile{zone}, []Product{gone}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Error("an unreadable product left the scan complete")
	}
	if f := ScanContent([]ReadFile{zone}, nil, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Error("no product members left the scan complete")
	}
}

// The scanned bytes are the signed bytes: a product rewritten after it was
// hashed, or a name that is a directory, is not scanned and the scan is
// incomplete. A second name for the same digest is tried when the first fails.
func TestScanContentBindsProductBytesToTheSignedDigest(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	p := scProduct(t, "app", append([]byte("binary "), scTZif()...))
	if err := os.WriteFile(p.Paths[0], []byte("rewritten after the product attestor hashed it"), 0o600); err != nil {
		t.Fatal(err)
	}
	if f := ScanContent([]ReadFile{zone}, []Product{p}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] || len(f.ProductDigests) != 0 {
		t.Errorf("a changed product was scanned: complete=%v productDigests=%v", f.Complete, f.ProductDigests)
	}
	dir := Product{Digest: sha256.Sum256(nil), Paths: []string{t.TempDir()}}
	if f := ScanContent([]ReadFile{zone}, []Product{dir}, ScanLimits{}); f.Complete {
		t.Error("a directory product left the scan complete")
	}
	good := scProduct(t, "copy", append([]byte("binary "), scTZif()...))
	good.Paths = append([]string{p.Paths[0]}, good.Paths...)
	f := ScanContent([]ReadFile{zone}, []Product{good}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("the second name of a digest was not scanned: complete=%v (%s)", f.Complete, f.Reason)
	}
}

// A needle shorter than MinNeedle (or empty) is never checked; a read whose
// bytes differ from its digest gets no fact at all.
func TestScanContentNeedleRules(t *testing.T) {
	rd := t.TempDir()
	short := scReadFile(t, rd, "short", []byte("[a]\nk = v"))
	empty := scReadFile(t, rd, "empty", nil)
	lie := ReadFile{Hash: sha256.Sum256([]byte("something else entirely, long enough")), Path: filepath.Join(rd, "short")}
	missing := ReadFile{Hash: sha256.Sum256([]byte("gone gone gone gone gone")), Path: filepath.Join(rd, "nope")}
	f := ScanContent([]ReadFile{short, empty, lie, missing}, []Product{scProduct(t, "p", []byte("nothing here"))}, ScanLimits{})
	for _, r := range []ReadFile{short, empty, lie, missing} {
		if f.Checked[key(r.Hash)] {
			t.Errorf("%s: checked", r.Path)
		}
	}
	if _, ok := f.Class[key(lie.Hash)]; ok {
		t.Error("a read whose bytes changed since the trace got a class")
	}
	if !f.Complete {
		t.Errorf("per-file refusals must not make the whole scan incomplete: %s", f.Reason)
	}
}

// A zip behind a prefix (a Python zipapp with a shebang, an executable jar
// behind a launcher script) is expanded: its deflated member holds the bytes.
// A trailer-like record that does not parse as a zip makes the scan incomplete.
func TestScanContentZipBehindAPrefix(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("py"), 400), scTZif()...)
	for name, prefix := range map[string]string{
		"app.pyz":  "#!/usr/bin/env python3\n",
		"boot.jar": "#!/bin/sh\nexec java -jar \"$0\" \"$@\"\n",
	} {
		b := append([]byte(prefix), scZipOf(t, false, map[string][]byte{"__main__.py": member})...)
		f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, name, b)}, ScanLimits{})
		if !f.Complete || !f.InProduct[key(zone.Hash)] {
			t.Errorf("%s: complete=%v (%s) inProduct=%v", name, f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
		}
	}
	bogus := append(append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte("x"), 100)...), []byte("PK\x05\x06 not a zip")...)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "bogus", bogus)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Errorf("an unparseable zip trailer left the scan complete: %s", f.Reason)
	}
}

// The data files held for the search are bounded; over the bound nothing is checked.
func TestScanContentNeedleMemoryCap(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	loc := scReadFile(t, rd, "LC_CTYPE", scGlibcLocale(9))
	p := scProduct(t, "p", []byte("nothing"))
	if f := ScanContent([]ReadFile{zone, loc}, []Product{p}, ScanLimits{MaxNeedleBytes: int64(len(scTZif()) + 1)}); f.Complete || len(f.Checked) != 0 || f.Class[key(zone.Hash)] != ClassData {
		t.Errorf("over the needle cap: complete=%v checked=%v class=%v", f.Complete, f.Checked, f.Class)
	}
	if f := ScanContent([]ReadFile{zone, loc}, []Product{p}, ScanLimits{}); !f.Complete {
		t.Errorf("under the default cap: %s", f.Reason)
	}
	// the cap is enforced before a file is held: a file that would cross it is never retained
	big := scReadFile(t, rd, "BIG", append(scTZif(), bytes.Repeat([]byte{7}, 1<<16)...))
	if f := ScanContent([]ReadFile{zone, big, loc}, []Product{p}, ScanLimits{MaxNeedleBytes: int64(len(scTZif()) + len(scGlibcLocale(9)))}); f.Complete {
		t.Error("a file crossing the cap left the scan complete")
	}
}

// sparseNeedle is testdata/gnu-sparse.tar's one member (GNU tar --sparse
// --format=gnu of a file with a 16 KiB hole): the bytes span the hole, so they
// are found only in the reconstructed entry, never in the raw archive.
func sparseNeedle() []byte {
	b := []byte("TZif2")
	b = append(b, make([]byte, 15)...)
	for i := 0; len(b) < 8192; i++ {
		b = append(b, byte(i%251+1))
	}
	b = append(b, make([]byte, 16384)...)
	for i := 0; i < 8192; i++ {
		b = append(b, byte(i%241+3))
	}
	return b
}

// A GNU sparse tar entry is read through tar.Reader's reconstruction; an entry
// of a type this scanner does not read that carries data makes the scan
// incomplete.
func TestScanContentTarEntryTypes(t *testing.T) {
	rd := t.TempDir()
	needle := scReadFile(t, rd, "zone", sparseNeedle())
	if SniffClass(sparseNeedle()) != ClassData {
		t.Fatal("the sparse needle is not data")
	}
	b, err := os.ReadFile(filepath.Join("testdata", "gnu-sparse.tar"))
	if err != nil {
		t.Fatal(err)
	}
	if b[156] != 'S' {
		t.Fatalf("fixture entry type %q, want GNU sparse", b[156])
	}
	f := ScanContent([]ReadFile{needle}, []Product{scProduct(t, "sparse.tar", b)}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(needle.Hash)] {
		t.Errorf("sparse entry: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(needle.Hash)])
	}
	odd := scTarOf(t, map[string][]byte{"x": append(bytes.Repeat([]byte("q"), 600), scTZif()...)})
	odd[156] = 'Z' // an unknown entry type that still carries the data
	fixTarChecksum(odd)
	zone := scReadFile(t, rd, "zone2", scTZif())
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "odd.tar", odd)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Errorf("an unread data-bearing entry left the scan complete: %s", f.Reason)
	}
}

func fixTarChecksum(h []byte) {
	var sum int64
	copy(h[148:156], "        ")
	for _, c := range h[:512] {
		sum += int64(c)
	}
	copy(h[148:156], fmt.Sprintf("%06o\x00 ", sum))
}

// A pre-POSIX (V7) tar has no ustar magic; it is recognised by its header
// checksum and expanded, so a gzip member inside it is searched decompressed.
func TestScanContentV7Tar(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	v7 := scTarOf(t, map[string][]byte{"UTC.gz": scGz(t, append(bytes.Repeat([]byte("z"), 300), scTZif()...))})
	copy(v7[257:265], make([]byte, 8)) // drop magic and version: a V7 header
	fixTarChecksum(v7)
	if !tarHeader(v7) {
		t.Fatal("the V7 header is not recognised")
	}
	f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "v7.tar", v7)}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("v7 tar: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
	bad := append([]byte(nil), v7...)
	bad[0] ^= 1 // checksum no longer matches: not a tar, searched raw
	if tarHeader(bad) {
		t.Error("a block with a wrong checksum is read as a tar header")
	}
}

// Every name a product digest has is tried: a first name that now holds a
// file over the size limit does not stop the second, which has the signed bytes.
func TestScanContentTriesEveryProductName(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	good := scProduct(t, "app", append([]byte("bin "), scTZif()...))
	big := filepath.Join(t.TempDir(), "grown")
	if err := os.WriteFile(big, bytes.Repeat([]byte("g"), 4096), 0o600); err != nil {
		t.Fatal(err)
	}
	good.Paths = append([]string{big}, good.Paths...)
	f := ScanContent([]ReadFile{zone}, []Product{good}, ScanLimits{MaxProductBytes: 1024})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
	only := Product{Digest: good.Digest, Paths: []string{big}}
	if f := ScanContent([]ReadFile{zone}, []Product{only}, ScanLimits{MaxProductBytes: 1024}); f.Complete {
		t.Error("an oversized product with no other name left the scan complete")
	}
}

// A self-extracting script (makeself style: shell text, then a tar.gz) is not
// expanded, so the scan is incomplete rather than reading the payload's
// compressed bytes as absent. A plain script is searched as it is.
func TestScanContentSelfExtractingScript(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	head := []byte("#!/bin/sh\nskip=3\ntail -n +$skip \"$0\" | tar xz\nexit 0\n")
	for name, payload := range map[string][]byte{
		"gzip": scGz(t, scTarOf(t, map[string][]byte{"UTC": scTZif()})),
		"xz":   append([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, make([]byte, 64)...),
		"tar":  scTarOf(t, map[string][]byte{"UTC": append(bytes.Repeat([]byte("t"), 600), scTZif()...)}),
	} {
		run := append(append([]byte(nil), head...), payload...)
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "install.run", run)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
			t.Errorf("%s payload: complete=%v reason=%q", name, f.Complete, f.Reason)
		}
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "plain.sh", head)}, ScanLimits{}); !f.Complete || !f.Checked[key(zone.Hash)] || f.InProduct[key(zone.Hash)] {
		t.Errorf("plain script: complete=%v (%s)", f.Complete, f.Reason)
	}
}

// A multi-member gzip is a sequence of files: each member is scanned on its
// own, so a tar that starts the second member is expanded.
func TestScanContentMultiMemberGzip(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	inner := scTarOf(t, map[string][]byte{"etc/UTC.gz": scGz(t, append(bytes.Repeat([]byte("u"), 300), scTZif()...))})
	b := append(scGz(t, []byte("manifest: v1\n")), scGz(t, inner)...)
	f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "bundle.gz", b)}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("multi-member gzip: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "trail.gz", append(scGz(t, inner), "junk"...))}, ScanLimits{}); f.Complete {
		t.Error("a gzip with trailing garbage left the scan complete")
	}
}

func TestReadAtMost(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, bytes.Repeat([]byte("a"), 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readAtMost(p, 100); err != nil || len(b) != 100 {
		t.Errorf("at the limit: %d bytes, %v", len(b), err)
	}
	if _, err := readAtMost(p, 99); err == nil {
		t.Error("a file over the limit was read")
	}
}

// bgzip splits one file across gzip members: the joined stream is searched, so
// a config whose bytes span two members is found.
func TestScanContentGzipFileAcrossMembers(t *testing.T) {
	rd := t.TempDir()
	var ini bytes.Buffer
	ini.WriteString("[section]\n")
	for i := 0; ini.Len() < 100<<10; i++ {
		fmt.Fprintf(&ini, "key%d = value%d\n", i, i)
	}
	cnf := scReadFile(t, rd, "big.cnf", ini.Bytes())
	if SniffClass(ini.Bytes()) != ClassText {
		t.Fatal("the config is not text-config")
	}
	half := ini.Len() / 2
	b := append(scGz(t, ini.Bytes()[:half]), scGz(t, ini.Bytes()[half:])...)
	f := ScanContent([]ReadFile{cnf}, []Product{scProduct(t, "cnf.gz", b)}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(cnf.Hash)] {
		t.Errorf("config across members: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(cnf.Hash)])
	}
}

// Archive layouts a reader stops short of: a tar appended after another tar's
// end blocks, a zip after another zip, a zip directory entry that carries data.
// Each makes the scan incomplete. A bgzip tar (one tar across gzip members,
// an entry spanning the boundary) is read whole and stays complete.
func TestScanContentArchiveLayouts(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("m"), 700), scTZif()...)
	gzMember := scGz(t, member)
	for name, b := range map[string][]byte{
		"tar after tar": append(scTarOf(t, map[string][]byte{"a": []byte("first")}), scTarOf(t, map[string][]byte{"b.gz": gzMember})...),
		"dir with data": func() []byte {
			var o bytes.Buffer
			w := zip.NewWriter(&o)
			h := &zip.FileHeader{Name: "payload", Method: zip.Deflate}
			h.SetMode(os.ModeDir | 0o755)
			fw, err := w.CreateHeader(h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := fw.Write(gzMember); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			return o.Bytes()
		}(),
	} {
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "p", b)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
			t.Errorf("%s: complete=%v reason=%q", name, f.Complete, f.Reason)
		}
	}
	// a zip after a zip: the first is the second's prefix and is scanned as
	// its own buffer, so its member is found
	zz := append(scZipOf(t, false, map[string][]byte{"a.gz": gzMember}), scZipOf(t, false, map[string][]byte{"b": []byte("second")})...)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "zz", zz)}, ScanLimits{}); f.Complete && !f.InProduct[key(zone.Hash)] {
		t.Errorf("zip after zip: a checked absence (%s)", f.Reason)
	}
	tb := scTarOf(t, map[string][]byte{"usr/share/zoneinfo/UTC.gz": gzMember})
	cut := 512 + len(gzMember)/2 // inside the entry's data
	bgz := append(scGz(t, tb[:cut]), scGz(t, tb[cut:])...)
	f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "x.tar.bgz", bgz)}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("bgzip tar: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
}

// An entry the directory does not list, between two listed ones, is refused; a
// stored nested jar (its own local headers inside an entry's data) is not.
func TestScanContentZipUnlistedBetweenEntries(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("n"), 500), scTZif()...)
	nested := scZipOf(t, false, map[string][]byte{"BOOT-INF/lib/tz.bin": member})
	f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "boot.jar", scZipOf(t, true, map[string][]byte{"BOOT-INF/lib/inner.jar": nested, "a": []byte("x")}))}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("nested stored jar: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
	// three stored entries; then the middle record is cut from the central
	// directory and the end record's counts and size fixed: a zip whose
	// directory does not list the entry between the other two
	var o bytes.Buffer
	w := zip.NewWriter(&o)
	for _, n := range []string{"a", "hidden.gz", "c"} {
		body := []byte("plain " + n)
		if n == "hidden.gz" {
			body = scGz(t, member)
		}
		fw, err := w.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	z := o.Bytes()
	eocd := bytes.LastIndex(z, []byte("PK\x05\x06"))
	cd := bytes.Index(z, []byte("PK\x01\x02"))
	rec := []int{cd}
	for i := 0; i < 2; i++ {
		rec = append(rec, rec[len(rec)-1]+4+bytes.Index(z[rec[len(rec)-1]+4:], []byte("PK\x01\x02")))
	}
	cut := append(append(append([]byte(nil), z[:rec[1]]...), z[rec[2]:eocd]...), z[eocd:]...)
	e := len(cut) - (len(z) - eocd)
	binary.LittleEndian.PutUint16(cut[e+8:], 2)
	binary.LittleEndian.PutUint16(cut[e+10:], 2)
	binary.LittleEndian.PutUint32(cut[e+12:], binary.LittleEndian.Uint32(z[eocd+12:])-uint32(rec[2]-rec[1])) //nolint:gosec // test sizes
	if zr, err := zip.NewReader(bytes.NewReader(cut), int64(len(cut))); err != nil || len(zr.File) != 2 {
		t.Fatalf("the cut zip does not list two entries: %v", err)
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "cut.zip", cut)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Errorf("an unlisted entry between listed ones: complete=%v reason=%q", f.Complete, f.Reason)
	}
}

// A zip found by its trailer does not cover what sits before it: those bytes
// are scanned on their own, in a product and in a multi-member gzip alike. An
// empty directory written as a deflate stream that decodes to nothing is fine.
func TestScanContentZipPrefixAndEmptyDirs(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	cfg := append(bytes.Repeat([]byte("c"), 400), scTZif()...)
	zipOf := scZipOf(t, false, map[string][]byte{"other": []byte("unrelated")})
	mm := append(append(scGz(t, []byte("manifest: v1\n")), scGz(t, scGz(t, cfg))...), scGz(t, zipOf)...)
	// v0.3: the joined stream ends in a zip whose prefix is no launcher script,
	// so the scan is incomplete; it is never a checked absence
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "mm.gz", mm)}, ScanLimits{}); f.Complete && !f.InProduct[key(zone.Hash)] {
		t.Errorf("gzip members manifest, gzipped config, zip: a checked absence (%s)", f.Reason)
	}
	// a launcher script with a compressed payload, then a zip: the prefix is
	// scanned as a script and refused
	sfx := append(append([]byte("#!/bin/sh\nexit 0\n"), scGz(t, cfg)...), zipOf...)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "sfx", sfx)}, ScanLimits{}); f.Complete {
		t.Error("a script payload before a zip left the scan complete")
	}
	// a gzip with a zip after it: never a checked absence
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "gz-zip", append(scGz(t, cfg), zipOf...))}, ScanLimits{}); f.Complete && !f.InProduct[key(zone.Hash)] {
		t.Error("gzip then zip: a checked absence")
	}
	var o bytes.Buffer
	w := zip.NewWriter(&o)
	dh := &zip.FileHeader{Name: "pkg", Method: zip.Deflate} // a "/" suffix would force Store
	dh.SetMode(os.ModeDir | 0o755)
	if _, err := w.CreateHeader(dh); err != nil {
		t.Fatal(err)
	}
	fw, err := w.CreateHeader(&zip.FileHeader{Name: "pkg/tz.bin", Method: zip.Deflate})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(cfg); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(o.Bytes()), int64(o.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if zr.File[0].CompressedSize64 == 0 {
		t.Fatal("the empty directory was not written as a deflate stream")
	}
	f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "dirs.zip", o.Bytes())}, ScanLimits{})
	if !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("deflated empty directory: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
}

// Bytes after a zip's end record are not part of the zip: a zip followed by a
// tgz (as one file, or as two gzip members) is never a checked absence. A zip
// comment, even one holding an end-record signature, is part of the zip.
func TestScanContentZipTrailingData(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	tgz := scGz(t, scTarOf(t, map[string][]byte{"etc/app.cnf": append(bytes.Repeat([]byte("k"), 300), scTZif()...)}))
	zipOf := scZipOf(t, false, map[string][]byte{"a": []byte("unrelated")})
	for name, b := range map[string][]byte{
		"zip then tgz":          append(append([]byte(nil), zipOf...), tgz...),
		"gzip members zip, tgz": append(scGz(t, zipOf), scGz(t, tgz)...),
	} {
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "p", b)}, ScanLimits{}); f.Complete && !f.InProduct[key(zone.Hash)] {
			t.Errorf("%s: a checked absence (%s)", name, f.Reason)
		}
	}
	for _, comment := range []string{"built by ci", "tricky PK\x05\x06 inside"} {
		var o bytes.Buffer
		w := zip.NewWriter(&o)
		if err := w.SetComment(comment); err != nil {
			t.Fatal(err)
		}
		fw, err := w.Create("tz.bin")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(append(bytes.Repeat([]byte("z"), 300), scTZif()...)); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "c.zip", o.Bytes())}, ScanLimits{}); !f.Complete || !f.InProduct[key(zone.Hash)] {
			t.Errorf("zip comment %q: complete=%v (%s)", comment, f.Complete, f.Reason)
		}
	}
}

// rawZip writes entries with CreateRaw: exact header fields, no data
// descriptor unless asked, raw (already compressed) bytes.
func rawZip(t *testing.T, entries ...struct {
	h   zip.FileHeader
	raw []byte
}) []byte {
	t.Helper()
	var o bytes.Buffer
	w := zip.NewWriter(&o)
	for _, e := range entries {
		h := e.h
		fw, err := w.CreateRaw(&h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(e.raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

func deflateRaw(t *testing.T, b []byte) []byte {
	t.Helper()
	var o bytes.Buffer
	fw, err := flate.NewWriter(&o, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := fw.Close(); err != nil {
		t.Fatal(err)
	}
	return o.Bytes()
}

// Every byte of a zip belongs to a listed entry: a central record that points
// at another entry's header (one listed twice, one left out) is refused; a zip
// without data descriptors is read; a "pkg/" directory whose declared size is
// zero but whose stored bytes decode to data is refused.
func TestScanContentZipLayoutStrict(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("q"), 400), scTZif()...)
	type ent = struct {
		h   zip.FileHeader
		raw []byte
	}
	file := func(name string, body []byte) ent {
		raw := deflateRaw(t, body)
		return ent{zip.FileHeader{Name: name, Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(body), CompressedSize64: uint64(len(raw)), UncompressedSize64: uint64(len(body))}, raw}
	}
	plain := rawZip(t, file("a", []byte("first entry")), file("tz.bin", member), file("c", []byte("third entry")))
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "plain.zip", plain)}, ScanLimits{}); !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("zip without descriptors: complete=%v (%s) inProduct=%v", f.Complete, f.Reason, f.InProduct[key(zone.Hash)])
	}
	// point the second central record at the first local header
	dup := append([]byte(nil), plain...)
	cd := bytes.Index(dup, []byte("PK\x01\x02"))
	second := cd + 4 + bytes.Index(dup[cd+4:], []byte("PK\x01\x02"))
	binary.LittleEndian.PutUint32(dup[second+42:], 0)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "dup.zip", dup)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Errorf("a header listed twice, one entry unlisted: complete=%v reason=%q", f.Complete, f.Reason)
	}
	// bytes between the last entry and the central directory (where an APK
	// signing block sits), here a gzip of the data, with the end record's
	// directory offset moved past them
	gap := scGz(t, member)
	cdAt := bytes.Index(plain, []byte("PK\x01\x02"))
	gapped := append(append(append([]byte(nil), plain[:cdAt]...), gap...), plain[cdAt:]...)
	end := bytes.LastIndex(gapped, []byte("PK\x05\x06"))
	binary.LittleEndian.PutUint32(gapped[end+16:], uint32(cdAt+len(gap))) //nolint:gosec // test sizes
	if zr, err := zip.NewReader(bytes.NewReader(gapped), int64(len(gapped))); err != nil || len(zr.File) != 3 {
		t.Fatalf("the gapped zip does not read: %v", err)
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "gapped.zip", gapped)}, ScanLimits{}); f.Complete && !f.InProduct[key(zone.Hash)] {
		t.Errorf("data before the central directory: a checked absence")
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "gapped2.zip", gapped)}, ScanLimits{}); f.Complete {
		t.Errorf("data before the central directory left the scan complete")
	}
	raw := deflateRaw(t, member)
	// Go's writer refuses data for a "/" name, so write "pkgX" and rename it
	// in both headers
	dir := bytes.ReplaceAll(rawZip(t, ent{zip.FileHeader{Name: "pkgX", Method: zip.Deflate, CompressedSize64: uint64(len(raw))}, raw}, file("x", []byte("other"))), []byte("pkgX"), []byte("pkg/"))
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "dir.zip", dir)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Errorf("a pkg/ directory storing data: complete=%v reason=%q", f.Complete, f.Reason)
	}
	empty := bytes.ReplaceAll(rawZip(t, ent{zip.FileHeader{Name: "pkgX", Method: zip.Deflate, CompressedSize64: uint64(len(deflateRaw(t, nil)))}, deflateRaw(t, nil)}, file("pkgX/tz.bin", member)), []byte("pkgX"), []byte("pkg/"))
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "empty-dir.zip", empty)}, ScanLimits{}); !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("a deflated empty pkg/ directory: complete=%v (%s)", f.Complete, f.Reason)
	}
}

// An empty zip is only its end record: what sits before it (an installer with
// an empty zip appended) is scanned as the prefix.
func TestScanContentEmptyZipPrefix(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	empty := scZipOf(t, false, nil)
	sfx := append(append([]byte("#!/bin/sh\nexit 0\n"), scGz(t, append(bytes.Repeat([]byte("e"), 300), scTZif()...))...), empty...)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "installer", sfx)}, ScanLimits{}); f.Complete && !f.InProduct[key(zone.Hash)] {
		t.Errorf("installer before an empty zip: a checked absence (%s)", f.Reason)
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "empty.zip", empty)}, ScanLimits{}); !f.Complete || !f.Checked[key(zone.Hash)] {
		t.Errorf("an empty zip: complete=%v (%s)", f.Complete, f.Reason)
	}
}

// v0.3: only plain zip shapes are read. A prefix other than a launcher script
// (an executable stub, another archive), a name listed twice, or a compression
// method other than store and deflate makes the scan incomplete.
func TestScanContentZipShapes(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("s"), 300), scTZif()...)
	plain := scZipOf(t, false, map[string][]byte{"tz.bin": member})
	stored := func(name string, method uint16, body []byte) struct {
		h   zip.FileHeader
		raw []byte
	} {
		return struct {
			h   zip.FileHeader
			raw []byte
		}{zip.FileHeader{Name: name, Method: method, CRC32: crc32.ChecksumIEEE(body), CompressedSize64: uint64(len(body)), UncompressedSize64: uint64(len(body))}, body}
	}
	for name, b := range map[string][]byte{
		"exe stub prefix":   append(append([]byte("MZ\x90\x00"), bytes.Repeat([]byte{0}, 60)...), plain...),
		"text prefix":       append([]byte("README: unpack me\n"), plain...),
		"name listed twice": rawZip(t, stored("a", zip.Store, []byte("one")), stored("a", zip.Store, member)),
		"bzip2 method":      rawZip(t, stored("tz.bin", 12, member)),
	} {
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "p", b)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
			t.Errorf("%s: complete=%v reason=%q", name, f.Complete, f.Reason)
		}
	}
	jar := append([]byte("#!/bin/bash\n# launch script\nexec java -jar \"$0\" \"$@\"\n"), plain...)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "app.jar", jar)}, ScanLimits{}); !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("executable jar: complete=%v (%s)", f.Complete, f.Reason)
	}
}

// An empty tar shard (only end blocks) followed by a shard with data is
// refused; so is a zip whose entries are followed by a stale central directory
// copy and data before the directory the end record names.
func TestScanContentEmptyShardAndStaleDirectory(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("h"), 300), scTZif()...)
	shards := append(make([]byte, 10240), scTarOf(t, map[string][]byte{"etc/app.cnf.gz": scGz(t, member)})...)
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "shards.tar", shards)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
		t.Errorf("empty tar shard then data: complete=%v reason=%q", f.Complete, f.Reason)
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "zeros", make([]byte, 4096))}, ScanLimits{}); !f.Complete {
		t.Errorf("an all-zero product: %s", f.Reason)
	}
	z := scZipOf(t, false, map[string][]byte{"a": []byte("listed")})
	cd := bytes.Index(z, []byte("PK\x01\x02"))
	end := bytes.LastIndex(z, []byte("PK\x05\x06"))
	gap := scGz(t, member)
	stale := append(append(append(append([]byte(nil), z[:cd]...), z[cd:end]...), gap...), z[cd:]...)
	e := bytes.LastIndex(stale, []byte("PK\x05\x06"))
	binary.LittleEndian.PutUint32(stale[e+16:], uint32(cd+(end-cd)+len(gap))) //nolint:gosec // test sizes
	if zr, err := zip.NewReader(bytes.NewReader(stale), int64(len(stale))); err != nil || len(zr.File) != 1 {
		t.Fatalf("the stale-directory zip does not read: %v", err)
	}
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "stale.zip", stale)}, ScanLimits{}); f.Complete {
		t.Errorf("a stale central directory before the real one left the scan complete")
	}
}

// Peak memory: the product plus the expanded buffers alive at once stay under
// MaxHeld, members are released as they are scanned, and going over makes the
// scan incomplete.
func TestScanContentHeldBudget(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	one := func(c byte) []byte { return append(bytes.Repeat([]byte{c}, 1024), scTZif()...) }
	tarb := scTarOf(t, map[string][]byte{"a": one('a'), "b": one('b'), "c": one('c')})
	prod := scProduct(t, "three.tar", tarb)
	lim := ScanLimits{MaxHeld: int64(len(tarb)) + int64(len(one('a'))) + 16}
	if f := ScanContent([]ReadFile{zone}, []Product{prod}, lim); !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Errorf("members released one by one: complete=%v (%s)", f.Complete, f.Reason)
	}
	lim.MaxHeld = int64(len(tarb)) + 100
	if f := ScanContent([]ReadFile{zone}, []Product{prod}, lim); f.Complete {
		t.Error("a member over the held budget left the scan complete")
	}
	raw := scProduct(t, "raw", bytes.Repeat([]byte("r"), 4096))
	if f := ScanContent([]ReadFile{zone}, []Product{raw}, ScanLimits{MaxHeld: 1024}); f.Complete {
		t.Error("a product over the held budget left the scan complete")
	}
}

// The end record is checked before the reader parses the directory: a zip64
// marker in it (entry count 0xFFFF, or size or offset 0xFFFFFFFF) is refused
// without building a directory.
func TestScanContentZip64EndRecordRefusedFirst(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	z := scZipOf(t, false, map[string][]byte{"tz.bin": append(bytes.Repeat([]byte("6"), 300), scTZif()...)})
	e := bytes.LastIndex(z, []byte("PK\x05\x06"))
	for name, patch := range map[string]func([]byte){
		"entries 0xFFFF": func(b []byte) { binary.LittleEndian.PutUint16(b[e+10:], 0xffff) },
		"disk entries":   func(b []byte) { binary.LittleEndian.PutUint16(b[e+8:], 0xffff) },
		"size":           func(b []byte) { binary.LittleEndian.PutUint32(b[e+12:], 0xffffffff) },
		"offset":         func(b []byte) { binary.LittleEndian.PutUint32(b[e+16:], 0xffffffff) },
	} {
		b := append([]byte(nil), z...)
		patch(b)
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "z64", b)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
			t.Errorf("%s: complete=%v reason=%q", name, f.Complete, f.Reason)
		}
		if zipDirectoryStart(b) >= 0 {
			t.Errorf("%s: read as a plain end record", name)
		}
	}
}

// The local header a streaming reader follows must agree with the central
// record the scan decodes by: a method or flag mismatch, or encryption, is
// refused.
func TestScanContentZipLocalCentralAgree(t *testing.T) {
	rd := t.TempDir()
	zone := scReadFile(t, rd, "zone", scTZif())
	member := append(bytes.Repeat([]byte("l"), 300), scTZif()...)
	raw := deflateRaw(t, member)
	z := rawZip(t, struct {
		h   zip.FileHeader
		raw []byte
	}{zip.FileHeader{Name: "tz.bin", Method: zip.Deflate, CRC32: crc32.ChecksumIEEE(member), CompressedSize64: uint64(len(raw)), UncompressedSize64: uint64(len(member))}, raw})
	if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "ok.zip", z)}, ScanLimits{}); !f.Complete || !f.InProduct[key(zone.Hash)] {
		t.Fatalf("agreeing headers: complete=%v (%s)", f.Complete, f.Reason)
	}
	for name, patch := range map[string]func([]byte){
		"local method store":      func(b []byte) { binary.LittleEndian.PutUint16(b[8:], zip.Store) },
		"local encrypted":         func(b []byte) { binary.LittleEndian.PutUint16(b[6:], binary.LittleEndian.Uint16(b[6:])|1) },
		"local compressed size":   func(b []byte) { binary.LittleEndian.PutUint32(b[18:], binary.LittleEndian.Uint32(b[18:])-1) },
		"local uncompressed size": func(b []byte) { binary.LittleEndian.PutUint32(b[22:], binary.LittleEndian.Uint32(b[22:])+1) },
		"local crc":               func(b []byte) { binary.LittleEndian.PutUint32(b[14:], binary.LittleEndian.Uint32(b[14:])^1) },
		"both encrypted": func(b []byte) {
			binary.LittleEndian.PutUint16(b[6:], binary.LittleEndian.Uint16(b[6:])|1)
			c := bytes.Index(b, []byte("PK\x01\x02"))
			binary.LittleEndian.PutUint16(b[c+8:], binary.LittleEndian.Uint16(b[c+8:])|1)
		},
	} {
		b := append([]byte(nil), z...)
		patch(b)
		if f := ScanContent([]ReadFile{zone}, []Product{scProduct(t, "p.zip", b)}, ScanLimits{}); f.Complete || f.Checked[key(zone.Hash)] {
			t.Errorf("%s: complete=%v reason=%q", name, f.Complete, f.Reason)
		}
	}
}

// TestSniffClassCommentOnlyNeedsLines: comment-only text needs at least two comment lines and no line over 200 bytes (shared with the attestor).
func TestSniffClassCommentOnlyNeedsLines(t *testing.T) {
	for _, tc := range []struct {
		b    string
		want ContentClass
	}{
		{";(function(){window.x=1})();", ClassUnknown},
		{";x\n", ClassUnknown},
		{"# a\n# b\n", ClassText},
		{"# a\n\n# b\n", ClassText},
		{";(function(){window.x=1})();\n;(function(){window.y=2})();\n", ClassUnknown},
		{";system(\"id\")\n;f()\n", ClassUnknown},
		{"; a\n;b\n", ClassUnknown},
		{"# a\n; b\n", ClassUnknown},
		{"#ps1_sysnative\n# x\n", ClassUnknown},
		{"# a\n# " + strings.Repeat("y", 300) + "\n", ClassUnknown},
	} {
		if got := SniffClass([]byte(tc.b)); got != tc.want {
			t.Errorf("%.30q: %q, want %q", tc.b, got, tc.want)
		}
	}
}

// TestSniffClassMinifiedScriptIsNotComment: a one-line script, with or without blank lines around it, is never comment-only config (shared with the attestor).
// Comment lines are counted without the blank ones, so one comment plus a blank line is still one.
func TestSniffClassMinifiedScriptIsNotComment(t *testing.T) {
	for _, tc := range []struct {
		b    string
		want ContentClass
	}{
		{";js\n\n", ClassUnknown},
		{";js\n", ClassUnknown},
		{"\n;js\n\n", ClassUnknown},
		{"#js\n\n", ClassUnknown},
		{"\n\n#js\n", ClassUnknown},
		{"# a\n\n\n# b\n", ClassText},
		{";(function(){window.x=1})();\n\n;(function(){window.y=2})();", ClassUnknown},
	} {
		if got := SniffClass([]byte(tc.b)); got != tc.want {
			t.Errorf("%.30q: %q, want %q", tc.b, got, tc.want)
		}
	}
}
