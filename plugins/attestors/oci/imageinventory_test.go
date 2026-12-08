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

package oci

import (
	"archive/tar"
	"crypto"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

const debianRelease = "ID=debian\nVERSION_ID=\"12\"\n"

const debianStatus = "Package: base-files\nStatus: install ok installed\nVersion: 12.4\n\n" +
	"Package: libssl3\nStatus: install ok installed\nArchitecture: amd64\nSource: openssl (3.0.11-1~deb12u2)\n" +
	"Version: 3.0.11-1~deb12u2\nDescription: x\n continuation: not a field\n\n" +
	"Package: removed\nStatus: deinstall ok config-files\nVersion: 1\n\n" +
	"Package: nostatus\nVersion: 1\n\n" +
	"Package: noversion\nStatus: install ok installed\n\n" +
	"Package"

const alpineInstalled = "C:Q1x\nP:musl\nV:1.2.4-r2\nA:x86_64\no:musl\nF:lib\nR:ld-musl-x86_64.so.1\n\n" +
	"P:libcrypto3\nV:3.1.4-r1\no:openssl\n\n" +
	"P:noversion\n\n" +
	"P\n"

func inventoryFromLayers(t *testing.T, layers ...[]byte) ImageInventory {
	t.Helper()
	p, _ := ociLayout(t, layers, nil)
	images, err := readImageFS(p, keepInventoryFile)
	require.NoError(t, err)
	require.Len(t, images, 1)
	return inventoryOf(images[0])
}

func packageIDs(inv ImageInventory) []string {
	out := make([]string, 0, len(inv.Packages))
	for _, p := range inv.Packages {
		out = append(out, p.Type+":"+p.Name+"@"+p.Version+" src="+p.Source+" db="+p.DB)
	}
	return out
}

func symlink(name, target string) tar.Header {
	return tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target}
}

// TestImageInventoryDebian: installed stanzas of status and status.d are
// read with their source package; os-release is followed through the
// image's own etc/os-release -> ../usr/lib/os-release link; a stanza dpkg
// does not call installed is not a package, and one with no version is named.
func TestImageInventoryDebian(t *testing.T) {
	inv := inventoryFromLayers(t,
		// lib -> usr/lib, as on a merged-/usr Debian, relocates no database.
		rawLayer(t, symlink("etc/os-release", "../usr/lib/os-release"), symlink("lib", "usr/lib")),
		layerTar(t, true,
			layerEntry{"usr/lib/os-release", debianRelease},
			layerEntry{"var/lib/dpkg/status", debianStatus},
			layerEntry{"var/lib/dpkg/status.d/tzdata", "Package: tzdata\nVersion: 2024a-0\n"},
			// distroless writes a checksum list beside each stanza; it is not one.
			layerEntry{"var/lib/dpkg/status.d/tzdata.md5sums", "d41d8cd98f00b204e9800998ecf8427e  usr/share/zoneinfo/UTC\n"},
			// A package may be named x.md5sums: its stanza is told apart by content.
			layerEntry{"var/lib/dpkg/status.d/vendor.md5sums", "Package: vendor.md5sums\nVersion: 1\n"}))
	require.Equal(t, &OSRelease{ID: "debian", VersionID: "12"}, inv.OSRelease)
	require.Equal(t, []string{
		"deb:base-files@12.4 src=base-files db=var/lib/dpkg/status",
		"deb:libssl3@3.0.11-1~deb12u2 src=openssl db=var/lib/dpkg/status",
		"deb:tzdata@2024a-0 src=tzdata db=var/lib/dpkg/status.d/tzdata",
		"deb:vendor.md5sums@1 src=vendor.md5sums db=var/lib/dpkg/status.d/vendor.md5sums",
	}, packageIDs(inv))
	require.Equal(t, "amd64", inv.Packages[1].Arch)
	require.Equal(t, []string{"var/lib/dpkg/status: 2 installed or unparsable stanza(s) without a package name and version"}, inv.BlindSpots)
}

// TestImageInventoryAlpine: apk records with their origin; apk's database on
// a merged-/usr image (lib -> usr/lib) is read through the link.
func TestImageInventoryAlpine(t *testing.T) {
	want := []string{"apk:musl@1.2.4-r2 src=musl db=", "apk:libcrypto3@3.1.4-r1 src=openssl db="}
	release := layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20.3\n"}
	for db, layers := range map[string][][]byte{
		apkInstalled: {layerTar(t, true, release, layerEntry{apkInstalled, alpineInstalled})},
		apkInstalledUsrLib: {rawLayer(t, symlink("lib", "usr/lib")),
			layerTar(t, true, release, layerEntry{apkInstalledUsrLib, alpineInstalled})},
	} {
		inv := inventoryFromLayers(t, layers...)
		require.Equal(t, &OSRelease{ID: "alpine", VersionID: "3.20.3"}, inv.OSRelease)
		require.Equal(t, []string{want[0] + db, want[1] + db}, packageIDs(inv), db)
		require.Equal(t, "x86_64", inv.Packages[0].Arch)
		require.Equal(t, []string{db + ": 2 record(s) without a package name and version; the files they list are not owned"}, inv.BlindSpots, db)
	}
}

// TestImageInventoryLinksAreNamedNeverFollowedOut: a database or os-release
// relocated by a symbolic link to a path no name keeps, a link inside a
// database, a link that climbs out of the image root and a link loop are
// each named, and nothing is read through them.
func TestImageInventoryLinksAreNamedNeverFollowedOut(t *testing.T) {
	status := layerEntry{"opt/status", debianStatus}
	for name, c := range map[string]struct {
		links []tar.Header
		want  string
	}{
		"relocated status": {[]tar.Header{symlink("var/lib/dpkg/status", "/opt/status")},
			"var/lib/dpkg/status is a symbolic link inside a package database, not followed"},
		"relocated tree": {[]tar.Header{symlink("var/lib/dpkg", "/opt")},
			"var/lib/dpkg links to opt, which is not read"},
		"relocated parent": {[]tar.Header{symlink("var", "opt")},
			"var/lib/dpkg links to opt/lib/dpkg, which is not read"},
		"escape": {[]tar.Header{symlink("etc/os-release", "../../../../etc/os-release")},
			"etc/os-release: a symbolic link escapes the image root, not read"},
		"loop": {[]tar.Header{symlink("etc/os-release", "a"), symlink("etc/a", "os-release")},
			"etc/os-release: more than 40 symbolic links, not read"},
		"os-release elsewhere": {[]tar.Header{symlink("etc/os-release", "/opt/status")},
			"etc/os-release links to opt/status, which is not read"},
	} {
		inv := inventoryFromLayers(t, layerTar(t, true, status), rawLayer(t, c.links...))
		require.Empty(t, inv.Packages, name)
		require.Contains(t, inv.BlindSpots, c.want, name)
	}
}

// TestImageInventoryUnreadLayerListsNoPackages: a layer that could not be
// read may replace anything below it, so no package of the image is listed.
func TestImageInventoryUnreadLayerListsNoPackages(t *testing.T) {
	good := layerTar(t, true, layerEntry{"etc/os-release", debianRelease}, layerEntry{dpkgStatus, debianStatus})
	p, _ := ociLayout(t, [][]byte{good, layerTar(t, true, layerEntry{"x", "y"})}, func(i int, b []byte) []byte {
		if i == 1 {
			return []byte("not the layer")
		}
		return b
	})
	images, err := readImageFS(p, keepInventoryFile)
	require.NoError(t, err)
	inv := inventoryOf(images[0])
	require.Empty(t, inv.Packages)
	require.Contains(t, inv.BlindSpots, "a layer of the image could not be read, so no package is listed")
}

func TestResolveInImage(t *testing.T) {
	links := map[string]string{"lib": "usr/lib", "usr/lib/x": "../../opt/x", "abs": "/etc", "up": "../.."}
	for in, want := range map[string]string{
		"lib/apk/db/installed": "usr/lib/apk/db/installed",
		"lib/x/y":              "opt/x/y",
		"abs/os-release":       "etc/os-release",
		"etc/../etc/a":         "etc/a",
		"plain/file":           "plain/file",
	} {
		got, err := resolveInImage(links, in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	for _, in := range []string{"up/x", "../x", "etc/../../x"} {
		_, err := resolveInImage(links, in)
		require.Error(t, err, in)
	}
}

// productImage writes an OCI layout tarball holding one Debian layer into dir
// as image.tar and returns the product the product attestor would record.
func productImage(t *testing.T, dir string) (string, attestation.Product, string) {
	t.Helper()
	p, md := ociLayout(t, [][]byte{layerTar(t, true,
		layerEntry{"etc/os-release", debianRelease}, layerEntry{dpkgStatus, debianStatus})}, nil)
	b, err := os.ReadFile(p) // #nosec G304 -- test output
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "image.tar"), b, 0o600))
	return "image.tar", attestation.Product{MimeType: mimeTypes,
		Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: sha256Hex(b)}}, md
}

// TestImageInventoryAttest: a recorded product is inventoried under its
// manifest digest; one replaced after the product attestor recorded it, or
// with no recorded sha256, is listed with no packages and the reason, never
// inventoried as the product and never dropped.
func TestImageInventoryAttest(t *testing.T) {
	dir := t.TempDir()
	name, prod, md := productImage(t, dir)
	a := &InventoryAttestor{}
	require.NoError(t, a.Attest(runWithProducts(t, dir, map[string]attestation.Product{name: prod})))
	require.Len(t, a.Images, 1)
	require.Equal(t, "image.tar", a.Images[0].Tarball)
	require.Len(t, a.Images[0].Packages, 2)
	require.Equal(t, map[string]cryptoutil.DigestSet{"imagedigest:" + md: a.Images[0].ManifestDigest}, a.Subjects())
	require.Equal(t, a.Subjects(), a.BackRefs())

	unbound := prod
	unbound.Digest = cryptoutil.DigestSet{}
	replaced, _ := ociLayout(t, [][]byte{layerTar(t, true, layerEntry{dpkgStatus, "Package: other\nStatus: install ok installed\nVersion: 1\n"})}, nil)
	b, err := os.ReadFile(replaced) // #nosec G304 -- test output
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "other.tar"), b, 0o600))
	for want, p := range map[string]attestation.Product{"no recorded sha256": unbound, "changed between reads": prod} {
		file := name
		if want != "no recorded sha256" {
			file = "other.tar"
		}
		a := &InventoryAttestor{}
		require.NoError(t, a.Attest(runWithProducts(t, dir, map[string]attestation.Product{file: p})))
		require.Len(t, a.Images, 1, want)
		require.Empty(t, a.Images[0].Packages, want)
		require.Empty(t, a.Subjects(), want)
		require.Len(t, a.Images[0].BlindSpots, 1, want)
		require.Contains(t, a.Images[0].BlindSpots[0], want)
	}
	// A tarball that is not an image is not one.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plain.tar"), []byte(outerTarBytes(t)), 0o600))
	plain := attestation.Product{MimeType: mimeTypes, Digest: cryptoutil.DigestSet{{Hash: crypto.SHA256}: sha256Hex([]byte(outerTarBytes(t)))}}
	a = &InventoryAttestor{}
	require.NoError(t, a.Attest(runWithProducts(t, dir, map[string]attestation.Product{"plain.tar": plain})))
	require.Empty(t, a.Images)
}

func outerTarBytes(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(outerTar(t, [][2]string{{"README", "hello"}})) // #nosec G304 -- test output
	require.NoError(t, err)
	return string(b)
}

// TestImageInventoryNamesWhatItDoesNotRead: other package databases and dpkg
// packages with no distro release are blind spots.
func TestImageInventoryNamesWhatItDoesNotRead(t *testing.T) {
	inv := inventoryFromLayers(t,
		layerTar(t, true,
			layerEntry{dpkgStatus, debianStatus},
			layerEntry{"var/lib/rpm/rpmdb.sqlite", "x"}),
		rawLayer(t, symlink("var/lib/pacman/local", "/x")))
	require.Len(t, inv.Packages, 2)
	require.ElementsMatch(t, []string{
		"var/lib/dpkg/status: 2 installed or unparsable stanza(s) without a package name and version",
		"var/lib/rpm: package database not read",
		"var/lib/pacman/local: package database not read",
		"var/lib/pacman/local links to x, which is not read",
		"os-release names no ID and VERSION_ID, so the distro release of its packages is unknown",
	}, inv.BlindSpots)
}

// TestImageInventoryReadsLanguagePackages: an installed Python package's
// *.dist-info/METADATA and an installed npm package's package.json (plain,
// scoped, and pnpm's store) are read for name and version. Retention and
// parsing use one full-path test: a package.json below a package's root or in
// an rpm database is no package. Any directory of node_modules holding a
// package.json is one, whatever its name: require() loads .helper or @x too.
func TestImageInventoryReadsLanguagePackages(t *testing.T) {
	inv := inventoryFromLayers(t,
		layerTar(t, true,
			layerEntry{"usr/lib/python3/dist-packages/urllib3-1.26.4.dist-info/METADATA",
				"Metadata-Version: 2.1\nName: urllib3\nVersion: 1.26.4\nSummary: x\n continued\n\nName: decoy\nVersion: 9\n"},
			// A header may be folded onto a continuation line.
			layerEntry{"usr/lib/python3/dist-packages/folded-2.0.dist-info/METADATA", "Name:\n folded\nVersion:\r\n\t2.0\r\n\r\n"},
			layerEntry{"app/node_modules/@scope/pkg/package.json", `{"name":"@scope/pkg","version":"2.0.0"}`},
			layerEntry{"app/node_modules/lodash/package.json", `{"name":"lodash","version":"4.17.20","dependencies":{"x":"1"}}`},
			layerEntry{"app/node_modules/lodash/lib/package.json", `{"name":"inner","version":"1"}`},
			// npm reads keys by exact name, the last of a repeated one winning:
			// another spelling is not the version npm installed.
			// npm reads a manifest that opens with a UTF-8 byte order mark.
			layerEntry{"app/node_modules/bom/package.json", "\xef\xbb\xbf" + `{"name":"bom","version":"3.0.0"}`},
			layerEntry{"app/node_modules/dup/package.json", `{"name":"dup","version":"0.9.0","version":"1.0.0","Version":"2.0.0","NAME":"other"}`},
			layerEntry{"app/node_modules/.pnpm/foo@1.0.0/node_modules/foo/package.json", `{"name":"foo","version":"1.0.0"}`},
			layerEntry{"app/node_modules/.cache/package.json", `{"name":"cache","version":"1"}`},
			layerEntry{"app/node_modules/@scope/package.json", `{"name":"scope","version":"1"}`},
			layerEntry{"app/node_modules/@scope/.helper/package.json", `{"name":"@scope/.helper","version":"0.1.0"}`},
			layerEntry{"var/lib/rpm/package.json", `{"name":"rpm","version":"1"}`}),
		// pnpm links each package into its store, which is read by its own path.
		rawLayer(t, symlink("app/node_modules/foo", ".pnpm/foo@1.0.0/node_modules/foo")))
	require.Equal(t, []string{
		"npm:cache@1 src= db=app/node_modules/.cache/package.json",
		"npm:foo@1.0.0 src= db=app/node_modules/.pnpm/foo@1.0.0/node_modules/foo/package.json",
		"npm:@scope/.helper@0.1.0 src= db=app/node_modules/@scope/.helper/package.json",
		"npm:scope@1 src= db=app/node_modules/@scope/package.json",
		"npm:@scope/pkg@2.0.0 src= db=app/node_modules/@scope/pkg/package.json",
		"npm:bom@3.0.0 src= db=app/node_modules/bom/package.json",
		"npm:dup@1.0.0 src= db=app/node_modules/dup/package.json",
		"npm:lodash@4.17.20 src= db=app/node_modules/lodash/package.json",
		"pypi:folded@2.0 src= db=usr/lib/python3/dist-packages/folded-2.0.dist-info/METADATA",
		"pypi:urllib3@1.26.4 src= db=usr/lib/python3/dist-packages/urllib3-1.26.4.dist-info/METADATA",
	}, packageIDs(inv))
	require.Equal(t, []string{"var/lib/rpm: package database not read"}, inv.BlindSpots)
}

// TestImageInventoryNamesIncompleteLanguageMetadata: metadata with a name and
// no version, or no name, or that does not parse, is named, never dropped.
func TestImageInventoryNamesIncompleteLanguageMetadata(t *testing.T) {
	inv := inventoryFromLayers(t, layerTar(t, true,
		layerEntry{"py/a-1.dist-info/METADATA", "Name: a\n"},
		layerEntry{"py/b-1.dist-info/METADATA", "Version: 1\n"},
		// A Name only in the body, after the headers end, is not the package's.
		layerEntry{"py/c-1.dist-info/METADATA", "Summary: x\n\nName: c\nVersion: 1\n"},
		// A line that is no header ends the headers, as Python's parser reads it.
		layerEntry{"py/d-1.dist-info/METADATA", "Name: d\nbroken line\nVersion: 2\n"},
		layerEntry{"node_modules/a/package.json", `{"name":"a"}`},
		layerEntry{"node_modules/b/package.json", `{"version":"1.0.0"}`},
		layerEntry{"node_modules/c/package.json", `{"name":"c",`},
		layerEntry{"node_modules/d/package.json", `{"name":"d","version":1}`},
		layerEntry{"node_modules/e/package.json", `["e"]`},
		// npm reads its keys by exact name: "Name" and "Version" are not them.
		layerEntry{"node_modules/f/package.json", `{"Name":"f","Version":"1.0.0"}`}))
	require.Empty(t, inv.Packages)
	require.Equal(t, []string{
		"6 npm package manifest(s) without a package name and version: node_modules/a/package.json, node_modules/b/package.json, node_modules/c/package.json, node_modules/d/package.json, node_modules/e/package.json, node_modules/f/package.json",
		"4 pypi package manifest(s) without a package name and version: py/a-1.dist-info/METADATA, py/b-1.dist-info/METADATA, py/c-1.dist-info/METADATA, py/d-1.dist-info/METADATA",
	}, inv.BlindSpots)
}

// TestImageInventoryLinkedLanguagePackages: a link standing for installed
// packages (a node_modules tree, an @scope directory, a package directory, a
// *.dist-info directory, or a manifest itself) is read through only when its
// target is kept by its own path; any other target is named, with the link.
func TestImageInventoryLinkedLanguagePackages(t *testing.T) {
	inv := inventoryFromLayers(t,
		layerTar(t, true,
			// npm installs a workspace package as a link out of node_modules.
			layerEntry{"app/packages/ws/package.json", `{"name":"ws","version":"0.1.0"}`},
			layerEntry{"opt/deps/left-pad/package.json", `{"name":"left-pad","version":"1.3.0"}`},
			layerEntry{"opt/other/node_modules/@b/x/package.json", `{"name":"@b/x","version":"1.0.0"}`},
			layerEntry{"opt/scope/y/package.json", `{"name":"@a/y","version":"1.0.0"}`},
			layerEntry{"opt/py/real-2.dist-info/METADATA", "Name: real\nVersion: 2\n"},
			layerEntry{"opt/py/meta/METADATA", "Name: hidden\nVersion: 1\n"},
			layerEntry{"shared/package.json", `{"name":"shared","version":"1"}`},
			// A workspace package whose name ends in .dist-info is still npm's.
			layerEntry{"app/packages/tool.dist-info/package.json", `{"name":"tool.dist-info","version":"1.0.0"}`},
			layerEntry{"opt/other/node_modules/both.dist-info/package.json", `{"name":"both.dist-info","version":"1.0.0"}`},
			layerEntry{"store/node_modules/sfoo/package.json", `{"name":"sfoo","version":"1.0.0"}`},
			layerEntry{"opt/pyonly/node_modules/x.dist-info/METADATA", "Name: pyonly\nVersion: 1\n"}),
		rawLayer(t,
			symlink("app/node_modules/ws", "../packages/ws"),
			symlink("app/node_modules/tool.dist-info", "../packages/tool.dist-info"),
			symlink("srv/node_modules", "/opt/deps"),
			symlink("web/node_modules", "/opt/other/node_modules"),
			symlink("app/node_modules/@a", "/opt/scope"),
			symlink("app/node_modules/@b", "../../opt/other/node_modules/@b"),
			symlink("site/real-2.dist-info", "/opt/py/real-2.dist-info"),
			symlink("site/hidden-1.dist-info", "/opt/py/meta"),
			symlink("app/node_modules/m/package.json", "/shared/package.json"),
			symlink("site/x-1.dist-info/METADATA", "/opt/py/meta/METADATA"),
			// A link to a path of the same role that holds no metadata (a
			// multi-stage COPY that kept the link and not its target) reads
			// nothing: it is named.
			symlink("app/node_modules/gone/package.json", "../../../other/node_modules/gone/package.json"),
			symlink("app/node_modules/gone2", "../../other/node_modules/gone2"),
			symlink("site/gone-1.dist-info", "/opt/py/gone-1.dist-info"),
			symlink("dangling/node_modules", "/deps/node_modules"),
			symlink("app/node_modules/@gone", "/deps/node_modules/@gone"),
			// A package directory whose package.json is itself a link to a
			// manifest read at its own path is read.
			symlink("app/node_modules/viaman", "/opt/n/node_modules/viaman"),
			symlink("opt/n/node_modules/viaman/package.json", "/opt/other/node_modules/@b/x/package.json"),
			// node_modules/<x>.dist-info is both: it must hold both.
			symlink("app/node_modules/both.dist-info", "/opt/other/node_modules/both.dist-info"),
			// A pnpm workspace: a node_modules tree linked to one whose packages
			// are themselves links into a shared store is read through.
			symlink("runtime/node_modules", "/app2/node_modules"),
			symlink("app2/node_modules/sfoo", "/store/node_modules/sfoo"),
			// A node_modules tree holding only Python metadata holds no npm
			// package; a package.json that is Python metadata is not npm's.
			symlink("py/node_modules", "/opt/pyonly/node_modules"),
			// A tree whose only link is npm's .bin, a module there with no
			// package.json, holds no package this attestor reads: it is named.
			symlink("bin/node_modules", "/deps2/node_modules"),
			symlink("deps2/node_modules/.bin/tool", "../tool/index.js"),
			// A tree whose only package link points back at the tree holds no
			// manifest: the cycle is no evidence and both links are named.
			symlink("cyc/node_modules", "/cyc2/node_modules"),
			symlink("cyc2/node_modules/pkg/node_modules", "/cyc2/node_modules"),
			symlink("cyc2/node_modules/self", "/cyc2/node_modules"),
			symlink("app/node_modules/pyman", "/opt/n/node_modules/pyman"),
			symlink("opt/n/node_modules/pyman/package.json", "/opt/py/real-2.dist-info/METADATA"),
			// Python metadata linked to an npm manifest is not read as Python's.
			symlink("site/z-1.dist-info/METADATA", "/opt/other/node_modules/@b/x/package.json"),
			symlink("app/node_modules/esc", "../../../../x")))
	require.Equal(t, []string{
		"npm:@b/x@1.0.0 src= db=opt/other/node_modules/@b/x/package.json",
		"npm:both.dist-info@1.0.0 src= db=opt/other/node_modules/both.dist-info/package.json",
		"pypi:real@2 src= db=opt/py/real-2.dist-info/METADATA",
		"pypi:pyonly@1 src= db=opt/pyonly/node_modules/x.dist-info/METADATA",
		"npm:sfoo@1.0.0 src= db=store/node_modules/sfoo/package.json",
	}, packageIDs(inv))
	require.Equal(t, []string{
		"22 symbolic link(s) standing for installed packages whose target is not read: " +
			"app/node_modules/@a -> opt/scope, " +
			"app/node_modules/@gone -> deps/node_modules/@gone, " +
			"app/node_modules/both.dist-info -> opt/other/node_modules/both.dist-info, " +
			"app/node_modules/esc (a symbolic link escapes the image root), " +
			"app/node_modules/gone/package.json -> other/node_modules/gone/package.json, " +
			"app/node_modules/gone2 -> other/node_modules/gone2, " +
			"app/node_modules/m/package.json -> shared/package.json, " +
			"app/node_modules/pyman -> opt/n/node_modules/pyman, " +
			"app/node_modules/tool.dist-info -> app/packages/tool.dist-info, " +
			"app/node_modules/ws -> app/packages/ws, " +
			"bin/node_modules -> deps2/node_modules, " +
			"cyc/node_modules -> cyc2/node_modules, " +
			"cyc2/node_modules/pkg/node_modules -> cyc2/node_modules, " +
			"cyc2/node_modules/self -> cyc2/node_modules, " +
			"dangling/node_modules -> deps/node_modules, " +
			"opt/n/node_modules/pyman/package.json -> opt/py/real-2.dist-info/METADATA, " +
			"py/node_modules -> opt/pyonly/node_modules, " +
			"site/gone-1.dist-info -> opt/py/gone-1.dist-info, " +
			"site/hidden-1.dist-info -> opt/py/meta, " +
			"site/x-1.dist-info/METADATA -> opt/py/meta/METADATA, " +
			// Named up to maxNamed, the rest counted: site/z-1.dist-info and
			// srv/node_modules.
			"...",
	}, inv.BlindSpots)
}

// TestImageInventoryBoundsThePackageCount: past the bound no package is
// listed, and the image says why, rather than signing a partial list.
func TestImageInventoryBoundsThePackageCount(t *testing.T) {
	var b strings.Builder
	for i := 0; i <= maxImagePackages; i++ {
		b.WriteString("P:p\nV:1\n\n")
	}
	// The record past the bound owns an executable the scan never reached:
	// it must not be called unowned.
	b.WriteString("P:late\nV:1\nF:usr/bin\nR:late\n")
	inv := inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
		layerEntry{apkInstalled, b.String()}, layerEntry{"usr/bin/late", "\x7fELF not go"}))
	require.Empty(t, inv.Packages)
	require.Equal(t, []string{
		"1 ELF or Mach-O file(s) with no Go build info whose package owner is unknown (the package databases are over the bound): usr/bin/late",
		"the image lists more than 100000 packages, so none is listed",
	}, inv.BlindSpots)
}

// TestImageInventoryBoundsTheApkFileLists: one record with a long F:
// directory and many R: lines expands past the path bound; the paths past it
// are not kept, and no executable is called unowned.
func TestImageInventoryBoundsTheApkFileLists(t *testing.T) {
	defer func(v int) { maxOwnedPathBytes = v }(maxOwnedPathBytes)
	maxOwnedPathBytes = 64
	dir := strings.Repeat("d", 40)
	inv := inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
		layerEntry{apkInstalled, "P:p\nV:1\nF:" + dir + "\nR:a\nR:b\nR:c\n"},
		layerEntry{dir + "/c", "\x7fELF not go"}))
	require.Len(t, inv.Packages, 1)
	require.Equal(t, []string{"1 ELF or Mach-O file(s) with no Go build info whose package owner is unknown (the apk file lists are over the bound): " + dir + "/c"}, inv.BlindSpots)
}

// TestImageInventoryNamesAGoExecutableWithNoModules: a GOPATH-mode build
// records a Go version and no module graph; its dependencies are unknown.
func TestImageInventoryNamesAGoExecutableWithNoModules(t *testing.T) {
	r := &inventoryReader{inv: &ImageInventory{}}
	noModules := r.addGoPackage(&debug.BuildInfo{GoVersion: "go1.22.0"}, "app/legacy", nil)
	require.Equal(t, []string{"app/legacy"}, noModules)
	require.Len(t, r.inv.Packages, 1)
	require.Equal(t, "go1.22.0", r.inv.Packages[0].GoVersion)
	// A module build, and go build main.go (no main module, modules listed),
	// have a module graph.
	noModules = r.addGoPackage(&debug.BuildInfo{Main: debug.Module{Path: "example.com/app"}}, "app/mod", noModules)
	noModules = r.addGoPackage(&debug.BuildInfo{Deps: []*debug.Module{{Path: "golang.org/x/net", Version: "v0.30.0"}}}, "app/main", noModules)
	require.Equal(t, []string{"app/legacy"}, noModules)
	require.Len(t, r.inv.Packages, 3)
}

// TestImageInventoryGoBuildInfo: a Go executable's build info is read from
// its bytes, whatever its path and whether or not a package owns it. The
// test binary is one.
func TestImageInventoryGoBuildInfo(t *testing.T) {
	exe, err := os.Executable()
	require.NoError(t, err)
	b, err := os.ReadFile(exe) // #nosec G304 -- the running test binary
	require.NoError(t, err)
	want, ok := debug.ReadBuildInfo()
	require.True(t, ok)
	inv := inventoryFromLayers(t, layerTar(t, true, layerEntry{"app/server", string(b)}))
	require.Empty(t, inv.BlindSpots)
	require.Len(t, inv.Packages, 1)
	p := inv.Packages[0]
	require.Equal(t, "go", p.Type)
	require.Equal(t, "app/server", p.Path)
	require.Equal(t, want.GoVersion, p.GoVersion)
	require.Equal(t, want.Main.Path, p.Name)
	require.Len(t, p.Deps, len(want.Deps))
}

// TestImageInventoryUnownedExecutablesAreNamed: an ELF file that is not Go
// is owned only by the file list of a package installed in that
// architecture (dpkg .list, apk R: of a valid record), followed through the
// image's directory links; any other is named.
func TestImageInventoryUnownedExecutablesAreNamed(t *testing.T) {
	elf := "\x7fELF not go"
	status := "Package: tool\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n\n" +
		"Package: multi\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1\n\n" +
		"Package: gone\nStatus: deinstall ok config-files\nVersion: 1\n"
	inv := inventoryFromLayers(t,
		rawLayer(t, symlink("bin", "usr/bin")),
		layerTar(t, true,
			layerEntry{"etc/os-release", debianRelease},
			layerEntry{dpkgStatus, status},
			layerEntry{dpkgInfo + "tool.list", "/.\n/bin\n/bin/tool\n"},
			layerEntry{dpkgInfo + "multi:arm64.list", "/usr/lib/libm.so\n"},
			layerEntry{dpkgInfo + "multi:amd64.list", "/usr/lib/libx.so\n"},
			layerEntry{dpkgInfo + "gone.list", "/usr/bin/gone\n"},
			layerEntry{"usr/bin/tool", elf}, layerEntry{"usr/lib/libm.so", elf},
			layerEntry{"usr/lib/libx.so", elf}, layerEntry{"usr/bin/gone", elf},
			layerEntry{"usr/local/bin/copied", elf}))
	require.Equal(t, []string{"3 ELF or Mach-O file(s) with no Go build info that no dpkg or apk file list owns: usr/bin/gone, usr/lib/libx.so, usr/local/bin/copied"}, inv.BlindSpots)

	apk := "P:musl\nV:1\nF:lib\nR:ld-musl.so\n\nP:broken\nF:usr/bin\nR:hidden\n"
	inv = inventoryFromLayers(t, layerTar(t, true,
		layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"}, layerEntry{apkInstalled, apk},
		layerEntry{"lib/ld-musl.so", elf}, layerEntry{"usr/bin/hidden", elf}))
	require.Equal(t, []string{
		apkInstalled + ": 1 record(s) without a package name and version; the files they list are not owned",
		"1 ELF or Mach-O file(s) with no Go build info that no dpkg or apk file list owns: usr/bin/hidden",
	}, inv.BlindSpots)

	// Past maxNamed the rest are counted.
	var many []layerEntry
	for i := 0; i < maxNamed+5; i++ {
		many = append(many, layerEntry{fmt.Sprintf("opt/b%02d", i), elf})
	}
	inv = inventoryFromLayers(t, layerTar(t, true, many...))
	require.Len(t, inv.BlindSpots, 1)
	require.True(t, strings.HasPrefix(inv.BlindSpots[0], fmt.Sprintf("%d ELF or Mach-O", maxNamed+5)))
	require.True(t, strings.HasSuffix(inv.BlindSpots[0], "opt/b19, ..."))

	// A listed path a later layer turned into a link owns the link, never
	// the copied file it points at.
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", debianRelease}, layerEntry{dpkgStatus, status},
			layerEntry{dpkgInfo + "tool.list", "/usr/bin/tool\n"}, layerEntry{"opt/tool", elf}),
		rawLayer(t, symlink("usr/bin/tool", "/opt/tool")))
	require.Equal(t, []string{"1 ELF or Mach-O file(s) with no Go build info that no dpkg or apk file list owns: opt/tool"}, inv.BlindSpots)

	// A listed path is taken byte for byte: "tool " owns nothing at tool.
	inv = inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", debianRelease},
		layerEntry{dpkgStatus, status}, layerEntry{dpkgInfo + "tool.list", "/usr/bin/tool \n"},
		layerEntry{"usr/bin/tool", elf}))
	require.Equal(t, []string{"1 ELF or Mach-O file(s) with no Go build info that no dpkg or apk file list owns: usr/bin/tool"}, inv.BlindSpots)

	// Either path of a dpkg-divert diversion, local or by a package, renamed
	// or not (--no-rename), may hold either file: both owners are unknown.
	diverted := func(by string) ImageInventory {
		return inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", debianRelease},
			layerEntry{dpkgStatus, status}, layerEntry{dpkgInfo + "tool.list", "/usr/bin/tool\n"},
			layerEntry{dpkgDiversions, "/usr/bin/tool\n/usr/bin/tool.distrib\n" + by + "\n"},
			layerEntry{"usr/bin/tool", elf}, layerEntry{"usr/bin/tool.distrib", elf}))
	}
	for _, by := range []string{":", "multi"} {
		require.Equal(t, []string{"2 ELF or Mach-O file(s) with no Go build info whose owner a dpkg diversion leaves unknown: usr/bin/tool, usr/bin/tool.distrib"}, diverted(by).BlindSpots, by)
	}

	// A Go executable whose build info does not decode is named even when a
	// package owns it.
	inv = inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", debianRelease},
		layerEntry{dpkgStatus, status}, layerEntry{dpkgInfo + "tool.list", "/usr/bin/tool\n"},
		layerEntry{"usr/bin/tool", elf + "\xff Go buildinf:garbage"}))
	require.Equal(t, []string{"1 Go executable(s) whose build info could not be read: usr/bin/tool"}, inv.BlindSpots)

	// A .list that is a link is named, and the owner of what it may list is
	// unknown, never "no package".
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", debianRelease}, layerEntry{dpkgStatus, status},
			layerEntry{"opt/tool.list", "/usr/bin/tool\n"}, layerEntry{"usr/bin/tool", elf}),
		rawLayer(t, symlink(dpkgInfo+"tool.list", "/opt/tool.list")))
	require.Equal(t, []string{
		dpkgInfo + "tool.list is a symbolic link inside a package database, not followed",
		"1 ELF or Mach-O file(s) with no Go build info whose package owner is unknown (a package database is linked out of the paths read): usr/bin/tool",
	}, inv.BlindSpots)
	require.Len(t, inv.Packages, 2, "the status database is still read")

	// Diversions that cannot be parsed make a listed owner unknown too: the
	// file at a listed path may be a local replacement.
	inv = inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", debianRelease},
		layerEntry{dpkgStatus, status}, layerEntry{dpkgInfo + "tool.list", "/usr/bin/tool\n"},
		layerEntry{dpkgDiversions, "/usr/bin/tool\n"}, layerEntry{"usr/bin/tool", elf}))
	require.Equal(t, []string{"1 ELF or Mach-O file(s) with no Go build info whose package owner is unknown (the dpkg diversions could not be parsed): usr/bin/tool"}, inv.BlindSpots)

	// A universal Mach-O is named, never inventoried from its first slice.
	inv = inventoryFromLayers(t, layerTar(t, true, layerEntry{"app/tool", "\xca\xfe\xba\xbe universal"}))
	require.Equal(t, []string{"1 universal Mach-O binaries or Java class files not read: app/tool"}, inv.BlindSpots)

	// distroless lists a package's files in status.d/<pkg>.md5sums.
	inv = inventoryFromLayers(t, layerTar(t, true, layerEntry{"etc/os-release", debianRelease},
		layerEntry{dpkgStatusD + "tool", "Package: tool\nVersion: 1\n"},
		layerEntry{dpkgStatusD + "tool.md5sums", "d41d8cd98f00b204e9800998ecf8427e  usr/bin/tool\n"},
		layerEntry{"usr/bin/tool", elf}, layerEntry{"usr/bin/other", elf}))
	require.Equal(t, []string{"1 ELF or Mach-O file(s) with no Go build info that no dpkg or apk file list owns: usr/bin/other"}, inv.BlindSpots)
}

// TestImageInventoryNamesARelocatedDatabaseRoot: a link above a database's
// root (usr/lib/sysimage -> /data/sysimage) moves the database to a path no
// name keeps, and is named; a link to another root the same tool reads is not.
func TestImageInventoryNamesARelocatedDatabaseRoot(t *testing.T) {
	inv := inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"data/sysimage/rpm/rpmdb.sqlite", "x"}),
		rawLayer(t, symlink("usr/lib/sysimage", "/data/sysimage")))
	require.Equal(t, []string{"usr/lib/sysimage/rpm links to data/sysimage/rpm, which is not read"}, inv.BlindSpots)

	// Another tool's root is not an alias: dpkg reads lib/apk/db/status
	// through this link, and no name keeps it.
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"lib/apk/db/status", debianStatus}),
		rawLayer(t, symlink(dpkgDir, "/lib/apk/db")))
	require.Empty(t, inv.Packages)
	require.Equal(t, []string{"var/lib/dpkg links to lib/apk/db, which is not read"}, inv.BlindSpots)

	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"usr/lib/sysimage/rpm/rpmdb.sqlite", "x"}),
		rawLayer(t, symlink("var/lib/rpm", "../../usr/lib/sysimage/rpm")))
	require.Equal(t, []string{"usr/lib/sysimage/rpm: package database not read", "var/lib/rpm: package database not read"}, inv.BlindSpots)
}

// TestImageInventoryReadsNoDecoyBehindALink: a relocated apk database is
// named, never answered by the other database path; an os-release its links
// reach and the image does not hold is absent, so usr/lib/os-release is read.
func TestImageInventoryReadsNoDecoyBehindALink(t *testing.T) {
	inv := inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
			layerEntry{apkInstalledUsrLib, "P:decoy\nV:1\n"}),
		rawLayer(t, symlink(apkInstalled, "/opt/apk/installed")))
	require.Empty(t, inv.Packages)
	require.Contains(t, inv.BlindSpots, "the apk database is not read: lib/apk/db holds a symbolic link")

	// A link from apk's database to another kept file is not apk's database.
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
			layerEntry{"var/lib/rpm/installed", "P:decoy\nV:1\n"}),
		rawLayer(t, symlink(apkInstalled, "/var/lib/rpm/installed")))
	require.Empty(t, inv.Packages)
	require.Contains(t, inv.BlindSpots, "the apk database is not read: lib/apk/db holds a symbolic link")

	// Even a link to apk's other path is a link inside the database: not read.
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
			layerEntry{apkInstalledUsrLib, "P:decoy\nV:1\n"}),
		rawLayer(t, symlink(apkInstalled, "/"+apkInstalledUsrLib)))
	require.Empty(t, inv.Packages)
	require.Contains(t, inv.BlindSpots, "the apk database is not read: lib/apk/db holds a symbolic link")

	// On a merged-/usr image, apk's database linked out of its tree is not
	// read, and the owner of every executable is unknown, never "none".
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
			layerEntry{"data/installed", "P:tool\nV:1\nF:usr/bin\nR:tool\n"}, layerEntry{"usr/bin/tool", "\x7fELF not go"}),
		rawLayer(t, symlink("lib", "usr/lib"), symlink(apkInstalledUsrLib, "/data/installed")))
	require.Empty(t, inv.Packages)
	require.Contains(t, inv.BlindSpots, "1 ELF or Mach-O file(s) with no Go build info whose package owner is unknown (a package database is linked out of the paths read): usr/bin/tool")

	// A compatibility link in the other apk tree is not the database read.
	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"etc/os-release", "ID=alpine\nVERSION_ID=3.20\n"},
			layerEntry{apkInstalled, "P:musl\nV:1.2.4-r2\n"}),
		rawLayer(t, symlink(apkInstalledUsrLib, "/"+apkInstalled)))
	require.Equal(t, []string{"apk:musl@1.2.4-r2 src=musl db=" + apkInstalled}, packageIDs(inv))

	inv = inventoryFromLayers(t,
		layerTar(t, true, layerEntry{"usr/lib/os-release", debianRelease}, layerEntry{dpkgStatus, debianStatus}),
		rawLayer(t, symlink("etc", "/srv/etc")))
	require.Equal(t, &OSRelease{ID: "debian", VersionID: "12"}, inv.OSRelease)
}
