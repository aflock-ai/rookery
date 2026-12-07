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
	"os"
	"path/filepath"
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
	"Package: noversion\nStatus: install ok installed\n"

const alpineInstalled = "C:Q1x\nP:musl\nV:1.2.4-r2\nA:x86_64\no:musl\nF:lib\nR:ld-musl-x86_64.so.1\n\n" +
	"P:libcrypto3\nV:3.1.4-r1\no:openssl\n\n" +
	"P:noversion\n"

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
			layerEntry{"var/lib/dpkg/status.d/tzdata", "Package: tzdata\nVersion: 2024a-0\n"}))
	require.Equal(t, &OSRelease{ID: "debian", VersionID: "12"}, inv.OSRelease)
	require.Equal(t, []string{
		"deb:base-files@12.4 src=base-files db=var/lib/dpkg/status",
		"deb:libssl3@3.0.11-1~deb12u2 src=openssl db=var/lib/dpkg/status",
		"deb:tzdata@2024a-0 src=tzdata db=var/lib/dpkg/status.d/tzdata",
	}, packageIDs(inv))
	require.Equal(t, "amd64", inv.Packages[1].Arch)
	require.Equal(t, []string{"var/lib/dpkg/status: 1 installed stanza(s) without a package name and version"}, inv.BlindSpots)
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
		require.Equal(t, []string{db + ": 1 record(s) without a package name and version"}, inv.BlindSpots, db)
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
