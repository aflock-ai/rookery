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
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
)

// The image inventory attestor (docs/design/planned/image-inventory-attestor.md):
// what each image tarball the build produced has installed, read from the
// final filesystem of its own layers and bound to the image's digest. What it
// cannot read is named in blind_spots, never left out.

const (
	InventoryName = "image-inventory"
	InventoryType = "https://aflock.ai/attestations/image-inventory/v0.1"

	dpkgDir     = "var/lib/dpkg"
	dpkgStatus  = dpkgDir + "/status"
	dpkgStatusD = dpkgDir + "/status.d/"
	// apkInstalled is apk's database; a merged-/usr image keeps it below usr.
	apkInstalled       = "lib/apk/db/installed"
	apkInstalledUsrLib = "usr/" + apkInstalled

	// maxLinkHops bounds the symbolic links one path follows, as the
	// kernel's MAXSYMLINKS does.
	maxLinkHops = 40
)

// InventoryAttestor records each image's installed packages.
type InventoryAttestor struct {
	Images []ImageInventory `json:"images"`
}

// ImageInventory is one image's packages, from its final filesystem.
type ImageInventory struct {
	Tarball        string               `json:"tarball"`
	ManifestDigest cryptoutil.DigestSet `json:"manifest_digest,omitempty"`
	ImageID        cryptoutil.DigestSet `json:"image_id,omitempty"`
	OSRelease      *OSRelease           `json:"os_release,omitempty"`
	Packages       []ImagePackage       `json:"packages"`
	BlindSpots     []string             `json:"blind_spots,omitempty"`
}

// OSRelease is the distro release the image's package databases belong to.
type OSRelease struct {
	ID        string `json:"id"`
	VersionID string `json:"version_id,omitempty"`
}

// ImagePackage is one installed package (deb, apk).
type ImagePackage struct {
	Type    string `json:"type"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	// Source is the source package (deb Source, apk origin), which distro
	// advisories name.
	Source string `json:"source,omitempty"`
	// DB is the database path the package was read from.
	DB   string `json:"db,omitempty"`
	Arch string `json:"arch,omitempty"`
}

func (a *InventoryAttestor) Name() string                 { return InventoryName }
func (a *InventoryAttestor) Type() string                 { return InventoryType }
func (a *InventoryAttestor) RunType() attestation.RunType { return RunType }
func (a *InventoryAttestor) Schema() *jsonschema.Schema   { return jsonschema.Reflect(a) }

// Attest reads every tar product as an image tarball, bound to the sha256
// the product attestor recorded for it. A tarball that holds no image layout
// is not an image and is skipped. One that does but cannot be read is listed
// with no packages and the reason as its blind spot: an image with no
// inventory must not look like no image.
func (a *InventoryAttestor) Attest(ctx *attestation.AttestationContext) error {
	a.Images = []ImageInventory{}
	products := ctx.Products()
	for _, p := range attestation.SortedProductPaths(products) {
		if products[p].MimeType != mimeTypes {
			continue
		}
		want := products[p].Digest[sha256Digest]
		images, err := readVerifiedImageFS(ctx.ResolvePath(p), keepInventoryFile, want)
		if errors.Is(err, errNotImage) {
			continue
		}
		if err != nil {
			a.Images = append(a.Images, ImageInventory{Tarball: p, Packages: []ImagePackage{},
				BlindSpots: []string{fmt.Sprintf("the image tarball could not be read: %v", err)}})
			continue
		}
		for _, fs := range images {
			inv := inventoryOf(fs)
			inv.Tarball = p
			a.Images = append(a.Images, inv)
		}
	}
	return nil
}

// Subjects binds each inventory to its image: the OCI manifest digest
// (imagedigest:, as the sbom and trivy attestors spell it), or the
// docker-archive image id (imageid:, as the oci attestor does).
func (a *InventoryAttestor) Subjects() map[string]cryptoutil.DigestSet {
	key := sha256Digest
	out := map[string]cryptoutil.DigestSet{}
	for _, im := range a.Images {
		if d := im.ManifestDigest[key]; d != "" {
			out["imagedigest:"+d] = im.ManifestDigest
		}
		if d := im.ImageID[key]; d != "" {
			out["imageid:"+d] = im.ImageID
		}
	}
	return out
}

// BackRefs is the image identity the inventory read, the same keys as its
// subjects; the tarball digest names this archive, not the image.
func (a *InventoryAttestor) BackRefs() map[string]cryptoutil.DigestSet { return a.Subjects() }

// keepInventoryFile keeps os-release and the package databases this
// attestor reads.
func keepInventoryFile(name string, _ []byte) bool {
	switch {
	case name == "etc/os-release" || name == "usr/lib/os-release":
		return true
	case name == dpkgStatus || strings.HasPrefix(name, dpkgStatusD):
		return true
	case name == apkInstalled || name == apkInstalledUsrLib:
		return true
	}
	return false
}

// inventoryOf reads one image's packages and names what it cannot speak for.
func inventoryOf(fs imageFS) ImageInventory {
	inv := ImageInventory{Packages: []ImagePackage{}, BlindSpots: append([]string(nil), fs.Unread...)}
	if validSHA256Hex(fs.ManifestDigest) {
		inv.ManifestDigest = cryptoutil.DigestSet{sha256Digest: fs.ManifestDigest}
	}
	if validSHA256Hex(fs.ImageID) {
		inv.ImageID = cryptoutil.DigestSet{sha256Digest: fs.ImageID}
	}
	if len(fs.Unread) > 0 {
		// An unread layer may add, replace or remove any file below it, so a
		// database read under it could name a version the image no longer has.
		inv.BlindSpots = append(inv.BlindSpots, "a layer of the image could not be read, so no package is listed")
		return inv
	}
	r := &inventoryReader{fs: fs, inv: &inv}
	r.readOSRelease()
	r.readDatabases()
	if r.distroDB && (inv.OSRelease == nil || inv.OSRelease.ID == "" || inv.OSRelease.VersionID == "") {
		inv.BlindSpots = append(inv.BlindSpots, "os-release names no ID and VERSION_ID, so the distro release of its packages is unknown")
	}
	return inv
}

type inventoryReader struct {
	fs       imageFS
	inv      *ImageInventory
	distroDB bool // a dpkg or apk database was read
}

func (r *inventoryReader) blind(format string, args ...any) {
	r.inv.BlindSpots = append(r.inv.BlindSpots, fmt.Sprintf(format, args...))
}

// file is the kept file at p, read through the image's own symbolic links.
// A path whose links escape the image root or loop, or that leads to a file
// this attestor did not keep, is named and not read.
func (r *inventoryReader) file(p string) (*imageFile, string, bool) {
	t, err := resolveInImage(r.fs.Symlinks, p)
	if err != nil {
		r.blind("%s: %v, not read", p, err)
		return nil, "", false
	}
	f, ok := r.fs.Files[t]
	if !ok {
		// A link to a path this attestor keeps by name and the image does
		// not hold is a missing file; a link anywhere else is a file kept by
		// no name, and named.
		if t != p && !keepInventoryFile(t, nil) {
			r.blind("%s links to %s, which is not read", p, t)
		}
		return nil, "", false
	}
	if f.unread != "" {
		r.blind("%s", f.unread)
		return nil, "", false
	}
	return f, t, true
}

// readOSRelease reads etc/os-release, else usr/lib/os-release, as
// os-release(5) orders them.
func (r *inventoryReader) readOSRelease() {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if _, linked := r.fs.Symlinks[p]; !linked && r.fs.Files[p] == nil && !r.underLink(p) {
			continue
		}
		if f, _, ok := r.file(p); ok {
			r.inv.OSRelease = parseOSRelease(f.data)
		}
		return
	}
}

// underLink: some directory above p is a symbolic link.
func (r *inventoryReader) underLink(p string) bool {
	for q := parentPath(p); q != ""; q = parentPath(q) {
		if _, ok := r.fs.Symlinks[q]; ok {
			return true
		}
	}
	return false
}

// readDatabases reads dpkg's status and status.d stanzas and apk's installed
// database, and names a database whose tree a symbolic link relocates: dpkg
// and apk read through it, but its target is kept by no name.
func (r *inventoryReader) readDatabases() {
	r.nameDatabaseLinks()
	r.readDpkg()
	r.readApk()
}

func (r *inventoryReader) nameDatabaseLinks() {
	for _, tree := range []string{dpkgDir, "lib/apk/db"} {
		if t, err := resolveInImage(r.fs.Symlinks, tree); err != nil {
			r.blind("%s: %v, not read", tree, err)
		} else if t != tree && t != "usr/lib/apk/db" {
			r.blind("%s links to %s, which is not read", tree, t)
		}
	}
	for _, l := range sortedKeys(r.fs.Symlinks) {
		if strings.HasPrefix(l, dpkgDir+"/") || strings.HasPrefix(l, "lib/apk/db/") || strings.HasPrefix(l, "usr/lib/apk/db/") {
			r.blind("%s is a symbolic link inside a package database, not followed", l)
		}
	}
}

func (r *inventoryReader) readDpkg() {
	for _, n := range sortedKeys(r.fs.Files) {
		if n != dpkgStatus && !strings.HasPrefix(n, dpkgStatusD) {
			continue
		}
		f := r.fs.Files[n]
		if f.unread != "" {
			r.blind("%s", f.unread)
			continue
		}
		r.distroDB = true
		pkgs, invalid := parseDpkgStatus(f.data, n)
		r.inv.Packages = append(r.inv.Packages, pkgs...)
		if invalid > 0 {
			r.blind("%s: %d installed stanza(s) without a package name and version", n, invalid)
		}
	}
}

// readApk reads lib/apk/db/installed through the image's links, or
// usr/lib/apk/db/installed when only that one is there.
func (r *inventoryReader) readApk() {
	db := apkInstalled
	if t, err := resolveInImage(r.fs.Symlinks, db); err == nil && r.fs.Files[t] == nil && r.fs.Files[apkInstalledUsrLib] != nil {
		db = apkInstalledUsrLib
	}
	if f, n, ok := r.file(db); ok {
		r.distroDB = true
		pkgs, invalid := parseApkInstalled(f.data, n)
		r.inv.Packages = append(r.inv.Packages, pkgs...)
		if invalid > 0 {
			r.blind("%s: %d record(s) without a package name and version", n, invalid)
		}
	}
}

// resolveInImage is p with every symbolic link of the image followed, the
// last component included, as the image's own root would resolve it. A
// relative target that climbs above the root escapes the image and is
// refused, as is a chain longer than maxLinkHops.
func resolveInImage(links map[string]string, p string) (string, error) {
	rest := strings.Split(p, "/")
	var cur []string
	for hops := 0; len(rest) > 0; {
		c := rest[0]
		rest = rest[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(cur) == 0 {
				return "", errors.New("a symbolic link escapes the image root")
			}
			cur = cur[:len(cur)-1]
			continue
		}
		next := strings.Join(append(slices.Clone(cur), c), "/")
		t, ok := links[next]
		if !ok {
			cur = append(cur, c)
			continue
		}
		if hops++; hops > maxLinkHops {
			return "", fmt.Errorf("more than %d symbolic links", maxLinkHops)
		}
		if strings.HasPrefix(t, "/") {
			cur = nil
		}
		rest = append(strings.Split(t, "/"), rest...)
	}
	return strings.Join(cur, "/"), nil
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func parseOSRelease(b []byte) *OSRelease {
	r := &OSRelease{}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			r.ID = v
		case "VERSION_ID":
			r.VersionID = v
		}
	}
	return r
}

// parseDpkgStatus reads the stanzas dpkg lists as installed: a Status whose
// state word is "installed". dpkg writes a Status for every stanza of
// var/lib/dpkg/status, so one without is not installed; only a status.d
// stanza, which distroless writes with no Status, is installed by being there.
func parseDpkgStatus(b []byte, db string) (out []ImagePackage, invalid int) {
	statusRequired := !strings.HasPrefix(db, dpkgStatusD)
	for _, stanza := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		fields := stanzaFields(stanza)
		if len(fields) == 0 {
			continue
		}
		st, hasStatus := fields["Status"]
		if w := strings.Fields(st); (hasStatus || statusRequired) && (len(w) != 3 || w[2] != "installed") {
			continue
		}
		if fields["Package"] == "" || fields["Version"] == "" {
			invalid++
			continue
		}
		src, _, _ := strings.Cut(fields["Source"], " ")
		if src == "" {
			src = fields["Package"]
		}
		out = append(out, ImagePackage{Type: "deb", Name: fields["Package"], Version: fields["Version"], Source: src, DB: db, Arch: fields["Architecture"]})
	}
	return out, invalid
}

// stanzaFields is a dpkg stanza's fields by name; a continuation line (one
// that starts with a space or tab) is not a field.
func stanzaFields(stanza string) map[string]string {
	fields := map[string]string{}
	for _, line := range strings.Split(stanza, "\n") {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.TrimSpace(v)
		}
	}
	return fields
}

// parseApkInstalled reads apk's installed database: P: name, V: version,
// o: origin (the source package), A: architecture, one blank-line-separated
// record per package.
func parseApkInstalled(b []byte, db string) (out []ImagePackage, invalid int) {
	for _, rec := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n\n") {
		p := ImagePackage{Type: "apk", DB: db}
		fields := 0
		for _, line := range strings.Split(rec, "\n") {
			k, v, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			fields++
			switch k {
			case "P":
				p.Name = v
			case "V":
				p.Version = v
			case "o":
				p.Source = v
			case "A":
				p.Arch = v
			}
		}
		if fields == 0 {
			continue
		}
		if p.Name == "" || p.Version == "" {
			invalid++
			continue
		}
		if p.Source == "" {
			p.Source = p.Name
		}
		out = append(out, p)
	}
	return out, invalid
}
