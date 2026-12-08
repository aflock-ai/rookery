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
	"bytes"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"runtime/debug"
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

	// maxImagePackages bounds the packages one image lists. Past it none are
	// listed and the image says so: a partial list would read as complete.
	maxImagePackages = 100_000
	// maxNamed bounds the paths one blind spot names; the rest are counted.
	maxNamed = 20

	// The language ecosystems read from installed package metadata, and
	// npm's install tree.
	ecoPyPI     = "pypi"
	ecoNPM      = "npm"
	nodeModules = "node_modules"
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

// ImagePackage is one installed package (deb, apk, pypi, npm), or one Go
// executable's build info (go).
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
	// Path, GoVersion, MainReplace, Deps and CGO describe a Go executable:
	// Name and Version are its main module.
	Path        string     `json:"path,omitempty"`
	GoVersion   string     `json:"go_version,omitempty"`
	MainReplace *GoModule  `json:"main_replace,omitempty"`
	Deps        []GoModule `json:"deps,omitempty"`
	CGO         string     `json:"cgo,omitempty"`
}

// GoModule is one module a Go executable's build info lists.
type GoModule struct {
	Path    string    `json:"path"`
	Version string    `json:"version,omitempty"`
	Replace *GoModule `json:"replace,omitempty"`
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

// keepInventoryFile keeps os-release, the package databases this attestor
// reads and the file lists that own executables, every ELF or Mach-O file,
// and the files that show a package database it does not read.
func keepInventoryFile(name string, head []byte) bool {
	switch {
	case path.Base(name) == "os-release":
		return true
	case name == dpkgStatus || strings.HasPrefix(name, dpkgStatusD):
		return true
	case name == apkInstalled || name == apkInstalledUsrLib:
		return true
	case strings.HasPrefix(name, dpkgInfo) && strings.HasSuffix(name, ".list"), name == dpkgDiversions:
		return true
	case isBinary(head), executableKind(head) == kindFatOrClass:
		return true
	}
	return unreadDatabase(name) != "" || languagePackage(name) != ""
}

const (
	dpkgInfo       = dpkgDir + "/info/"
	dpkgDiversions = dpkgDir + "/diversions"
)

// isBinary: the header is ELF or Mach-O, the formats Go build info is read from.
func isBinary(head []byte) bool {
	k := executableKind(head)
	return k == "elf" || k == "macho"
}

// unreadDatabases are the package databases this attestor does not read.
var unreadDatabases = []string{"var/lib/rpm/", "usr/lib/sysimage/rpm/", "usr/share/rpm/", "var/lib/pacman/local/"}

func unreadDatabase(name string) string {
	for _, p := range unreadDatabases {
		if strings.HasPrefix(name, p) {
			return strings.TrimSuffix(p, "/")
		}
	}
	return ""
}

// languagePackage is the ecosystem of the installed package whose metadata
// is at name, or "": Python (*.dist-info/METADATA) and npm (node_modules/
// [@scope/]<pkg>/package.json). The same test keeps the file and reads it.
// Any directory of node_modules or of a scope in it that holds a package.json
// is a package, whatever its name: require() loads .helper or @x as well.
func languagePackage(name string) string {
	dir := path.Dir(name)
	switch path.Base(name) {
	case "METADATA":
		if strings.HasSuffix(dir, ".dist-info") {
			return ecoPyPI
		}
	case "package.json":
		parent := path.Dir(dir)
		if path.Base(parent) == nodeModules ||
			(strings.HasPrefix(path.Base(parent), "@") && path.Base(path.Dir(parent)) == nodeModules) {
			return ecoNPM
		}
	}
	return ""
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
	r := &inventoryReader{fs: fs, inv: &inv, owned: map[string]bool{}, diverted: map[string]bool{}, linkedDB: map[string]bool{}}
	r.readOSRelease()
	r.readDatabases()
	r.readLanguagePackages()
	r.ownDpkgFiles()
	r.applyDiversions()
	r.readExecutables()
	r.nameUnread()
	r.nameUnreadFiles()
	if len(inv.Packages) > maxImagePackages {
		r.blind("the image lists more than %d packages, so none is listed", maxImagePackages)
		inv.Packages = []ImagePackage{}
	}
	if r.distroDB && (inv.OSRelease == nil || inv.OSRelease.ID == "" || inv.OSRelease.VersionID == "") {
		inv.BlindSpots = append(inv.BlindSpots, "os-release names no ID and VERSION_ID, so the distro release of its packages is unknown")
	}
	return inv
}

type inventoryReader struct {
	fs       imageFS
	inv      *ImageInventory
	distroDB bool            // a dpkg or apk database was read
	owned    map[string]bool // files a package database lists, links resolved
	diverted map[string]bool // paths a package's dpkg diversion moves
	linkedDB map[string]bool // tools ("dpkg", "apk") whose tree holds a link
	// npmFiles is every kept npm package.json path, npmLinks every npm
	// package or package.json link read at its target, each sorted.
	npmFiles, npmLinks []string
	// ownershipGap is why owned may be incomplete, "" when every database and
	// file list was read whole: then no executable is called unowned.
	ownershipGap string
}

func (r *inventoryReader) blind(format string, args ...any) {
	r.inv.BlindSpots = append(r.inv.BlindSpots, fmt.Sprintf(format, args...))
}

func (r *inventoryReader) gap(reason string) {
	if r.ownershipGap == "" {
		r.ownershipGap = reason
	}
}

// file is apk's database at p, read through the image's own symbolic links.
// A path whose links escape the image root or loop, or that lead anywhere but
// apk's own two paths, is named, not read, and leaves ownership unknown.
func (r *inventoryReader) file(p string) (*imageFile, string, bool) {
	t, err := resolveInImage(r.fs.Symlinks, p)
	if err != nil {
		r.blind("%s: %v, not read", p, err)
		r.gap(gapLinked)
		return nil, "", false
	}
	f, ok := r.fs.Files[t]
	if !ok {
		// Resolving to apk's other path (lib -> usr/lib) and finding nothing
		// is a missing database; a link anywhere else is not apk's.
		if t != p && t != apkInstalled && t != apkInstalledUsrLib {
			r.blind("%s links to %s, which is not read", p, t)
			r.gap(gapLinked)
		}
		return nil, "", false
	}
	if f.unread != "" { // named by nameUnreadFiles
		return nil, "", false
	}
	return f, t, true
}

// readOSRelease reads etc/os-release, else usr/lib/os-release, as
// os-release(5) orders them.
//
// Every file named os-release is kept, so one its links reach and the image
// does not hold is absent, and the next is read; a link to a file of any
// other name is named, and the release is not read past it.
func (r *inventoryReader) readOSRelease() {
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		t, err := resolveInImage(r.fs.Symlinks, p)
		if err != nil {
			r.blind("%s: %v, not read", p, err)
			return
		}
		f, ok := r.fs.Files[t]
		if !ok && path.Base(t) == "os-release" {
			continue
		}
		if !ok {
			r.blind("%s links to %s, which is not read", p, t)
			return
		}
		if f.unread == "" { // an unread one is named by nameUnreadFiles
			r.inv.OSRelease = parseOSRelease(f.data)
		}
		return
	}
}

// readDatabases reads dpkg's status and status.d stanzas and apk's installed
// database, and names a database whose tree a symbolic link relocates: dpkg
// and apk read through it, but its target is kept by no name.
func (r *inventoryReader) readDatabases() {
	r.nameDatabaseLinks()
	r.readDpkg()
	r.readApk()
}

// databaseRoots is every package database root, read or not, grouped with
// the roots its own tool also reads it at: a link from one root to another of
// its group is a path this attestor keeps by name; to any other, it is not.
var databaseRoots = [][]string{
	{dpkgDir},
	{"lib/apk/db", "usr/lib/apk/db"},
	{"var/lib/rpm", "usr/lib/sysimage/rpm", "usr/share/rpm"},
	{"var/lib/pacman/local"},
}

// nameDatabaseLinks names every database root, read or not, that a link
// moves out of its group: files are kept by the root's own name, so the
// database would be one no name keeps.
func (r *inventoryReader) nameDatabaseLinks() {
	for _, group := range databaseRoots {
		for _, tree := range group {
			if t, err := resolveInImage(r.fs.Symlinks, tree); err != nil {
				r.blind("%s: %v, not read", tree, err)
				r.gap(gapLinked)
			} else if !slices.Contains(group, t) {
				r.blind("%s links to %s, which is not read", tree, t)
				r.gap(gapLinked)
			}
		}
	}
	r.nameLinksInDatabases()
	for _, n := range sortedKeys(r.fs.Files) {
		if r.fs.Files[n].unread != "" && (strings.HasPrefix(n, dpkgDir+"/") || n == apkInstalled || n == apkInstalledUsrLib) {
			r.gap("a package database file is over the read bounds")
		}
	}
}

// nameLinksInDatabases names every link inside a database tree, not
// followed. One where the package list is read (dpkg's status and status.d,
// apk's installed) refuses that list (linkedDB); one elsewhere in dpkg's tree
// (a .list, the diversions) leaves ownership unknown.
func (r *inventoryReader) nameLinksInDatabases() {
	for _, l := range sortedKeys(r.fs.Symlinks) {
		for _, tree := range []string{dpkgDir, "lib/apk/db", "usr/lib/apk/db"} {
			if !strings.HasPrefix(l, tree+"/") {
				continue
			}
			r.blind("%s is a symbolic link inside a package database, not followed", l)
			switch {
			case l == dpkgStatus, l == strings.TrimSuffix(dpkgStatusD, "/"), strings.HasPrefix(l, dpkgStatusD), tree != dpkgDir && l == tree+"/installed":
				r.linkedDB[tree] = true
			case tree == dpkgDir:
				r.gap(gapLinked)
			}
		}
	}
}

const gapLinked = "a package database is linked out of the paths read"

// refuseLinked reports whether a tree the reader would read holds a link, and
// if so names the database as not read.
func (r *inventoryReader) refuseLinked(tool string, trees ...string) bool {
	for _, tree := range trees {
		if r.linkedDB[tree] {
			r.blind("the %s database is not read: %s holds a symbolic link", tool, tree)
			r.gap(gapLinked)
			return true
		}
	}
	return false
}

func (r *inventoryReader) readDpkg() {
	if r.refuseLinked("dpkg", dpkgDir) {
		return
	}
	for _, n := range sortedKeys(r.fs.Files) {
		// status.d holds a stanza file per package and, in distroless
		// images, a <pkg>.md5sums checksum list beside it, told apart by content.
		if n != dpkgStatus && (!strings.HasPrefix(n, dpkgStatusD) || isMD5Sums(r.fs.Files[n].data)) {
			continue
		}
		f := r.fs.Files[n]
		if f.unread != "" { // named by nameUnreadFiles
			continue
		}
		r.distroDB = true
		pkgs, invalid := parseDpkgStatus(f.data, n, maxImagePackages-len(r.inv.Packages))
		r.inv.Packages = append(r.inv.Packages, pkgs...)
		if invalid > 0 {
			r.blind("%s: %d installed or unparsable stanza(s) without a package name and version", n, invalid)
		}
	}
}

// readApk reads lib/apk/db/installed through the image's links, or
// usr/lib/apk/db/installed when only that one is there.
func (r *inventoryReader) readApk() {
	db := apkInstalled
	// Only an absent lib/apk/db/installed that no link relocates falls back:
	// a link to elsewhere is named by file, never answered by another file.
	if t, err := resolveInImage(r.fs.Symlinks, db); err == nil && t == db && r.fs.Files[db] == nil && r.fs.Files[apkInstalledUsrLib] != nil {
		db = apkInstalledUsrLib
	}
	// The tree named and the tree it resolves to are the ones read: a link
	// in either is refused, one in the other apk tree is not this database.
	if r.refuseLinked("apk", parentPath(db)) {
		return
	}
	f, n, ok := r.file(db)
	if ok && r.refuseLinked("apk", parentPath(n)) {
		return
	}
	if ok && n != apkInstalled && n != apkInstalledUsrLib {
		// Read only at apk's own paths: a link to any other kept file is not
		// apk's database, whatever it holds.
		r.blind("%s links to %s, which is not read", db, n)
		r.gap(gapLinked)
		return
	}
	if ok {
		r.distroDB = true
		pkgs, files, invalid, truncated := parseApkInstalled(f.data, n, maxImagePackages-len(r.inv.Packages))
		r.inv.Packages = append(r.inv.Packages, pkgs...)
		r.own(files)
		if truncated {
			r.gap("the apk file lists are over the bound")
		}
		if invalid > 0 {
			r.blind("%s: %d record(s) without a package name and version; the files they list are not owned", n, invalid)
		}
	}
}

// own records files a package database lists as owned, each with its
// directories resolved through the image's links (bin -> usr/bin), as the
// tarball holds it. The last component is never followed: a listed path
// that is a link owns the link, not a file it points at. A path is taken
// byte for byte: "usr/bin/tool " is not usr/bin/tool.
func (r *inventoryReader) own(files []string) {
	for _, f := range files {
		if f != "" {
			r.owned[r.ownedKey(f)] = true
		}
	}
}

func (r *inventoryReader) ownedKey(f string) string {
	f = strings.TrimPrefix(path.Clean("/"+f), "/")
	if dir := parentPath(f); dir != "" {
		if t, err := resolveInImage(r.fs.Symlinks, dir); err == nil {
			f = path.Join(t, path.Base(f))
		}
	}
	return f
}

// applyDiversions reads dpkg-divert's record (var/lib/dpkg/diversions:
// original, diverted-to and diverting package, a line each). Which file sits
// at either path depends on the diverting package and on whether the file
// was renamed (--no-rename leaves it), which the record does not say, so both
// paths of every diversion are named with their owner unknown. Diversions
// that cannot be read or parsed leave all ownership unknown.
func (r *inventoryReader) applyDiversions() {
	f, ok := r.fs.Files[dpkgDiversions]
	if _, linked := r.fs.Symlinks[dpkgDiversions]; linked || (ok && f.unread != "") {
		r.gap("the dpkg diversions could not be read")
		return
	}
	if !ok || len(f.data) == 0 {
		return
	}
	lines := strings.Split(strings.TrimSuffix(string(f.data), "\n"), "\n")
	if len(lines)%3 != 0 {
		r.gap("the dpkg diversions could not be parsed")
		return
	}
	for i := 0; i < len(lines); i += 3 {
		r.diverted[r.ownedKey(lines[i])] = true
		r.diverted[r.ownedKey(lines[i+1])] = true
	}
}

// ownDpkgFiles owns the files var/lib/dpkg/info/<pkg>[:arch].list names for
// each package the status database lists as installed. A .list a removed
// package left behind owns nothing.
func (r *inventoryReader) ownDpkgFiles() {
	installed := map[string]bool{}
	for _, p := range r.inv.Packages {
		if p.Type == "deb" {
			installed[p.Name] = true
			installed[p.Name+":"+p.Arch] = true
		}
	}
	for _, n := range sortedKeys(r.fs.Files) {
		if f := r.fs.Files[n]; f.unread == "" {
			if pkg, paths, ok := packageFileList(n, f.data); ok && installed[pkg] {
				r.own(paths)
			}
		}
	}
}

// packageFileList is the package a dpkg file list at n belongs to and the
// paths it lists: info/<pkg>[:arch].list, one path a line, or distroless's
// status.d/<pkg>.md5sums, "<md5>  <path>" a line.
func packageFileList(n string, data []byte) (pkg string, paths []string, ok bool) {
	if p, isInfo := strings.CutPrefix(n, dpkgInfo); isInfo {
		if pkg, ok = strings.CutSuffix(p, ".list"); ok {
			return pkg, strings.Split(string(data), "\n"), true
		}
		return "", nil, false
	}
	p, isStatusD := strings.CutPrefix(n, dpkgStatusD)
	if pkg, ok = strings.CutSuffix(p, ".md5sums"); !isStatusD || !ok || !isMD5Sums(data) {
		return "", nil, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if _, f, found := strings.Cut(line, "  "); found {
			paths = append(paths, f)
		}
	}
	return pkg, paths, true
}

// isMD5Sums: data is a dpkg checksum list, every line "<32 hex>  <path>",
// told apart from a status stanza by content, not by name (a package may be
// named x.md5sums).
func isMD5Sums(data []byte) bool {
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	for _, line := range lines {
		sum, _, found := strings.Cut(line, "  ")
		if _, err := hex.DecodeString(sum); !found || len(sum) != 32 || err != nil {
			return false
		}
	}
	return len(data) > 0
}

// readExecutables reads the Go build info of every ELF or Mach-O file and
// names each other one no package database owns: a COPYed binary is what a
// package database cannot speak for.
//
// A file that carries the Go build info marker but whose build info does not
// decode is named whether or not a package owns it: its modules are unknown.
//
// A Go executable built without modules (GOPATH mode) records no module
// graph, so its dependencies are named as unknown. When ownership was read
// only in part (ownershipGap), no executable is called unowned: its owner is
// named unknown, with the reason.
//
// A universal (fat) Mach-O holds one binary per architecture, each with its
// own build info; it shares its magic with Java class files, and is named as
// not read rather than inventoried from its first slice.
func (r *inventoryReader) readExecutables() {
	if len(r.inv.Packages) > maxImagePackages {
		r.gap("the package databases are over the bound")
	}
	var unowned, undecoded, noModules, diverted, fat []string
	for _, n := range sortedKeys(r.fs.Files) {
		f := r.fs.Files[n]
		if f.unread != "" {
			continue
		}
		if executableKind(f.data) == kindFatOrClass {
			fat = append(fat, n)
			continue
		}
		if !isBinary(f.data) {
			continue
		}
		bi, err := buildinfo.Read(bytes.NewReader(f.data))
		switch {
		case err == nil:
			noModules = r.addGoPackage(bi, n, noModules)
		case bytes.Contains(f.data, goBuildInfoMagic):
			undecoded = append(undecoded, n)
		case r.diverted[n]:
			diverted = append(diverted, n)
		case r.ownershipGap != "" || !r.owned[n]:
			// With ownership read in part, a listed owner is no more
			// certain than a missing one.
			unowned = append(unowned, n)
		}
	}
	r.nameList("universal Mach-O binaries or Java class files not read", fat)
	if r.ownershipGap != "" {
		r.nameList("ELF or Mach-O file(s) with no Go build info whose package owner is unknown ("+r.ownershipGap+")", unowned)
	} else {
		r.nameList("ELF or Mach-O file(s) with no Go build info that no dpkg or apk file list owns", unowned)
	}
	r.nameList("Go executable(s) whose build info could not be read", undecoded)
	r.nameList("ELF or Mach-O file(s) with no Go build info whose owner a dpkg diversion leaves unknown", diverted)
	r.nameList("Go executable(s) built without module information, so their dependencies are unknown", noModules)
}

// addGoPackage lists the Go executable at n, unless the image is already over
// the package bound (the list is dropped then), and adds n to noModules when
// its build info has no module graph.
func (r *inventoryReader) addGoPackage(bi *debug.BuildInfo, n string, noModules []string) []string {
	if len(r.inv.Packages) <= maxImagePackages {
		r.inv.Packages = append(r.inv.Packages, goPackage(bi, n))
	}
	if !hasModuleGraph(bi) {
		noModules = append(noModules, n)
	}
	return noModules
}

// goBuildInfoMagic opens the build info the Go linker writes into every
// executable (debug/buildinfo reads from it).
var goBuildInfoMagic = []byte("\xff Go buildinf:")

// hasModuleGraph: the build info names a main module, so its dependency list
// is the module graph, or it lists dependencies at all (go build main.go names
// no main module); a GOPATH-mode build has neither.
func hasModuleGraph(bi *debug.BuildInfo) bool { return bi.Main.Path != "" || len(bi.Deps) > 0 }

// goPackage is one Go executable at n: its main module (the module and
// version `go install module/cmd@version` records, "(devel)" for a local
// build) as Name and Version, and every dependency module.
func goPackage(bi *debug.BuildInfo, n string) ImagePackage {
	p := ImagePackage{Type: "go", Path: n, GoVersion: bi.GoVersion, Name: bi.Main.Path, Version: bi.Main.Version}
	if bi.Main.Replace != nil {
		p.MainReplace = &GoModule{Path: bi.Main.Replace.Path, Version: bi.Main.Replace.Version}
	}
	for _, d := range bi.Deps {
		m := GoModule{Path: d.Path, Version: d.Version}
		if d.Replace != nil {
			m.Replace = &GoModule{Path: d.Replace.Path, Version: d.Replace.Version}
		}
		p.Deps = append(p.Deps, m)
	}
	for _, kv := range bi.Settings {
		if kv.Key == "CGO_ENABLED" {
			p.CGO = kv.Value
		}
	}
	return p
}

// nameList is one blind spot naming paths, at most maxNamed of them.
func (r *inventoryReader) nameList(what string, paths []string) {
	if len(paths) == 0 {
		return
	}
	s := fmt.Sprintf("%d %s: %s", len(paths), what, strings.Join(paths[:min(len(paths), maxNamed)], ", "))
	if len(paths) > maxNamed {
		s += ", ..."
	}
	r.inv.BlindSpots = append(r.inv.BlindSpots, s)
}

// nameUnreadFiles names every kept file that was over the read bounds.
func (r *inventoryReader) nameUnreadFiles() {
	var unread []string
	for _, n := range sortedKeys(r.fs.Files) {
		if u := r.fs.Files[n].unread; u != "" {
			unread = append(unread, u)
		}
	}
	r.nameList("file(s) not read", unread)
}

// nameUnread names every database this attestor does not read.
func (r *inventoryReader) nameUnread() {
	seen := map[string]bool{}
	for _, n := range sortedKeys(r.fs.Files) {
		r.nameDatabase(seen, unreadDatabase(n))
	}
	// A linked database shows one too: what it holds lies at a path kept by
	// no name.
	for _, l := range sortedKeys(r.fs.Symlinks) {
		r.nameDatabase(seen, unreadDatabase(l+"/"))
	}
}

func (r *inventoryReader) nameDatabase(seen map[string]bool, db string) {
	if db != "" && !seen[db] {
		seen[db] = true
		r.blind("%s: package database not read", db)
	}
}

// readLanguagePackages reads every installed Python and npm package from its
// metadata, kept and read by its own path (languagePackage). Metadata without
// a name and a version is named, never dropped. Then it names every link that
// stands for packages whose target is not kept by its own path.
func (r *inventoryReader) readLanguagePackages() {
	incomplete := map[string][]string{}
	for _, n := range sortedKeys(r.fs.Files) {
		eco, f := languagePackage(n), r.fs.Files[n]
		if eco == ecoNPM {
			r.npmFiles = append(r.npmFiles, n) // sorted, as the keys are
		}
		if eco == "" || f.unread != "" { // an unread one is named by nameUnreadFiles
			continue
		}
		var name, version string
		if eco == ecoNPM {
			name, version = parsePackageJSON(f.data)
		} else {
			name, version = parsePyPIMetadata(f.data)
		}
		if name == "" || version == "" {
			incomplete[eco] = append(incomplete[eco], n)
			continue
		}
		if len(r.inv.Packages) <= maxImagePackages {
			r.inv.Packages = append(r.inv.Packages, ImagePackage{Type: eco, Name: name, Version: version, DB: n})
		}
	}
	for _, eco := range []string{ecoNPM, ecoPyPI} {
		r.nameList(eco+" package manifest(s) without a package name and version", incomplete[eco])
	}
	r.nameLinkedLanguagePackages()
}

// nameLinkedLanguagePackages names every symbolic link standing for installed
// packages (languageRoles) whose target, every link on its way followed, does
// not play every one of its roles at its own path. Metadata is kept by its own path,
// so behind such a link it lies at a path no name keeps: a workspace package
// npm links to ../packages/<name>, a node_modules tree linked to /opt/deps.
// A target of the same role, as pnpm's node_modules/<name> ->
// .pnpm/<name>@<v>/node_modules/<name>, is read at that path already.
func (r *inventoryReader) nameLinkedLanguagePackages() {
	links := sortedKeys(r.fs.Symlinks)
	// An npm package or package.json link is judged by a file alone, so one
	// that is read is evidence for the tree it sits in; a tree link never is,
	// so no cycle of links can vouch for itself.
	for _, l := range links {
		if roles := languageRoles(l); roles&(roleNPMPackage|roleNPMMetadata) != 0 && roles&treeRoles == 0 && r.judgeLink(l, roles) == "" {
			r.npmLinks = append(r.npmLinks, l)
		}
	}
	var unread []string
	for _, l := range links {
		if why := r.judgeLink(l, languageRoles(l)); why != "" {
			unread = append(unread, why)
		}
	}
	r.nameList("symbolic link(s) standing for installed packages whose target is not read", unread)
}

// judgeLink is "" when the link l, of roles, hides no package (no role, or
// a target read at its own path), else the link and why it is named.
func (r *inventoryReader) judgeLink(l string, roles languageRole) string {
	if roles == 0 {
		return ""
	}
	t, err := resolveInImage(r.fs.Symlinks, l)
	switch {
	case err != nil:
		return fmt.Sprintf("%s (%v)", l, err)
	case languageRoles(t)&roles != roles, !r.holdsMetadata(t, roles):
		return l + " -> " + t
	}
	return ""
}

// holdsMetadata: the target t of a link with roles holds the metadata those
// roles are read from, so the package behind the link is read at t. A link
// to a metadata file needs that file; one to a package or dist-info
// directory needs its package.json or METADATA (a node_modules/<x>.dist-info
// target, both, needs both), each of its own ecosystem; one to a
// node_modules tree or @scope directory needs an npm package below it: a
// package.json read by its own path, or a read npm package link (pnpm's
// packages are links into its store). A tree link below it, or a link of no
// such role (npm's .bin), shows no package. A dangling link of the right
// role (a multi-stage COPY that kept the link and not its target) reads
// nothing and is named.
func (r *inventoryReader) holdsMetadata(t string, roles languageRole) bool {
	// has: the metadata file at p, its links followed, is one of eco read by
	// its own path.
	has := func(p, eco string) bool {
		rp, err := resolveInImage(r.fs.Symlinks, p)
		if err != nil || languagePackage(rp) != eco {
			return false
		}
		_, ok := r.fs.Files[rp]
		return ok
	}
	switch {
	case roles&rolePyPIMetadata != 0 && !has(t, ecoPyPI),
		roles&roleNPMMetadata != 0 && !has(t, ecoNPM),
		roles&roleNPMPackage != 0 && !has(t+"/package.json", ecoNPM),
		roles&roleDistInfo != 0 && !has(t+"/METADATA", ecoPyPI):
		return false
	case roles&treeRoles != 0:
		return hasUnder(r.npmFiles, t) || hasUnder(r.npmLinks, t)
	}
	return true
}

// hasUnder: the sorted paths hold one below the directory dir.
func hasUnder(sorted []string, dir string) bool {
	i, _ := slices.BinarySearch(sorted, dir+"/")
	return i < len(sorted) && strings.HasPrefix(sorted[i], dir+"/")
}

// languageRole is one thing a path can be among installed language packages.
type languageRole uint8

const (
	rolePyPIMetadata languageRole = 1 << iota // a Python package's METADATA
	roleNPMMetadata                           // an npm package's package.json
	roleDistInfo                              // a *.dist-info directory
	roleNodeModules                           // a node_modules tree
	roleScope                                 // an npm @scope directory in one
	roleNPMPackage                            // an npm package directory in one

	treeRoles = roleNodeModules | roleScope
)

// languageRoles is every role the path p plays, each tested on its own: a
// node_modules/<x>.dist-info directory is both a dist-info directory and an
// npm package directory, and a link to it must keep both.
func languageRoles(p string) languageRole {
	base := path.Base(p)
	var roles languageRole
	switch languagePackage(p) {
	case ecoPyPI:
		roles |= rolePyPIMetadata
	case ecoNPM:
		roles |= roleNPMMetadata
	}
	if strings.HasSuffix(base, ".dist-info") {
		roles |= roleDistInfo
	}
	if base == nodeModules {
		roles |= roleNodeModules
	}
	if strings.HasPrefix(base, "@") && path.Base(path.Dir(p)) == nodeModules {
		// A scope is judged as a tree: its packages are judged on their own.
		roles |= roleScope
	} else if languagePackage(p+"/package.json") == ecoNPM {
		roles |= roleNPMPackage
	}
	return roles
}

// parsePyPIMetadata is the Name and Version of a Python core metadata file:
// RFC 822 style headers, which end at the first blank line or the first line
// that is no header (the description body after it is not read). Field names are case-insensitive; a
// continuation line (leading space or tab) folds onto the field above it.
func parsePyPIMetadata(b []byte) (name, version string) {
	// field collects the parts of the header being read, its continuation
	// lines unfolded onto it (RFC 822 3.1.1), joined once at the end; the
	// first Name and the first Version are kept.
	var nameParts, versionParts []string
	var field *[]string
	gotName, gotVersion := false, false
	for rest := string(b); rest != ""; {
		var line string
		line, rest, _ = strings.Cut(rest, "\n")
		if line = strings.TrimSuffix(line, "\r"); line == "" {
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if field != nil {
				*field = append(*field, line)
			}
			continue
		}
		field = nil
		k, v, ok := strings.Cut(line, ":")
		switch {
		case !ok:
			// A line that is no header starts the body, as Python's email
			// parser reads it: no header after it is the package's.
			return unfold(nameParts), unfold(versionParts)
		case strings.EqualFold(k, "Name") && !gotName:
			nameParts, field, gotName = []string{v}, &nameParts, true
		case strings.EqualFold(k, "Version") && !gotVersion:
			versionParts, field, gotVersion = []string{v}, &versionParts, true
		}
	}
	return unfold(nameParts), unfold(versionParts)
}

// unfold is a folded header's parts as one value: each part trimmed, the
// non-empty ones joined by a space.
func unfold(parts []string) string {
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, " ")
}

// parsePackageJSON is the name and version of an installed package.json, read
// as npm reads them: past one leading UTF-8 byte order mark, by exact key,
// the last of a repeated key winning. (A Go struct field would also take
// "Version" or "NAME", which npm ignores.) A file that is not a JSON object
// with string name and version gives "".
func parsePackageJSON(b []byte) (name, version string) {
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil || json.Unmarshal(m["name"], &name) != nil || json.Unmarshal(m["version"], &version) != nil {
		return "", ""
	}
	return name, version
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
// It stops once it holds more than room packages, which the caller refuses.
func parseDpkgStatus(b []byte, db string, room int) (out []ImagePackage, invalid int) {
	statusRequired := !strings.HasPrefix(db, dpkgStatusD)
	for rest := strings.ReplaceAll(string(b), "\r\n", "\n"); rest != "" && len(out) <= room; {
		var stanza string
		stanza, rest, _ = strings.Cut(rest, "\n\n")
		fields := stanzaFields(stanza)
		if len(fields) == 0 {
			// A stanza with no field (a truncated last line) may have been a
			// package; it is counted, never dropped.
			if strings.TrimSpace(stanza) != "" {
				invalid++
			}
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
// o: origin (the source package), A: architecture, and the files each owns
// (F: directory, R: file), one blank-line-separated record per package. A
// record without a name and version owns nothing. It stops once it holds more
// than room packages, which the caller refuses. The file paths it expands
// (each F: directory joined to each R: name) are bounded by
// maxOwnedPathBytes; past it truncated is set and no more are kept.
func parseApkInstalled(b []byte, db string, room int) (out []ImagePackage, files []string, invalid int, truncated bool) {
	budget := maxOwnedPathBytes
	for rest := strings.ReplaceAll(string(b), "\r\n", "\n"); rest != "" && len(out) <= room; {
		var rec string
		rec, rest, _ = strings.Cut(rest, "\n\n")
		p, recFiles, fields := apkRecord(rec, db, &budget)
		truncated = truncated || budget < 0
		if fields == 0 {
			if strings.TrimSpace(rec) != "" {
				invalid++
			}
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
		files = append(files, recFiles...)
	}
	return out, files, invalid, truncated
}

// maxOwnedPathBytes bounds the file paths an apk database expands to; a var
// so a test can lower it.
var maxOwnedPathBytes = 256 << 20

// apkRecord reads one apk record's fields, the files it lists, and how many
// key:value lines it has. Each path it keeps is charged to budget; once that
// is spent it keeps none and leaves budget negative.
func apkRecord(rec, db string, budget *int) (p ImagePackage, files []string, fields int) {
	p = ImagePackage{Type: "apk", DB: db}
	dir := ""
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
		case "F":
			dir = v
		case "R":
			if *budget -= len(dir) + len(v) + 1; *budget >= 0 {
				files = append(files, path.Join(dir, v))
			}
		}
	}
	return p, files, fields
}
