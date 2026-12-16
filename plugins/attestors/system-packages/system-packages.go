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

package systempackages

import (
	"bufio"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/invopop/jsonschema"
)

const (
	Name = "system-packages"
	// TypeV01 is the list and its database digest, read once before the command.
	TypeV01 = "https://aflock.ai/attestations/system-packages/v0.1"
	// Type (v0.2) is v0.1 plus the database file's identity (stat), the mount table the attestor ran under, and a
	// second read of the database after the command (postCommand), so a consumer can tell that the database the
	// list came from was not changed while the build ran (#25882, docs/design/planned/installed-version-binding.md).
	Type    = "https://aflock.ai/attestations/system-packages/v0.2"
	RunType = attestation.PreMaterialRunType
)

// The post-command read is Finalize, which the attestation context runs after every stage, the command included.
var _ attestation.Finalizer = &Attestor{}

// init registers both versions, so a stored v0.1 envelope still decodes into this attestor.
func init() {
	attestation.RegisterAttestationWithTypes(Name, []string{TypeV01, Type}, RunType, func() attestation.Attestor {
		return NewSystemPackagesAttestor()
	})
}

type Attestor struct {
	OS           string    `json:"os"`
	Distribution string    `json:"distribution"`
	Version      string    `json:"version"`
	Packages     []Package `json:"packages"`
	// Digest names the package set: the sha256 of the JSON of OS, Distribution, Version and Packages alone. It
	// covers none of Database, Mounts, MountNamespace or PostCommand (all omitempty, so absent from those bytes), and
	// so is the same for one package set on any host and at any time; the signature binds the rest.
	Digest cryptoutil.DigestSet `json:"digest"`
	// Database is the package database the list was read from, as its path and digest. It is recorded only when
	// the list parsed from exactly those bytes equals the package manager's answer, so the digest supports every
	// version listed. A consumer binds the list to a traced build by requiring the build to have read those bytes.
	// Absent when the backend cannot parse its database (rpm) or the two lists differ.
	Database *Database `json:"database,omitempty"`
	// Mounts is the mount table the attestor's process saw before the command, and MountNamespace its mount
	// namespace (/proc/self/ns/mnt). Absent when /proc/self/mountinfo could not be read whole.
	Mounts         []Mount `json:"mounts,omitempty"`
	MountNamespace string  `json:"mountNamespace,omitempty"`
	// PostCommand is the second read, made after the command ran. Absent when the attestor ran outside a context
	// that finalizes it.
	PostCommand *PostCommand `json:"postCommand,omitempty"`
	backend     Backend
	dbRoot      string // prefix for DatabasePaths (tests); "" is the real root
	procRoot    string // where proc is mounted (tests); "" is /proc
}

// Database names the file a package list was read from.
type Database struct {
	Path   string               `json:"path"`
	Digest cryptoutil.DigestSet `json:"digest"`
	// Stat is the identity of the file the digest is of, taken from the open handle around the read. Absent off
	// Linux.
	Stat *FileStat `json:"stat,omitempty"`
}

// FileStat identifies a file beyond its bytes. Equal digests at two reads do not exclude a write and a rollback
// between them; a different inode or ctime shows one (ctime cannot be set from userspace).
type FileStat struct {
	Device  uint64 `json:"device"`
	Inode   uint64 `json:"inode"`
	Size    int64  `json:"size"`
	MtimeNs int64  `json:"mtimeNs"`
	CtimeNs int64  `json:"ctimeNs"`
}

// PostCommand is what the attestor read again after the command: the database at the pre-command record's path
// (absent when there was no pre-command database, or the file could not be read steadily) and the mount table.
type PostCommand struct {
	Database       *Database `json:"database,omitempty"`
	Mounts         []Mount   `json:"mounts,omitempty"`
	MountNamespace string    `json:"mountNamespace,omitempty"`
}

type Package struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type Backend interface {
	DetermineOSInfo() (string, string, string, error)
	GatherPackages() ([]Package, error)
	SetExecCommand(cmd func(name string, arg ...string) *exec.Cmd)
	// DatabasePaths: where this package manager keeps a database the attestor can parse, most specific first.
	DatabasePaths() []string
	// UseDatabase pins the query to the database file at path (its directory is the admin dir).
	UseDatabase(path string)
	// ParseDatabase lists the installed packages the database bytes record; an error when it could not read them all.
	ParseDatabase(b []byte) ([]Package, error)
}

func NewSystemPackagesAttestor() *Attestor {
	return newSystemPackagesAttestorWithPath("/etc/os-release")
}

// newSystemPackagesAttestorWithPath is the internal constructor used by
// NewSystemPackagesAttestor and exposed to tests so they can supply a
// fixture os-release file rather than the host's /etc/os-release.
func newSystemPackagesAttestorWithPath(osReleaseFile string) *Attestor {
	fields, err := readOSRelease(osReleaseFile)
	if err == nil && isRPMDistribution(fields["ID"], fields["ID_LIKE"]) {
		return &Attestor{
			backend: NewRPMBackend(osReleaseFile),
		}
	}
	// Debian, Ubuntu, an unrecognized distribution, and an unreadable
	// os-release all use the Debian backend.
	return &Attestor{
		backend: NewDebianBackend(osReleaseFile),
	}
}

// rpmDistributionIDs are the os-release ID values of RPM-based distributions
// as each vendor ships them in /etc/os-release (os-release(5)): fedora, rhel,
// centos, rocky, almalinux (AlmaLinux), ol (Oracle Linux), amzn (Amazon Linux),
// sles (SLES), sles_sap (SLES for SAP 12 GA to SP2, which carries no ID_LIKE),
// opensuse-leap, opensuse-tumbleweed, and opensuse (openSUSE before Leap 15).
// suse is the family name SLES and openSUSE declare in ID_LIKE. "amazon" is
// kept for os-release files written under that name.
var rpmDistributionIDs = map[string]bool{
	"fedora": true, "rhel": true, "centos": true, "rocky": true,
	"almalinux": true, "ol": true, "amzn": true, "amazon": true,
	"sles": true, "sles_sap": true, "suse": true,
	"opensuse": true, "opensuse-leap": true, "opensuse-tumbleweed": true,
}

// isRPMDistribution reports whether ID, or any family ID_LIKE names, is an
// RPM-based distribution. ID_LIKE is how a derivative names what it is built
// on ("rhel centos fedora"), so a rebuild missing from rpmDistributionIDs is
// still recognized by its family.
func isRPMDistribution(id, idLike string) bool {
	if rpmDistributionIDs[id] {
		return true
	}
	for _, family := range strings.Fields(idLike) {
		if rpmDistributionIDs[family] {
			return true
		}
	}
	return false
}

// readOSRelease parses the KEY=value lines of an os-release file, unquoting
// each value.
func readOSRelease(osReleaseFile string) (map[string]string, error) {
	file, _, err := openRegular(osReleaseFile)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	fields := map[string]string{}
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), "=", 2)
		if len(parts) != 2 {
			continue
		}
		fields[strings.TrimSpace(parts[0])] = strings.Trim(strings.TrimSpace(parts[1]), "\"")
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return fields, nil
}

func determineDistribution(osReleaseFile string) (string, string, string, error) {
	fields, err := readOSRelease(osReleaseFile)
	if err != nil {
		return "", "", "", err
	}
	return "linux", fields["ID"], fields["VERSION_ID"], nil
}

// Attest implements attestation.Attestor.
func (a *Attestor) Attest(ctx *attestation.AttestationContext) error {
	os, dist, version, err := a.backend.DetermineOSInfo()
	if err != nil {
		return err
	}
	a.OS = os
	a.Distribution = dist
	a.Version = version

	a.Database = nil
	a.PostCommand = nil
	a.Mounts, a.MountNamespace = readMounts(a.proc())
	dbPath, dbBytes, dbStat := a.readDatabase()
	if dbPath != "" {
		a.backend.UseDatabase(filepath.Join(a.dbRoot, dbPath))
	}
	packages, err := a.backend.GatherPackages()
	if err != nil {
		return err
	}
	a.Packages = packages
	// Bind the list to bytes only when those bytes alone yield it: a database that changed (and maybe changed back)
	// during the query, or a dpkg journal not yet folded into the status file, makes the two differ.
	// The file is stat'ed again after the query: the query read the bytes that were hashed only if the path still
	// names the same inode with the same change time.
	if parsed, perr := a.backend.ParseDatabase(dbBytes); dbPath != "" && perr == nil && samePackages(parsed, packages) &&
		a.statUnchanged(dbPath, dbStat) {
		a.Database = databaseRecord(dbPath, dbBytes, dbStat)
	}

	// The package-set digest (see Digest): Finalize adds PostCommand after it and leaves it as it is.
	requiredDigestValues := []cryptoutil.DigestValue{
		{Hash: crypto.SHA256},
	}

	digestableAttestor := &Attestor{
		OS:           a.OS,
		Distribution: a.Distribution,
		Version:      a.Version,
		Packages:     a.Packages,
	}

	content, err := json.Marshal(digestableAttestor)
	if err != nil {
		return err
	}

	digest, err := cryptoutil.CalculateDigestSetFromBytes(content, requiredDigestValues)
	if err != nil {
		return err
	}

	a.Digest = digest

	return nil
}

// Finalize makes the post-command read: the database at the path the pre-command record bound, hashed and stat'ed
// again, and the mount table. It never fails the attestor; what it cannot read is absent, and a consumer reads an
// absent post-command database as writes it could not rule out.
func (a *Attestor) Finalize(*attestation.AttestationContext) error {
	post := &PostCommand{}
	post.Mounts, post.MountNamespace = readMounts(a.proc())
	if a.Database != nil {
		if b, st, ok := readSteady(filepath.Join(a.dbRoot, a.Database.Path)); ok {
			post.Database = databaseRecord(a.Database.Path, b, st)
		}
	}
	a.PostCommand = post
	return nil
}

func (a *Attestor) proc() string {
	if a.procRoot != "" {
		return a.procRoot
	}
	return "/proc"
}

// databaseRecord is the path, sha256 and identity of bytes read from the database, or nil if they cannot be hashed.
func databaseRecord(path string, b []byte, st *FileStat) *Database {
	ds, err := cryptoutil.CalculateDigestSetFromBytes(b, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
	if err != nil {
		return nil
	}
	return &Database{Path: path, Digest: ds, Stat: st}
}

// readDatabase reads the first of the backend's DatabasePaths that is a regular file, once. The path stat only picks
// the candidate; readSteady checks the type again on the handle it reads.
func (a *Attestor) readDatabase() (string, []byte, *FileStat) {
	for _, p := range a.backend.DatabasePaths() {
		full := filepath.Join(a.dbRoot, p)
		fi, err := os.Stat(full)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		b, st, ok := readSteady(full)
		if !ok {
			return "", nil, nil
		}
		return p, b, st
	}
	return "", nil, nil
}

// openRegular opens path without blocking and returns the handle and its stat only when the handle names a regular
// file. The type is checked on the opened handle, never the path, so a build that swaps in a FIFO, device or
// directory between a path check and the open gets a refusal instead of a read that waits for a writer (#25892).
func openRegular(path string) (*os.File, os.FileInfo, error) {
	f, err := openNonblocking(path)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file (%s)", path, fi.Mode().Type())
	}
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return f, fi, nil
}

// readSteady reads a regular file through one handle and returns its identity, but only when the handle's stat is
// the same before and after the read: a file written during the read yields torn bytes that no stat describes.
func readSteady(path string) ([]byte, *FileStat, bool) {
	f, before, err := openRegular(path)
	if err != nil {
		return nil, nil, false
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, false
	}
	after, err := f.Stat()
	if err != nil {
		return nil, nil, false
	}
	st := fileStat(before)
	if !sameStat(st, fileStat(after)) {
		return nil, nil, false
	}
	return b, st, true
}

// statUnchanged: the path still names the file read with identity st (always true off Linux, where st is nil).
func (a *Attestor) statUnchanged(path string, st *FileStat) bool {
	fi, err := os.Stat(filepath.Join(a.dbRoot, path))
	if err != nil {
		return false
	}
	return sameStat(st, fileStat(fi))
}

func sameStat(a, b *FileStat) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// samePackages: the two lists hold the same (name, version) pairs, as multisets.
func samePackages(a, b []Package) bool {
	if len(a) != len(b) {
		return false
	}
	key := func(ps []Package) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = p.Name + "\x00" + p.Version
		}
		sort.Strings(out)
		return out
	}
	return slices.Equal(key(a), key(b))
}

// Name implements attestation.Attestor.
func (a *Attestor) Name() string {
	return Name
}

// RunType implements attestation.Attestor.
func (a *Attestor) RunType() attestation.RunType {
	return RunType
}

// Schema implements attestation.Attestor.
func (a *Attestor) Schema() *jsonschema.Schema {
	return jsonschema.Reflect(a)
}

// Type implements attestation.Attestor.
func (a *Attestor) Type() string {
	return Type
}
