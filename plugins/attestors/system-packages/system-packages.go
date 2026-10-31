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
	Name    = "system-packages"
	Type    = "https://aflock.ai/attestations/system-packages/v0.1"
	RunType = attestation.PreMaterialRunType
)

func init() {
	attestation.RegisterAttestation(Name, Type, RunType, func() attestation.Attestor {
		return NewSystemPackagesAttestor()
	})
}

type Attestor struct {
	OS           string               `json:"os"`
	Distribution string               `json:"distribution"`
	Version      string               `json:"version"`
	Packages     []Package            `json:"packages"`
	Digest       cryptoutil.DigestSet `json:"digest"`
	// Database is the package database the list was read from, as its path and digest. It is recorded only when
	// the list parsed from exactly those bytes equals the package manager's answer, so the digest supports every
	// version listed. A consumer binds the list to a traced build by requiring the build to have read those bytes.
	// Absent when the backend cannot parse its database (rpm) or the two lists differ.
	Database *Database `json:"database,omitempty"`
	backend  Backend
	dbRoot   string // prefix for DatabasePaths (tests); "" is the real root
}

// Database names the file a package list was read from.
type Database struct {
	Path   string               `json:"path"`
	Digest cryptoutil.DigestSet `json:"digest"`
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
	file, err := os.Open(osReleaseFile) //nolint:gosec // G304: os-release file path is system-determined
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
	dbPath, dbBytes := a.readDatabase()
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
	if parsed, perr := a.backend.ParseDatabase(dbBytes); dbPath != "" && perr == nil && samePackages(parsed, packages) {
		ds, err := cryptoutil.CalculateDigestSetFromBytes(dbBytes, []cryptoutil.DigestValue{{Hash: crypto.SHA256}})
		if err == nil {
			a.Database = &Database{Path: dbPath, Digest: ds}
		}
	}

	// Define required digest algorithms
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

// readDatabase reads the first of the backend's DatabasePaths that is a regular file, once.
func (a *Attestor) readDatabase() (string, []byte) {
	for _, p := range a.backend.DatabasePaths() {
		full := filepath.Join(a.dbRoot, p)
		fi, err := os.Stat(full)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(full) //nolint:gosec // G304: a fixed package database path
		if err != nil {
			return "", nil
		}
		return p, b
	}
	return "", nil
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
