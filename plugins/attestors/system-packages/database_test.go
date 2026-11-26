// jade:ring local

// Copyright 2026 The Witness Contributors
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
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

// printing returns an execCommand stand-in whose every command prints out.
func printing(out string) func(string, ...string) *exec.Cmd {
	return func(string, ...string) *exec.Cmd { return exec.Command("printf", "%s", out) }
}

func debianAttestor(t *testing.T, status string) (*Attestor, string) {
	t.Helper()
	dir := t.TempDir()
	osr := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(osr, []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644))
	root := filepath.Join(dir, "root")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "var/lib/dpkg"), 0o755))
	statusPath := filepath.Join(root, "var/lib/dpkg/status")
	if status != "" {
		require.NoError(t, os.WriteFile(statusPath, []byte(status), 0o644))
	}
	a := newSystemPackagesAttestorWithPath(osr)
	a.dbRoot = root
	return a, statusPath
}

// dpkg-query -W lists every package the database knows, including ones removed with their config files kept
// ("rc") and half-installed ones. The status character (the second) says installed; the first is only the wanted
// state, so a held package ("hi") is installed too.
func TestDebianListsInstalledPackagesOnly(t *testing.T) {
	b := &DebianBackend{execCommand: printing("ii \tdash\t0.5.12-2\nrc \told-lib\t1.0-1\niU \thalf\t2.0\nhi \theld\t3.0\niiR\treinst\t4.0\n")}
	ps, err := b.GatherPackages()
	require.NoError(t, err)
	require.Equal(t, []Package{{Name: "dash", Version: "0.5.12-2"}, {Name: "held", Version: "3.0"}, {Name: "reinst", Version: "4.0"}}, ps)
}

// A dpkg-query line past bufio.MaxScanTokenSize used to end the scan silently, so the attestation listed only the
// packages before it as the whole installed set. The list is refused instead, as the rpm backend refuses it.
func TestDebianRefusesAnUnscannableLine(t *testing.T) {
	out := "ii \tdash\t0.5.12-2\nii \tlong\t" + strings.Repeat("9", 70*1024) + "\nii \tafter\t1.0\n"
	b := &DebianBackend{execCommand: printing(out)}
	ps, err := b.GatherPackages()
	require.ErrorIs(t, err, bufio.ErrTooLong, "partial list %v returned as complete", ps)
	require.Nil(t, ps)
}

// The query reads the very database the digest is of: dpkg-query is pinned to that admin directory, so an
// environment override (DPKG_ADMINDIR) cannot point the list at other bytes than the ones hashed.
func TestAttestQueriesTheHashedDatabase(t *testing.T) {
	a, statusPath := debianAttestor(t, "Package: dash\nStatus: install ok installed\nVersion: 0.5.12-2\n")
	t.Setenv("DPKG_ADMINDIR", t.TempDir())
	var args []string
	a.backend.SetExecCommand(func(name string, arg ...string) *exec.Cmd {
		args = append([]string{name}, arg...)
		return exec.Command("printf", "%s", "ii \tdash\t0.5.12-2\n")
	})
	require.NoError(t, a.Attest(nil))
	require.Contains(t, args, "--admindir="+filepath.Dir(statusPath))
	require.NotNil(t, a.Database)
}

// rpm likewise reads the database directory that was hashed.
func TestRPMQueriesTheHashedDatabase(t *testing.T) {
	var args []string
	r := &RPMBackend{execCommand: func(name string, arg ...string) *exec.Cmd {
		args = append([]string{name}, arg...)
		return exec.Command("printf", "%s", "bash\t5.1\n")
	}}
	r.UseDatabase("/root/var/lib/rpm/rpmdb.sqlite")
	_, err := r.GatherPackages()
	require.NoError(t, err)
	require.Contains(t, args, "--dbpath=/root/var/lib/rpm")
}

// The attestation records the path and sha256 of the database the package list was read from, so a consumer can bind
// the list to the bytes a traced build read (vulnhash instver: a fact counts only when the trace read those bytes).
func TestAttestRecordsDatabaseDigest(t *testing.T) {
	const status = "Package: dash\nStatus: install ok installed\nVersion: 0.5.12-2\n"
	a, _ := debianAttestor(t, status)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NotNil(t, a.Database)
	require.Equal(t, "/var/lib/dpkg/status", a.Database.Path)
	sum := sha256.Sum256([]byte(status))
	require.Equal(t, hex.EncodeToString(sum[:]), a.Database.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}])
	require.Equal(t, []Package{{Name: "dash", Version: "0.5.12-2"}}, a.Packages)
}

// The digest is recorded only when the hashed bytes alone yield the list. A database that changed during the query
// (even one changed back afterwards), or a dpkg journal not yet folded into the status file, makes them differ.
func TestAttestOmitsDatabaseThatDisagreesWithTheList(t *testing.T) {
	a, _ := debianAttestor(t, "Package: dash\nStatus: install ok installed\nVersion: 0.5.11-1\n")
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.Database)
	require.Equal(t, []Package{{Name: "dash", Version: "0.5.12-2"}}, a.Packages)
}

// A reused attestor does not carry a previous run's binding over to a new list.
func TestAttestClearsAPreviousDatabase(t *testing.T) {
	a, statusPath := debianAttestor(t, "Package: dash\nStatus: install ok installed\nVersion: 0.5.12-2\n")
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NotNil(t, a.Database)
	require.NoError(t, os.Remove(statusPath))
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.Database)
}

// The status parser keeps installed stanzas only (held ones too) and reads multi-line fields past.
func TestParseDpkgStatus(t *testing.T) {
	status := "Package: a\nStatus: install ok installed\nVersion: 1\nDescription: x\n more\n\n" +
		"Package: b\nStatus: deinstall ok config-files\nVersion: 2\n\n" +
		"Package: c\nStatus: hold ok installed\nVersion: 3\n\n" +
		"Package: d\nStatus: install ok half-configured\nVersion: 4\n"
	ps, err := (&DebianBackend{}).ParseDatabase([]byte(status))
	require.NoError(t, err)
	require.Equal(t, []Package{{Name: "a", Version: "1"}, {Name: "c", Version: "3"}}, ps)
}

// A status file the parser cannot read to the end (a line over the scanner's limit) never binds, even when the part
// it did read equals the query's answer.
func TestAttestOmitsDatabaseItCannotParseWhole(t *testing.T) {
	big := "Package: a\nStatus: install ok installed\nVersion: 1\nDescription: " + strings.Repeat("x", 17*1024*1024) +
		"\n\nPackage: b\nStatus: install ok installed\nVersion: 2\n"
	a, _ := debianAttestor(t, big)
	a.backend.SetExecCommand(printing("ii \ta\t1\n"))
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.Database)
}

// rpm's database is not parsed here, so its list is never bound to a digest.
func TestRPMRecordsNoDatabase(t *testing.T) {
	require.Empty(t, (&RPMBackend{}).DatabasePaths())
}

// A database that changed while the list was read binds to neither version of it: no database is recorded. The
// change is the realistic one, an upgrade rewriting an installed package's Version in place while the list reads
// the new version.
func TestAttestOmitsDatabaseThatChanged(t *testing.T) {
	a, statusPath := debianAttestor(t, "Package: dash\nStatus: install ok installed\nVersion: 0.5.12-2\n")
	a.backend.SetExecCommand(func(string, ...string) *exec.Cmd {
		return exec.Command("sh", "-c", `v=$(sed 's/^Version: .*/Version: 0.5.12-3/' "$1") && printf '%s\n' "$v" > "$1"; printf 'ii \tdash\t0.5.12-3\n'`, "sh", statusPath)
	})
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.Database)
	require.Len(t, a.Packages, 1)
}

// No database file: the list is recorded, unbound.
func TestAttestWithoutDatabaseFile(t *testing.T) {
	a, _ := debianAttestor(t, "")
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.Database)
}
