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
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/aflock-ai/rookery/attestation"
	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/invopop/jsonschema"
	"github.com/stretchr/testify/require"
)

const dashStatus = "Package: dash\nStatus: install ok installed\nVersion: 0.5.12-2\n"

func sha(d *Database) string { return d.Digest[cryptoutil.DigestValue{Hash: crypto.SHA256}] }

// boundBeforeAndAfter is the rule the installed-version binding applies to this predicate
// (docs/design/planned/installed-version-binding.md, Decided): the post-command read exists and names the same
// bytes and the same file. It is here so each test states which way the evidence points.
func boundBeforeAndAfter(a *Attestor) bool {
	if a.Database == nil || a.PostCommand == nil || a.PostCommand.Database == nil {
		return false
	}
	pre, post := a.Database, a.PostCommand.Database
	return pre.Path == post.Path && sha(pre) == sha(post) && pre.Stat != nil && sameStat(pre.Stat, post.Stat)
}

func requireLinux(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("file identity (stat) is recorded on Linux only")
	}
}

// An untouched database reads the same before and after the command: same digest, same inode and ctime.
func TestPostCommandReadOfAnUntouchedDatabaseAgrees(t *testing.T) {
	requireLinux(t)
	a, _ := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NotNil(t, a.Database)
	require.NotNil(t, a.Database.Stat)
	require.NoError(t, a.Finalize(nil))
	require.True(t, boundBeforeAndAfter(a), "pre %+v post %+v", a.Database, a.PostCommand.Database)
}

// The command upgrades a package: the post-command digest differs, so the pre-build list no longer describes the
// host the build ended on.
func TestPostCommandReadSeesADatabaseChangedByTheCommand(t *testing.T) {
	a, statusPath := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NotNil(t, a.Database)
	require.NoError(t, os.WriteFile(statusPath, []byte("Package: dash\nStatus: install ok installed\nVersion: 0.5.12-3\n"), 0o644))
	require.NoError(t, a.Finalize(nil))
	require.NotNil(t, a.PostCommand.Database)
	require.NotEqual(t, sha(a.Database), sha(a.PostCommand.Database))
	require.False(t, boundBeforeAndAfter(a))
}

// An update and a rollback between the two reads (dpkg replaces status by rename) leave the same bytes but a
// different file: the digests agree and the stat does not, so the binding is still unavailable.
func TestPostCommandReadSeesAnUpdateAndRollback(t *testing.T) {
	requireLinux(t)
	a, statusPath := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NotNil(t, a.Database)
	// Hold the original open so the filesystem cannot hand its inode number to the replacement within one ctime
	// tick: that coincidence is the guard's stated limit (the doc's Decided), not what this test is about.
	held, err := os.Open(statusPath)
	require.NoError(t, err)
	defer func() { _ = held.Close() }()
	for _, body := range []string{"Package: dash\nStatus: install ok installed\nVersion: 0.5.12-3\n", dashStatus} {
		tmp := statusPath + "-new"
		require.NoError(t, os.WriteFile(tmp, []byte(body), 0o644))
		require.NoError(t, os.Rename(tmp, statusPath))
	}
	require.NoError(t, a.Finalize(nil))
	require.Equal(t, sha(a.Database), sha(a.PostCommand.Database), "the rollback restored the bytes")
	require.False(t, boundBeforeAndAfter(a), "pre %+v post %+v", a.Database.Stat, a.PostCommand.Database.Stat)
}

// A database removed by the command has no post-command read, which a consumer reads as writes it could not rule
// out; there is no post-command database either when there was none before.
func TestPostCommandReadOfAMissingDatabaseIsAbsent(t *testing.T) {
	a, statusPath := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NoError(t, os.Remove(statusPath))
	require.NoError(t, a.Finalize(nil))
	require.NotNil(t, a.PostCommand)
	require.Nil(t, a.PostCommand.Database)
	require.False(t, boundBeforeAndAfter(a))

	b, _ := debianAttestor(t, "")
	b.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, b.Attest(nil))
	require.NoError(t, b.Finalize(nil))
	require.Nil(t, b.PostCommand.Database)
}

// A reused attestor does not carry a previous run's post-command read into a new pre-command record.
func TestAttestClearsAPreviousPostCommand(t *testing.T) {
	a, _ := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NoError(t, a.Finalize(nil))
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.PostCommand)
}

// upgradingCommand stands in for the build command: an execute-stage attestor that rewrites the package database.
type upgradingCommand struct{ statusPath, body string }

func (upgradingCommand) Name() string                 { return "upgrading-command" }
func (upgradingCommand) Type() string                 { return "https://example.test/upgrading-command/v0.1" }
func (upgradingCommand) RunType() attestation.RunType { return attestation.ExecuteRunType }
func (upgradingCommand) Schema() *jsonschema.Schema   { return nil }
func (c upgradingCommand) Attest(*attestation.AttestationContext) error {
	return os.WriteFile(c.statusPath, []byte(c.body), 0o644) //nolint:gosec // G306: test fixture
}

// The attestation context runs Finalize after the command stage, so a collection carries both reads: the
// pre-command record names the database before the command changed it and postCommand names it after (#25892). A
// read moved before the command would record the old digest twice.
func TestContextFinalizesThePostCommandRead(t *testing.T) {
	a, statusPath := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	upgraded := "Package: dash\nStatus: install ok installed\nVersion: 0.5.12-3\n"
	cmd := upgradingCommand{statusPath: statusPath, body: upgraded}
	ctx, err := attestation.NewContext("push-build", []attestation.Attestor{a, cmd}, attestation.WithWorkingDir(t.TempDir()))
	require.NoError(t, err)
	require.NoError(t, ctx.RunAttestors())
	require.NotNil(t, a.Database)
	require.NotNil(t, a.PostCommand)
	require.NotNil(t, a.PostCommand.Database)
	before, after := sha256.Sum256([]byte(dashStatus)), sha256.Sum256([]byte(upgraded))
	require.Equal(t, hex.EncodeToString(before[:]), sha(a.Database), "the pre-command read is before the command")
	require.Equal(t, hex.EncodeToString(after[:]), sha(a.PostCommand.Database), "the post-command read is after it")
	require.False(t, boundBeforeAndAfter(a))
}

// The mount table is recorded as the process saw it, with the kernel's octal escapes undone, so a mount over a
// path a build read (a bind over /usr/include) is visible beside the root filesystem.
func TestAttestRecordsTheMountTable(t *testing.T) {
	proc := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(proc, "self", "ns"), 0o755))
	mountinfo := "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n" +
		"40 22 0:35 /headers /usr/include rw,relatime shared:9 master:3 - overlay overlay rw,lowerdir=/x\n" +
		"41 22 8:2 / /mnt/with\\040space rw - xfs /dev/sdb\\134x rw\n"
	require.NoError(t, os.WriteFile(filepath.Join(proc, "self", "mountinfo"), []byte(mountinfo), 0o644))
	require.NoError(t, os.Symlink("mnt:[4026531841]", filepath.Join(proc, "self", "ns", "mnt")))

	a, _ := debianAttestor(t, dashStatus)
	a.procRoot = proc
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.Equal(t, []Mount{
		{ID: 22, Parent: 1, Device: "8:1", Root: "/", MountPoint: "/", FSType: "ext4", Source: "/dev/sda1"},
		{ID: 40, Parent: 22, Device: "0:35", Root: "/headers", MountPoint: "/usr/include", FSType: "overlay", Source: "overlay"},
		{ID: 41, Parent: 22, Device: "8:2", Root: "/", MountPoint: "/mnt/with space", FSType: "xfs", Source: `/dev/sdb\x`},
	}, a.Mounts)
	require.Equal(t, "mnt:[4026531841]", a.MountNamespace)
	require.NoError(t, a.Finalize(nil))
	require.Equal(t, a.Mounts, a.PostCommand.Mounts)
}

// A mount table that does not parse whole is not recorded at all: a table missing the line for a covering mount
// would read as "only the root covers this path".
func TestMountTableThatDoesNotParseIsAbsent(t *testing.T) {
	good := "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n"
	for name, bad := range map[string]string{
		"no separator":     "40 22 0:35 / /usr/include rw ext4 /dev/x rw\n",
		"short after sep":  "40 22 0:35 / /usr/include rw - ext4\n",
		"long after sep":   "40 22 0:35 / /usr/include rw - ext4 /dev/x rw extra\n",
		"bad id":           "x 22 0:35 / /usr/include rw - ext4 /dev/x rw\n",
		"bad device":       "40 22 035 / /usr/include rw - ext4 /dev/x rw\n",
		"truncated escape": "40 22 0:35 / /usr/inc\\04 rw - ext4 /dev/x rw\n",
		"non-octal escape": "40 22 0:35 / /usr/inc\\089 rw - ext4 /dev/x rw\n",
		"raw non-utf8":     "40 22 0:35 / /usr/inc\xff rw - ext4 /dev/x rw\n",
		"escaped non-utf8": "40 22 0:35 / /usr/inc\\377 rw - ext4 /dev/x rw\n",
		"non-utf8 root":    "40 22 0:35 /h\\300 /usr/include rw - ext4 /dev/x rw\n",
		"non-utf8 source":  "40 22 0:35 / /usr/include rw - ext4 /dev/\\342\\202 rw\n",
		"non-utf8 fstype":  "40 22 0:35 / /usr/include rw - ext\xc3 /dev/x rw\n",
	} {
		t.Run(name, func(t *testing.T) {
			require.Nil(t, parseMountinfo(good+bad))
		})
	}
	require.Len(t, parseMountinfo(good), 1)

	a, _ := debianAttestor(t, dashStatus)
	a.procRoot = t.TempDir() // no mountinfo
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.Nil(t, a.Mounts)
	require.Empty(t, a.MountNamespace)
}

// digest names the package set: the sha256 of exactly os, distribution, version and packages, recomputed from the
// final, finalized predicate, and equal for the same packages whatever the database, mounts or post-command read.
func TestDigestIsThePackageSetOfTheFinalPredicate(t *testing.T) {
	digestOf := func(a *Attestor) string {
		var p struct {
			OS           string            `json:"os"`
			Distribution string            `json:"distribution"`
			Version      string            `json:"version"`
			Packages     []Package         `json:"packages"`
			Digest       map[string]string `json:"digest"`
		}
		b, err := json.Marshal(a)
		require.NoError(t, err)
		require.NoError(t, json.Unmarshal(b, &p))
		// The package set in the predicate's own field order, with the empty digest ({}) the attestor hashes it with.
		set, err := json.Marshal(struct {
			OS           string            `json:"os"`
			Distribution string            `json:"distribution"`
			Version      string            `json:"version"`
			Packages     []Package         `json:"packages"`
			Digest       map[string]string `json:"digest"`
		}{p.OS, p.Distribution, p.Version, p.Packages, map[string]string{}})
		require.NoError(t, err)
		sum := sha256.Sum256(set)
		require.Equal(t, hex.EncodeToString(sum[:]), p.Digest["sha256"], "signed digest vs the final predicate's package set")
		return p.Digest["sha256"]
	}

	a, statusPath := debianAttestor(t, dashStatus)
	a.backend.SetExecCommand(printing("ii \tdash\t0.5.12-2\n"))
	require.NoError(t, a.Attest(nil))
	require.NoError(t, a.Finalize(nil))
	require.NotNil(t, a.PostCommand)
	first := digestOf(a)

	// Same packages, another database body and no mount table: same digest.
	require.NoError(t, os.WriteFile(statusPath, []byte(dashStatus+"\nPackage: gone\nStatus: deinstall ok config-files\nVersion: 1\n"), 0o644))
	a.procRoot = t.TempDir()
	require.NoError(t, a.Attest(nil))
	require.NoError(t, a.Finalize(nil))
	require.Equal(t, first, digestOf(a))
}

// v0.2 is what the attestor emits, both versions decode, and the schema names the new fields.
func TestPredicateV02(t *testing.T) {
	a := NewSystemPackagesAttestor()
	require.Equal(t, "https://aflock.ai/attestations/system-packages/v0.2", a.Type())
	require.Equal(t, []string{TypeV01, Type}, attestation.RegisteredTypes(Name))
	for _, typ := range []string{TypeV01, Type} {
		f, ok := attestation.FactoryByType(typ)
		require.True(t, ok, typ)
		require.Equal(t, Name, f().Name())
	}
	s, err := json.Marshal(a.Schema())
	require.NoError(t, err)
	for _, field := range []string{"postCommand", "mounts", "mountNamespace", "stat", "ctimeNs", "inode"} {
		require.Contains(t, string(s), `"`+field+`"`)
	}
}
