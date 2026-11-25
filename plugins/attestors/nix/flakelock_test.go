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

package nix

import (
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/aflock-ai/rookery/attestation/cryptoutil"
	"github.com/stretchr/testify/require"
)

func lockAttest(t *testing.T, work, flag string) *Attestor {
	t.Helper()
	a := New()
	if flag != "" {
		a.flakeLockFlag = flag
	}
	a.getenv = quietEnv(t, nil)
	a.confDir = t.TempDir()
	attest(t, a, work)
	return a
}

// The lock is recorded as the bytes that were read: where, their digest, their length. What the lock says is
// the policy's to read from those bytes, not the attestor's to claim.
func TestFlakeLockIsRecordedAsTheBytesRead(t *testing.T) {
	work := t.TempDir()
	lock := "{\n  \"nodes\": {\"root\": {}},\n  \"root\": \"root\",\n  \"version\": 7\n}\n"
	require.NoError(t, os.WriteFile(filepath.Join(work, "flake.lock"), []byte(lock), 0o644))
	a := lockAttest(t, work, "")

	sum := sha256.Sum256([]byte(lock))
	require.Equal(t, &FlakeLock{Path: "flake.lock", SHA256: hex.EncodeToString(sum[:]), Size: int64(len(lock))}, a.FlakeLock)
	require.Equal(t, cryptoutil.DigestSet{{Hash: crypto.SHA256}: hex.EncodeToString(sum[:])}, a.Subjects()[SubjectFlakeLock])

	// Whatever the file holds is only bytes: a file that is not JSON at all is digested all the same, with no
	// claim about its inputs and no gap.
	require.NoError(t, os.WriteFile(filepath.Join(work, "flake.lock"), []byte("not json"), 0o644))
	b := lockAttest(t, work, "")
	require.NotNil(t, b.FlakeLock)
	require.EqualValues(t, len("not json"), b.FlakeLock.Size)
	require.NotContains(t, strings.Join(b.Gaps, "\n"), "flake lock")
}

func TestFlakeLockFlagAndFailures(t *testing.T) {
	work := t.TempDir()
	sub := filepath.Join(work, "sub")
	require.NoError(t, os.Mkdir(sub, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(sub, "flake.lock"), []byte("x"), 0o644))

	a := lockAttest(t, work, "sub/flake.lock")
	require.Equal(t, "sub/flake.lock", a.FlakeLock.Path)

	a = lockAttest(t, work, filepath.Join(sub, "flake.lock"))
	require.Equal(t, "sub/flake.lock", a.FlakeLock.Path, "shown relative to the working directory")

	a = lockAttest(t, work, "nope/flake.lock")
	require.Nil(t, a.FlakeLock)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "does not exist")

	a = lockAttest(t, work, "")
	require.Nil(t, a.FlakeLock, "the default lock is absent: not a gap")
	require.NotContains(t, strings.Join(a.Gaps, "\n"), "flake lock")
}

// A lock is the checkout's own file. A link at its name, whether it leads out of the checkout or stays in
// it, is not read: the digest would be of something the commit does not hold under that name.
func TestFlakeLockThroughALinkIsNotRecorded(t *testing.T) {
	body := []byte(`{"nodes":{"root":{}},"root":"root","version":7}`)
	outside := filepath.Join(t.TempDir(), "host.lock")
	require.NoError(t, os.WriteFile(outside, body, 0o644))

	work := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(work, "nix"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(work, "nix", "real.lock"), body, 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(work, "flake.lock")))
	require.NoError(t, os.Symlink(outside, filepath.Join(work, "nix", "flake.lock")))
	require.NoError(t, os.Symlink("nix/real.lock", filepath.Join(work, "inside.lock")))

	for _, flag := range []string{"", "nix/flake.lock", filepath.Join(work, "nix", "flake.lock"), "inside.lock"} {
		a := lockAttest(t, work, flag)
		require.Nil(t, a.FlakeLock, flag)
		require.NotContains(t, a.Subjects(), SubjectFlakeLock, flag)
		require.Contains(t, strings.Join(a.Gaps, "\n"), "flake lock", flag)
	}

	// A directory of the path that is a link out of the checkout is refused too.
	require.NoError(t, os.Symlink(filepath.Dir(outside), filepath.Join(work, "linkdir")))
	a := lockAttest(t, work, "linkdir/host.lock")
	require.Nil(t, a.FlakeLock)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "flake lock")

	// A path outside the checkout is named by whoever configured the step, and is read as given.
	b := lockAttest(t, work, outside)
	require.NotNil(t, b.FlakeLock)
	require.Equal(t, outside, b.FlakeLock.Path)
}

// A name that is not a regular file is refused without being opened for reading to the end: a FIFO swapped in
// for flake.lock must not hold the step.
func TestFlakeLockThatIsNotARegularFileIsRefused(t *testing.T) {
	work := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(work, "flake.lock"), 0o755))
	a := lockAttest(t, work, "")
	require.Nil(t, a.FlakeLock)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "flake lock")
}

// A lock over the size limit is not digested from a partial read.
func TestFlakeLockOverTheLimitIsRefused(t *testing.T) {
	work := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(work, "flake.lock"), []byte(strings.Repeat("x", maxFlakeLockBytes+1)), 0o644))
	a := lockAttest(t, work, "")
	require.Nil(t, a.FlakeLock)
	require.Contains(t, strings.Join(a.Gaps, "\n"), "larger than")
}
