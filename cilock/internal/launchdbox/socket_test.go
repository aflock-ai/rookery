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

//go:build unix

// jade:ring local

package launchdbox

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/aflock-ai/rookery/attestation/standards/nodeevidence"
	"github.com/stretchr/testify/require"
)

// boxDir stands in for /var/db/cilockd-box: a short path (a unix socket path
// is at most 104 bytes on macOS) under a base the test's own uid plays root
// for. The walk stops at the base, whose parent (/tmp) anyone can write.
func boxDir(t *testing.T) string {
	t.Helper()
	base, err := os.MkdirTemp("/tmp", "lbox")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	base, err = filepath.EvalSymlinks(base)
	require.NoError(t, err)
	require.NoError(t, os.Chmod(base, 0o755))
	dir := filepath.Join(base, "box")
	require.NoError(t, os.Mkdir(dir, 0o755))
	oldUID, oldTop, oldACL := rootUID, chainTop, dirACL
	rootUID, chainTop = os.Geteuid(), base
	t.Cleanup(func() { rootUID, chainTop, dirACL = oldUID, oldTop, oldACL })
	return dir
}

func listen(t *testing.T, path string, mode os.FileMode) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	require.NoError(t, os.Chmod(path, mode))
	return l
}

func facts(mode, owner string, status string) []nodeevidence.Fact {
	return []nodeevidence.Fact{
		{Fact: nodeevidence.FactStartSocketMode, Value: mode, Status: status, Source: factSource},
		{Fact: nodeevidence.FactStartSocketOwnerIsNode, Value: owner, Status: status, Source: factSource},
	}
}

func TestReadStartSocketReadsModeAndOwner(t *testing.T) {
	dir := boxDir(t)
	sock := filepath.Join(dir, "agent1.start.sock")
	listen(t, sock, 0o600)
	got, err := ReadStartSocket(sock, os.Geteuid())
	require.NoError(t, err)
	require.Equal(t, facts("0600", "true", nodeevidence.StatusObserved), got)

	// Another node's euid: the owner is not the node, read as such.
	got, err = ReadStartSocket(sock, os.Geteuid()+1)
	require.NoError(t, err)
	require.Equal(t, facts("0600", "false", nodeevidence.StatusObserved), got)

	// The mode is reported as read, so B4 refuses anything but 0600.
	require.NoError(t, os.Chmod(sock, 0o666))
	got, err = ReadStartSocket(sock, os.Geteuid())
	require.NoError(t, err)
	require.Equal(t, facts("0666", "true", nodeevidence.StatusObserved), got)
}

// What is not a socket at that name is a failed row, never a mode.
func TestReadStartSocketFailsWhatIsNotTheSocket(t *testing.T) {
	dir := boxDir(t)
	missing := filepath.Join(dir, "missing.sock")
	got, err := ReadStartSocket(missing, os.Geteuid())
	require.NoError(t, err)
	require.Equal(t, nodeevidence.StatusFailed, got[0].Status)
	require.Equal(t, nodeevidence.StatusFailed, got[1].Status)

	file := filepath.Join(dir, "file.sock")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	got, err = ReadStartSocket(file, os.Geteuid())
	require.NoError(t, err)
	require.Equal(t, facts("not a socket", "not a socket", nodeevidence.StatusFailed), got)

	// A link to a real socket is not the socket at that name.
	sock := filepath.Join(dir, "real.sock")
	listen(t, sock, 0o600)
	link := filepath.Join(dir, "link.sock")
	require.NoError(t, os.Symlink(sock, link))
	got, err = ReadStartSocket(link, os.Geteuid())
	require.NoError(t, err)
	require.Equal(t, nodeevidence.StatusFailed, got[0].Status)
}

// The reading stands only under a chain nobody but root can change.
func TestReadStartSocketRefusesADirectoryOthersControl(t *testing.T) {
	dir := boxDir(t)
	sock := filepath.Join(dir, "agent1.start.sock")
	listen(t, sock, 0o600)

	require.NoError(t, os.Chmod(dir, 0o775))
	_, err := ReadStartSocket(sock, os.Geteuid())
	require.Error(t, err, "group-writable directory")
	require.NoError(t, os.Chmod(dir, 0o757))
	_, err = ReadStartSocket(sock, os.Geteuid())
	require.Error(t, err, "other-writable directory")
	require.NoError(t, os.Chmod(dir, 0o755))

	rootUID = os.Geteuid() + 1
	_, err = ReadStartSocket(sock, os.Geteuid())
	require.Error(t, err, "directory owned by someone else")
	rootUID = os.Geteuid()

	_, err = ReadStartSocket(sock, os.Geteuid())
	require.NoError(t, err, "the control: a root-only chain reads")
}

// A root-only directory under a parent someone else can write is not safe:
// that account renames it and puts another in its place between the
// reading and the connect (Codex on #15392). Every ancestor is checked.
func TestReadStartSocketRefusesAWritableAncestor(t *testing.T) {
	dir := boxDir(t)
	sock := filepath.Join(dir, "agent1.start.sock")
	listen(t, sock, 0o600)
	base := filepath.Dir(dir)
	require.NoError(t, os.Chmod(base, 0o777))
	_, err := ReadStartSocket(sock, os.Geteuid())
	require.Error(t, err)

	// The swap itself: the writable parent lets the box directory be
	// renamed away and replaced, so the reading would describe another socket.
	require.NoError(t, os.Rename(dir, dir+".old"))
	require.NoError(t, os.Mkdir(dir, 0o755))
	_, err = ReadStartSocket(sock, os.Geteuid())
	require.Error(t, err)
}

// Every link the connect would follow is checked, and so is every directory
// its target passes through. A root-owned alias pointing at a link in a
// directory someone else can write is refused: that account could retarget
// the middle link between the reading and the connect, though the named and
// the fully resolved paths both look root-only (Codex on #15392).
func TestReadStartSocketChecksEveryLinkOnTheWay(t *testing.T) {
	dir := boxDir(t)
	base := filepath.Dir(dir)
	real := filepath.Join(dir, "real")
	require.NoError(t, os.Mkdir(real, 0o755))
	listen(t, filepath.Join(real, "agent1.start.sock"), 0o600)

	// The control: a root-only link to a root-only directory reads.
	require.NoError(t, os.Symlink(real, filepath.Join(dir, "direct")))
	_, err := ReadStartSocket(filepath.Join(dir, "direct", "agent1.start.sock"), os.Geteuid())
	require.NoError(t, err)

	writable := filepath.Join(base, "writable")
	require.NoError(t, os.Mkdir(writable, 0o755))
	require.NoError(t, os.Chmod(writable, 0o777))
	hop := filepath.Join(writable, "hop")
	require.NoError(t, os.Symlink(real, hop))
	require.NoError(t, os.Symlink(hop, filepath.Join(dir, "alias")))
	_, err = ReadStartSocket(filepath.Join(dir, "alias", "agent1.start.sock"), os.Geteuid())
	require.Error(t, err, "a link through a writable directory")

	// A relative link that climbs out with .. is walked the same way.
	require.NoError(t, os.Symlink("../writable/hop", filepath.Join(dir, "climb")))
	_, err = ReadStartSocket(filepath.Join(dir, "climb", "agent1.start.sock"), os.Geteuid())
	require.Error(t, err, "a relative link through a writable directory")

	// A loop is refused, not followed forever.
	require.NoError(t, os.Symlink("loop", filepath.Join(dir, "loop")))
	_, err = ReadStartSocket(filepath.Join(dir, "loop", "agent1.start.sock"), os.Geteuid())
	require.Error(t, err, "a link loop")
}

// The path is read and connected as given, so it must be the path that was
// checked: a link followed by .. would be cleaned to a root-only directory
// for the check while the kernel resolves it through the link's target
// (Codex on #15392). A path that is not already clean is refused.
func TestReadStartSocketRefusesANonCanonicalPath(t *testing.T) {
	dir := boxDir(t)
	base := filepath.Dir(dir)
	writable := filepath.Join(base, "writable")
	require.NoError(t, os.Mkdir(filepath.Join(writable), 0o755))
	require.NoError(t, os.Mkdir(filepath.Join(writable, "child"), 0o755))
	require.NoError(t, os.Chmod(writable, 0o777))
	require.NoError(t, os.Symlink(filepath.Join(writable, "child"), filepath.Join(dir, "link")))
	listen(t, filepath.Join(writable, "agent1.start.sock"), 0o600)
	listen(t, filepath.Join(dir, "agent1.start.sock"), 0o600)
	for _, p := range []string{
		dir + "/link/../agent1.start.sock",
		dir + "/./agent1.start.sock",
		dir + "//agent1.start.sock",
		"agent1.start.sock",
	} {
		_, err := ReadStartSocket(p, os.Geteuid())
		require.Error(t, err, p)
		_, err = Start(context.Background(), p, time.Millisecond, 10*time.Millisecond)
		require.Error(t, err, p)
	}
}

// POSIX bits are not the whole permission on a Mac: an ACL entry can let
// another account add or remove entries in a 0755 directory (Codex on
// #15392). An allow entry granting any entry change refuses; a deny passes.
func TestReadStartSocketRefusesAnACLGrant(t *testing.T) {
	dir := boxDir(t)
	sock := filepath.Join(dir, "agent1.start.sock")
	listen(t, sock, 0o600)
	for _, acl := range []string{
		" 0: group:everyone allow add_file",
		" 0: user:mallory allow list,delete_child",
		" 0: group:staff allow add_subdirectory,file_inherit",
		" 0: group:everyone deny delete\n 1: user:mallory allow writesecurity",
		" 0: user:mallory allow chown",
	} {
		dirACL = func(string) (string, error) { return acl, nil }
		_, err := ReadStartSocket(sock, os.Geteuid())
		require.Error(t, err, acl)
	}
	for _, acl := range []string{"", " 0: group:everyone deny delete", " 0: user:reader allow list,search,readattr"} {
		dirACL = func(string) (string, error) { return acl, nil }
		_, err := ReadStartSocket(sock, os.Geteuid())
		require.NoError(t, err, acl)
	}
}

// The socket appears after bootstrap returns (M1), so Start waits for it,
// and gives up at its bound.
func TestStartWaitsForTheSocketWithinItsBound(t *testing.T) {
	dir := boxDir(t)
	sock := filepath.Join(dir, "agent1.start.sock")
	go func() {
		time.Sleep(150 * time.Millisecond)
		l, err := net.Listen("unix", sock)
		if err != nil {
			return
		}
		t.Cleanup(func() { _ = l.Close() })
	}()
	c, err := Start(context.Background(), sock, 20*time.Millisecond, 5*time.Second)
	require.NoError(t, err)
	require.NoError(t, c.Close())

	began := time.Now()
	_, err = Start(context.Background(), filepath.Join(dir, "never.sock"), 20*time.Millisecond, 200*time.Millisecond)
	require.Error(t, err)
	require.Less(t, time.Since(began), 2*time.Second)
}
