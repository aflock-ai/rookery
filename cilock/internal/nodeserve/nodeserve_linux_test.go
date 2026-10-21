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

//go:build linux

package nodeserve

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/aflock-ai/rookery/cilock/internal/nodeenroll"
	"github.com/aflock-ai/rookery/cilock/internal/nodetpm"
	"github.com/stretchr/testify/require"
)

// writeState writes a node.json the way enroll leaves it, private to its owner.
func writeState(t *testing.T, st *nodeenroll.State) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	require.NoError(t, os.Mkdir(dir, 0o700))
	if st != nil {
		b, err := json.Marshal(st)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(dir, "node.json"), b, 0o600))
	}
	return dir
}

// serve refuses, before it opens the TPM or the bus, a node it could not
// issue a single receipt from: no platform, a platform it would talk to in
// the clear, no enrolled key, or a key the platform never registered.
func TestNodeServePreflightRefusesWhatCannotIssueAReceipt(t *testing.T) {
	const tenant = "9f8e7d6c-5b4a-4392-8170-6f5e4d3c2b1a"
	key := nodetpm.Blob{Public: []byte{1}, Private: []byte{2}}
	enrolled := writeState(t, &nodeenroll.State{AK: key, Key: key, RegistrationGitoid: "gitoid:blob:sha256:" + strings.Repeat("a", 64), TenantID: tenant})
	for name, c := range map[string]struct {
		platform, dir string
		part          string
	}{
		"no platform url":           {"", enrolled, "platform"},
		"plain http platform":       {"http://platform.example.com", enrolled, "https"},
		"no enrolled tpm key":       {"https://platform.example.com", writeState(t, nil), "cilock node enroll"},
		"enroll never registered":   {"https://platform.example.com", writeState(t, &nodeenroll.State{AK: key, Key: key}), "registration"},
		"registered with no tenant": {"https://platform.example.com", writeState(t, &nodeenroll.State{AK: key, Key: key, RegistrationGitoid: "g"}), "tenant"},
	} {
		_, err := Preflight(c.platform, c.dir)
		require.ErrorContains(t, err, c.part, name)
	}
	st, err := Preflight("https://platform.example.com", enrolled)
	require.NoError(t, err)
	require.Equal(t, tenant, st.TenantID)
}

// sockDir is a short temporary directory for a Unix socket. A socket path
// is at most 107 bytes (sun_path), and t.TempDir nests the full test name
// under $TMPDIR: on a mint worker that alone pushed the staged
// .bind-<n>/sock path past the limit and bind failed with EINVAL.
func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "ns")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// node.sock is owner-only and owned by the uid serving it: the node launches
// for whoever can connect, so until a launch group is designed only the node
// user (cilock-node, as which serve runs) and root may. A deliberate closed
// default, not an oversight; a wider mode is a design change, made here.
func TestNodeSocketIsOwnerOnlyAndOwnedByTheNodeUser(t *testing.T) {
	path := filepath.Join(sockDir(t), "run", "node.sock")
	ln, err := Listen(path)
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, fi.Mode().Type())
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm(), "only the node user and root may ask for a launch")
	st, ok := fi.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	require.Equal(t, uint32(os.Getuid()), st.Uid, "owned by the uid serving it") // #nosec G115 -- a uid fits

	// A previous serve's socket stays behind when its listener closes (the
	// caller owns the path) and refuses connections. Listen replaces it with a
	// new socket rather than reusing it.
	require.NoError(t, ln.Close())
	_, err = net.Dial("unix", path)
	require.Error(t, err, "a closed listener's socket answers nothing")
	old := st.Ino
	ln2, err := Listen(path)
	require.NoError(t, err)
	defer func() { _ = ln2.Close() }()
	fi, err = os.Lstat(path)
	require.NoError(t, err)
	require.Equal(t, os.ModeSocket, fi.Mode().Type())
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	require.NotEqual(t, old, fi.Sys().(*syscall.Stat_t).Ino, "a new socket, not the stale one")
	c, err := net.Dial("unix", path)
	require.NoError(t, err, "the replacement serves")
	_ = c.Close()
}

// The socket is never reachable at a wider mode than its own, whatever the
// umask: with umask 000 a bind-then-chmod is briefly 0777, and a connection
// queued then outlives the chmod. Under umask 000 the public path does not
// exist until the socket is already restricted, and the staging directory a
// client would have to reach is 0700.
func TestListenNeverExposesASocketWiderThanItsMode(t *testing.T) {
	old := syscall.Umask(0)
	t.Cleanup(func() { syscall.Umask(old) })
	for _, perm := range []os.FileMode{0o600, 0o660} {
		path := filepath.Join(sockDir(t), "run", "x.sock")
		var seen bool
		beforePublish = func(p string) {
			seen = true
			_, err := os.Lstat(p)
			require.ErrorIs(t, err, os.ErrNotExist, "the path exists before the socket is restricted")
			stages, err := filepath.Glob(filepath.Join(filepath.Dir(p), ".bind-*"))
			require.NoError(t, err)
			require.Len(t, stages, 1)
			fi, err := os.Lstat(stages[0])
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o700), fi.Mode().Perm(), "the staging directory is owner-only")
			sock, err := os.Lstat(filepath.Join(stages[0], "sock"))
			require.NoError(t, err)
			require.Equal(t, perm, sock.Mode().Perm(), "restricted before it is published")
		}
		ln, err := ListenUnixAt(path, perm)
		beforePublish = func(string) {}
		require.NoError(t, err)
		require.True(t, seen)
		fi, err := os.Lstat(path)
		require.NoError(t, err)
		require.Equal(t, os.ModeSocket, fi.Mode().Type())
		require.Equal(t, perm, fi.Mode().Perm())
		leftover, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".bind-*"))
		require.Empty(t, leftover, "the staging directory is removed")
		c, err := net.Dial("unix", path)
		require.NoError(t, err, "the published path reaches the bound socket")
		_ = c.Close()
		_ = ln.Close()
	}
}

// The receipt's host block comes from the kernel, systemctl and pkaction;
// any of them missing refuses rather than records an empty version.
func TestNodeHostVersions(t *testing.T) {
	out := map[string]string{"systemctl": "systemd 255 (255.4-1ubuntu8.18)\n+PAM +AUDIT\n", "pkaction": "pkaction version 124\n"}
	run := func(name string, _ ...string) ([]byte, error) {
		if o, ok := out[name]; ok {
			return []byte(o), nil
		}
		return nil, errors.New("not found")
	}
	h, err := HostVersions(run)
	require.NoError(t, err)
	require.NotEmpty(t, h.Kernel)
	require.Equal(t, "systemd 255 (255.4-1ubuntu8.18)", h.Systemd)
	require.Equal(t, "pkaction version 124", h.Polkit)
	delete(out, "pkaction")
	_, err = HostVersions(run)
	require.ErrorContains(t, err, "pkaction")
}
