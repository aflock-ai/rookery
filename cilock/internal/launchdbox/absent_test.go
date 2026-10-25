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
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// testAgent is a uid that owns nothing in the test's base.
const testAgent = 4242

// A required denied path is observed absent only when it is missing and the
// agent uid cannot make it appear (rcv 2026-10-25): no ancestor is a link,
// and none is writable by the agent by owner, group, other or ACL.
func TestSealedAbsent(t *testing.T) {
	dir := boxDir(t) // base 0755 and dir 0755, both this uid's; chainTop = base
	fi, err := os.Lstat(dir)
	require.NoError(t, err)
	st, ok := statOf(fi)
	require.True(t, ok)
	gid := int(st.Gid) // BSD: a new directory takes its parent's group, not the egid
	cases := []struct {
		name   string
		setup  func(t *testing.T) string
		uid    int
		groups []int
		ok     bool
	}{
		{"missing, ancestors sealed", func(*testing.T) string { return filepath.Join(dir, "docker.sock") }, testAgent, []int{testAgent}, true},
		{"missing parent too", func(*testing.T) string { return filepath.Join(dir, "run", "docker.sock") }, testAgent, nil, true},
		{"exists", func(t *testing.T) string {
			p := filepath.Join(dir, "docker.sock")
			require.NoError(t, os.WriteFile(p, nil, 0o600))
			return p
		}, testAgent, nil, false},
		{"ancestor writable by other", func(t *testing.T) string {
			require.NoError(t, os.Chmod(dir, 0o757))
			return filepath.Join(dir, "docker.sock")
		}, testAgent, nil, false},
		{"ancestor group-writable, agent in the group", func(t *testing.T) string {
			require.NoError(t, os.Chmod(dir, 0o775))
			return filepath.Join(dir, "docker.sock")
		}, testAgent, []int{testAgent, gid}, false},
		{"ancestor group-writable, agent not in the group", func(t *testing.T) string {
			require.NoError(t, os.Chmod(dir, 0o775))
			return filepath.Join(dir, "docker.sock")
		}, testAgent, []int{testAgent}, true},
		{"ancestor owned by the agent", func(*testing.T) string { return filepath.Join(dir, "docker.sock") }, os.Geteuid(), nil, false},
		{"a link on the way", func(t *testing.T) string {
			l := filepath.Join(filepath.Dir(dir), "link")
			require.NoError(t, os.Symlink(dir, l))
			return filepath.Join(l, "docker.sock")
		}, testAgent, nil, false},
		{"a dangling link at the path", func(t *testing.T) string {
			p := filepath.Join(dir, "docker.sock")
			require.NoError(t, os.Symlink("/nonexistent-cilock", p))
			return p
		}, testAgent, nil, false},
		{"ancestor is a file", func(t *testing.T) string {
			f := filepath.Join(dir, "f")
			require.NoError(t, os.WriteFile(f, nil, 0o600))
			return filepath.Join(f, "docker.sock")
		}, testAgent, nil, false},
		{"not clean", func(*testing.T) string { return dir + "/../box/docker.sock" }, testAgent, nil, false},
		// Codex on #15577: macOS can grant membership the kernel list does
		// not show (a nested group, through opendirectoryd), so the
		// directory service is asked too, and a failed lookup refuses.
		{"ancestor group-writable, agent a member only by the directory service", func(t *testing.T) string {
			require.NoError(t, os.Chmod(dir, 0o775))
			groupMember = func(uid int, g uint32) (bool, error) { return uid == testAgent && int(g) == gid, nil }
			return filepath.Join(dir, "docker.sock")
		}, testAgent, []int{testAgent}, false},
		{"ancestor group-writable, membership lookup fails", func(t *testing.T) string {
			require.NoError(t, os.Chmod(dir, 0o775))
			groupMember = func(int, uint32) (bool, error) { return false, errors.New("opendirectoryd is down") }
			return filepath.Join(dir, "docker.sock")
		}, testAgent, []int{testAgent}, false},
		{"an ACL that lets an account add entries", func(*testing.T) string {
			dirACL = func(string) (string, error) { return " 0: user:agent allow add_file,add_subdirectory", nil }
			return filepath.Join(dir, "docker.sock")
		}, testAgent, nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.NoError(t, os.Chmod(dir, 0o755))
			saved, savedMember := dirACL, groupMember
			groupMember = func(int, uint32) (bool, error) { return false, nil }
			t.Cleanup(func() {
				dirACL, groupMember = saved, savedMember
				_ = os.Remove(filepath.Join(dir, "docker.sock"))
				_ = os.Remove(filepath.Join(dir, "f"))
				_ = os.Remove(filepath.Join(filepath.Dir(dir), "link"))
			})
			err := SealedAbsent(tc.setup(t), tc.uid, tc.groups)
			if tc.ok {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

// A probe that stalls (dsmemberutil waiting on opendirectoryd, ls on a hung
// mount) is killed at probeTimeout and is an error, so the path it was asked
// about stays unknown instead of holding the sandbox reading past its bound
// (Codex on #15577, #15578).
func TestProbeOutputIsBoundedInTime(t *testing.T) {
	saved := probeTimeout
	probeTimeout = 50 * time.Millisecond
	t.Cleanup(func() { probeTimeout = saved })
	start := time.Now()
	_, err := probeOutput("/bin/sleep", "10")
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second, "the stalled probe was not killed")
	out, err := probeOutput("/bin/echo", "ok")
	require.NoError(t, err)
	require.Equal(t, "ok\n", string(out))
}

// The directory service's answer, on this Mac: this uid is in its primary
// group, and a uid with no account is in no group.
func TestGroupMemberAsksTheDirectoryService(t *testing.T) {
	if runtime.GOOS != "darwin" {
		require.Error(t, func() error { _, err := groupMember(0, 0); return err }(), "no resolver off a Mac")
		return
	}
	in, err := groupMember(os.Geteuid(), uint32(os.Getegid()))
	require.NoError(t, err)
	require.True(t, in)
	in, err = groupMember(testAgent, 1)
	require.NoError(t, err)
	require.False(t, in)
}
